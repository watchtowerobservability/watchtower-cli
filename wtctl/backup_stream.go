package main

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
)

// Streamed object format (bounded memory, whatever the dump size):
//
//	magic(8) | nonce prefix(4) | { ciphertext length(4, big endian) | AES-256-GCM chunk }...
//
// Chunk i is sealed under nonce prefix||i(8) with the AAD name||i(8)||final(1), so a reordered,
// dropped or truncated chunk fails to open. The last chunk is flagged final. There is no gzip
// layer: the pg_dump custom format is already compressed. Objects without the magic are the older
// single-blob format (nonce || gzip ciphertext), still readable.
// Objects over 64 MiB upload as S3 multipart (no 5 GiB cap) and download as ranged GETs (see backup_s3.go).
const (
	streamMagic = "WTBKUP2\n"
	chunkSize   = 4 << 20
)

func chunkAAD(name string, i uint64, final bool) []byte {
	b := binary.BigEndian.AppendUint64([]byte(name), i)
	if final {
		return append(b, 1)
	}
	return append(b, 0)
}

func chunkNonce(prefix []byte, i uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), prefix...), i)
}

// chunkWriter seals what is written to it, a chunk at a time; Close writes the final chunk.
type chunkWriter struct {
	w      io.Writer
	gcm    cipher.AEAD
	name   string
	prefix []byte
	buf    []byte
	n      uint64
}

func (c *chunkWriter) seal(final bool) error {
	ct := c.gcm.Seal(nil, chunkNonce(c.prefix, c.n), c.buf, chunkAAD(c.name, c.n, final))
	c.n++
	c.buf = c.buf[:0]
	if _, err := c.w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(ct)))); err != nil {
		return err
	}
	_, err := c.w.Write(ct)
	return err
}

func (c *chunkWriter) Write(p []byte) (int, error) {
	for done := 0; done < len(p); {
		if len(c.buf) == chunkSize { // more data follows, so this one is not the last
			if err := c.seal(false); err != nil {
				return done, err
			}
		}
		k := min(chunkSize-len(c.buf), len(p)-done)
		c.buf = append(c.buf, p[done:done+k]...)
		done += k
	}
	return len(p), nil
}

func (c *chunkWriter) Close() error { return c.seal(true) }

// sealFile encrypts the file src into dst in the streamed format.
func sealFile(secret, name, src, dst string) error {
	gcm, err := newGCM(secret, name)
	if err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	prefix := make([]byte, 4)
	if _, err := rand.Read(prefix); err != nil {
		return err
	}
	if _, err := out.Write(append([]byte(streamMagic), prefix...)); err != nil {
		return err
	}
	cw := &chunkWriter{w: out, gcm: gcm, name: name, prefix: prefix, buf: make([]byte, 0, chunkSize)}
	if _, err := io.Copy(cw, in); err != nil {
		return err
	}
	if err := cw.Close(); err != nil {
		return err
	}
	return out.Close()
}

// openFile decrypts the object file src into the file dst; either format.
func openFile(secret, name, src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	head := make([]byte, len(streamMagic)+4)
	if n, _ := io.ReadFull(in, head); n < len(head) || string(head[:len(streamMagic)]) != streamMagic {
		// shortcut: an older object is opened whole in memory; they are replaced by the next backup.
		sealed, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		plain, err := openObject(secret, name, sealed)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, plain, 0o600)
	}
	gcm, err := newGCM(secret, name)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	prefix, lenb := head[len(streamMagic):], make([]byte, 4)
	for i := uint64(0); ; i++ {
		if _, err := io.ReadFull(in, lenb); err != nil {
			return fmt.Errorf("backup object %s truncated", name)
		}
		size := binary.BigEndian.Uint32(lenb)
		if size > chunkSize+uint32(gcm.Overhead()) {
			return fmt.Errorf("backup object %s corrupt: chunk of %d bytes", name, size)
		}
		ct := make([]byte, size)
		if _, err := io.ReadFull(in, ct); err != nil {
			return fmt.Errorf("backup object %s truncated", name)
		}
		// The final flag is unknown until the chunk opens: it is final when nothing follows.
		var probe [1]byte
		_, perr := io.ReadFull(in, probe[:])
		final := errors.Is(perr, io.EOF)
		if perr != nil && !final {
			return perr
		}
		pt, err := gcm.Open(nil, chunkNonce(prefix, i), ct, chunkAAD(name, i, final))
		if err != nil {
			return fmt.Errorf("decrypt %s: wrong WT_BACKUP_KEY or corrupt object", name)
		}
		if _, err := out.Write(pt); err != nil {
			return err
		}
		if final {
			return out.Close()
		}
		if _, err := in.Seek(-1, io.SeekCurrent); err != nil {
			return err
		}
	}
}

// fileSHA is the hex sha256 and size of a file, read as a stream.
func fileSHA(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func tempPath(pattern string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	_ = f.Close()
	return f.Name(), nil
}

// putObjectFile seals the file plainPath and stores it under id/name; plainPath is left alone.
func putObjectFile(ctx context.Context, d Dest, id, secret, name, plainPath string) (Object, error) {
	sealed, err := tempPath("wt-sealed-*")
	if err != nil {
		return Object{}, err
	}
	defer os.Remove(sealed)
	if err := sealFile(secret, name, plainPath, sealed); err != nil {
		return Object{}, err
	}
	sum, size, err := fileSHA(sealed)
	if err != nil {
		return Object{}, err
	}
	if err := d.PutFile(ctx, path.Join(id, name), sealed); err != nil {
		return Object{}, err
	}
	return Object{Name: name, SHA256: sum, Bytes: size}, nil
}

// getObjectFile fetches id/name and decrypts it into a temp file the caller removes.
func getObjectFile(ctx context.Context, d Dest, id, secret, name string) (string, error) {
	sealed, err := tempPath("wt-fetched-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(sealed)
	if err := d.GetFile(ctx, path.Join(id, name), sealed); err != nil {
		return "", err
	}
	plain, err := tempPath("wt-plain-*")
	if err != nil {
		return "", err
	}
	if err := openFile(secret, name, sealed, plain); err != nil {
		os.Remove(plain)
		return "", err
	}
	return plain, nil
}
