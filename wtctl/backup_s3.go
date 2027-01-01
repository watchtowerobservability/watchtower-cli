package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// s3Dest is a minimal path-style S3 client (SigV4) so wtctl needs no extra SDK module.
// Env: WT_BACKUP_S3_ENDPOINT (default https://s3.amazonaws.com), WT_BACKUP_S3_REGION (default us-east-1),
// WT_BACKUP_S3_ACCESS_KEY / WT_BACKUP_S3_SECRET_KEY.
type s3Dest struct {
	raw, endpoint, bucket, prefix, region string
	creds                                 aws.Credentials
	hc                                    *http.Client
	part                                  int64         // part size override (tests)
	backoff                               time.Duration // first retry delay, doubled per try
}

func newS3Dest(raw string) (Dest, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad s3 destination %q", raw)
	}
	d := &s3Dest{
		raw: raw, bucket: u.Host, prefix: strings.Trim(u.Path, "/"),
		endpoint: strings.TrimRight(envOr("WT_BACKUP_S3_ENDPOINT", "https://s3.amazonaws.com"), "/"),
		region:   envOr("WT_BACKUP_S3_REGION", "us-east-1"),
		creds: aws.Credentials{
			AccessKeyID: os.Getenv("WT_BACKUP_S3_ACCESS_KEY"), SecretAccessKey: os.Getenv("WT_BACKUP_S3_SECRET_KEY"),
		},
		hc: guardedClient(10 * time.Minute), backoff: time.Second,
	}
	if d.creds.AccessKeyID == "" || d.creds.SecretAccessKey == "" {
		return nil, fmt.Errorf("WT_BACKUP_S3_ACCESS_KEY and WT_BACKUP_S3_SECRET_KEY are required for s3 destinations")
	}
	return d, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (d *s3Dest) URL() string { return d.raw }

func (d *s3Dest) key(k string) string {
	if d.prefix == "" {
		return k
	}
	return d.prefix + "/" + k
}

// s3StatusErr is a non-2xx answer; 5xx and 429 are worth another try.
type s3StatusErr struct {
	msg    string
	status int
}

func (e *s3StatusErr) Error() string { return e.msg }

func transient(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false // the whole run is out of time: retrying cannot help
	}
	var se *s3StatusErr
	if errors.As(err, &se) {
		return se.status >= 500 || se.status == http.StatusTooManyRequests || se.status == http.StatusRequestTimeout
	}
	return true // dial, DNS, reset, per-request timeout
}

// do sends a request with a body held in memory: each try has its own timeout and transient failures
// (DNS, resets, 5xx) are retried with doubling backoff.
func (d *s3Dest) do(ctx context.Context, method, key string, q url.Values, body []byte) ([]byte, error) {
	return d.doH(ctx, method, key, q, nil, body)
}

func (d *s3Dest) doH(ctx context.Context, method, key string, q url.Values, hdr http.Header, body []byte) ([]byte, error) {
	h := sha256.Sum256(body)
	var err error
	for try := 0; try < s3DoTries; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, err
			case <-time.After(d.backoff << (try - 1)):
			}
		}
		var b []byte
		if b, err = d.doOnce(ctx, method, key, q, hdr, body, hex.EncodeToString(h[:])); err == nil || !transient(ctx, err) {
			return b, err
		}
	}
	return nil, err
}

func (d *s3Dest) doOnce(ctx context.Context, method, key string, q url.Values, hdr http.Header, body []byte, hash string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s3ReqTimeout)
	defer cancel()
	resp, err := d.send(ctx, method, key, q, hdr, bytes.NewReader(body), int64(len(body)), hash)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// send signs and sends one request (payload hash and length given) and returns the successful response.
func (d *s3Dest) send(ctx context.Context, method, key string, q url.Values, hdr http.Header, body io.Reader, size int64, hash string) (*http.Response, error) {
	u := d.endpoint + "/" + d.bucket
	if key != "" {
		u += "/" + (&url.URL{Path: key}).EscapedPath()
	}
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = size // a file or a section reader has no length of its own
	if size == 0 {
		req.Body = http.NoBody
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("x-amz-content-sha256", hash)
	// S3 takes the path as sent, escaped once: the signer's default escapes it a second time, so a key with a
	// character that needs escaping (ClickHouse names its backup files attrs%2Ekeys.bin) failed with 403.
	sign := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	if err := sign.SignHTTP(ctx, d.creds, req, hash, "s3", d.region, time.Now()); err != nil {
		return nil, err
	}
	resp, err := d.hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, &s3StatusErr{fmt.Sprintf("s3 %s %s: %s", method, key, resp.Status), resp.StatusCode}
	}
	return resp, nil
}

// Objects up to s3PartSize go in one PUT; bigger ones in a multipart upload of s3PartSize parts, each its own
// request (a single PUT is capped at 5 GiB, and a part is cheap to retry). 64 MiB parts reach 625 GiB in S3's 10,000.
const (
	s3PartSize = 64 << 20
	s3Tries    = 3
	// Small requests (list, get, delete) retry s3DoTries times, each with s3ReqTimeout.
	s3DoTries    = 5
	s3ReqTimeout = 2 * time.Minute
	// s3DeleteBatch is S3's DeleteObjects limit.
	s3DeleteBatch = 1000
)

func (d *s3Dest) PutFile(ctx context.Context, key, src string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() <= d.partSize() {
		sum, _, err := fileSHA(src)
		if err != nil {
			return err
		}
		resp, err := d.send(ctx, http.MethodPut, d.key(key), nil, nil, f, st.Size(), sum)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	return d.putMultipart(ctx, d.key(key), f, st.Size())
}

func (d *s3Dest) partSize() int64 {
	if d.part > 0 {
		return d.part
	}
	return s3PartSize
}

func (d *s3Dest) putMultipart(ctx context.Context, key string, f *os.File, size int64) (err error) {
	b, err := d.do(ctx, http.MethodPost, key, url.Values{"uploads": {""}}, nil)
	if err != nil {
		return err
	}
	var up struct {
		UploadID string `xml:"UploadId"`
	}
	if err := xml.Unmarshal(b, &up); err != nil || up.UploadID == "" {
		return fmt.Errorf("s3 multipart start for %s: no upload id", key)
	}
	defer func() {
		if err != nil { // leave no orphan parts billed in the bucket
			_, _ = d.do(context.WithoutCancel(ctx), http.MethodDelete, key, url.Values{"uploadId": {up.UploadID}}, nil)
		}
	}()
	type part struct {
		N    int    `xml:"PartNumber"`
		ETag string `xml:"ETag"`
	}
	var parts []part
	for off := int64(0); off < size; off += d.partSize() {
		n := min(d.partSize(), size-off)
		etag, err := d.putPart(ctx, key, up.UploadID, len(parts)+1, io.NewSectionReader(f, off, n), n)
		if err != nil {
			return err
		}
		parts = append(parts, part{len(parts) + 1, etag})
	}
	done, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"CompleteMultipartUpload"`
		Part    []part   `xml:"Part"`
	}{Part: parts})
	if err != nil {
		return err
	}
	// S3 can answer 200 with an error body for this call.
	out, err := d.do(ctx, http.MethodPost, key, url.Values{"uploadId": {up.UploadID}}, done)
	if err != nil {
		return err
	}
	if bytes.Contains(out, []byte("<Error>")) {
		return fmt.Errorf("s3 multipart complete for %s: %s", key, out)
	}
	return nil
}

func (d *s3Dest) putPart(ctx context.Context, key, id string, n int, r *io.SectionReader, size int64) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	q := url.Values{"partNumber": {fmt.Sprint(n)}, "uploadId": {id}}
	var err error
	for try := 0; try < s3Tries; try++ {
		if _, err = r.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		var resp *http.Response
		if resp, err = d.send(ctx, http.MethodPut, key, q, nil, r, size, sum); err == nil {
			defer resp.Body.Close()
			return resp.Header.Get("ETag"), nil
		}
	}
	return "", err
}

// GetFile downloads in s3PartSize ranges: one request for a multi-GiB dump would outlive the client timeout.
func (d *s3Dest) GetFile(ctx context.Context, key, dst string) error {
	empty := hex.EncodeToString(sha256.New().Sum(nil))
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	for off := int64(0); ; {
		hdr := http.Header{"Range": {fmt.Sprintf("bytes=%d-%d", off, off+d.partSize()-1)}}
		resp, err := d.send(ctx, http.MethodGet, d.key(key), nil, hdr, http.NoBody, 0, empty)
		if err != nil {
			out.Close()
			if off > 0 && strings.Contains(err.Error(), "416") { // the object ended on the last range
				return nil
			}
			return err
		}
		n, err := io.Copy(out, resp.Body)
		resp.Body.Close()
		if err != nil {
			out.Close()
			return err
		}
		off += n
		// 200: the server ignored Range and sent everything; 206 shorter than asked: the last range.
		if resp.StatusCode == http.StatusOK || n < d.partSize() {
			return out.Close()
		}
	}
}

func (d *s3Dest) Put(ctx context.Context, key string, data []byte) error {
	_, err := d.do(ctx, http.MethodPut, d.key(key), nil, data)
	return err
}

func (d *s3Dest) Get(ctx context.Context, key string) ([]byte, error) {
	return d.do(ctx, http.MethodGet, d.key(key), nil, nil)
}

func (d *s3Dest) Delete(ctx context.Context, key string) error {
	_, err := d.do(ctx, http.MethodDelete, d.key(key), nil, nil)
	return err
}

func (d *s3Dest) List(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {d.key(prefix)}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		b, err := d.do(ctx, http.MethodGet, "", q, nil)
		if err != nil {
			return nil, err
		}
		var res struct {
			Contents  []struct{ Key string }
			Truncated bool   `xml:"IsTruncated"`
			Next      string `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(b, &res); err != nil {
			return nil, err
		}
		for _, c := range res.Contents {
			out = append(out, strings.TrimPrefix(strings.TrimPrefix(c.Key, d.prefix), "/"))
		}
		if !res.Truncated {
			return out, nil
		}
		token = res.Next
	}
}

// DeleteMany removes keys (relative to the prefix) with DeleteObjects, up to 1000 per request, and returns
// the keys that could not be deleted; a failed batch fails only its own keys.
func (d *s3Dest) DeleteMany(ctx context.Context, keys []string) []string {
	var failed []string
	for len(keys) > 0 {
		n := min(len(keys), s3DeleteBatch)
		failed = append(failed, d.deleteBatch(ctx, keys[:n])...)
		keys = keys[n:]
	}
	return failed
}

func (d *s3Dest) deleteBatch(ctx context.Context, keys []string) []string {
	type obj struct {
		Key string
	}
	req := struct {
		XMLName xml.Name `xml:"Delete"`
		Quiet   bool
		Object  []obj
	}{Quiet: true}
	for _, k := range keys {
		req.Object = append(req.Object, obj{d.key(k)})
	}
	body, err := xml.Marshal(req)
	if err != nil {
		return keys
	}
	sum := md5.Sum(body) // DeleteObjects requires a body checksum
	hdr := http.Header{"Content-Md5": {base64.StdEncoding.EncodeToString(sum[:])}}
	out, err := d.doH(ctx, http.MethodPost, "", url.Values{"delete": {""}}, hdr, body)
	if err != nil {
		return keys
	}
	var res struct {
		Error []struct{ Key, Code string }
	}
	if xml.Unmarshal(out, &res) != nil {
		return keys
	}
	var failed []string
	for _, e := range res.Error {
		if e.Code != "NoSuchKey" {
			failed = append(failed, strings.TrimPrefix(strings.TrimPrefix(e.Key, d.prefix), "/"))
		}
	}
	return failed
}
