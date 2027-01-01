package main

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
)

const symbolsUsage = "usage: wtctl symbols upload <path>... --api <url> --key <key> --project <prj_...> [--release <version>] [--kind auto|pdb|dsym|dwarf|elf-buildid|godot]"

// symbolKinds maps a --kind to the server kinds it accepts. godot takes every native kind a Godot
// export or GDExtension produces (ELF .so, Mach-O .dylib, PDB, Breakpad .sym).
var symbolKinds = map[string][]string{
	"auto":        {"elf", "macho", "pdb", "breakpad"},
	"pdb":         {"pdb"},
	"dsym":        {"macho"},
	"dwarf":       {"elf", "macho"},
	"elf-buildid": {"elf"},
	"godot":       {"elf", "macho", "pdb", "breakpad"},
}

// symbolFilter returns the per-file check for kind: a non-empty answer is the reason to skip.
// dwarf wants debug info in the file; elf-buildid and godot need a GNU build id on ELF files,
// because the server (and a minidump) name an ELF module by it.
func symbolFilter(kind string) (func(k, name string, data []byte) string, error) {
	accepted, ok := symbolKinds[kind]
	if !ok {
		return nil, fmt.Errorf("unknown --kind %q (auto, pdb, dsym, dwarf, elf-buildid, godot)", kind)
	}
	return func(k, name string, data []byte) string {
		if !slices.Contains(accepted, k) {
			return "not a " + kind + " file"
		}
		if k != "elf" {
			return ""
		}
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			return "" // the server judges files this parser cannot open
		}
		defer f.Close()
		if kind == "dwarf" && f.Section(".debug_info") == nil && f.Section(".zdebug_info") == nil {
			return "stripped: no DWARF"
		}
		if (kind == "elf-buildid" || kind == "godot" || kind == "dwarf") && !hasBuildID(f) {
			return "no GNU build id (link with -Wl,--build-id)"
		}
		return ""
	}, nil
}

func hasBuildID(f *elf.File) bool {
	s := f.Section(".note.gnu.build-id")
	if s == nil {
		return false
	}
	d, err := s.Data()
	return err == nil && len(d) > 16
}

// symbolsMain is `wtctl symbols upload`: debug-files upload with a --kind for CI jobs, for Rust
// release builds (Windows PDB, macOS dSYM incl. universal, Linux DWARF) and Godot export libraries.
func symbolsMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 2 || args[0] != "upload" {
		return errors.New(symbolsUsage)
	}
	i := 1
	for i < len(args) && !strings.HasPrefix(args[i], "-") {
		i++
	}
	if i == 1 {
		return errors.New(symbolsUsage)
	}
	var o artifactOpts
	fs := newFlagSet("symbols upload", flag.ContinueOnError)
	o.flags(fs)
	kind := fs.String("kind", "auto", "auto|pdb|dsym|dwarf|elf-buildid|godot")
	if err := fs.Parse(args[i:]); err != nil {
		return err
	}
	if err := o.check(); err != nil {
		return err
	}
	want, err := symbolFilter(*kind)
	if err != nil {
		return err
	}
	return debugFilesUploadWhere(ctx, o, args[1:i], out, want)
}
