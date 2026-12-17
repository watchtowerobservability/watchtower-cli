package main

import (
	"os"
	"path/filepath"
	"strings"
)

// The CLI also answers to `wt` (npm bin, Homebrew/Scoop alias): dispatch reads os.Args[1] only, so
// the binary behaves the same under either name.

// watchtowerDir is $XDG_CONFIG_HOME/watchtower, else ~/.config/watchtower (on every OS, so a
// container or CI job can mount the same path).
func watchtowerDir() (string, error) {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "watchtower"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".config", "watchtower"), nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// tokenFromEnv: $WT_TOKEN is the documented name of the API token; an explicit $WT_API_KEY wins.
func tokenFromEnv() {
	if os.Getenv("WT_API_KEY") == "" && os.Getenv("WT_TOKEN") != "" {
		_ = os.Setenv("WT_API_KEY", os.Getenv("WT_TOKEN"))
	}
}

// tokenFromFile is the last resort after flags, variables and the login context:
// ~/.config/watchtower/token (one line, the token). Files api_url and project there fill
// $WT_API_URL and $WT_PROJECT the same way.
func tokenFromFile() {
	d, err := watchtowerDir()
	if err != nil {
		return
	}
	for _, kv := range [][2]string{{"WT_API_KEY", "token"}, {"WT_API_URL", "api_url"}, {"WT_PROJECT", "project"}} {
		if os.Getenv(kv[0]) != "" {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(d, kv[1])); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				_ = os.Setenv(kv[0], v)
				if kv[0] == "WT_API_URL" && os.Getenv("WT_API") == "" {
					_ = os.Setenv("WT_API", v)
				}
			}
		}
	}
}
