package main

import (
	"fmt"
	"os"
	"sync"
)

var warnOldAPI sync.Once

// apiEnv is the API base URL from $WT_API_URL; the old $WT_API still works with a one-line warning.
func apiEnv() string {
	if v := os.Getenv("WT_API_URL"); v != "" {
		return v
	}
	v := os.Getenv("WT_API")
	if v != "" {
		warnOldAPI.Do(func() { fmt.Fprintln(os.Stderr, "wtctl: $WT_API is deprecated, use $WT_API_URL") })
	}
	return v
}

// orDefaultAPI is the one rule for the API URL of every command: the flag or $WT_API_URL when
// given, else the nearest .watchtower.json, else the hosted API. So --project and $WT_TOKEN are enough.
func orDefaultAPI(api string) string {
	if api != "" {
		return api
	}
	if pf, _, err := findProjectFile("."); err == nil && pf.API != "" {
		return pf.API
	}
	return defaultAPI
}
