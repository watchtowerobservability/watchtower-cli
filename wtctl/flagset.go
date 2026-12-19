package main

import (
	"flag"
	"fmt"
	"os"
)

// newFlagSet is flag.NewFlagSet whose usage never prints a credential: a flag default that came
// from $WT_API_KEY, $WT_TOKEN or $WT_DEPLOY_KEY (`--key`) shows as set, not as its value.
func newFlagSet(name string, h flag.ErrorHandling) *flag.FlagSet {
	fs := flag.NewFlagSet(name, h)
	fs.Usage = func() {
		hideSecretDefaults(fs)
		fmt.Fprintf(fs.Output(), "Usage of %s:\n", name)
		fs.PrintDefaults()
	}
	return fs
}

func hideSecretDefaults(fs *flag.FlagSet) {
	fs.VisitAll(func(f *flag.Flag) {
		for _, env := range []string{"WT_API_KEY", "WT_TOKEN", "WT_DEPLOY_KEY"} {
			if v := os.Getenv(env); v != "" && f.DefValue == v {
				f.DefValue = ""
				f.Usage += " (set from $" + env + ")"
			}
		}
	})
}
