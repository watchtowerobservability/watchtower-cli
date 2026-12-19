package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Seams for the test: Windows Terminal installs its own wt.exe, and `wt` then opens a terminal.
var (
	goos       = runtime.GOOS
	lookPath   = exec.LookPath
	executable = os.Executable
)

// wtCollision returns the wt.exe that `wt` resolves to on Windows when it is not this CLI (E5).
func wtCollision() string {
	if goos != "windows" {
		return ""
	}
	p, err := lookPath("wt")
	if err != nil {
		return ""
	}
	self, _ := executable()
	if self != "" && strings.EqualFold(filepath.Clean(p), filepath.Clean(self)) {
		return ""
	}
	if lp := strings.ToLower(p); strings.Contains(lp, "windowsapps") || !strings.Contains(lp, "watchtower") {
		return p
	}
	return ""
}

func (d *doctor) wtExeCheck() {
	if p := wtCollision(); p != "" {
		d.add("cli.wt_collision", "warning", "`wt` runs "+p+" (Windows Terminal), not the Watchtower CLI",
			"use `wtctl` on Windows (the same CLI under its own name), or put the Watchtower bin folder before WindowsApps in PATH")
	}
}
