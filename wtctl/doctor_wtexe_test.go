package main

import (
	"errors"
	"testing"
)

func TestWtCollisionOnlyForAForeignWtOnWindows(t *testing.T) {
	defer func(g string, l func(string) (string, error), e func() (string, error)) {
		goos, lookPath, executable = g, l, e
	}(goos, lookPath, executable)
	executable = func() (string, error) { return `C:\Program Files\Watchtower\wtctl.exe`, nil }
	lookPath = func(string) (string, error) {
		return `C:\Users\u\AppData\Local\Microsoft\WindowsApps\wt.exe`, nil
	}
	goos = "linux"
	if wtCollision() != "" {
		t.Fatal("only Windows")
	}
	goos = "windows"
	if wtCollision() == "" {
		t.Fatal("Windows Terminal's wt.exe must be reported")
	}
	lookPath = func(string) (string, error) { return `C:\Program Files\Watchtower\wt.exe`, nil }
	if wtCollision() != "" {
		t.Fatal("our own wt.exe is fine")
	}
	lookPath = func(string) (string, error) { return "", errors.New("not found") }
	if wtCollision() != "" {
		t.Fatal("no wt at all is fine")
	}
}
