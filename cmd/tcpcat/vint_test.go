package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVintRunsTheInstalledProgram(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake vint is a shell script")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "vint")
	script := "#!/bin/sh\nprintf '%s|' \"$@\" > " + out + "\nexit 3\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TCPCAT_VINT", fake)
	if code := runVint([]string{"--web", "c'est quoi un SYN flood ?"}); code != 3 {
		t.Fatalf("exit status %d, want vint's own 3", code)
	}
	got, _ := os.ReadFile(out)
	if string(got) != "--web|c'est quoi un SYN flood ?|" {
		t.Fatalf("vint got %q", got)
	}
}

func TestVintMissingSaysHowToInstall(t *testing.T) {
	t.Setenv("TCPCAT_VINT", "")
	t.Setenv("PATH", t.TempDir())
	if code := runVint(nil); code != 2 {
		t.Fatalf("exit status %d, want 2", code)
	}
	t.Setenv("TCPCAT_VINT", t.TempDir())
	if code := runVint(nil); code != 2 {
		t.Fatalf("a directory as TCPCAT_VINT: exit status %d, want 2", code)
	}
}
