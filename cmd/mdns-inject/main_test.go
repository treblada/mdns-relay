package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// captureOutput runs fn while capturing stdout and stderr, returning both.
func captureOutput(t *testing.T, fn func() int) (exitCode int, stdout, stderr string) {
	t.Helper()

	oldStdout := os.Stdout
	oldStderr := os.Stderr

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe (stdout): %v", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe (stderr): %v", err)
	}

	os.Stdout = stdoutW
	os.Stderr = stderrW

	bufOut := make(chan string)
	bufErr := make(chan string)

	go func() {
		var buf bytes.Buffer
		buf.ReadFrom(stdoutR)
		bufOut <- buf.String()
	}()
	go func() {
		var buf bytes.Buffer
		buf.ReadFrom(stderrR)
		bufErr <- buf.String()
	}()

	exitCode = fn()

	stdoutW.Close()
	stderrW.Close()
	os.Stdout = oldStdout
	os.Stderr = oldStderr

	stdout = <-bufOut
	stderr = <-bufErr
	return exitCode, stdout, stderr
}

// Flag-validation tests only exercise paths that return before inject(),
// so they run on any platform.

func TestRun_MissingRequiredFlags(t *testing.T) {
	code, _, stderr := captureOutput(t, func() int {
		return run([]string{})
	})
	if code != 2 {
		t.Errorf("exit code: got %d, want 2", code)
	}
	if stderr == "" {
		t.Error("expected usage error on stderr")
	}
}

func TestRun_Help(t *testing.T) {
	code, _, _ := captureOutput(t, func() int {
		return run([]string{"-h"})
	})
	if code != 0 {
		t.Errorf("exit code: got %d, want 0", code)
	}
}

func TestRun_VersionFlag(t *testing.T) {
	code, stdout, _ := captureOutput(t, func() int {
		return run([]string{"-version"})
	})
	if code != 0 {
		t.Errorf("exit code: got %d, want 0", code)
	}
	if !strings.Contains(stdout, "mdns-inject") {
		t.Errorf("stdout = %q, want it to contain %q", stdout, "mdns-inject")
	}
	if !strings.Contains(stdout, version) {
		t.Errorf("stdout = %q, want it to contain version %q", stdout, version)
	}
}

func TestRun_InvalidMarker(t *testing.T) {
	code, _, _ := captureOutput(t, func() int {
		return run([]string{"-iface", "eth0", "-marker", "bad.name"})
	})
	if code != 2 {
		t.Errorf("exit code: got %d, want 2", code)
	}
}

func TestRun_InvalidCount(t *testing.T) {
	code, _, _ := captureOutput(t, func() int {
		return run([]string{"-iface", "eth0", "-marker", "m", "-count", "0"})
	})
	if code != 2 {
		t.Errorf("exit code: got %d, want 2", code)
	}
}

func TestRun_InvalidPort(t *testing.T) {
	code, _, _ := captureOutput(t, func() int {
		return run([]string{"-iface", "eth0", "-marker", "m", "-port", "70000"})
	})
	if code != 2 {
		t.Errorf("exit code: got %d, want 2", code)
	}
}

func TestValidateLabel(t *testing.T) {
	valid := []string{"leaktest42", "m", "a-b_c"}
	for _, s := range valid {
		if err := validateLabel(s); err != nil {
			t.Errorf("validateLabel(%q): unexpected error: %v", s, err)
		}
	}

	invalid := []string{"", "bad.name", "has space", "a\tb"}
	for _, s := range invalid {
		if err := validateLabel(s); err == nil {
			t.Errorf("validateLabel(%q): expected error", s)
		}
	}

	long := string(make([]byte, 64))
	if err := validateLabel(long); err == nil {
		t.Error("validateLabel(64 bytes): expected error")
	}
}
