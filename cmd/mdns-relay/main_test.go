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

func TestRun_VersionFlag(t *testing.T) {
	code, stdout, _ := captureOutput(t, func() int {
		return run([]string{"-version"})
	})

	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout, "mdns-relay") {
		t.Errorf("stdout = %q, want it to contain %q", stdout, "mdns-relay")
	}
	if !strings.Contains(stdout, version) {
		t.Errorf("stdout = %q, want it to contain version %q", stdout, version)
	}
}

func TestRun_HelpFlag(t *testing.T) {
	code, _, stderr := captureOutput(t, func() int {
		return run([]string{"-help"})
	})

	// flag package returns exit code 0 for -help
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	// Help goes to stderr with ContinueOnError
	output := stderr
	if !strings.Contains(output, "Usage:") {
		t.Errorf("output = %q, want it to contain %q", output, "Usage:")
	}
	if !strings.Contains(output, "-config") {
		t.Errorf("output = %q, want it to contain %q", output, "-config")
	}
	if !strings.Contains(output, "-version") {
		t.Errorf("output = %q, want it to contain %q", output, "-version")
	}
}

func TestRun_ConfigNotFound(t *testing.T) {
	code, _, stderr := captureOutput(t, func() int {
		return run([]string{"-config", "/nonexistent/config.yaml"})
	})

	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "failed to load config") {
		t.Errorf("stderr = %q, want it to contain %q", stderr, "failed to load config")
	}
}

func TestRun_InvalidConfig(t *testing.T) {
	// Create a temp config with invalid content (same interface for both)
	tmpfile := t.TempDir() + "/invalid.yaml"
	content := []byte("service_interface: eth0\ndiscovery_interface: eth0\n")
	if err := os.WriteFile(tmpfile, content, 0o644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	code, _, stderr := captureOutput(t, func() int {
		return run([]string{"-config", tmpfile})
	})

	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "invalid config") {
		t.Errorf("stderr = %q, want it to contain %q", stderr, "invalid config")
	}
}

func TestRun_InvalidFlag(t *testing.T) {
	code, _, stderr := captureOutput(t, func() int {
		return run([]string{"-nonexistent-flag"})
	})

	if code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr, "flag provided but not defined") {
		t.Errorf("stderr = %q, want it to contain flag error", stderr)
	}
}
