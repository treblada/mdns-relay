package config

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mockInterfaceChecker returns a checker that reports the given interfaces
// as existing and up. Interfaces not in the map report as non-existent.
func mockInterfaceChecker(up map[string]bool) func(name string) (bool, bool, error) {
	return func(name string) (bool, bool, error) {
		isUp, exists := up[name]
		return exists, exists && isUp, nil
	}
}

func withMockChecker(t *testing.T, up map[string]bool) {
	t.Helper()
	old := interfaceChecker
	interfaceChecker = mockInterfaceChecker(up)
	t.Cleanup(func() { interfaceChecker = old })
}

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return path
}

func TestLoad_ValidConfig(t *testing.T) {
	path := writeTempConfig(t, `
service_interface: eth0
discovery_interface: eth1
forwarding:
  queries: false
filtering:
  ipv6_link_local: false
  ipv4_link_local: true
logging:
  level: debug
  log_packets: true
`)

	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if c.ServiceInterface != "eth0" {
		t.Errorf("ServiceInterface = %q, want %q", c.ServiceInterface, "eth0")
	}
	if c.DiscoveryInterface != "eth1" {
		t.Errorf("DiscoveryInterface = %q, want %q", c.DiscoveryInterface, "eth1")
	}
	if c.Forwarding.Queries != false {
		t.Errorf("Forwarding.Queries = %v, want false", c.Forwarding.Queries)
	}
	if c.Filtering.IPv6LinkLocal != false {
		t.Errorf("Filtering.IPv6LinkLocal = %v, want false", c.Filtering.IPv6LinkLocal)
	}
	if c.Filtering.IPv4LinkLocal != true {
		t.Errorf("Filtering.IPv4LinkLocal = %v, want true", c.Filtering.IPv4LinkLocal)
	}
	if c.Logging.Level != "debug" {
		t.Errorf("Logging.Level = %q, want %q", c.Logging.Level, "debug")
	}
	if c.Logging.LogPackets != true {
		t.Errorf("Logging.LogPackets = %v, want true", c.Logging.LogPackets)
	}
}

func TestLoad_DefaultsApplied(t *testing.T) {
	path := writeTempConfig(t, `
service_interface: eth0
discovery_interface: eth1
`)

	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if c.Filtering.IPv6LinkLocal != true {
		t.Errorf("Filtering.IPv6LinkLocal = %v, want true (default)", c.Filtering.IPv6LinkLocal)
	}
	if c.Filtering.IPv4LinkLocal != true {
		t.Errorf("Filtering.IPv4LinkLocal = %v, want true (default)", c.Filtering.IPv4LinkLocal)
	}
	if c.Forwarding.Queries != true {
		t.Errorf("Forwarding.Queries = %v, want true (default)", c.Forwarding.Queries)
	}
	if c.Logging.Level != "info" {
		t.Errorf("Logging.Level = %q, want %q (default)", c.Logging.Level, "info")
	}
	if c.Logging.LogPackets != false {
		t.Errorf("Logging.LogPackets = %v, want false (default)", c.Logging.LogPackets)
	}
}

func TestLoad_PartialDefaults(t *testing.T) {
	path := writeTempConfig(t, `
service_interface: eth0
discovery_interface: eth1
forwarding:
  queries: false
filtering:
  ipv6_link_local: false
logging:
  level: warn
`)

	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	// Explicitly set
	if c.Filtering.IPv6LinkLocal != false {
		t.Errorf("Filtering.IPv6LinkLocal = %v, want false (explicit)", c.Filtering.IPv6LinkLocal)
	}
	if c.Forwarding.Queries != false {
		t.Errorf("Forwarding.Queries = %v, want false (explicit)", c.Forwarding.Queries)
	}
	if c.Logging.Level != "warn" {
		t.Errorf("Logging.Level = %q, want %q (explicit)", c.Logging.Level, "warn")
	}

	// Defaults still applied for unset fields
	if c.Filtering.IPv4LinkLocal != true {
		t.Errorf("Filtering.IPv4LinkLocal = %v, want true (default)", c.Filtering.IPv4LinkLocal)
	}
	if c.Logging.LogPackets != false {
		t.Errorf("Logging.LogPackets = %v, want false (default)", c.Logging.LogPackets)
	}
}

func TestLoad_ForwardingQueriesDefaultAndExplicit(t *testing.T) {
	// Absent forwarding section: query forwarding defaults to enabled so
	// configs that predate the section keep their behavior.
	path := writeTempConfig(t, `
service_interface: eth0
discovery_interface: eth1
`)
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if c.Forwarding.Queries != true {
		t.Errorf("Forwarding.Queries = %v, want true (default)", c.Forwarding.Queries)
	}

	// Explicitly disabled: strict one-way pipe.
	path = writeTempConfig(t, `
service_interface: eth0
discovery_interface: eth1
forwarding:
  queries: false
`)
	c, err = Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if c.Forwarding.Queries != false {
		t.Errorf("Forwarding.Queries = %v, want false (explicit)", c.Forwarding.Queries)
	}
}

func TestLoad_InvalidYAML(t *testing.T) {
	path := writeTempConfig(t, `
service_interface: eth0
discovery_interface: [unclosed bracket
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() expected error for invalid YAML, got nil")
	}
	if !strings.Contains(err.Error(), "parse config") {
		t.Errorf("Load() error = %q, want it to contain %q", err.Error(), "parse config")
	}
}

func TestLoad_FileNotFound(t *testing.T) {
	_, err := Load("/nonexistent/path/config.yaml")
	if err == nil {
		t.Fatal("Load() expected error for missing file, got nil")
	}
	if !strings.Contains(err.Error(), "stat config") {
		t.Errorf("Load() error = %q, want it to contain %q", err.Error(), "stat config")
	}
}

func TestLoad_WorldWritableConfigRejected(t *testing.T) {
	path := writeTempConfig(t, `
service_interface: eth0
discovery_interface: eth1
`)
	// Make the file world-writable — should be rejected.
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() expected error for world-writable config, got nil")
	}
	if !strings.Contains(err.Error(), "world-writable") {
		t.Errorf("Load() error = %q, want it to contain %q", err.Error(), "world-writable")
	}
}

func TestLoad_GroupWritableConfigRejected(t *testing.T) {
	path := writeTempConfig(t, `
service_interface: eth0
discovery_interface: eth1
`)
	// Make the file group-writable — should be rejected.
	if err := os.Chmod(path, 0o664); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() expected error for group-writable config, got nil")
	}
	if !strings.Contains(err.Error(), "group- or world-writable") {
		t.Errorf("Load() error = %q, want it to contain %q", err.Error(), "group- or world-writable")
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		up      map[string]bool
		wantErr string
	}{
		{
			name: "valid config",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "info"},
			},
			up:      map[string]bool{"eth0": true, "eth1": true},
			wantErr: "",
		},
		{
			name: "missing service_interface",
			config: &Config{
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "info"},
			},
			up:      map[string]bool{"eth1": true},
			wantErr: "service_interface is required",
		},
		{
			name: "missing discovery_interface",
			config: &Config{
				ServiceInterface: "eth0",
				Logging:          LoggingConfig{Level: "info"},
			},
			up:      map[string]bool{"eth0": true},
			wantErr: "discovery_interface is required",
		},
		{
			name: "same interface for both",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth0",
				Logging:            LoggingConfig{Level: "info"},
			},
			up:      map[string]bool{"eth0": true},
			wantErr: "must differ",
		},
		{
			name: "service interface does not exist",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "info"},
			},
			up:      map[string]bool{"eth1": true},
			wantErr: `service_interface "eth0" does not exist`,
		},
		{
			name: "discovery interface does not exist",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "info"},
			},
			up:      map[string]bool{"eth0": true},
			wantErr: `discovery_interface "eth1" does not exist`,
		},
		{
			name: "service interface is down",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "info"},
			},
			up:      map[string]bool{"eth0": false, "eth1": true},
			wantErr: `service_interface "eth0" is down`,
		},
		{
			name: "discovery interface is down",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "info"},
			},
			up:      map[string]bool{"eth0": true, "eth1": false},
			wantErr: `discovery_interface "eth1" is down`,
		},
		{
			name: "valid log level debug",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "debug"},
			},
			up:      map[string]bool{"eth0": true, "eth1": true},
			wantErr: "",
		},
		{
			name: "valid log level warn",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "warn"},
			},
			up:      map[string]bool{"eth0": true, "eth1": true},
			wantErr: "",
		},
		{
			name: "valid log level error",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "error"},
			},
			up:      map[string]bool{"eth0": true, "eth1": true},
			wantErr: "",
		},
		{
			name: "invalid log level",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: "trace"},
			},
			up:      map[string]bool{"eth0": true, "eth1": true},
			wantErr: "logging.level must be one of",
		},
		{
			name: "empty log level",
			config: &Config{
				ServiceInterface:   "eth0",
				DiscoveryInterface: "eth1",
				Logging:            LoggingConfig{Level: ""},
			},
			up:      map[string]bool{"eth0": true, "eth1": true},
			wantErr: "logging.level must be one of",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withMockChecker(t, tt.up)

			err := Validate(tt.config)
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() error = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Validate() error = %q, want it to contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestLoggingConfig_SlogLevel(t *testing.T) {
	tests := []struct {
		level string
		want  slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"error", slog.LevelError},
	}

	for _, tt := range tests {
		t.Run(tt.level, func(t *testing.T) {
			lc := LoggingConfig{Level: tt.level}
			if got := lc.SlogLevel(); got != tt.want {
				t.Errorf("SlogLevel() = %v, want %v", got, tt.want)
			}
		})
	}
}
