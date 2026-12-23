package config

import (
	"fmt"
	"log/slog"
	"net"
	"os"

	"gopkg.in/yaml.v3"
)

// Config holds the application configuration.
type Config struct {
	ServiceInterface   string           `yaml:"service_interface"`
	DiscoveryInterface string           `yaml:"discovery_interface"`
	Forwarding         ForwardingConfig `yaml:"forwarding"`
	Filtering          FilteringConfig  `yaml:"filtering"`
	Logging            LoggingConfig    `yaml:"logging"`
}

// ForwardingConfig holds packet forwarding settings.
type ForwardingConfig struct {
	// Queries controls whether queries (QR=0) received on the discovery
	// interface are forwarded to the service interface. When false, the
	// relay acts as a strict one-way pipe: no packet received on the
	// discovery interface is ever written to the service network.
	Queries bool `yaml:"queries"`
}

// FilteringConfig holds address filtering settings.
type FilteringConfig struct {
	IPv6LinkLocal bool `yaml:"ipv6_link_local"`
	IPv4LinkLocal bool `yaml:"ipv4_link_local"`
}

// LoggingConfig holds logging settings.
type LoggingConfig struct {
	Level      string `yaml:"level"`
	LogPackets bool   `yaml:"log_packets"`
}

// SlogLevel returns the slog.Level corresponding to the configured level
// string. Validate() guarantees Level is one of debug, info, warn, error
// before this is called, so the default arm is unreachable in practice.
func (l LoggingConfig) SlogLevel() slog.Level {
	switch l.Level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// rawConfig is used for YAML unmarshaling to detect which fields were
// explicitly set versus left at zero value, so defaults can be applied.
type rawConfig struct {
	ServiceInterface   *string       `yaml:"service_interface"`
	DiscoveryInterface *string       `yaml:"discovery_interface"`
	Forwarding         rawForwarding `yaml:"forwarding"`
	Filtering          rawFiltering  `yaml:"filtering"`
	Logging            rawLogging    `yaml:"logging"`
}

type rawForwarding struct {
	Queries *bool `yaml:"queries"`
}

type rawFiltering struct {
	IPv6LinkLocal *bool `yaml:"ipv6_link_local"`
	IPv4LinkLocal *bool `yaml:"ipv4_link_local"`
}

type rawLogging struct {
	Level      *string `yaml:"level"`
	LogPackets *bool   `yaml:"log_packets"`
}

// interfaceChecker reports whether a network interface exists and is up
// (administratively up and has carrier). It is a package-level variable
// so tests can substitute a mock.
var interfaceChecker = defaultInterfaceChecker

func defaultInterfaceChecker(name string) (exists bool, up bool, err error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, false, fmt.Errorf("list interfaces: %w", err)
	}
	for _, iface := range ifaces {
		if iface.Name == name {
			// FlagUp: administratively up. FlagRunning: carrier detected.
			up := iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagRunning != 0
			return true, up, nil
		}
	}
	return false, false, nil
}

// Load reads a YAML config file from path, parses it, and applies default
// values for any fields not explicitly set.
//
// The config file must not be group- or world-writable to prevent
// privilege escalation when the daemon runs with elevated privileges.
func Load(path string) (*Config, error) {
	// Validate file permissions before reading — reject group/world-writable
	// config files to prevent tampering by unprivileged users.
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat config: %w", err)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("config file %s is group- or world-writable (mode %04o) — refusing to load", path, info.Mode().Perm())
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	var raw rawConfig
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	c := &Config{}

	if raw.ServiceInterface != nil {
		c.ServiceInterface = *raw.ServiceInterface
	}
	if raw.DiscoveryInterface != nil {
		c.DiscoveryInterface = *raw.DiscoveryInterface
	}

	// Forwarding defaults: query forwarding enabled, preserving the
	// behavior of configs that predate the forwarding section.
	c.Forwarding.Queries = true
	if raw.Forwarding.Queries != nil {
		c.Forwarding.Queries = *raw.Forwarding.Queries
	}

	// Filtering defaults: both link-local filters default to true.
	c.Filtering.IPv6LinkLocal = true
	if raw.Filtering.IPv6LinkLocal != nil {
		c.Filtering.IPv6LinkLocal = *raw.Filtering.IPv6LinkLocal
	}
	c.Filtering.IPv4LinkLocal = true
	if raw.Filtering.IPv4LinkLocal != nil {
		c.Filtering.IPv4LinkLocal = *raw.Filtering.IPv4LinkLocal
	}

	// Logging defaults: level "info", log_packets false.
	c.Logging.Level = "info"
	if raw.Logging.Level != nil {
		c.Logging.Level = *raw.Logging.Level
	}
	if raw.Logging.LogPackets != nil {
		c.Logging.LogPackets = *raw.Logging.LogPackets
	}

	return c, nil
}

// checkInterface validates a single interface: it must exist and be up.
func checkInterface(name, label string) error {
	exists, up, err := interfaceChecker(name)
	if err != nil {
		return fmt.Errorf("check %s: %w", label, err)
	}
	if !exists {
		return fmt.Errorf("%s %q does not exist", label, name)
	}
	if !up {
		return fmt.Errorf("%s %q is down (no carrier)", label, name)
	}
	return nil
}

// Validate checks the config against the rules in SPEC.md §8.3.
func Validate(c *Config) error {
	if c.ServiceInterface == "" {
		return fmt.Errorf("service_interface is required")
	}
	if c.DiscoveryInterface == "" {
		return fmt.Errorf("discovery_interface is required")
	}
	if c.ServiceInterface == c.DiscoveryInterface {
		return fmt.Errorf("service_interface and discovery_interface must differ (both %q)", c.ServiceInterface)
	}

	if err := checkInterface(c.ServiceInterface, "service_interface"); err != nil {
		return err
	}
	if err := checkInterface(c.DiscoveryInterface, "discovery_interface"); err != nil {
		return err
	}

	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
		// valid
	default:
		return fmt.Errorf("logging.level must be one of debug, info, warn, error (got %q)", c.Logging.Level)
	}

	return nil
}
