package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"mdns-relay/internal/config"
	"mdns-relay/internal/forwarder"
)

// version is set at build time via -ldflags "-X main.version=X.Y.Z".
// When not set, it defaults to "dev".
var version = "dev"

// run is the testable entry point. It parses flags, loads and validates
// configuration, wires up the forwarder, and blocks until a shutdown signal
// is received. It returns the process exit code.
func run(args []string) int {
	fs := flag.NewFlagSet("mdns-relay", flag.ContinueOnError)

	configPath := fs.String("config", "/etc/mdns-relay.yaml", "path to configuration file")
	showVersion := fs.Bool("version", false, "print version and exit")

	// Custom usage output.
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: mdns-relay [options]\n\n")
		fmt.Fprintf(fs.Output(), "A unidirectional mDNS forwarder with address filtering.\n\n")
		fmt.Fprintf(fs.Output(), "Options:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			// -help or -h was requested; flag package already printed usage.
			return 0
		}
		// flag package already printed the error and usage.
		return 2
	}

	if *showVersion {
		fmt.Printf("mdns-relay %s\n", version)
		return 0
	}

	return runRelay(*configPath)
}

// runRelay loads configuration, creates the forwarder, and runs until
// SIGINT or SIGTERM is received. Returns the process exit code.
func runRelay(configPath string) int {
	// Load configuration.
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mdns-relay: failed to load config: %v\n", err)
		return 1
	}

	// Validate configuration per SPEC.md §8.3.
	if err := config.Validate(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "mdns-relay: invalid config: %v\n", err)
		return 1
	}

	// Set up logging based on config.
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: cfg.Logging.SlogLevel(),
	}))
	slog.SetDefault(logger)

	logger.Info("starting mdns-relay",
		"version", version,
		"service_interface", cfg.ServiceInterface,
		"discovery_interface", cfg.DiscoveryInterface,
		"forward_queries", cfg.Forwarding.Queries,
		"filter_ipv6_link_local", cfg.Filtering.IPv6LinkLocal,
		"filter_ipv4_link_local", cfg.Filtering.IPv4LinkLocal,
	)

	// Make the strict one-way pipe mode visible from the first log line:
	// without this, an operator who disabled query forwarding would see
	// unanswered discovery-side queries and suspect a broken relay.
	if !cfg.Forwarding.Queries {
		logger.Info("query forwarding disabled: queries from the discovery interface will be dropped (strict one-way pipe, ADR-0003)")
	}

	// Set up graceful shutdown on SIGINT/SIGTERM before binding sockets,
	// so a signal arriving during setup still triggers clean shutdown.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Create the forwarder. This binds sockets to both interfaces.
	fwd, err := forwarder.New(cfg, logger)
	if err != nil {
		logger.Error("failed to create forwarder", "error", err)
		return 1
	}

	logger.Info("forwarder started, waiting for packets")

	// Run the forwarder until context is cancelled.
	// Run returns ctx.Err() on shutdown; context.Canceled is the expected
	// graceful-shutdown path, anything else is a real error.
	if err := fwd.Run(ctx); err != nil && err != context.Canceled {
		logger.Error("forwarder exited with error", "error", err)
		return 1
	}

	logger.Info("shutdown complete")
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
