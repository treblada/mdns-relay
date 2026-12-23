package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// version is set at build time via -ldflags "-X main.version=X.Y.Z".
// When not set, it defaults to "dev".
var version = "dev"

// run is the testable entry point. It parses flags, builds the mDNS
// response, and injects it on the requested interface. It returns the
// process exit code.
func run(args []string) int {
	fs := flag.NewFlagSet("mdns-inject", flag.ContinueOnError)

	showVersion := fs.Bool("version", false, "print version and exit")
	iface := fs.String("iface", "", "interface to inject on (required)")
	marker := fs.String("marker", "", "unique marker embedded in every record name (required)")
	useIPv6 := fs.Bool("6", false, "use IPv6 (ff02::fb) instead of IPv4 (224.0.0.251)")
	count := fs.Int("count", 3, "number of packets to send")
	interval := fs.Duration("interval", time.Second, "delay between packets")
	service := fs.String("service", "_http._tcp", "service type, without the .local suffix")
	port := fs.Int("port", 8080, "port advertised in the SRV record")

	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: mdns-inject -iface <name> -marker <name> [options]\n\n")
		fmt.Fprintf(fs.Output(), "Injects a uniquely-named mDNS response on a single interface, for\n")
		fmt.Fprintf(fs.Output(), "live verification of mdns-relay (see docs/live-verification.md).\n")
		fmt.Fprintf(fs.Output(), "Run as root: SO_BINDTODEVICE requires CAP_NET_RAW.\n\n")
		fmt.Fprintf(fs.Output(), "Options:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if *showVersion {
		fmt.Printf("mdns-inject %s\n", version)
		return 0
	}

	if *iface == "" || *marker == "" {
		fmt.Fprintf(os.Stderr, "mdns-inject: -iface and -marker are required\n")
		fs.Usage()
		return 2
	}
	if err := validateLabel(*marker); err != nil {
		fmt.Fprintf(os.Stderr, "mdns-inject: invalid -marker: %v\n", err)
		return 2
	}
	if *count < 1 {
		fmt.Fprintf(os.Stderr, "mdns-inject: -count must be at least 1\n")
		return 2
	}

	msg, err := buildMessage(*marker, *service, *port, *useIPv6)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mdns-inject: %v\n", err)
		return 2
	}
	payload, err := msg.Pack()
	if err != nil {
		fmt.Fprintf(os.Stderr, "mdns-inject: failed to serialize message: %v\n", err)
		return 1
	}

	family := "IPv4 (224.0.0.251)"
	if *useIPv6 {
		family = "IPv6 (ff02::fb)"
	}
	fmt.Printf("injecting marker %q as %s.%s.local on %s, %s, %d packet(s)\n",
		*marker, *marker, *service, *iface, family, *count)

	if err := inject(*iface, *useIPv6, payload, *count, *interval); err != nil {
		fmt.Fprintf(os.Stderr, "mdns-inject: %v\n", err)
		return 1
	}
	return 0
}

// validateLabel checks that marker is a single valid DNS label: it becomes
// the leftmost label of every record name, so it must not contain dots or
// separators that would change the name structure.
func validateLabel(marker string) error {
	if marker == "" {
		return fmt.Errorf("must not be empty")
	}
	if len(marker) > 63 {
		return fmt.Errorf("label too long (%d > 63 bytes)", len(marker))
	}
	if strings.ContainsAny(marker, ". \t\n") {
		return fmt.Errorf("must be a single DNS label (no dots or whitespace)")
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:]))
}
