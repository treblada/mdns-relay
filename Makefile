.PHONY: build test clean lint build-linux-386 build-linux-amd64 build-linux-arm64 build-linux-armv6 build-linux-armv7

# Version: use VERSION variable if set, otherwise git describe --tags.
# Falls back to "dev" when not in a git repo or no tags exist.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")

# Linker flags to inject the version into the binary.
LDFLAGS := -ldflags "-X main.version=$(VERSION)"

# Output directory for built binaries.
DIST_DIR := dist

# Binaries to build (relative to cmd/).
BINARIES := mdns-relay mdns-inject

# Default target: build all binaries for all platforms.
build: build-linux-386 build-linux-amd64 build-linux-arm64 build-linux-armv6 build-linux-armv7

# --- Platform-specific build targets ---

build-linux-386:
	@for bin in $(BINARIES); do \
		echo "Building $$bin for linux/386"; \
		GOOS=linux GOARCH=386 go build $(LDFLAGS) -o $(DIST_DIR)/$$bin-linux-386 ./cmd/$$bin || exit 1; \
	done

build-linux-amd64:
	@for bin in $(BINARIES); do \
		echo "Building $$bin for linux/amd64"; \
		GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(DIST_DIR)/$$bin-linux-amd64 ./cmd/$$bin || exit 1; \
	done

build-linux-arm64:
	@for bin in $(BINARIES); do \
		echo "Building $$bin for linux/arm64"; \
		GOOS=linux GOARCH=arm64 go build $(LDFLAGS) -o $(DIST_DIR)/$$bin-linux-arm64 ./cmd/$$bin || exit 1; \
	done

build-linux-armv6:
	@for bin in $(BINARIES); do \
		echo "Building $$bin for linux/arm/v6 (Raspberry Pi 1, Zero)"; \
		GOOS=linux GOARCH=arm GOARM=6 go build $(LDFLAGS) -o $(DIST_DIR)/$$bin-linux-armv6 ./cmd/$$bin || exit 1; \
	done

build-linux-armv7:
	@for bin in $(BINARIES); do \
		echo "Building $$bin for linux/arm/v7 (Raspberry Pi 2/3/4 32-bit)"; \
		GOOS=linux GOARCH=arm GOARM=7 go build $(LDFLAGS) -o $(DIST_DIR)/$$bin-linux-armv7 ./cmd/$$bin || exit 1; \
	done

# --- Development targets ---

# Run tests: first verify everything compiles, then run all tests.
test:
	go build ./...
	go test ./...

# Run linters: go vet always; staticcheck when installed.
# A staticcheck that runs and finds issues fails the target; a missing
# staticcheck only prints a skip notice.
lint:
	go vet ./...
	@if command -v staticcheck >/dev/null 2>&1; then \
		staticcheck ./...; \
	else \
		echo "staticcheck not found — skipping. Install with: go install honnef.co/go/tools/cmd/staticcheck@latest"; \
	fi

# Remove all built binaries from dist/ (keeps .gitkeep).
clean:
	rm -f $(DIST_DIR)/mdns-relay-* $(DIST_DIR)/mdns-inject-*