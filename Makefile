BINARY      := netpath-doctor
PKG         := ./cmd/$(BINARY)
BIN_DIR     := bin
DIST_DIR    := dist
VERSION     ?=
LDFLAGS     := $(strip -s -w $(if $(VERSION),-X github.com/Triple-Z/netpath-doctor/internal/cli.Version=$(VERSION)))
INSTALL_DIR ?=

.DEFAULT_GOAL := build
.PHONY: all build install uninstall test vet build-all clean help

all: build

build: ## Build binary to bin/netpath-doctor
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) $(PKG)

install: ## Install netpath-doctor into INSTALL_DIR (defaults to GOBIN or GOPATH/bin)
	@set -e; \
	dir="$(INSTALL_DIR)"; \
	if [ -z "$$dir" ]; then dir="$$(go env GOBIN)"; fi; \
	if [ -z "$$dir" ]; then gopath="$$(go env GOPATH)"; [ -n "$$gopath" ] && dir="$${gopath%%:*}/bin"; fi; \
	test -n "$$dir" || { echo "error: could not determine INSTALL_DIR; pass INSTALL_DIR=/path/to/bin"; exit 1; }; \
	mkdir -p "$$dir"; \
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o "$$dir/$(BINARY)" $(PKG); \
	echo "Installed $(BINARY) to $$dir/$(BINARY)"

uninstall: ## Remove installed netpath-doctor from INSTALL_DIR
	@set -e; \
	dir="$(INSTALL_DIR)"; \
	if [ -z "$$dir" ]; then dir="$$(go env GOBIN)"; fi; \
	if [ -z "$$dir" ]; then gopath="$$(go env GOPATH)"; [ -n "$$gopath" ] && dir="$${gopath%%:*}/bin"; fi; \
	test -n "$$dir" || { echo "error: could not determine INSTALL_DIR; pass INSTALL_DIR=/path/to/bin"; exit 1; }; \
	rm -f "$$dir/$(BINARY)"

test: ## Run unit tests with race detector
	go test -race ./...

vet: ## Run go vet
	go vet ./...

build-all: ## Cross-compile for darwin and linux (amd64/arm64)
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-darwin-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-darwin-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-amd64  $(PKG)
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-arm64  $(PKG)

clean: ## Remove build artifacts
	rm -rf $(BIN_DIR) $(DIST_DIR) $(BINARY) $(BINARY)-*

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "}; /^[a-zA-Z_-]+:.*## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
