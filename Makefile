.PHONY: logging-reach-check testmode-check staticcheck race-cover-test build-check all clean apshell apsigner apadmin apconsole apapprover apstore appass aplocalnet appass-file appass-systemd-creds approbe appolicy apdeploy applugin-checksum applugin-checksums help compile-teal compile-docassets curated-docs test check formal-test formal-test-deep formal-copy-sync-check race-test unit-test contract-test integration-test integration-test-testnet integration-test-localnet integration-test-reuse integration-test-cleanup store-lifecycle-test store-capacity-test store-crash-test store-release-drill soak-test-localnet apshell-command-coverage-localnet bundled-plugins bundled-plugins-linux bundled-plugins-darwin example-plugins examples-plugins install-example-plugins check-example-plugins build-bundled-plugins build-example-plugins docker-systemd-test docker-local-test docker-local-release-test apshell-arm64 apsigner-arm64 apadmin-arm64 apconsole-arm64 apstore-arm64 apapprover-arm64 appass-arm64 aplocalnet-arm64 appass-file-arm64 appass-systemd-creds-arm64 approbe-arm64 appolicy-arm64 apdeploy-arm64 applugin-checksum-arm64 bin-arm64 bin-amd64 bin-darwin-amd64 bin-darwin-arm64 security-analysis analyze-keyzero analyze-keylog analyze-seedphrase analyze-keyfiles config-docs release-local fmt-check vet mod-tidy-check zerosignal-check deadcode-check print-deadcode-version smoke-test integrity-check lint

# Default target when running just "make"
.DEFAULT_GOAL := all

# Do not let GNU Make synthesize extensionless executables from shell scripts.
# Without this cancellation, `make install` copies install.sh to ./install.
%: %.sh

# Version information (injected into binaries at build time)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
GIT_COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")

# Version ldflags (injected into all binaries)
VERSION_PKG = github.com/aplane-algo/aplane/internal/version
VERSION_LDFLAGS = -X $(VERSION_PKG).Version=$(VERSION) -X $(VERSION_PKG).GitCommit=$(GIT_COMMIT) -X $(VERSION_PKG).BuildTime=$(BUILD_TIME)
# The formal-model run list lives in docs/formal/metrics.json (see the
# formal-test target); liveness runs use separate no-SYMMETRY configs
# because TLC's liveness checking is unsound under symmetry reduction.

# OS-specific build configuration
# Linux: use musl-gcc for static linking (secure, portable)
# macOS: dynamic linking only (Apple doesn't support static binaries)
ifeq ($(shell uname),Darwin)
    CC_CMD =
    LD_FLAGS = -ldflags '$(VERSION_LDFLAGS)'
    STATIC_NOTE = (dynamically linked - macOS limitation)
else
    CC_CMD = CC=musl-gcc
    LD_FLAGS = -ldflags '$(VERSION_LDFLAGS) -linkmode external -extldflags "-static"'
    STATIC_NOTE = (statically linked with musl)
endif

# Compile TEAL programs and copy to embedded locations
# Only compiles if source is newer than target or if goal is available
compile-teal: resources/dummy.teal.tok internal/signing/dummy.teal.tok

GENERATED_JSAPI = internal/docassets/generated/USER_JSAPI.md
GENERATED_MANUAL = internal/docassets/generated/USER_MCP_MANUAL.md
GENERATED_APDEPLOY_MCP_MANUAL = internal/docassets/generated/USER_APDEPLOY_MCP_MANUAL.md
GENERATED_DOCS_DIR = internal/docassets/generated/docs

# Reference docs bundled into the binary and served by the MCP 'doc' tool, for
# a model operating apshell. Docs for maintainers (code layout, store and
# security internals, plugin authoring) and for operator-only work (signer
# config, the audit log, apadmin store management) stay out: a model cannot
# act on them, and each fetch is paid for on every later turn.
CURATED_DOCS = \
	ARCH_NETWORKS ARCH_CRYPTO ARCH_KEYTYPES ARCH_SIGNING ARCH_POLICY \
	ARCH_COSIGNED \
	USER_COMMANDS USER_JSAPI USER_KEYTYPES USER_POLICY \
	USER_QUICKSTART USER_QUICKSTART_LOCALNET USER_ZEROSIGNAL \
	USER_TRANSFER_ROUTING USER_LOGICSIG_GUIDELINES \
	TXN_MIXED_GROUPS FEE_HANDLING TXN_BALANCE_VERIFICATION TXN_BYTES_HEX \
	KEYTYPE_CAPABILITIES

compile-docassets: $(GENERATED_JSAPI) $(GENERATED_MANUAL) $(GENERATED_APDEPLOY_MCP_MANUAL) curated-docs

$(GENERATED_JSAPI): docs/USER_JSAPI.md
	@echo "Updating $(GENERATED_JSAPI)..."
	@mkdir -p $(dir $(GENERATED_JSAPI))
	@cp docs/USER_JSAPI.md $(GENERATED_JSAPI)
	@echo "✓ Updated $(GENERATED_JSAPI)"

$(GENERATED_MANUAL): docs/USER_MCP_MANUAL.md
	@echo "Updating $(GENERATED_MANUAL)..."
	@mkdir -p $(dir $(GENERATED_MANUAL))
	@cp docs/USER_MCP_MANUAL.md $(GENERATED_MANUAL)
	@echo "✓ Updated $(GENERATED_MANUAL)"

$(GENERATED_APDEPLOY_MCP_MANUAL): docs/USER_APDEPLOY_MCP_MANUAL.md
	@echo "Updating $(GENERATED_APDEPLOY_MCP_MANUAL)..."
	@mkdir -p $(dir $(GENERATED_APDEPLOY_MCP_MANUAL))
	@cp docs/USER_APDEPLOY_MCP_MANUAL.md $(GENERATED_APDEPLOY_MCP_MANUAL)
	@echo "✓ Updated $(GENERATED_APDEPLOY_MCP_MANUAL)"

curated-docs:
	@mkdir -p $(GENERATED_DOCS_DIR)
	@rm -f $(GENERATED_DOCS_DIR)/*.md
	@for d in $(CURATED_DOCS); do cp docs/$$d.md $(GENERATED_DOCS_DIR)/$$d.md; done
	@echo "✓ Updated $(GENERATED_DOCS_DIR) ($(words $(CURATED_DOCS)) docs)"

resources/dummy.teal.tok: resources/dummy.teal
	@echo "Compiling resources/dummy.teal..."
	@if ! command -v goal >/dev/null 2>&1; then \
		echo "Error: 'goal' command not found. Please install Algorand node tools."; \
		echo "Note: Pre-compiled .tok files are in git - run 'git restore resources/dummy.teal.tok'"; \
		exit 1; \
	fi
	@goal clerk compile resources/dummy.teal -o resources/dummy.teal.tok
	@echo "✓ Compiled resources/dummy.teal"

internal/signing/dummy.teal.tok: resources/dummy.teal.tok
	@echo "Updating internal/signing/dummy.teal.tok..."
	@cp resources/dummy.teal.tok internal/signing/dummy.teal.tok
	@echo "✓ Updated internal/signing/dummy.teal.tok"

# Default: Build all first-party binaries and official bundled plugins.
all: compile-teal apshell apsigner apadmin apconsole apapprover apstore appass aplocalnet appass-file appass-systemd-creds approbe appolicy apdeploy bundled-plugins

# Build apshell
apshell: compile-teal compile-docassets
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/apshell ./cmd/apshell


apsigner: compile-teal
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/apsigner ./cmd/apsigner

apadmin: compile-teal
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/apadmin ./cmd/apadmin

apconsole: compile-teal compile-docassets
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/apconsole ./cmd/apconsole

apapprover:
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/apapprover ./cmd/apapprover

apstore: compile-teal
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/apstore ./cmd/apstore

# appass-file is a dev-only plaintext file passphrase helper (pure Go)
appass-file:
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/appass-file ./cmd/appass-file
	@chmod 700 bin/appass-file

# appass-systemd-creds encrypts passphrase via systemd-creds (TPM2/host key, Linux only, pure Go)
appass-systemd-creds:
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/appass-systemd-creds ./cmd/appass-systemd-creds
	@chmod 700 bin/appass-systemd-creds

# appass manages passphrase auto-unlock configuration (pure Go)
appass:
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/appass ./cmd/appass

# aplocalnet configures local AlgoKit LocalNet support (pure Go)
aplocalnet:
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/aplocalnet ./cmd/aplocalnet

# approbe is an installer-facing liveness probe (pure Go)
approbe:
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/approbe ./cmd/approbe

# appolicy checks, formats and explains policy files offline (pure Go)
appolicy:
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/appolicy ./cmd/appolicy

# apdeploy is the deployment client that builds networks over SSH (pure Go)
apdeploy: compile-docassets
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/apdeploy ./cmd/apdeploy

# applugin-checksum doesn't need CGO (pure Go crypto)
applugin-checksum:
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/applugin-checksum ./cmd/applugin-checksum

# ARM64 cross-compilation targets
# Uses Zig for musl-based static linking (install: https://ziglang.org/download/)
# Override with: make bin-arm64 ARM64_CC=aarch64-linux-musl-gcc
ARM64_CC ?= zig cc -target aarch64-linux-musl
ARM64_LD_FLAGS = -ldflags '$(VERSION_LDFLAGS) -linkmode external -extldflags "-static"'

apshell-arm64: compile-teal compile-docassets
	CGO_ENABLED=1 GOOS=linux GOARCH=arm64 CC="$(ARM64_CC)" go build $(ARM64_LD_FLAGS) -o apshell-arm64 ./cmd/apshell


apsigner-arm64: compile-teal
	CGO_ENABLED=1 GOOS=linux GOARCH=arm64 CC="$(ARM64_CC)" go build $(ARM64_LD_FLAGS) -o apsigner-arm64 ./cmd/apsigner

apadmin-arm64: compile-teal
	CGO_ENABLED=1 GOOS=linux GOARCH=arm64 CC="$(ARM64_CC)" go build $(ARM64_LD_FLAGS) -o apadmin-arm64 ./cmd/apadmin

apconsole-arm64: compile-teal compile-docassets
	CGO_ENABLED=1 GOOS=linux GOARCH=arm64 CC="$(ARM64_CC)" go build $(ARM64_LD_FLAGS) -o apconsole-arm64 ./cmd/apconsole

apstore-arm64: compile-teal
	CGO_ENABLED=1 GOOS=linux GOARCH=arm64 CC="$(ARM64_CC)" go build $(ARM64_LD_FLAGS) -o apstore-arm64 ./cmd/apstore

# apapprover, aplocalnet, approbe, and applugin-checksum are pure Go, so cross-compilation is simple
apapprover-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(VERSION_LDFLAGS)' -o apapprover-arm64 ./cmd/apapprover

appass-file-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(VERSION_LDFLAGS)' -o appass-file-arm64 ./cmd/appass-file
	@chmod 700 appass-file-arm64

appass-systemd-creds-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(VERSION_LDFLAGS)' -o appass-systemd-creds-arm64 ./cmd/appass-systemd-creds
	@chmod 700 appass-systemd-creds-arm64

appass-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(VERSION_LDFLAGS)' -o appass-arm64 ./cmd/appass

aplocalnet-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(VERSION_LDFLAGS)' -o aplocalnet-arm64 ./cmd/aplocalnet

approbe-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(VERSION_LDFLAGS)' -o approbe-arm64 ./cmd/approbe

appolicy-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(VERSION_LDFLAGS)' -o appolicy-arm64 ./cmd/appolicy

apdeploy-arm64: compile-docassets
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(VERSION_LDFLAGS)' -o apdeploy-arm64 ./cmd/apdeploy

applugin-checksum-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(VERSION_LDFLAGS)' -o applugin-checksum-arm64 ./cmd/applugin-checksum

# Build all binaries for arm64 into bin/arm64/
bin-arm64: apshell-arm64 apsigner-arm64 apadmin-arm64 apconsole-arm64 apstore-arm64 apapprover-arm64 appass-arm64 aplocalnet-arm64 appass-file-arm64 appass-systemd-creds-arm64 approbe-arm64 appolicy-arm64 apdeploy-arm64 applugin-checksum-arm64
	@mkdir -p bin/arm64
	@mv apshell-arm64 bin/arm64/apshell
	@mv apsigner-arm64 bin/arm64/apsigner
	@mv apadmin-arm64 bin/arm64/apadmin
	@mv apconsole-arm64 bin/arm64/apconsole
	@mv apstore-arm64 bin/arm64/apstore
	@mv apapprover-arm64 bin/arm64/apapprover
	@mv appass-arm64 bin/arm64/appass
	@mv aplocalnet-arm64 bin/arm64/aplocalnet
	@mv appass-file-arm64 bin/arm64/appass-file
	@chmod 700 bin/arm64/appass-file
	@mv appass-systemd-creds-arm64 bin/arm64/appass-systemd-creds
	@chmod 700 bin/arm64/appass-systemd-creds
	@mv approbe-arm64 bin/arm64/approbe
	@mv appolicy-arm64 bin/arm64/appolicy
	@mv apdeploy-arm64 bin/arm64/apdeploy
	@mv applugin-checksum-arm64 bin/arm64/applugin-checksum
	@echo "✓ Built arm64 binaries in bin/arm64/"

# Build all binaries for amd64 into bin/amd64/
bin-amd64: compile-teal compile-docassets
	@mkdir -p bin/amd64
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/amd64/apshell ./cmd/apshell
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/amd64/apsigner ./cmd/apsigner
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/amd64/apadmin ./cmd/apadmin
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/amd64/apconsole ./cmd/apconsole
	CGO_ENABLED=1 $(CC_CMD) go build $(LD_FLAGS) -o bin/amd64/apstore ./cmd/apstore
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/amd64/apapprover ./cmd/apapprover
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/amd64/appass-file ./cmd/appass-file
	@chmod 700 bin/amd64/appass-file
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/amd64/appass-systemd-creds ./cmd/appass-systemd-creds
	@chmod 700 bin/amd64/appass-systemd-creds
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/amd64/appass ./cmd/appass
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/amd64/aplocalnet ./cmd/aplocalnet
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/amd64/approbe ./cmd/approbe
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/amd64/appolicy ./cmd/appolicy
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/amd64/apdeploy ./cmd/apdeploy
	CGO_ENABLED=0 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/amd64/applugin-checksum ./cmd/applugin-checksum
	@echo "✓ Built amd64 binaries in bin/amd64/"

# macOS build targets (dynamically linked — Apple doesn't support static binaries)
DARWIN_LD_FLAGS = -ldflags '$(VERSION_LDFLAGS)'

# Build all binaries for darwin/arm64 (Apple Silicon) into bin/darwin-arm64/
bin-darwin-arm64: compile-teal compile-docassets
	@mkdir -p bin/darwin-arm64
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/apshell ./cmd/apshell
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/apsigner ./cmd/apsigner
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/apadmin ./cmd/apadmin
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/apconsole ./cmd/apconsole
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/apstore ./cmd/apstore
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/apapprover ./cmd/apapprover
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/appass-file ./cmd/appass-file
	@chmod 700 bin/darwin-arm64/appass-file
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/appass ./cmd/appass
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/aplocalnet ./cmd/aplocalnet
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/approbe ./cmd/approbe
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/appolicy ./cmd/appolicy
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/apdeploy ./cmd/apdeploy
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-arm64/applugin-checksum ./cmd/applugin-checksum
	@if command -v codesign >/dev/null 2>&1; then \
		for bin in bin/darwin-arm64/*; do \
			codesign --force --sign - "$$bin" >/dev/null; \
		done; \
	fi
	@echo "✓ Built darwin/arm64 binaries in bin/darwin-arm64/"

# Build all binaries for darwin/amd64 (Intel Mac) into bin/darwin-amd64/
bin-darwin-amd64: compile-teal compile-docassets
	@mkdir -p bin/darwin-amd64
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/apshell ./cmd/apshell
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/apsigner ./cmd/apsigner
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/apadmin ./cmd/apadmin
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/apconsole ./cmd/apconsole
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/apstore ./cmd/apstore
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/apapprover ./cmd/apapprover
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/appass-file ./cmd/appass-file
	@chmod 700 bin/darwin-amd64/appass-file
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/appass ./cmd/appass
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/aplocalnet ./cmd/aplocalnet
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/approbe ./cmd/approbe
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/appolicy ./cmd/appolicy
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/apdeploy ./cmd/apdeploy
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(DARWIN_LD_FLAGS) -o bin/darwin-amd64/applugin-checksum ./cmd/applugin-checksum
	@if command -v codesign >/dev/null 2>&1; then \
		for bin in bin/darwin-amd64/*; do \
			codesign --force --sign - "$$bin" >/dev/null; \
		done; \
	fi
	@echo "✓ Built darwin/amd64 binaries in bin/darwin-amd64/"

# Windows client binary. Only apshell ships for Windows: it is the
# client-only binary with no CGo and no signer-side machinery (pinned by
# cmd/apshell/deps_test.go), so it cross-compiles from any platform.
bin-windows-amd64: compile-teal compile-docassets
	@mkdir -p bin/windows-amd64
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags '$(VERSION_LDFLAGS)' -o bin/windows-amd64/apshell.exe ./cmd/apshell
	@echo "✓ Built windows/amd64 apshell.exe in bin/windows-amd64/"

clean:
	find bin -mindepth 1 ! -name '.gitkeep' -delete 2>/dev/null || true
	rm -rf internal/docassets/generated
	rm -f apshell appolicy apdeploy apsigner apadmin apconsole apapprover apstore appass aplocalnet appass-file appass-systemd-creds approbe applugin-checksum
	rm -f apshell-arm64 appolicy-arm64 apdeploy-arm64 apsigner-arm64 apadmin-arm64 apconsole-arm64 apapprover-arm64 apstore-arm64 appass-arm64 aplocalnet-arm64 appass-file-arm64 appass-systemd-creds-arm64 approbe-arm64 applugin-checksum-arm64
	rm -f $(foreach plugin,$(BUNDLED_PLUGINS),plugins/$(plugin)/$(plugin) plugins/$(plugin)/checksums.sha256)
	rm -rf dist/bundled-plugins

# Local release dry-run (builds archives without publishing)
# On macOS: also builds darwin archives. On Linux: linux only.
# Linux tarballs include installer/, installer/scripts/, install.sh, and uninstall.sh.
# Always builds the Windows client-only zip (requires the zip tool).
release-local: bin-amd64 bin-arm64 bin-windows-amd64 bundled-plugins-linux
	@mkdir -p dist
	@RAW_VERSION=$$(git describe --tags --always --dirty 2>/dev/null || echo dev); \
	VERSION=$$(printf '%s' "$$RAW_VERSION" | sed 's/^v//'); \
	GIT_COMMIT=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown); \
	BUILT_AT=$$(date -u '+%Y-%m-%dT%H:%M:%SZ'); \
	write_release_metadata() { \
		root="$$1"; \
		printf '{\n  "schema_version": 1,\n  "version": "%s",\n  "commit": "%s",\n  "built_at": "%s"\n}\n' "$$RAW_VERSION" "$$GIT_COMMIT" "$$BUILT_AT" > "$$root/release.json"; \
	}; \
	for arch in amd64 arm64; do \
		archive="aplane_$${VERSION}_linux_$${arch}.tar.gz"; \
		rm -rf dist/staging; \
		mkdir -p dist/staging/aplane/bin dist/staging/aplane/installer/scripts dist/staging/aplane/library/templates dist/staging/aplane/plugins.available; \
		cp bin/$${arch}/apshell bin/$${arch}/apsigner bin/$${arch}/apadmin \
		   bin/$${arch}/apconsole \
		   bin/$${arch}/apapprover bin/$${arch}/apstore bin/$${arch}/appass \
		   bin/$${arch}/aplocalnet \
		   bin/$${arch}/appass-file \
		   bin/$${arch}/appass-systemd-creds \
		   bin/$${arch}/approbe \
		   bin/$${arch}/appolicy \
		   bin/$${arch}/apdeploy \
		   bin/$${arch}/applugin-checksum dist/staging/aplane/bin/; \
		cp installer/apsigner.service installer/apsigner.service.template \
		   dist/staging/aplane/installer/; \
		cp installer/scripts/systemd-setup.sh installer/scripts/aplane-env-audit.sh installer/scripts/config-mcp.sh dist/staging/aplane/installer/scripts/; \
		cp library/templates/README.md library/templates/*.yaml dist/staging/aplane/library/templates/; \
		scripts/stage-bundled-plugins.sh --os linux --arch $${arch} dist/staging/aplane/plugins.available; \
		cp install.sh uninstall.sh dist/staging/aplane/; \
		if [ -f install_readme.txt ]; then cp install_readme.txt dist/staging/aplane/; fi; \
		write_release_metadata dist/staging/aplane; \
		tar -czf "dist/$${archive}" -C dist/staging aplane; \
		echo "✓ Created dist/$${archive}"; \
	done; \
	rm -rf dist/staging; \
	for darwindir in bin/darwin-*/; do \
		[ -d "$$darwindir" ] || continue; \
		darwinarch=$$(basename "$$darwindir" | sed 's/darwin-//'); \
		archive="aplane_$${VERSION}_darwin_$${darwinarch}.tar.gz"; \
		rm -rf dist/staging; \
		mkdir -p dist/staging/aplane/bin dist/staging/aplane/installer/scripts dist/staging/aplane/library/templates dist/staging/aplane/plugins.available; \
		cp $${darwindir}apshell $${darwindir}apsigner $${darwindir}apadmin \
		   $${darwindir}apconsole \
		   $${darwindir}apapprover $${darwindir}apstore $${darwindir}appass \
		   $${darwindir}aplocalnet \
		   $${darwindir}appass-file \
		   $${darwindir}approbe \
		   $${darwindir}appolicy \
		   $${darwindir}apdeploy \
		   $${darwindir}applugin-checksum dist/staging/aplane/bin/; \
		cp installer/scripts/aplane-env-audit.sh installer/scripts/config-mcp.sh dist/staging/aplane/installer/scripts/; \
		cp library/templates/README.md library/templates/*.yaml dist/staging/aplane/library/templates/; \
		scripts/stage-bundled-plugins.sh --os darwin --arch $${darwinarch} dist/staging/aplane/plugins.available; \
		cp install.sh uninstall.sh dist/staging/aplane/; \
		if [ -f install_readme.txt ]; then cp install_readme.txt dist/staging/aplane/; fi; \
		write_release_metadata dist/staging/aplane; \
		tar -czf "dist/$${archive}" -C dist/staging aplane; \
		echo "✓ Created dist/$${archive}"; \
	done; \
	rm -rf dist/staging; \
	if command -v zip >/dev/null 2>&1; then \
		archive="aplane-client_$${VERSION}_windows_amd64.zip"; \
		rm -rf dist/staging "dist/$${archive}"; \
		mkdir -p dist/staging/aplane-client/bin dist/staging/aplane-client/.ssh; \
		cp bin/windows-amd64/apshell.exe dist/staging/aplane-client/bin/; \
		cp examples/config/apclient/config.yaml.example dist/staging/aplane-client/config.yaml; \
		printf '%s\r\n' \
			'apshell - SSH Client for APlane Signer' \
			'=====================================' \
			'' \
			'Setup:' \
			'1. Edit config.yaml and set the signer host/ports for your apsigner machine' \
			'2. Run: bin\apshell.exe -d .' \
			'' \
			'First connection:' \
			'- SSH identity key will be auto-generated in .ssh\id_ed25519' \
			"- You'll be prompted to trust the server's host key (TOFU) unless known_hosts is pre-populated" \
			'- Ask the operator to enroll your key: run enroll and have them approve it' \
			'' \
			'Files:' \
			'  bin\apshell.exe   - General shell client' \
			'  config.yaml       - Configuration template (edit signer host/ports)' \
			'  .ssh\             - SSH keys and known_hosts (created/managed locally)' \
			> dist/staging/aplane-client/README.txt; \
		write_release_metadata dist/staging/aplane-client; \
		(cd dist/staging && zip -qr "../$${archive}" aplane-client); \
		echo "✓ Created dist/$${archive}"; \
		rm -rf dist/staging; \
	else \
		echo "⚠ zip not installed; skipping aplane-client windows zip"; \
	fi; \
	cd dist && sha256sum *.tar.gz *.zip > checksums.txt 2>/dev/null || sha256sum *.tar.gz > checksums.txt; cd ..; \
	echo "✓ Generated dist/checksums.txt"; \
	cat dist/checksums.txt

test: compile-docassets
	go test $$(go list ./... | grep -v '/test/integration' | grep -v '/node_modules/' | grep -v '^github.com/aplane-algo/aplane/temp/')

check: test contract-test

formal-copy-sync-check:
	@scripts/check-formal-copied-operators.py

# The (spec, cfg) list and expected outcomes/state counts/depths live in
# docs/formal/metrics.json (metrics_deep.json for the -deep variant) —
# adding a module or negative control means adding a metrics entry, and a spec
# edit that changes the state space fails until the recorded metrics are
# updated. FORMAL_SHARD=I/N runs only shard I of N, as CI's parallel jobs do.
formal-test: formal-copy-sync-check
	@TLA2TOOLS_JAR="$(TLA2TOOLS_JAR)" scripts/run-formal-tests.py $(if $(FORMAL_SHARD),--shard $(FORMAL_SHARD))

# Larger bounds for pre-release / scheduled runs; not part of CI push.
formal-test-deep: formal-copy-sync-check
	@TLA2TOOLS_JAR="$(TLA2TOOLS_JAR)" scripts/run-formal-tests.py --deep

# ---- Integrity check building blocks ----

# Fail if any Go file is not gofmt-clean.
fmt-check:
	@echo "Checking gofmt..."
	@unformatted=$$("$$(go env GOROOT)/bin/gofmt" -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "✗ Unformatted files:"; \
		echo "$$unformatted"; \
		echo ""; \
		echo "Run 'gofmt -s -w .' to fix"; \
		exit 1; \
	fi
	@echo "✓ gofmt clean"

# Run go vet across the module.
vet: compile-docassets
	@echo "Running go vet..."
	@go vet $$(go list ./... | grep -v '/node_modules/' | grep -v '^github.com/aplane-algo/aplane/temp/')
	@echo "✓ go vet clean"

# Compile-check code behind the testmode build tag (e.g. cmd/apadmin/batch.go).
# Tagged files are invisible to the default build graph, so refactors can break
# them silently; only the integration harness builds with this tag otherwise.
# This produces no artifacts - it only type-checks the tagged sources.
testmode-check: compile-docassets
	@echo "Compile-checking testmode-tagged sources..."
	@go build -tags testmode $$(go list -tags testmode -f '{{if or .GoFiles .CgoFiles}}{{.ImportPath}}{{end}}' ./... | grep -v '^github.com/aplane-algo/aplane/temp/')
	@go vet -tags testmode ./cmd/apadmin/
	@echo "✓ testmode sources compile"

# Fail if go.mod / go.sum are not tidy.
mod-tidy-check:
	@echo "Checking go.mod / go.sum are tidy..."
	@diff=$$(go mod tidy -diff 2>&1); \
	if [ -n "$$diff" ]; then \
		echo "✗ go mod tidy would change files:"; \
		echo "$$diff"; \
		exit 1; \
	fi
	@echo "✓ go.mod / go.sum are tidy"

# Whole-program dead code analysis. The SSH admin client under internal/transport/ssh.go
# is live only under the testmode build tag, so the check uses -tags=testmode to avoid
# false positives. Fails on any non-empty output.
#
# We install deadcode to a temp GOBIN rather than 'go run' so its module cache
# side-effects don't pollute this module's go.mod/go.sum and so download noise
# doesn't get captured as analysis output. The tool version is pinned so CI
# results change only when this line does; it must support the go directive in
# go.mod, or `go install` switches toolchains. Set DEADCODE_BIN_DIR to keep the
# binary in a persistent directory (CI caches it) and reuse it across runs; the
# directory must be specific to DEADCODE_VERSION, since an existing binary is
# reused as-is.
DEADCODE_VERSION ?= v0.49.0
DEADCODE_BIN_DIR ?=
deadcode-check: compile-docassets
	@echo "Running deadcode analysis..."
	@if [ -n "$(DEADCODE_BIN_DIR)" ]; then bindir="$(DEADCODE_BIN_DIR)"; tmpbin=; \
	else tmpbin=$$(mktemp -d); bindir=$$tmpbin; fi; \
	if [ ! -x "$$bindir/deadcode" ]; then \
		GOBIN=$$bindir go install golang.org/x/tools/cmd/deadcode@$(DEADCODE_VERSION) >/dev/null 2>&1 || { \
			echo "✗ failed to install deadcode tool"; rm -rf $$tmpbin; exit 1; \
		}; \
	fi; \
	out=$$($$bindir/deadcode -test -tags=testmode $$(go list ./... | grep -v '/node_modules/' | grep -v '^github.com/aplane-algo/aplane/temp/') 2>&1); \
	rc=$$?; \
	rm -rf $$tmpbin; \
	if [ $$rc -ne 0 ]; then \
		echo "✗ deadcode tool failed:"; echo "$$out"; exit 1; \
	fi; \
	if [ -n "$$out" ]; then \
		echo "✗ Dead code detected:"; \
		echo "$$out"; \
		exit 1; \
	fi
	@echo "✓ no dead code"

# Proves that binaries with no logging handler can't emit a record. Separate from
# deadcode-check, which analyzes all packages with tests and testmode together.
# Without DEADCODE_BIN_DIR, the tool is kept per version under the Go build cache.
logging-reach-check: compile-docassets
	@bindir="$(DEADCODE_BIN_DIR)"; \
	if [ -z "$$bindir" ]; then bindir="$$(go env GOCACHE)/aplane-deadcode/$(DEADCODE_VERSION)"; fi; \
	if [ ! -x "$$bindir/deadcode" ]; then \
		GOBIN=$$bindir go install golang.org/x/tools/cmd/deadcode@$(DEADCODE_VERSION) >/dev/null 2>&1 || { \
			echo "✗ failed to install deadcode tool"; exit 1; \
		}; \
	fi; \
	./scripts/dev/check-logging-reach.sh "$$bindir/deadcode"

print-deadcode-version:
	@echo $(DEADCODE_VERSION)

# End-to-end Systemd install test. Builds a release tarball, boots a
# fresh Ubuntu 24.04 systemd container, runs install.sh --systemd, verifies
# the systemd layout and appass systemd-mode detection, runs the bundled
# uninstaller, and verifies signer data is preserved. Requires docker.
# Pass extra flags to the underlying script via ARGS, e.g.
#   make docker-systemd-test ARGS="--keep-container --skip-build"
docker-systemd-test:
	@./scripts/docker-systemd-smoke.sh $(ARGS)

# End-to-end local install test. Builds a release tarball, boots signer, cosigner,
# client/admin, and LocalNet algod containers on one Docker network, then
# verifies SSH client enrollment, shared LocalNet reachability, the complete
# local-IPC apadmin ID-first cosigner enrollment ceremony, cosigned signing, corridor
# allowlist enforcement, and local SDK cosigned signing across the Docker
# network (Python, TypeScript and Go), with and without SDK cosigner discovery,
# for a Falcon-1024 and an Ed25519 cosigner key.
# Requires docker and a local aplanesdk checkout. Pass extra flags via ARGS.
docker-local-test:
	@./scripts/docker-local-four-node-smoke.sh $(ARGS)

# Same topology and assertions as docker-local-test, but installs APlane from
# GitHub release assets and installs the Python SDK from PyPI and TypeScript SDK
# from npm. Pin versions with
# ARGS, e.g.:
#   make docker-local-release-test ARGS="--aplane-version v0.30.0 --sdk-version 0.30.0"
docker-local-release-test:
	@./scripts/docker-local-four-node-smoke.sh --release-install $(ARGS)

# Smoke test: exercise init paths of each built binary. Binaries that support
# --version get it; the rest get invoked in a way that prints a usage error
# after init (we just care they start without a panic / link failure).
# Requires bin-amd64 to have been built first.
smoke-test:
	@echo "Smoke-testing built binaries..."
	@for b in apshell apsigner apadmin apconsole apstore appass aplocalnet approbe appolicy apdeploy; do \
		if [ ! -x bin/amd64/$$b ]; then \
			echo "✗ bin/amd64/$$b missing (run 'make bin-amd64' first)"; exit 1; \
		fi; \
		out=$$(./bin/amd64/$$b --version 2>&1) || { \
			echo "✗ $$b --version failed: $$out"; exit 1; \
		}; \
		echo "  $$out"; \
	done
	@for b in apapprover appass-file appass-systemd-creds applugin-checksum; do \
		if [ ! -x bin/amd64/$$b ]; then \
			echo "✗ bin/amd64/$$b missing (run 'make bin-amd64' first)"; exit 1; \
		fi; \
		./bin/amd64/$$b >/dev/null 2>&1; \
		rc=$$?; \
		if [ $$rc -ge 128 ]; then \
			echo "✗ $$b crashed on startup (exit=$$rc)"; exit 1; \
		fi; \
		echo "  $$b starts (exit=$$rc on bare invocation)"; \
	done
	@echo "✓ all binaries start cleanly"

# Full system integrity check. Runs every static, dynamic, and build-time
# gate. Stops at the first failure. Expect ~30 minutes on a fresh tree.
#
# Order is chosen so cheap/fast checks fail before slow ones:
#   1. static       : gofmt, vet, mod tidy, lint, deadcode
#   2. security     : keyzero, keylog, insecurerand, seedphrase, key-file analyzers
#   3. correctness  : race-enabled unit tests
#   4. store        : blank-store lifecycle and deterministic crash recovery
#   5. cross-build  : Linux amd64 + arm64
#   6. smoke        : --version on every built binary
#   7. signer API   : contract tests
#   8. end-to-end   : integration tests (requires .env.test fixture)
#   9. tree clean   : no generated files drifted during the run
integrity-check:
	@echo "==> [1/9] Static analysis"
	@$(MAKE) fmt-check
	@$(MAKE) vet
	@$(MAKE) mod-tidy-check
	@$(MAKE) lint
	@$(MAKE) deadcode-check
	@echo ""
	@echo "==> [2/9] Security analyzers"
	@$(MAKE) security-analysis
	@echo ""
	@echo "==> [3/9] Race-enabled unit tests"
	@$(MAKE) race-test
	@echo ""
	@echo "==> [4/9] Store lifecycle and crash recovery"
	@$(MAKE) store-lifecycle-test
	@$(MAKE) store-crash-test
	@echo ""
	@echo "==> [5/9] Cross-compile (linux/amd64, linux/arm64)"
	@$(MAKE) bin-amd64
	@$(MAKE) bin-arm64
	@echo ""
	@echo "==> [6/9] Binary smoke test"
	@$(MAKE) smoke-test
	@echo ""
	@echo "==> [7/9] Signer API contract tests"
	@$(MAKE) contract-test
	@echo ""
	@echo "==> [8/9] Integration tests"
	@$(MAKE) integration-test
	@echo ""
	@echo "==> [9/9] Working tree clean?"
	@if ! git diff --quiet HEAD --; then \
		echo "✗ Working tree changed during integrity-check:"; \
		git diff --stat HEAD --; \
		exit 1; \
	fi
	@echo "✓ working tree unchanged"
	@echo ""
	@echo "==================================================="
	@echo "✓ integrity-check PASSED"
	@echo "==================================================="

# Run linter
lint: compile-docassets
	@if ! command -v golangci-lint >/dev/null 2>&1; then \
		echo "Error: golangci-lint not found. Install from: https://golangci-lint.run/usage/install/"; \
		exit 1; \
	fi
	@echo "Running golangci-lint..."
	golangci-lint run $$(go list -f '{{.ImportPath}}' ./... | grep -v '/node_modules/' | grep -v '^github.com/aplane-algo/aplane/temp/' | sed 's#^github.com/aplane-algo/aplane#.#')

# Run staticcheck across the module (single definition shared by the
# pre-commit hook and CI; installation is environment-specific).
staticcheck: compile-docassets
	@if ! command -v staticcheck >/dev/null 2>&1; then \
		echo "Error: staticcheck not found. Install with: go install honnef.co/go/tools/cmd/staticcheck@2026.2.2"; \
		exit 1; \
	fi
	@echo "Running staticcheck..."
	@staticcheck $$(go list ./... | grep -v '/node_modules/' | grep -v '^github.com/aplane-algo/aplane/temp/')
	@echo "✓ staticcheck clean"

# CI race + coverage run (scripts/run-race-tests.py), writing coverage.out;
# excludes integration packages from the coverage set.
# TEST_BASE, a revision, limits the run to the packages a change since it can
# affect (scripts/test-packages.sh); CI sets it on pull requests.
# TEST_SHARD=I/N runs only shard I of N, as CI's parallel Test jobs do.
race-cover-test: compile-docassets
	pkgs="$$(scripts/test-packages.sh $(TEST_BASE))" && \
		python3 -I scripts/run-race-tests.py run $(if $(TEST_SHARD),--shard $(TEST_SHARD)) $$pkgs

# Compile every package without producing artifacts.
build-check: compile-docassets
	@echo "Building all packages..."
	@go build $$(go list -f '{{if or .GoFiles .CgoFiles}}{{.ImportPath}}{{end}}' ./... | grep -v '^github.com/aplane-algo/aplane/temp/')
	@echo "Cross-compiling apshell for windows/amd64..."
	@GOOS=windows GOARCH=amd64 go build -o /dev/null ./cmd/apshell
	@echo "✓ build clean"

# Run tests with race detector (slower but catches data races)
race-test: compile-docassets
	@echo "Running tests with race detector..."
	CGO_ENABLED=1 go test -race ./...

# Run unit tests (all tests except those in test/integration/ and root package)
unit-test: compile-docassets
	@echo "Running unit tests..."
	@go test $$(go list ./... | grep -v '/test/integration' | grep -v '/node_modules/' | grep -v '^github.com/aplane-algo/aplane/temp/' | grep -v '^apshell$$')

# Both fixture sets: test/contracts/signerapi, the contract the SDK repo mirrors,
# and test/contracts/deployapi, the deployment routes' contract, tested here only;
# internal/signerclient serves the deployment fixtures to the in-repo client.
contract-test:
	@echo "Running signer API contract tests (SDK and deployment fixtures)..."
	@echo "== Go signer API =="
	go test -v -run 'TestSignerAPIContract' ./pkg/signerapi ./internal/signerclient

contract-sync-check:
	@echo "Checking signer API contract fixtures against aplanesdk..."
	@scripts/check-signerapi-contracts-sync.sh

# Integration test package and go test flags. Override for focused runs, e.g.:
#   APLANE_INTEGRATION_NETWORK=localnet make integration-test INTEGRATION_GO_ARGS='-count=1 -timeout 35m -v -run TestName'
INTEGRATION_TEST_PKG ?= ./test/integration
INTEGRATION_GO_ARGS ?= -count=1 -timeout 35m
# LogicSig execution of test-only compositions, which live beside the composer. Only
# this test runs: the rest of that package are unit tests, and its compile tests
# would pick up the integration environment's algod without its token. It skips
# unless the network is LocalNet.
COMPOSITE_EXECUTION_TEST_PKG ?= ./lsig/composeddsa
COMPOSITE_EXECUTION_GO_ARGS ?= -count=1 -timeout 10m -run '^TestCompositeLogicSigsExecuteLocalnet$$'
SOAK_TEST_PKG ?= ./test/soak
SOAK_GO_ARGS ?= -count=1 -timeout 2h
COMMAND_COVERAGE_GO_ARGS ?= -count=1 -timeout 15m
APLANE_SOAK_DURATION ?= 30m
APLANE_SOAK_MAX_ITERATIONS ?= 0
APLANE_SOAK_RESTART_EVERY ?= 0
APLANE_SOAK_FALCON_EVERY ?= 5
STORE_INTEGRATION_TEST_PKG ?= ./test/storeintegration
STORE_INTEGRATION_GO_ARGS ?= -count=1 -timeout 8m
STORE_RELEASE_BIN_DIR ?= $(CURDIR)/bin/amd64

# Network-independent process tests. These create genuine blank signer roots;
# they do not clone the shared integration fixture or contact algod.
store-lifecycle-test:
	@echo "Running blank-store lifecycle tests..."
	@APLANE_STORE_INTEGRATION=1 go test $(STORE_INTEGRATION_GO_ARGS) $(STORE_INTEGRATION_TEST_PKG) -run '^(TestFreshStoreBackupRestoreAndSign|TestStorePassphraseRotationPreservesSigningAndPriorGeneration|TestASecondSignerOnADataDirectoryIsRefused|TestAHangupStopsTheSignerCleanly)$$'

# Opt-in release-layout capacity gate. It processes the full deleted-archive
# warning threshold and records copy, re-encryption, seal, and retained-disk
# measurements, so it is intentionally excluded from ordinary unit tests.
store-capacity-test:
	@echo "Running deleted-archive release capacity test..."
	@APLANE_STORE_CAPACITY_TEST=1 go test -count=1 -timeout 20m -v ./internal/storepass -run '^TestDeletedArchiveReleaseCapacity$$'

store-crash-test:
	@echo "Running deterministic store crash and recovery tests..."
	@APLANE_STORE_INTEGRATION=1 go test $(STORE_INTEGRATION_GO_ARGS) $(STORE_INTEGRATION_TEST_PKG) -run '^(TestInterruptedChangePassBeforeRootReplacementKeepsOldAuthority|TestInterruptedChangePassAfterRootReplacementUsesNewAuthority|TestRestoreCleanupFailureBlocksSigningUntilRollbackPromotes|TestReconcileCommandPromotesVisibleUncertainRestore|TestInterruptedRestoreAfterStoreRootReplacementLoadsCommittedGeneration|TestRestoreReloadFailureEntersRecoveryUntilExplicitRollback|TestRestoreRepairsDamagedCredentialFromRecoveryMode|TestMalformedCurrentCredentialRemainsRecoveryBlocked)$$'

# Exercise the exact production apsigner/apstore/apadmin binaries staged for a
# release. Build them first with `make bin-amd64`, or point this at downloaded
# release artifacts with STORE_RELEASE_BIN_DIR=/absolute/path.
store-release-drill:
	@for binary in apsigner apstore apadmin; do \
		if [ ! -x "$(STORE_RELEASE_BIN_DIR)/$$binary" ]; then \
			echo "missing executable $(STORE_RELEASE_BIN_DIR)/$$binary"; \
			exit 1; \
		fi; \
	done
	@echo "Running store drill against $(STORE_RELEASE_BIN_DIR)..."
	@APLANE_TEST_BIN_DIR="$(STORE_RELEASE_BIN_DIR)" APLANE_STORE_INTEGRATION=1 go test $(STORE_INTEGRATION_GO_ARGS) $(STORE_INTEGRATION_TEST_PKG) -run '^TestReleaseArtifactStoreDrill$$'

# Report each integration suite, then fail if any failed. The suites run as
# independent steps, so one failure (a known flaky test, say) never hides whether
# the others passed.
INTEGRATION_RESULTS = echo "Integration results:"; \
	for result in "main $$main" "composite $$composite" "sdk $$sdk"; do \
		set -- $$result; \
		if [ "$$2" = "-" ]; then echo "  $$1: not run"; \
		elif [ "$$2" -eq 0 ]; then echo "  $$1: passed"; \
		else echo "  $$1: FAILED (exit $$2)"; fi; \
	done; \
	[ "$$main" = 0 ] && [ "$$composite" = 0 ] && { [ "$$sdk" = 0 ] || [ "$$sdk" = - ]; }

# Each suite loads .env.test in its own subshell. The SDK suite needs it too:
# run-sdk-integration.sh decides whether to run from APLANE_SDKS_REPO before it
# reads .env.test itself, so a value set only in .env.test would otherwise skip
# the SDK suite and report it as passed.
WITH_TEST_ENV = set -a && . ./.env.test && set +a &&

# Run integration tests (tests in test/integration/)
# Always regenerates this checkout's fixture and .env.test first to avoid stale
# fixture state or mismatched passphrases. Linked worktrees get their own
# fixture root; see test/setup-test-env.sh.
# Requires APLANE_INTEGRATION_NETWORK=testnet or localnet.
integration-test: compile-docassets
	@echo "Running integration tests..."
	@./test/setup-test-env.sh
	@echo "Loading environment from regenerated .env.test"
	@main=0; composite=0; sdk=0; \
	($(WITH_TEST_ENV) INTEGRATION=1 go test $(INTEGRATION_GO_ARGS) $(INTEGRATION_TEST_PKG)) || main=$$?; \
	($(WITH_TEST_ENV) INTEGRATION=1 go test $(COMPOSITE_EXECUTION_GO_ARGS) $(COMPOSITE_EXECUTION_TEST_PKG)) || composite=$$?; \
	($(WITH_TEST_ENV) ./test/run-sdk-integration.sh) || sdk=$$?; \
	$(INTEGRATION_RESULTS)

integration-test-testnet:
	@APLANE_INTEGRATION_NETWORK=testnet $(MAKE) integration-test

integration-test-localnet:
	@APLANE_INTEGRATION_NETWORK=localnet $(MAKE) integration-test

# Validate reviewed LogicSig opcode ceilings through the same algod selected
# for TEAL compilation. TEST_FUNDING_MNEMONIC must identify a funded native
# Falcon account on the selected integration network.
.PHONY: logicsig-opcode-validation
logicsig-opcode-validation:
	@if [ -z "$(APLANE_INTEGRATION_NETWORK)" ]; then \
		echo "APLANE_INTEGRATION_NETWORK must be set to testnet or localnet"; \
		exit 2; \
	fi
	@APLANE_INTEGRATION_NETWORK=$(APLANE_INTEGRATION_NETWORK) ./test/setup-test-env.sh
	@set -a && . ./.env.test && set +a && APLANE_INTEGRATION_NETWORK=$(APLANE_INTEGRATION_NETWORK) INTEGRATION=1 go test -count=1 -timeout 30m -v -run '^(TestIncludedKeyTypesSignInBatchedGroups|TestBoundedGeneralResourceMatrix|TestCorridorDeclaredOpcodeCeilings)$$' $(INTEGRATION_TEST_PKG)

soak-test-localnet: compile-docassets
	@echo "Running LocalNet soak test..."
	@APLANE_INTEGRATION_NETWORK=localnet ./test/setup-test-env.sh
	@echo "Loading environment from regenerated .env.test"
	@set -a && . ./.env.test && set +a && APLANE_INTEGRATION_NETWORK=localnet APLANE_SOAK=1 APLANE_SOAK_DURATION=$(APLANE_SOAK_DURATION) APLANE_SOAK_MAX_ITERATIONS=$(APLANE_SOAK_MAX_ITERATIONS) APLANE_SOAK_RESTART_EVERY=$(APLANE_SOAK_RESTART_EVERY) APLANE_SOAK_FALCON_EVERY=$(APLANE_SOAK_FALCON_EVERY) INTEGRATION=1 go test $(SOAK_GO_ARGS) $(SOAK_TEST_PKG)

apshell-command-coverage-localnet: compile-docassets
	@echo "Running LocalNet apshell command coverage..."
	@APLANE_INTEGRATION_NETWORK=localnet ./test/setup-test-env.sh
	@echo "Loading environment from regenerated .env.test"
	@set -a && . ./.env.test && set +a && APLANE_INTEGRATION_NETWORK=localnet APLANE_COMMAND_COVERAGE=1 INTEGRATION=1 go test $(COMMAND_COVERAGE_GO_ARGS) $(SOAK_TEST_PKG)

# Run integration tests using the existing .env.test and /tmp fixture as-is.
# This is faster, but can fail if the shared test environment is stale.
integration-test-reuse: compile-docassets
	@echo "Running integration tests with existing fixture..."
	@main=0; composite=0; sdk=0; \
	if [ -f .env.test ]; then \
		echo "Loading environment from .env.test"; \
		($(WITH_TEST_ENV) INTEGRATION=1 go test $(INTEGRATION_GO_ARGS) $(INTEGRATION_TEST_PKG)) || main=$$?; \
		($(WITH_TEST_ENV) INTEGRATION=1 go test $(COMPOSITE_EXECUTION_GO_ARGS) $(COMPOSITE_EXECUTION_TEST_PKG)) || composite=$$?; \
		($(WITH_TEST_ENV) ./test/run-sdk-integration.sh) || sdk=$$?; \
	else \
		echo "Note: Create .env.test with TEST_FUNDING_MNEMONIC, TEST_PASSPHRASE, DISABLE_MEMORY_LOCK"; \
		echo "Example: echo 'TEST_FUNDING_MNEMONIC=\"your 25 words\"' > .env.test"; \
		INTEGRATION=1 go test $(INTEGRATION_GO_ARGS) $(INTEGRATION_TEST_PKG) || main=$$?; \
		INTEGRATION=1 go test $(COMPOSITE_EXECUTION_GO_ARGS) $(COMPOSITE_EXECUTION_TEST_PKG) || composite=$$?; \
		sdk=-; \
	fi; \
	$(INTEGRATION_RESULTS)

# Delete leaked test apps from previous integration runs that failed cleanup.
# Targets apps matching the test fixture schema (2 global uint, 2 global bytes,
# 2 local uint, 0 local bytes) and skips everything else.
integration-test-cleanup:
	@echo "Cleaning up leaked test apps..."
	@if [ -f .env.test ]; then \
		set -a && . ./.env.test && set +a && CLEANUP=1 go test -count=1 -run TestCleanupLeakedApps -timeout 10m ./test/integration; \
	else \
		echo "Error: .env.test not found (need TEST_FUNDING_MNEMONIC)"; \
		exit 1; \
	fi

# Official Bundled Plugins (plugins/)
bundled-plugins: build-bundled-plugins

# Every directory under plugins/ is a bundled plugin.
BUNDLED_PLUGINS := $(notdir $(patsubst %/,%,$(wildcard plugins/*/)))

# Build target-specific bundled plugin payloads for Linux release archives.
bundled-plugins-linux:
	@for plugin in $(BUNDLED_PLUGINS); do for arch in amd64 arm64; do \
		scripts/build-bundled-plugin-target.sh --plugin $$plugin --os linux --arch $$arch --out-dir dist/bundled-plugins/linux-$$arch/$$plugin || exit 1; \
	done; done

# Build target-specific bundled plugin payloads for macOS release archives.
bundled-plugins-darwin:
	@for plugin in $(BUNDLED_PLUGINS); do for arch in amd64 arm64; do \
		scripts/build-bundled-plugin-target.sh --plugin $$plugin --os darwin --arch $$arch --out-dir dist/bundled-plugins/darwin-$$arch/$$plugin || exit 1; \
	done; done

# The ZeroSignal plugin is its own module (plugins/zerosignal/go.mod), which
# the root module's targets do not see: check it here, with the root lint
# configuration, on every platform it ships for.
ZEROSIGNAL_DIR := plugins/zerosignal
zerosignal-check:
	@echo "Checking the ZeroSignal plugin module..."
	@cd $(ZEROSIGNAL_DIR) && go mod verify
	@cd $(ZEROSIGNAL_DIR) && go mod tidy -diff || { echo "go mod tidy would change files"; exit 1; }
	@cd $(ZEROSIGNAL_DIR) && go vet ./...
	@cd $(ZEROSIGNAL_DIR) && staticcheck ./...
	@cd $(ZEROSIGNAL_DIR) && golangci-lint run --config ../../.golangci.yml ./...
	@cd $(ZEROSIGNAL_DIR) && go test -race -count=1 ./...
	@for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do \
		(cd $(ZEROSIGNAL_DIR) && GOOS=$${target%/*} GOARCH=$${target#*/} CGO_ENABLED=0 go build -trimpath -o /dev/null .) || exit 1; \
	done
	@echo "ZeroSignal plugin module clean"

# Example External Plugins (examples/external_plugins/)
# These are examples, not required for the standard build, but should stay in sync

# Dev workflow: build every example plugin and install it into
# $APCLIENT_DATA/plugins.available/, enabling all of them in plugins.yaml.
# Destructive on plugins.available/ and plugins.yaml — intended for dev client
# data directories only. APCLIENT_DATA defaults to $HOME/aplane/apclient.
example-plugins:
	@scripts/install-example-plugins.sh

# Alias for the common plural spelling.
examples-plugins: example-plugins

# Check if any TypeScript example plugins have stale dist files or standalone binaries.
check-example-plugins:
	@stale=0; \
	for plugin_dir in examples/external_plugins/*/; do \
		if [ -f "$$plugin_dir/tsconfig.json" ]; then \
			plugin_name=$$(basename $$plugin_dir); \
			src_ts=$$(find "$$plugin_dir/src" -maxdepth 1 -name '*-plugin.ts' | head -n 1); \
			dist_js=$$(find "$$plugin_dir/dist" -maxdepth 1 -name '*-plugin.js' | head -n 1); \
			if [ -f "$$src_ts" ] && [ -f "$$dist_js" ]; then \
				if [ "$$src_ts" -nt "$$dist_js" ]; then \
					echo "⚠ Stale: $$plugin_name (src newer than dist)"; \
					stale=1; \
				fi; \
			elif [ -f "$$src_ts" ] && [ ! -f "$$dist_js" ]; then \
				echo "⚠ Missing: $$plugin_name dist not built"; \
				stale=1; \
			fi; \
			if grep -q '"build:standalone"' "$$plugin_dir/package.json"; then \
				plugin_bin="$$plugin_dir$$plugin_name"; \
				if [ ! -f "$$plugin_bin" ]; then \
					echo "⚠ Missing: $$plugin_name standalone binary"; \
					stale=1; \
				else \
					newer=$$(find "$$plugin_dir/src" "$$plugin_dir/scripts" "$$plugin_dir/package.json" "$$plugin_dir/package-lock.json" -type f -newer "$$plugin_bin" -print -quit 2>/dev/null); \
					if [ -n "$$newer" ]; then \
						echo "⚠ Stale: $$plugin_name standalone binary"; \
						stale=1; \
					fi; \
				fi; \
			fi; \
		fi; \
	done; \
	if [ $$stale -eq 0 ]; then \
		echo "✓ All example plugins up to date"; \
	else \
		echo ""; \
		echo "Run 'make build-example-plugins' to rebuild stale plugins"; \
		exit 1; \
	fi

# Build bundled plugin payloads and refresh their checksums.
build-bundled-plugins: applugin-checksum
	@for plugin_dir in plugins/*/; do \
		[ -d "$$plugin_dir" ] || continue; \
		plugin_name=$$(basename "$$plugin_dir"); \
		echo "Building bundled $$plugin_name..."; \
		if [ -f "$$plugin_dir/Makefile" ]; then \
			$(MAKE) -C "$$plugin_dir" build || exit 1; \
		elif [ -f "$$plugin_dir/go.mod" ]; then \
			(cd "$$plugin_dir" && CGO_ENABLED=0 go build -o "$$plugin_name" .) || exit 1; \
		else \
			echo "Error: no build recipe found for bundled plugin $$plugin_name"; \
			exit 1; \
		fi; \
		echo "✓ Built bundled $$plugin_name"; \
	done
	@echo "Refreshing bundled plugin checksums..."
	@for plugin_dir in plugins/*/; do \
		if [ -f "$$plugin_dir/manifest.json" ]; then \
			bin/applugin-checksum "$$plugin_dir" || exit 1; \
		fi; \
	done

# Build all example plugins and refresh their checksums.
build-example-plugins:
	@for plugin_dir in examples/external_plugins/*/; do \
		if [ -f "$$plugin_dir/tsconfig.json" ]; then \
			plugin_name=$$(basename $$plugin_dir); \
			if ! command -v npm >/dev/null 2>&1; then \
				echo "Skipping $$plugin_name: npm is not installed. Install Node.js/npm to build this npm-based example plugin."; \
				continue; \
			fi; \
			if [ ! -d "$$plugin_dir/node_modules" ]; then \
				echo "$$plugin_name needs npm packages installed into $$plugin_dir/node_modules before it can be built."; \
				printf "Install them locally now? [y/N] "; \
				read -r answer || answer=; \
				case "$$answer" in \
					[Yy]|[Yy][Ee][Ss]) ;; \
					*) echo "Skipping $$plugin_name build."; continue ;; \
				esac; \
				install_cmd="npm install"; \
				if [ -f "$$plugin_dir/package-lock.json" ]; then install_cmd="npm ci"; fi; \
				echo "Installing $$plugin_name dependencies into $$plugin_dir/node_modules..."; \
				(cd "$$plugin_dir" && $$install_cmd) || exit 1; \
				echo "✓ Installed $$plugin_name"; \
			fi; \
			echo "Building $$plugin_name..."; \
			(cd "$$plugin_dir" && npm run build) || exit 1; \
			echo "✓ Built $$plugin_name"; \
		elif [ -f "$$plugin_dir/Makefile" ]; then \
			plugin_name=$$(basename $$plugin_dir); \
			echo "Building $$plugin_name..."; \
			$(MAKE) -C "$$plugin_dir" build || exit 1; \
			echo "✓ Built $$plugin_name"; \
		elif [ -f "$$plugin_dir/go.mod" ]; then \
			plugin_name=$$(basename $$plugin_dir); \
			echo "Building $$plugin_name..."; \
			(cd "$$plugin_dir" && CGO_ENABLED=0 go build -o "$$plugin_name" .) || exit 1; \
			echo "✓ Built $$plugin_name"; \
		fi; \
	done
	@echo "Refreshing example plugin checksums..."
	@$(MAKE) applugin-checksums

# Install dependencies for all example plugins
install-example-plugins:
	@for plugin_dir in examples/external_plugins/*/; do \
		if [ -f "$$plugin_dir/package.json" ]; then \
			plugin_name=$$(basename $$plugin_dir); \
			if ! command -v npm >/dev/null 2>&1; then \
				echo "Skipping $$plugin_name: npm is not installed. Install Node.js/npm to build this npm-based example plugin."; \
				continue; \
			fi; \
			if [ -d "$$plugin_dir/node_modules" ]; then \
				continue; \
			fi; \
			echo "$$plugin_name needs npm packages installed into $$plugin_dir/node_modules."; \
			printf "Install them now? [y/N] "; \
			read -r answer || answer=; \
			case "$$answer" in \
				[Yy]|[Yy][Ee][Ss]) ;; \
				*) echo "Skipping $$plugin_name dependency install."; continue ;; \
			esac; \
			install_cmd="npm install"; \
			if [ -f "$$plugin_dir/package-lock.json" ]; then install_cmd="npm ci"; fi; \
			echo "Installing $$plugin_name dependencies into $$plugin_dir/node_modules..."; \
			(cd "$$plugin_dir" && $$install_cmd) || exit 1; \
			echo "✓ Installed $$plugin_name"; \
		fi; \
	done

# Generate checksums.sha256 for all example plugins
applugin-checksums: applugin-checksum
	@for plugin_dir in examples/external_plugins/*/; do \
		if [ -f "$$plugin_dir/manifest.json" ]; then \
			plugin_name=$$(basename $$plugin_dir); \
			if [ -f "$$plugin_dir/package.json" ] && [ ! -x "$$plugin_dir/$$plugin_name" ]; then \
				echo "Skipping $$plugin_name checksum: executable is not built."; \
				continue; \
			fi; \
			bin/applugin-checksum "$$plugin_dir"; \
		fi; \
	done

# Security Static Analysis
# These analyzers check for common security issues in the codebase

analyze-keyzero:
	@echo "Running key zeroing analysis..."
	@go run ./analysis/keyzero .

analyze-keylog:
	@echo "Running key logging analysis..."
	@go run ./analysis/keylog .

analyze-insecurerand:
	@echo "Running insecure random analysis..."
	@go run ./analysis/insecurerand .

analyze-seedphrase:
	@echo "Running seed phrase detection analysis..."
	@go run ./analysis/seedphrase -git .

# aplane key files must never be committed. .gitignore stops git add but not
# git add -f. The pre-commit hook makes the same check; this one catches commits
# made without the hook.
analyze-keyfiles:
	@echo "Checking for tracked aplane key files (*.key)..."
	@key_files="$$(git ls-files -- '*.key')"; \
	if [ -n "$$key_files" ]; then \
		echo "aplane key files (*.key) must never be committed:"; \
		echo "$$key_files" | sed 's/^/  /'; \
		exit 1; \
	fi
	@echo "✓ no aplane key files tracked"

security-analysis: analyze-keyzero analyze-keylog analyze-insecurerand analyze-seedphrase analyze-keyfiles
	@echo "All security analyses complete."

# Documentation Generation
config-docs:
	@echo "Generating configuration reference..."
	@go run ./cmd/configdoc > docs/USER_CONFIG_REFERENCE.md
	@echo "✓ Generated docs/USER_CONFIG_REFERENCE.md"

help:
	@echo "Available targets:"
	@echo "  make apshell            - Build apshell"
	@echo "  make apsigner        - Build apsigner (signing server)"
	@echo "  make apadmin     - Build apadmin"
	@echo "  make apconsole    - Build apconsole"
	@echo "  make apapprover  - Build apapprover"
	@echo "  make apstore     - Build apstore (offline bootstrap, verify, rescue)"
	@echo "  make aplocalnet  - Build aplocalnet (LocalNet setup TUI)"
	@echo "  make approbe     - Build approbe (installer liveness probe)"
	@echo "  make appolicy    - Build appolicy (offline policy check, fmt, explain)"
	@echo "  make apdeploy    - Build apdeploy (deployment client: nodes, enrollment, status, deployments over SSH)"
	@echo "  make applugin-checksum - Build applugin-checksum (generate checksums.sha256)"
	@echo "  make all             - Build all first-party binaries and bundled plugins"
	@echo "  make clean           - Remove built binaries and bundled plugin builds"
	@echo "  make compile-teal    - Compile TEAL programs and update embedded copies"
	@echo "  make compile-docassets - Copy USER_JSAPI.md, USER_MCP_MANUAL.md, USER_APDEPLOY_MCP_MANUAL.md, and curated docs into the generated embed location"
	@echo ""
	@echo "Cross-compilation:"
	@echo "  make bin-arm64         - Build all binaries for ARM64 into bin/arm64/"
	@echo "  make bin-amd64         - Build all binaries for AMD64 into bin/amd64/"
	@echo "  make apshell-arm64        - Cross-compile apshell for ARM64"
	@echo "  make apsigner-arm64    - Cross-compile apsigner for ARM64"
	@echo "  make apadmin-arm64 - Cross-compile apadmin for ARM64"
	@echo "  make apconsole-arm64 - Cross-compile apconsole for ARM64"
	@echo "  make apstore-arm64 - Cross-compile apstore for ARM64"
	@echo ""
	@echo "Testing:"
	@echo "  make test            - Run unit tests (excludes integration tests)"
	@echo "  make check           - Run Go unit tests plus signer API contract tests"
	@echo "  make formal-test     - Run TLC and verify recorded outcomes and metrics"
	@echo "  make formal-test-deep - Run TLC with larger bounds (pre-release; not in CI push)"
	@echo "  make formal-copy-sync-check - Verify copied TLA operators are in sync"
	@echo "  make race-test       - Run tests with race detector (slower, catches data races)"
	@echo "  make unit-test       - Run unit tests only (excludes integration tests)"
	@echo "  make contract-test   - Run signer API golden fixture tests (SDK and deployment)"
	@echo "  make store-lifecycle-test - Run network-independent blank-store lifecycle tests"
	@echo "  make store-capacity-test - Measure the deleted-archive release capacity contract"
	@echo "  make store-crash-test - Run deterministic store crash/recovery tests"
	@echo "  make store-release-drill - Exercise staged amd64 release binaries against a blank store"
	@echo "  APLANE_INTEGRATION_NETWORK=testnet make integration-test - Regenerate fixture and run integration tests"
	@echo "  APLANE_INTEGRATION_NETWORK=localnet make integration-test - Run integration tests against LocalNet"
	@echo "  make integration-test-testnet - Regenerate fixture and run integration tests against testnet"
	@echo "  make integration-test-localnet - Regenerate fixture and run integration tests against LocalNet"
	@echo "  APLANE_INTEGRATION_NETWORK=testnet make logicsig-opcode-validation - Simulate reviewed LogicSig ceilings through the compile algod"
	@echo "  make integration-test-reuse - Run integration tests with existing fixture"
	@echo "  make soak-test-localnet - Run opt-in LocalNet transaction soak test"
	@echo "  make apshell-command-coverage-localnet - Run broad LocalNet apshell command coverage"
	@echo "  make docker-systemd-test - End-to-end systemd install+uninstall in a fresh Ubuntu systemd container (requires docker)"
	@echo "  make docker-local-test - End-to-end local Docker install smoke test with shared LocalNet and local Python SDK checkout (requires docker)"
	@echo "  make docker-local-release-test - Same Docker smoke test using GitHub APlane release assets plus PyPI/npm SDKs (requires docker)"
	@echo ""
	@echo "External Plugins:"
	@echo "  make install-example-plugins - Install npm dependencies for all example plugins"
	@echo "  make bundled-plugins         - Build and checksum bundled plugin payloads"
	@echo "  make bundled-plugins-linux   - Build Linux amd64/arm64 bundled plugin payloads"
	@echo "  make bundled-plugins-darwin  - Build macOS amd64/arm64 bundled plugin payloads"
	@echo "  make build-bundled-plugins   - Build host bundled plugin payloads"
	@echo "  make example-plugins         - Dev install: build all example plugins, copy them into APCLIENT_DATA, and enable them in plugins.yaml"
	@echo "  make build-example-plugins   - Build every example plugin without installing (no APCLIENT_DATA changes)"
	@echo "  make check-example-plugins   - Check if TypeScript example plugins need rebuilding"
	@echo "  make applugin-checksums        - Generate checksums.sha256 for all example plugins"
	@echo ""
	@echo "Security Analysis:"
	@echo "  make security-analysis     - Run all security analyzers"
	@echo "  make analyze-keyzero       - Check key material is properly zeroed"
	@echo "  make analyze-keylog        - Check for key material in logs/errors"
	@echo "  make analyze-insecurerand  - Check for math/rand in crypto code"
	@echo "  make analyze-seedphrase    - Check for BIP-39 seed phrases in files"
	@echo "  make analyze-keyfiles      - Check that no aplane key file (*.key) is tracked"
	@echo ""
	@echo "Documentation:"
	@echo "  make config-docs           - Generate config reference from struct tags"
	@echo ""
	@echo "Note: Binaries $(STATIC_NOTE)"
