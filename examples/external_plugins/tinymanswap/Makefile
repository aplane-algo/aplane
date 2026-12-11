.PHONY: all build test clean checksum

PLUGIN := tinymanswap
ROOT := ../../..
CHECKSUM_TOOL := $(ROOT)/bin/applugin-checksum

all: build

build:
	CGO_ENABLED=0 go build -o $(PLUGIN) .

test:
	go test ./...

clean:
	rm -f $(PLUGIN)

checksum:
	@test -x "$(CHECKSUM_TOOL)" || { \
		echo "Missing $(CHECKSUM_TOOL). Build it from repo root with: make applugin-checksum"; \
		exit 1; \
	}
	"$(CHECKSUM_TOOL)" .
