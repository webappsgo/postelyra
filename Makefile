# Project identity comes from IDEA.md first, then the Git remote and directory.
PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)(\.git)?$$|\1|' || basename "$(PWD)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$(dir $(PWD))")
endif
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif

TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
GO_CACHE ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD ?= $(PROJECT_TMP_DIR)/go/build
BINDIR := $(PROJECT_TMP_DIR)/go/bin
RELDIR := $(PROJECT_TMP_DIR)/go/release

VERSION ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)
BUILD_EPOCH := $(shell date -u +%s)
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +%Y-%m-%dT%H:%M:%SZ)
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo N/A)
OFFICIAL_SITE := $(shell [ -f site.txt ] && cat site.txt || echo "$${OFFICIAL_SITE:-}")
LDFLAGS := -s -w -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_LDFLAGS := -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_GCFLAGS := all=-N -l

SERVER_PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64
CLI_PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64
AGENT_PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64
DOCKER_MEM ?= 8g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(INTERNAL_NAME)

GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	--tmpfs /tmp:rw,exec,size=8589934592 \
	-v "$(PWD):/app" -v "$(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR)" \
	-v "$(GO_CACHE):/usr/local/share/go/pkg/mod" -v "$(GO_BUILD):/usr/local/share/go/cache" \
	-w /app -e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
	-e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest

.DEFAULT_GOAL := help
.PHONY: build test release docker clean help

build: clean
	@mkdir -p "$(BINDIR)" "$(GO_CACHE)" "$(GO_BUILD)" "$(PROJECT_TMP_DIR)/runs"
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -c 'set -e; go mod tidy; go mod download; api_spec_dir=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/postelyra-XXXXXX"); trap '\''rm -r -- "$$api_spec_dir"'\'' EXIT INT TERM; mkdir -p "$$api_spec_dir/generated-api"; go run ./src/cmd/api-spec --output-dir "$$api_spec_dir/generated-api"; cmp src/swagger/openapi.json "$$api_spec_dir/generated-api/openapi.json"; cmp src/graphql/schema.graphql "$$api_spec_dir/generated-api/schema.graphql"; go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(INTERNAL_NAME)" ./src; if [ -d src/client ]; then go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(INTERNAL_NAME)-cli" ./src/client; fi; if [ -d src/agent ]; then go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(INTERNAL_NAME)-agent" ./src/agent; fi; for platform in $(SERVER_PLATFORMS); do os=$${platform%/*}; arch=$${platform#*/}; suffix=; [ "$$os" != windows ] || suffix=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(INTERNAL_NAME)-$$os-$$arch$$suffix" ./src; done; for platform in $(CLI_PLATFORMS); do os=$${platform%/*}; arch=$${platform#*/}; suffix=; [ "$$os" != windows ] || suffix=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(INTERNAL_NAME)-cli-$$os-$$arch$$suffix" ./src/client; done; if [ -d src/agent ]; then for platform in $(AGENT_PLATFORMS); do os=$${platform%/*}; arch=$${platform#*/}; suffix=; [ "$$os" != windows ] || suffix=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BINDIR)/$(INTERNAL_NAME)-agent-$$os-$$arch$$suffix" ./src/agent; done; fi'

release:
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi
	@mkdir -p "$(RELDIR)" "$(GO_CACHE)" "$(GO_BUILD)"
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c 'set -e; go mod tidy; go mod download; for platform in $(SERVER_PLATFORMS); do os=$${platform%/*}; arch=$${platform#*/}; suffix=; [ "$$os" != windows ] || suffix=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(INTERNAL_NAME)-$$os-$$arch$$suffix" ./src; done; for platform in $(CLI_PLATFORMS); do os=$${platform%/*}; arch=$${platform#*/}; suffix=; [ "$$os" != windows ] || suffix=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(INTERNAL_NAME)-cli-$$os-$$arch$$suffix" ./src/client; done; if [ -d src/agent ]; then for platform in $(AGENT_PLATFORMS); do os=$${platform%/*}; arch=$${platform#*/}; suffix=; [ "$$os" != windows ] || suffix=.exe; GOOS=$$os GOARCH=$$arch go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELDIR)/$(INTERNAL_NAME)-agent-$$os-$$arch$$suffix" ./src/agent; done; fi'
	@printf '%s\n' '$(VERSION)' > "$(RELDIR)/version.txt"
	@tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' --exclude='binaries' --exclude='releases' --exclude='*.tar.gz' -czf "$(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz" .
	@cd "$(RELDIR)" && find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -print0 | xargs -0 sha256sum > sha256.txt
	@cd "$(RELDIR)" && find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -print0 | xargs -0 sha512sum > sha512.txt

docker:
	@docker buildx version >/dev/null 2>&1 || { echo 'docker buildx is required'; exit 1; }
	@docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
	@docker buildx build -f docker/Dockerfile --load --annotation "org.opencontainers.image.licenses=GPL-3.0-or-later" --build-arg VERSION="$(VERSION)" --build-arg BUILD_DATE="$(BUILD_DATE)" --build-arg BUILD_EPOCH="$(BUILD_EPOCH)" --build-arg COMMIT_ID="$(COMMIT_ID)" --build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" -t $(REGISTRY):$(VERSION) -t $(REGISTRY):latest .
	@./tests/image.sh "$(REGISTRY):$(VERSION)"

test:
	@mkdir -p "$(PROJECT_TMP_DIR)/runs" "$(GO_CACHE)" "$(GO_BUILD)"
	@$(GO_DOCKER) sh -c 'set -e; mkdir -p "$(PROJECT_TMP_DIR)/runs"; run_dir=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX"); trap '\''rm -r -- "$$run_dir"'\'' EXIT INT TERM; mkdir -p "$$run_dir/coverage/data" "$$run_dir/generated-api"; go mod download; go run ./src/cmd/api-spec --output-dir "$$run_dir/generated-api"; cmp src/swagger/openapi.json "$$run_dir/generated-api/openapi.json"; cmp src/graphql/schema.graphql "$$run_dir/generated-api/schema.graphql"; go vet ./...; staticcheck ./...; golangci-lint run ./...; GOMEMLIMIT=4GiB govulncheck ./...; shellcheck scripts/*.sh tests/*.sh; shfmt -d -i 2 -ci scripts/*.sh tests/*.sh; bash tests/test_official_site.sh; if ! TMPDIR="$$run_dir" go test -v -cover ./... -args -test.gocoverdir="$$run_dir/coverage/data" > "$$run_dir/test.log" 2>&1; then grep -E "^(--- FAIL:|[[:space:]].*\.go:[0-9]+:|FAIL[[:space:]])" "$$run_dir/test.log" || cat "$$run_dir/test.log"; exit 1; fi; grep -E "^(ok|PASS|FAIL)[[:space:]]" "$$run_dir/test.log"; go tool covdata textfmt -i="$$run_dir/coverage/data" -o="$$run_dir/coverage.out"; coverage=$$(go tool cover -func="$$run_dir/coverage.out" | grep "^total:" | awk "{print \$$3}" | sed "s/%//"); echo "Coverage: $$coverage%"; if [ $$(echo "$$coverage < 60" | bc -l) -eq 1 ]; then echo "ERROR: coverage must be at least 60%"; exit 1; fi'
	@./tests/run_tests.sh

clean:
	@if [ -d "$(BINDIR)" ]; then rm -r -- "$(BINDIR)"; fi
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi

help:
	@echo 'Targets:'
	@echo '  build    Debug binaries for all supported platforms'
	@echo '  test     Lint, scan, test with coverage, then run binary checks'
	@echo '  release  Production binaries, source archive and checksums'
	@echo '  docker   Build the host-platform image locally (no push)'
	@echo '  clean    Remove temporary binaries and release artifacts'
	@echo '  help     Show this list'
