VERSION ?= dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X aksmig/internal/buildinfo.Version=$(VERSION) \
           -X aksmig/internal/buildinfo.Commit=$(COMMIT) \
           -X aksmig/internal/buildinfo.Date=$(DATE)

.PHONY: build test canary vet fmt check clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/aksmig ./cmd/aksmig

test:
	go test -count=1 ./...

canary:
	go test -count=1 -run TestNoCanaryLeaks -v ./pkg/inventory/

vet:
	go vet ./...

fmt:
	gofmt -w .

check: vet test
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

clean:
	rm -rf bin dist
