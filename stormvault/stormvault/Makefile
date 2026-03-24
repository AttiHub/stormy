BINARY_NAME=stormvault-gw
KEYMGR_NAME=stormvault-keymgr
VERSION=$(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS=-ldflags "-X main.version=$(VERSION) -s -w"
CGO_ENABLED=0

.PHONY: all build clean test lint migrate

all: build

build:
	CGO_ENABLED=$(CGO_ENABLED) go build $(LDFLAGS) -o bin/$(BINARY_NAME) ./cmd/gateway
	CGO_ENABLED=$(CGO_ENABLED) go build $(LDFLAGS) -o bin/$(KEYMGR_NAME) ./cmd/keymgr

build-linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build $(LDFLAGS) -o bin/$(BINARY_NAME)-linux-amd64 ./cmd/gateway

clean:
	rm -rf bin/

test:
	go test -race -count=1 ./...

test-integration:
	STORMVAULT_INTEGRATION=1 go test -race -count=1 -tags=integration ./...

lint:
	golangci-lint run ./...

migrate:
	psql $(DATABASE_URL) -f migrations/001_init.sql
	psql $(DATABASE_URL) -f migrations/002_audit_indices.sql

docker-build:
	docker build -t meridian-ds/stormvault:$(VERSION) -f deploy/Dockerfile .

docker-push:
	docker push registry.internal.meridian-ds.com/platform/stormvault:$(VERSION)

proto:
	protoc --go_out=. --go-grpc_out=. proto/enclave.proto

certs:
	./scripts/gen_enclave_certs.sh
