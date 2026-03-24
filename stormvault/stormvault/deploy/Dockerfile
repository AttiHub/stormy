FROM golang:1.22-bookworm AS builder

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o stormvault-gw ./cmd/gateway
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o stormvault-keymgr ./cmd/keymgr

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*

RUN groupadd -r stormvault && useradd -r -g stormvault -d /var/stormvault stormvault

RUN mkdir -p /etc/stormvault/tls /etc/stormvault/enclave /etc/stormvault/keys \
    /var/stormvault/docs /var/log/stormvault

COPY --from=builder /build/stormvault-gw /usr/local/bin/
COPY --from=builder /build/stormvault-keymgr /usr/local/bin/

RUN chown -R stormvault:stormvault /var/stormvault /var/log/stormvault

EXPOSE 8443

USER stormvault

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD ["/usr/local/bin/stormvault-gw", "-health"]

ENTRYPOINT ["/usr/local/bin/stormvault-gw"]
