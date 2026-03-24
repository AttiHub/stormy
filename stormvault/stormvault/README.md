# STORMVAULT Gateway

Secure transport and access control gateway for SCI network segments.

## Requirements

- Go 1.22+
- PostgreSQL 15+
- Redis 7+
- OpenSSL 3.x (for enclave cert operations)

## Quick Start

```
cp deploy/env.example .env
make migrate
make build
./bin/stormvault-gw
```

## Architecture

See `docs/ARCHITECTURE.md` (internal wiki mirror).

Gateway sits between the NIPR-facing load balancer and the classification routing layer.
All document requests pass through clearance verification before reaching the enclave transport.

## Config

Environment variables or `/etc/stormvault/gateway.conf`. See `internal/config/config.go` for defaults.

## Contact

Platform Engineering — Bldg 4, Rm 212
Slack: #stormvault-ops
