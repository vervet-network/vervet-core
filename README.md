# Vervet Network

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Verified wallet resolution and pre-payment destination verification for crypto platforms, wallets, exchanges, and AI agents.**

Vervet Network enables platforms to publish cryptographically signed destination attestations and verify recipient wallet addresses before funds move — across chains, assets, x402 agent payments, and Circle transfer rails.

## Repository Structure

| Directory | Description |
| --- | --- |
| [`backend/`](backend/) | NestJS + Prisma + PostgreSQL API server (attestations, resolution, verification receipts, payment intents, coverage discovery, data import jobs, webhooks, audit logs, Circle & x402 integrations). |
| [`backend/sdk/`](backend/sdk/) | Zero-dependency TypeScript SDK (`@vervet-network/sdk`) and `vervet-attestation` CLI for key generation, canonical Ed25519 attestation signing, and pre-payment enforcement middleware. |
| [`docker-compose.yml`](docker-compose.yml) | Local PostgreSQL 16 database setup on port `54329`. |

## Key Capabilities

- **Four resolution workflows**: forward recipient lookup (`resolve`), pre-send verification (`verify`), reverse address confirmation (`confirm`), and batch verification.
- **Cryptographic attestations**: Ed25519, NIST FIPS 204 `ML-DSA-65`, and hybrid `Ed25519 + ML-DSA-65` signed destination assignments with canonical payload serialization, replay protection (`X-Request-Nonce`, `X-Request-Timestamp`), and batch/durable imports.
- **Unified payment intents & signed receipts**: rail-agnostic pre-payment verification (`GENERIC_TRANSFER`, `X402_PAYMENT`, `CIRCLE_TRANSFER`) with verifiable signed receipts and policy enforcement profiles (`STANDARD`, `STRICT`, `AGENT_SAFE`).
- **Rail adapters**: native verification adapters for [x402 agent payments](backend/docs/x402-integration-guide.md) and [Circle](backend/docs/circle-integration-guide.md) (CCTP V2, Bridge Kit, Gateway, Paymaster, Wallets, and Contracts).
- **Privacy-minimized storage, PQC & BYOK**: ciphertext at rest, blind indexes for exact lookup, hybrid post-quantum (`X25519 + ML-KEM-768`) and `ML-KEM-768` encrypted field submission ([Post-Quantum Guide](backend/docs/post-quantum-guide.md)), configurable retention, and optional enterprise [AWS KMS BYOK](backend/docs/byok-guide.md).
- **Partner governance**: sandbox and production environment scoping, scoped API credentials & RBAC partner sessions, signed webhooks with automated retries, and encrypted audit trails.

## Quick Start

### Prerequisites

- **Node.js 22+** and **npm**
- **Docker** (for local PostgreSQL)

### 1. Start PostgreSQL

```bash
docker compose up -d postgres
```

PostgreSQL listens on `localhost:54329` (`vervet_network`).

### 2. Run the Backend API

```bash
cd backend
npm install
cp .env.example .env
npm run prisma:generate
npm run db:migrate:deploy
npm run db:seed
npm run start:dev
```

- API base URL: `http://localhost:3000/v1`
- Interactive OpenAPI docs: `http://localhost:3000/docs`

### 3. Build the TypeScript SDK

```bash
cd backend
npm run sdk:typecheck
npm run sdk:build
```

## Documentation

- [Backend README](backend/README.md) — API endpoints, auth flows, TLS configuration, and environment variables
- [SDK README](backend/sdk/README.md) & [SDK Guide](backend/docs/sdk-guide.md) — `@vervet-network/sdk` client, Express/Fastify middleware, and `vervet-attestation` CLI
- [Payment Intents Guide](backend/docs/payment-intents-guide.md)
- [x402 Integration Guide](backend/docs/x402-integration-guide.md)
- [Circle Integration Guide](backend/docs/circle-integration-guide.md)
- [BYOK Encryption Guide](backend/docs/byok-guide.md)
- [Post-Quantum Cryptography Guide](backend/docs/post-quantum-guide.md)

## Testing

```bash
cd backend

# Schema validation, lint, build, and unit tests
npm run prisma:validate
npm run prisma:generate
npm run lint
npm run build
npm test -- --runInBand

# TypeScript SDK typecheck and build
npm run sdk:typecheck
npm run sdk:build

# Backend E2E tests (requires local PostgreSQL)
npm run db:migrate:deploy
npm run db:seed
npm run test:e2e -- --runInBand
```

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

## Security

If you discover a security vulnerability, please **do not** open a public issue. Follow the responsible disclosure process in [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution details.
