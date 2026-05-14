# Vervet Network Backend

NestJS backend for recipient-first wallet resolution, partner-backed destination attestations, and pasted-address verification.

## Local Development

### 1. Start PostgreSQL

From the repository root:

```bash
docker compose up -d postgres
```

The database listens on `localhost:54329`.

### 2. Install dependencies

```bash
cd backend
npm install
```

### 3. Configure environment

Copy `.env.example` to `.env` and adjust the values for the environment you are running.
`ADMIN_API_TOKEN` is required for bootstrap/admin routes.
`WEBHOOK_SIGNING_MASTER_SECRET` is required for outbound webhook signatures.
`WEBHOOK_DELIVERY_PROCESSOR_*` controls the automated delivery worker.
`CORS_ALLOWED_ORIGINS` should be set to the dashboard/browser origins allowed to call the API.
`DATABASE_POOL_MAX` sets the PostgreSQL pool ceiling for the API process.
`DATABASE_APPLICATION_NAME` labels backend connections in `pg_stat_activity`.
`PARTNER_DASHBOARD_SESSION_*` controls dashboard session lifetime and usage writeback.

### 4. Generate the Prisma client

```bash
npm run prisma:generate
```

### 5. Apply migrations and seed base data

```bash
npm run db:migrate:deploy
npm run db:seed
```

### 6. Start the API

```bash
npm run start:dev
```

The API base path is `http://localhost:3000/v1`.
Interactive API docs are exposed at `http://localhost:3000/docs`, with raw OpenAPI JSON at `http://localhost:3000/docs/json`.

## Production PostgreSQL TLS

For AWS RDS or any managed PostgreSQL service that requires encrypted
connections, prefer verified TLS instead of `sslmode=no-verify`.

Example with the AWS RDS global bundle:

```bash
mkdir -p /opt/vervet/certs
curl -fsSL https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem \
  -o /opt/vervet/certs/rds-global-bundle.pem
```

Then set `DATABASE_URL` with both `sslmode=verify-full` and
`sslrootcert=<absolute-path>`:

```bash
DATABASE_URL="postgresql://<user>:<password>@<host>:5432/<database>?schema=public&sslmode=verify-full&sslrootcert=/opt/vervet/certs/rds-global-bundle.pem"
```

If the process manager does not automatically reload `.env`, restart the API
after updating the certificate path or database URL.

Recommended production connection metadata:

```bash
DATABASE_POOL_MAX=10
DATABASE_APPLICATION_NAME="vervet-backend"
```

## Core Endpoints

- `GET /v1/health`
- `POST /v1/partners`
- `POST /v1/partners/users`
- `POST /v1/partners/signing-keys`
- `POST /v1/partners/api-credentials`
- `POST /v1/dashboard-auth/login`
- `POST /v1/dashboard-auth/logout`
- `GET /v1/audit-logs`
- `GET /v1/webhooks`
- `GET /v1/webhooks/deliveries`
- `POST /v1/webhooks`
- `PATCH /v1/webhooks/:endpointId`
- `POST /v1/webhooks/:endpointId/rotate-secret`
- `DELETE /v1/webhooks/:endpointId`
- `POST /v1/webhooks/deliveries/process`
- `GET /v1/partners/me/plan-usage`
- `GET /v1/coverage/chains`
- `GET /v1/coverage/assets`
- `GET /v1/coverage/corridors`
- `GET /v1/coverage/corridors/:chain/:asset`
- `GET /v1/data-feed-health/demand-signals`
- `POST /v1/attestations`
- `POST /v1/attestations/batch`
- `POST /v1/payment-intents/verify`
- `POST /v1/verification-receipts/verify`
- `POST /v1/partners/me/security-settings/byok/validate`
- `POST /v1/resolution/resolve`
- `POST /v1/resolution/verify`
- `POST /v1/integrations/circle/pre-send-verification`
- `POST /v1/integrations/circle/bridge-kit/transfers`
- `POST /v1/integrations/circle/cctp/transfers`
- `POST /v1/integrations/circle/gateway/transfers`
- `POST /v1/integrations/circle/paymaster/user-operations`
- `POST /v1/integrations/circle/wallets/transfers`
- `POST /v1/integrations/circle/contracts/executions`
- `GET /v1/integrations/circle/analytics`
- `POST /v1/integrations/x402/payments/verify`
- `POST /v1/integrations/x402/agent-payments/verify`
- `POST /v1/integrations/x402/payments/facilitator-verify`
- `POST /v1/integrations/x402/payments/facilitator-settle`

## Admin Bootstrap Auth

Partner bootstrap endpoints are protected with:

```http
X-Admin-Token: <ADMIN_API_TOKEN>
```

Protected routes:

- `POST /v1/partners`
- `POST /v1/partners/users`
- `POST /v1/partners/signing-keys`
- `POST /v1/partners/api-credentials`
- `POST /v1/webhooks/deliveries/process`

## Partner Auth

`POST /v1/attestations`, `POST /v1/attestations/batch`,
`POST /v1/resolution/resolve`, and `POST /v1/resolution/verify` are protected
with bearer-token partner authentication.

Credential bootstrap flow:

```bash
# 1. Create the partner
POST /v1/partners

# 2. Register the partner signing key
POST /v1/partners/signing-keys

# 3. Issue a partner API credential
POST /v1/partners/api-credentials
```

The API credential response includes the plaintext `secret` exactly once. Store it securely. Subsequent attestation writes must send:

```http
Authorization: Bearer <secret>
```

Supported scopes:

- `attestations:write`
- `attestations:read`
- `audit:read`
- `partners:read`
- `resolution:read`
- `resolution:batch`
- `webhooks:write`
- `webhooks:read`

## Dashboard Auth

Human operators should sign in with partner user accounts, not API credentials.

Admin bootstrap flow:

```bash
# 1. Create the partner
POST /v1/partners

# 2. Register the initial signing key
POST /v1/partners/signing-keys

# 3. Create the first owner user
POST /v1/partners/users
```

Dashboard login:

```http
POST /v1/dashboard-auth/login
Content-Type: application/json

{
  "email": "ops@example.com",
  "password": "long-password"
}
```

The response includes a `vds_...` dashboard session token. Authenticated dashboard
requests send:

```http
Authorization: Bearer <dashboard-session-token>
```

Dashboard session tokens can access the same partner-scoped operational routes as
API credentials, but attestation replay protection still requires an API
credential because it is tied to credential-specific nonces.

### Attestation replay protection

Single and batch attestation writes require request freshness headers in
addition to the partner signature:

```http
Authorization: Bearer <secret>
X-Request-Nonce: <unique-random-request-id>
X-Request-Timestamp: <ISO-8601 timestamp or epoch milliseconds>
```

The backend rejects:

- missing or malformed replay headers
- stale timestamps outside the configured freshness window
- reused nonces for the same API credential

Relevant environment variables:

- `ATTESTATION_REQUEST_MAX_AGE_MS`
- `ATTESTATION_REQUEST_NONCE_TTL_MS`

Attestation ingestion only accepts pre-registered chain/asset/corridor records. Partners cannot create new chains, assets, or asset networks through the attestation write path.

Batch attestation ingestion accepts up to 100 signed records per request:

```http
POST /v1/attestations/batch
Authorization: Bearer <secret>
X-Request-Nonce: <unique-random-request-id>
X-Request-Timestamp: <ISO-8601 timestamp or epoch milliseconds>
```

Each record is processed independently and the response separates accepted,
duplicate, and failed rows so data partners can retry only corrected records
with a new request nonce.

### Data partner import jobs

Full attestation partners can preview and submit signed CSV/JSON imports through
durable import jobs:

```http
POST /v1/data-imports/preview
GET /v1/data-imports
GET /v1/data-imports/:importJobId
POST /v1/data-imports/:importJobId/submit
```

The preview step validates row shape, registered public key, attestation
signature, timing, and corridor support without materializing recipients or
destinations. Submit reuses the signed batch attestation ingestion path and
stores row-level accepted, duplicate, and failed outcomes. Stored import row
payloads are sealed at rest.

Generate a local sandbox bundle without giving Vervet the private key:

```bash
vervet-attestation generate-sandbox-key \
  --partner-slug <partner-slug> \
  --output-dir ./vervet-sandbox-attestation
```

Register `register-signing-key.json` in Vervet, then paste
`import-attestations.json` into the dashboard import page. The private key stays
in the partner environment.

### Resolution lookup hardening

Resolution routes require a credential with `resolution:read`.

Optional idempotent retry support:

```http
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The backend returns the stored response when the same partner retries the same
resolution request with the same idempotency key. Reusing the same key with a
different request payload returns `409 Conflict`.

Resolution lookups are also protected by:

- partner-scoped rate limiting
- distinct-identifier anti-enumeration controls
- `BLOCKED` request logging with partner-scoped audit records

Relevant environment variables:

- `RESOLUTION_LOOKUP_RATE_LIMIT_WINDOW_MS`
- `RESOLUTION_LOOKUP_RATE_LIMIT_MAX_REQUESTS`
- `RESOLUTION_LOOKUP_ENUMERATION_WINDOW_MS`
- `RESOLUTION_LOOKUP_ENUMERATION_MAX_IDENTIFIERS`
- `RESOLUTION_REQUEST_RETENTION_MS`

## Coverage Discovery

Partners can inspect Vervet verification coverage before building a send flow:

```http
GET /v1/coverage/chains
GET /v1/coverage/assets
GET /v1/coverage/corridors
GET /v1/coverage/corridors/:chain/:asset
Authorization: Bearer <secret>
```

`/v1/coverage/corridors` accepts optional `chain` and `asset` query filters.
Each corridor response includes whether generic verification, unified payment
intents, x402 payment-recipient verification, and Circle wrappers are available.
Circle products are listed only when the corridor is supported by the relevant
wrapper; EURC corridors remain Vervet verification coverage unless a compatible
Circle transfer rail is exposed.

Verification responses also include `coverageDecision`. This is the runtime
decision for the requested rail and corridor, with statuses such as
`supported`, `verification_only`, `unsupported_chain`, `unsupported_asset`,
`unsupported_corridor`, `requires_memo`, and `testnet_only`. Payment intents use
that decision before recipient lookup so unsupported routes block clearly.

## Payment Intent Verification

Unified payment intent verification is available at:

```http
POST /v1/payment-intents/verify
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

This endpoint normalizes generic transfer, x402, and Circle transfer intents
into one verification response. It is a convenience layer over the same Vervet
verification engine and rail-specific adapters, so customers can ask one
question before funds move: is this payment destination safe for the intended
recipient, chain, and asset?

Responses include a short-lived signed verification receipt with hashed partner,
recipient, destination, and policy-decision fields for downstream audit/support
records. They also include `coverageDecision`, so partners can distinguish a
bad recipient/address from an unsupported chain, asset, or rail.

Supported `intentType` values:

- `GENERIC_TRANSFER`
- `X402_PAYMENT`
- `CIRCLE_TRANSFER`

Optional `policyProfile` values:

- `STANDARD` - allow verified destinations, review manual-review signals, block
  unverified or high-risk destinations.
- `STRICT` - only allow verified, ready, low-risk, unflagged destinations.
- `AGENT_SAFE` - optimized for automated and x402 agent payments; blocks x402
  payments unless the recipient wallet is verified, low-risk, and unflagged.

If `policyProfile` is omitted, Vervet uses the partner's
`defaultPaymentPolicyProfile` from `GET/PATCH /v1/partners/me/security-settings`
and falls back to `STANDARD` when no dashboard default has been configured.

Partner-facing instructions live in
[docs/payment-intents-guide.md](docs/payment-intents-guide.md).

TypeScript SDK and middleware instructions live in
[docs/sdk-guide.md](docs/sdk-guide.md).

Partner usage attribution is available from:

```http
GET /v1/partners/me/plan-usage
Authorization: Bearer <secret>
```

The usage response separates core API verification from payment-intent
verification and direct integration calls. It also breaks out payment rails
(`GENERIC`, `X402`, and `CIRCLE`) so partners can measure adoption across the
normal API, x402 agent/merchant payment checks, and Circle-specific wrappers
without requiring BYOK.

Verification receipts can be checked later with:

```http
POST /v1/verification-receipts/verify
Authorization: Bearer <secret>
```

This validates the receipt signature and expiry without re-running the original
payment verification.

## Encrypted Submission And BYOK Coverage

BYOK is optional. Partners can use the normal API without encrypted submission,
enable platform-managed encrypted submission, or use enterprise BYOK when they
need a customer-controlled KMS key. When encrypted submission is enabled, Vervet
accepts encrypted recipient and destination fields on:

- attestation writes and resolution verification
- unified payment intents, including generic transfers, x402, and Circle
  transfer intents
- direct x402 payment verification routes
- direct Circle wrappers for pre-send verification, Bridge Kit, CCTP, Gateway,
  Paymaster, Wallets, and Contracts

Payment intent and x402 routes also accept encrypted x402 payload objects such
as `paymentRequirementsEncrypted` and `paymentPayloadEncrypted`. Circle adapter
event analytics minimize sensitive values at rest by writing amount, client
reference, idempotency key, and metadata to ciphertext companion columns.

For platform-managed encrypted submission, clients omit `encryptedDataKey` and
Vervet decrypts with `ENCRYPTED_SUBMISSION_MASTER_SECRET`. For enterprise BYOK,
set `enterpriseByokEnabled`, `customerKeyArn`, and `customerKeyStatus:
"ACTIVE"` in partner security settings. BYOK encrypted field envelopes must
include `encryptedDataKey`; Vervet decrypts that data key with AWS KMS using the
customer key ARN before opening the field payload. The runtime uses the standard
AWS SDK credential chain, so the backend role or credentials must be allowed to
call `kms:Decrypt` on the configured customer key.

See [docs/byok-guide.md](docs/byok-guide.md) for the validation flow, KMS key
policy shape, and SDK envelope helper examples.

## Integration Adapters

The core Vervet model remains chain and asset-network agnostic. Integration
adapters sit on top of the same resolution APIs when an ecosystem needs a
purpose-built workflow.

Circle pre-send verification is available at:

```http
POST /v1/integrations/circle/pre-send-verification
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The adapter verifies the destination through Vervet before a Circle CCTP or
Bridge Kit USDC transfer is initiated. It checks that source and destination
USDC corridors are enabled, then runs the existing transfer-verification flow
against the destination chain and recipient.

Bridge Kit transfer wrapping is available at:

```http
POST /v1/integrations/circle/bridge-kit/transfers
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The wrapper runs Vervet pre-send verification first, maps Vervet chain slugs to
Circle App Kit chain identifiers, and returns an SDK-ready `AppKit.bridge`
transfer plan. `mode: "PREPARE"` only returns the plan. `mode: "ESTIMATE"` and
`mode: "EXECUTE"` call Circle App Kit with the Circle Wallets adapter when the
request includes Circle Wallets credentials; those credentials are used for the
request only and are not stored.

CCTP transfer planning is available at:

```http
POST /v1/integrations/circle/cctp/transfers
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The CCTP wrapper runs Vervet pre-send verification, maps source and destination
chains to Circle CCTP V2 domain identifiers, and returns an SDK/API-ready plan
containing the verified recipient address, encoded EVM mint recipient when
available, `TokenMessengerV2.depositForBurn` parameters, Iris fee/message API
paths, and `MessageTransmitterV2.receiveMessage` parameters. The wrapper is
USDC-only because Circle CCTP transfers native USDC. EURC remains supported by
the generic Vervet verification layer, but it is verification-only for Circle
transfer wrappers unless Circle exposes a compatible EURC transfer rail.
Circle transfer wrappers are environment-aware: mainnet chains plan against
mainnet chains, while Arc Testnet plans against supported testnet chains such as
Base Sepolia and Ethereum Sepolia. Mixed mainnet-to-testnet plans are rejected.

Gateway transfer planning is available at:

```http
POST /v1/integrations/circle/gateway/transfers
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The Gateway wrapper runs Vervet verification first, maps source and destination
chains to Gateway domains, and returns API-ready balance, estimate, and transfer
payloads for unified-balance USDC movement. It is USDC-only.

Paymaster user-operation planning is available at:

```http
POST /v1/integrations/circle/paymaster/user-operations
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The Paymaster wrapper verifies the recipient on the target chain, selects the
Circle Paymaster contract for the requested EntryPoint version, and returns a
USDC permit template plus user-operation patch data. It is a same-chain USDC gas
payment planning route.

Circle Wallets reference sends are available at:

```http
POST /v1/integrations/circle/wallets/transfers
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The Wallets wrapper verifies the destination, maps the Vervet chain slug to a
Circle Wallets blockchain code, and returns a `transfer` request body that can be
submitted to Circle's developer-controlled wallet API.

Circle Contracts execution planning is available at:

```http
POST /v1/integrations/circle/contracts/executions
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The Contracts wrapper verifies the recipient before returning a Circle Wallets
contract-execution request body. It supports ABI-function and raw-call-data
plans on Circle-supported EVM chains.

Tron is supported through the generic Vervet verification model for TRX, USDT
TRC20, and USDC TRC20 corridors. It is not enabled in Circle transfer wrappers
because Circle CCTP and Bridge Kit do not expose Tron transfer support in the
current adapter set.

Partner-facing Circle integration instructions live in
[docs/circle-integration-guide.md](docs/circle-integration-guide.md).

x402 payment-recipient verification is available at:

```http
POST /v1/integrations/x402/payments/verify
POST /v1/integrations/x402/agent-payments/verify
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The x402 adapter verifies a payment requirement's `payTo` address against the
intended Vervet recipient before the resource server accepts, verifies, or
settles the payment payload. It understands CAIP-2 networks such as
`eip155:8453` for Base and maps them to Vervet chain slugs before running the
same `/v1/resolution/verify` engine. This route does not settle x402 payments or
act as a facilitator.

Direct x402 responses include `coverageDecision`; unsupported assets, unmapped
networks, or inactive corridors return `readyToAcceptPayment: false` and
`x402.nextAction: "reject_or_refresh_payment_requirement"` before facilitator
calls are attempted.

The `agent-payments/verify` alias is the agent-facing route for AI agents that
need to check an x402 `payTo` wallet before signing or submitting payment.

Facilitator-gated x402 verification and settlement are available at:

```http
POST /v1/integrations/x402/payments/facilitator-verify
POST /v1/integrations/x402/payments/facilitator-settle
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

These routes first verify `paymentRequirements.payTo` through Vervet. If that
check fails, the configured facilitator is not called. If it passes, the backend
forwards `{ x402Version, paymentPayload, paymentRequirements }` to the
configured facilitator `/verify` or `/settle` endpoint. Configure
`X402_FACILITATOR_URL` before using these routes. Optional facilitator bearer
auth can be provided with `X402_FACILITATOR_API_KEY`.

Partner-facing x402 integration instructions live in
[docs/x402-integration-guide.md](docs/x402-integration-guide.md).

For agent and merchant apps, the TypeScript SDK can enforce x402 payment
requirements before payment submission with `enforceX402Payment`.

Circle analytics are available at:

```http
GET /v1/integrations/circle/analytics?days=30
Authorization: Bearer <secret>
```

Analytics are partner-scoped and report USDC/EURC verification volume,
verification rate, destination-chain distribution, and enabled Circle coverage
for Bridge Kit, CCTP, Gateway, Paymaster, Wallets, Contracts, USDC, and EURC.
Circle adapter routes also write integration events for source-to-destination
funnel analytics by product, event type, and corridor.

## Automated Worker

The backend can process due webhook retries automatically inside the service process.

Relevant environment variables:

- `WEBHOOK_ALLOW_PRIVATE_TARGETS`
- `WEBHOOK_DELIVERY_PROCESSOR_ENABLED`
- `WEBHOOK_DELIVERY_PROCESSOR_INTERVAL_MS`
- `WEBHOOK_DELIVERY_PROCESSOR_BATCH_SIZE`
- `WEBHOOK_DELIVERY_PROCESSING_STALE_MS`

Webhook endpoints are restricted to HTTP(S) URLs. In production, they should resolve only to publicly routable hosts unless `WEBHOOK_ALLOW_PRIVATE_TARGETS=true` is explicitly enabled for non-production testing.

In test environments the worker is disabled by default. In local development and production it is enabled by default unless explicitly turned off.

## Audit Logs

Partners can read their own scoped audit trail with a credential that has `audit:read`:

- `GET /v1/audit-logs`

Supported filters:

- `action`
- `actorType`
- `entityType`
- `entityId`
- `limit`

## Webhooks

Partners can register webhook endpoints with a credential that has `webhooks:write`, then list them with `webhooks:read`.

Partner-managed webhook routes:

- `GET /v1/webhooks`
- `GET /v1/webhooks/deliveries`
- `POST /v1/webhooks`
- `PATCH /v1/webhooks/:endpointId`
- `POST /v1/webhooks/:endpointId/rotate-secret`
- `DELETE /v1/webhooks/:endpointId`

Partners can inspect delivery history with:

- `GET /v1/webhooks/deliveries`

Supported filters:

- `endpointId`
- `status`
- `eventType`
- `limit`

Webhook requests include:

```http
X-Vervet-Delivery-Id: <delivery-id>
X-Vervet-Event: DESTINATION_UPDATED | DESTINATION_REVOKED
X-Vervet-Timestamp: <ISO-8601 timestamp>
X-Vervet-Signature: v1=<hex hmac>
```

The signature is HMAC-SHA256 over:

```text
<timestamp>.<raw-json-payload>
```

using the per-endpoint signing secret returned exactly once during webhook endpoint creation.

Webhook failures are retried with exponential backoff up to five attempts. Failed pending deliveries can also be processed manually with:

```http
POST /v1/webhooks/deliveries/process
X-Admin-Token: <ADMIN_API_TOKEN>
```

Optional request body:

```json
{
  "limit": 50,
  "ignoreSchedule": false
}
```

Setting `ignoreSchedule` to `true` lets an operator force immediate processing of pending deliveries.

## Audit Log Events

Sensitive write operations emit records into the `AuditLog` table, including:

- partner creation
- signing key registration
- API credential issuance
- attestation ingestion
- webhook endpoint creation, updates, disablement, and secret rotation
- webhook delivery abandonment

## Notes

- Seeded chain metadata now covers the core product networks: Base, Ethereum, BNB Smart Chain, Polygon PoS, Solana, TON, Algorand, Sui, Hedera, Bitcoin, and Tron. Circle ecosystem corridors remain enabled for Arbitrum, OP Mainnet, Avalanche C-Chain, Unichain, World Chain, Ethereum Sepolia, Base Sepolia, and Arc Testnet.
- Seeded assets include BTC, ETH, USDT, USDC, HBAR, TON, SOL, SUI, and BNB, plus existing EURC/TRX support.
- Seeded corridors include native BTC, ETH, TRX, BNB, HBAR, TON, SOL, and SUI; USDC on Ethereum, Ethereum Sepolia, Base, Base Sepolia, Arc Testnet, Arbitrum, OP Mainnet, Polygon PoS, Avalanche C-Chain, BNB Smart Chain, Tron, Solana, Unichain, World Chain, Algorand, Hedera, and Sui; USDT on Ethereum, BNB Smart Chain, Polygon PoS, Tron, Solana, TON, and Algorand; and EURC on Ethereum, Base, Arc Testnet, Avalanche C-Chain, Solana, and World Chain.

## Verification

```bash
npm run build
npm run lint
npm test -- --runInBand
npm run test:e2e -- --runInBand
```
