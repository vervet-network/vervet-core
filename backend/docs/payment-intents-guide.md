# Payment Intents Guide

Unified payment intent verification lets customers verify a destination before
money moves without needing to choose a rail-specific endpoint first. Vervet
normalizes the intent, routes it to the correct verification path, and returns
one response shape.

```http
POST /v1/payment-intents/verify
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

Supported intent types:

- `GENERIC_TRANSFER`
- `X402_PAYMENT`
- `CIRCLE_TRANSFER`

Before choosing a rail, partners can inspect supported chain/asset corridors
with `GET /v1/coverage/corridors` or
`GET /v1/coverage/corridors/:chain/:asset`.

## Generic Transfer

```json
{
  "intentType": "GENERIC_TRANSFER",
  "recipientIdentifier": "merchant@example",
  "chain": "base",
  "asset": "USDC",
  "destinationAddress": "0x1111111111111111111111111111111111111111",
  "amount": "5.00",
  "policyProfile": "STANDARD",
  "clientReference": "payment-001"
}
```

Encrypted-submission partners can send sensitive fields as encrypted envelopes
instead of plaintext:

```json
{
  "intentType": "GENERIC_TRANSFER",
  "recipientIdentifierEncrypted": {
    "alg": "AES-256-GCM",
    "keyId": "partner-key-2026-05",
    "iv": "...",
    "ciphertext": "..."
  },
  "chain": "base",
  "asset": "USDC",
  "destinationAddressEncrypted": {
    "alg": "AES-256-GCM",
    "keyId": "partner-key-2026-05",
    "iv": "...",
    "ciphertext": "..."
  },
  "amount": "5.00"
}
```

For platform-managed encrypted submission, each envelope uses the partner's
submission key and does not include `encryptedDataKey`. For enterprise BYOK,
the envelope must include `encryptedDataKey`, encrypted by the configured AWS
KMS customer key, and may include `kmsEncryptionContext`:

```json
{
  "alg": "AES-256-GCM",
  "keyId": "partner-key-2026-05",
  "iv": "...",
  "ciphertext": "...",
  "encryptedDataKey": "...",
  "kmsEncryptionContext": {
    "partnerId": "partner_123"
  }
}
```

## x402 Payment

```json
{
  "intentType": "X402_PAYMENT",
  "recipientIdentifier": "merchant@example",
  "policyProfile": "AGENT_SAFE",
  "paymentRequirements": {
    "scheme": "exact",
    "network": "eip155:8453",
    "amount": "500000",
    "asset": "USDC",
    "payTo": "0x2222222222222222222222222222222222222222",
    "maxTimeoutSeconds": 60,
    "extra": null
  }
}
```

For x402, `recipientIdentifierEncrypted`, `payToEncrypted`,
`paymentRequirementsEncrypted`, and `paymentPayloadEncrypted` are supported.
Encrypted object fields must decrypt to JSON objects.

## Circle Transfer

```json
{
  "intentType": "CIRCLE_TRANSFER",
  "circleProduct": "BRIDGE_KIT",
  "recipientIdentifier": "merchant@example",
  "policyProfile": "STRICT",
  "sourceChain": "ethereum",
  "destinationChain": "base",
  "asset": "USDC",
  "destinationAddress": "0x3333333333333333333333333333333333333333",
  "amount": "15.00"
}
```

## Response Shape

The unified response includes:

- `paymentRail`: `GENERIC`, `X402`, or `CIRCLE`
- `destinationChain`, `asset`, `destinationAddress`, and optional amount
- `verified` and `readyToSend`
- Vervet risk fields: `riskLevel`, `flags`, and `recommendation`
- `coverageDecision`, which explains whether the chain/asset/rail is
  `supported`, `verification_only`, `unsupported_chain`, `unsupported_asset`,
  `unsupported_corridor`, `requires_memo`, or `testnet_only`
- `policyDecision` with `ALLOW`, `REVIEW`, or `BLOCK`
- a signed `receipt` with hashed recipient/address fields for downstream audit
- rail-specific detail under `source.response`

Coverage blocks are evaluated before recipient lookup. If the requested
chain/asset/rail is not ready, `readyToSend` is `false`, `recommendation`
matches the coverage status, and the policy decision blocks with
`coverage.block_unavailable_corridor`.

`readyToSend: true` means the payment destination matched the intended
recipient under the selected rail. A false value means the caller should block,
refresh, or review the payment intent before funds move.

`policyDecision.action` is the enforcement decision customers should use before
funds move. Requests can pass `policyProfile` directly. When it is omitted,
Vervet uses the partner's stored `defaultPaymentPolicyProfile` from
`GET/PATCH /v1/partners/me/security-settings`, falling back to `STANDARD` when
no default has been configured. The supported profiles are:

- `STANDARD`: allows verified destinations, reviews manual-review signals, and
  blocks unverified or high-risk destinations.
- `STRICT`: only allows verified, ready, low-risk destinations with no flags.
- `AGENT_SAFE`: designed for automated/x402 agent payments; x402 payments are
  blocked unless the destination is verified, ready, low-risk, and unflagged.

Example decision:

```json
{
  "policyDecision": {
    "profile": "AGENT_SAFE",
    "action": "ALLOW",
    "matchedRules": ["agent_safe.allow_verified_low_risk_destination"],
    "reason": "Agent-safe policy allows this payment because the destination is verified, ready, low-risk, and unflagged.",
    "requiresReview": false
  }
}
```

## Configure The Default Profile

Dashboard owners can set the default profile once instead of passing
`policyProfile` on every payment intent request:

```http
PATCH /v1/partners/me/security-settings
Authorization: Bearer <dashboard-session-token>
```

```json
{
  "defaultPaymentPolicyProfile": "AGENT_SAFE"
}
```

The setting is returned by:

```http
GET /v1/partners/me/security-settings
Authorization: Bearer <dashboard-session-token>
```

## TypeScript SDK

The SDK wraps the same endpoint and can enforce policy decisions before the app
continues:

```ts
const verification = await vervet.enforcePaymentIntent({
  intentType: 'GENERIC_TRANSFER',
  recipientIdentifier: 'merchant@example',
  chain: 'base',
  asset: 'USDC',
  destinationAddress: '0x1111111111111111111111111111111111111111',
  amount: '5.00',
});
```

See [sdk-guide.md](sdk-guide.md) for x402 helpers and middleware examples.

## Usage Attribution

Payment intent requests are logged as payment-intent verification usage, not as
core API usage. The plan-usage endpoint also records the rail used by the
request:

```http
GET /v1/partners/me/plan-usage
Authorization: Bearer <secret>
```

The response includes `paymentIntentVerifications` and `byRail.generic`,
`byRail.x402`, and `byRail.circle`. Direct x402 and Circle adapter calls are
tracked separately as integration usage. This reporting works for every partner
whether they use plaintext requests, platform-managed encrypted submission, or
enterprise BYOK.

## Verification Receipt

Every unified payment intent response includes a short-lived signed receipt:

```json
{
  "receiptId": "vrcpt_...",
  "version": 1,
  "issuedAt": "2026-05-09T21:00:00.000Z",
  "expiresAt": "2026-05-09T21:15:00.000Z",
  "verificationType": "PAYMENT_INTENT",
  "intentType": "X402_PAYMENT",
  "paymentRail": "X402",
  "partnerIdHash": "...",
  "recipientIdentifierHash": "...",
  "destinationAddressHash": "...",
  "destinationChain": "base",
  "asset": "USDC",
  "amount": "500000",
  "verified": true,
  "riskLevel": "LOW",
  "recommendation": "accept_x402_payment",
  "policyDecision": {
    "profile": "AGENT_SAFE",
    "action": "ALLOW",
    "matchedRules": ["agent_safe.allow_verified_low_risk_destination"],
    "requiresReview": false
  },
  "signature": "v1=..."
}
```

The receipt intentionally hashes partner, recipient, and destination values. It
is meant for customer audit logs, support investigations, and agent/processor
payment records without spreading raw wallet identifiers to every downstream
system.

Encrypted payment intent submissions are decrypted only long enough to run the
verification flow. The underlying resolution log stores recipient/address input,
response data, and metadata in ciphertext companion columns.

## Verify A Receipt

```http
POST /v1/verification-receipts/verify
Authorization: Bearer <secret>
```

```json
{
  "receipt": {
    "receiptId": "vrcpt_...",
    "version": 1,
    "issuedAt": "2026-05-09T21:00:00.000Z",
    "expiresAt": "2026-05-09T21:15:00.000Z",
    "verificationType": "PAYMENT_INTENT",
    "intentType": "X402_PAYMENT",
    "paymentRail": "X402",
    "partnerIdHash": "...",
    "recipientIdentifierHash": "...",
    "destinationAddressHash": "...",
    "sourceChain": null,
    "destinationChain": "base",
    "asset": "USDC",
    "amount": "500000",
    "clientReference": null,
    "verified": true,
    "riskLevel": "LOW",
    "recommendation": "accept_x402_payment",
    "policyDecision": {
      "profile": "AGENT_SAFE",
      "action": "ALLOW",
      "matchedRules": ["agent_safe.allow_verified_low_risk_destination"],
      "requiresReview": false
    },
    "signature": "v1=..."
  }
}
```

The response reports whether the receipt is structurally valid, signature-valid,
and unexpired. Receipt verification does not re-run destination verification; it
only proves whether the receipt was issued by Vervet and has not been tampered
with.
