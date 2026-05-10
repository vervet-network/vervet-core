# x402 Integration Guide

Vervet's x402 adapter verifies the payment recipient before an x402 resource
server accepts or settles a payment. It does not replace the x402 facilitator,
verify signatures, sponsor gas, or submit settlement transactions.

## Agent Payment Verification

```http
POST /v1/integrations/x402/agent-payments/verify
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

This is the agent-facing route for AI agents that receive an x402 payment
requirement and need to check the target wallet before signing or submitting
payment. The agent sends the intended `recipientIdentifier` plus the x402
requirement. Vervet verifies that `payTo` belongs to that recipient on the
declared network and asset.

```json
{
  "recipientIdentifier": "merchant@example",
  "asset": "USDC",
  "paymentRequirements": {
    "scheme": "exact",
    "network": "eip155:8453",
    "amount": "500000",
    "asset": "USDC",
    "payTo": "0x7777777777777777777777777777777777777777",
    "maxTimeoutSeconds": 60,
    "extra": null
  }
}
```

Agents should proceed only when `readyToAcceptPayment: true` and
`recommendation: "accept_x402_payment"` are returned. A mismatch means the agent
should refuse payment or request a fresh payment requirement.

The response includes a signed `receipt` that hashes the recipient and `payTo`
wallet. Agents and agent platforms can attach the receipt to their payment logs
without storing raw destination data in every downstream system.

Agent platforms that want an enforceable `ALLOW`/`BLOCK` decision can also call
the unified payment intent route with `intentType: "X402_PAYMENT"` and
`policyProfile: "AGENT_SAFE"`. That route returns the same x402 verification
under `source.response` plus a top-level `policyDecision`.

## Payment Recipient Verification

```http
POST /v1/integrations/x402/payments/verify
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

Use this route before returning or accepting an x402 payment requirement, or
before passing a payment payload to a facilitator. The route maps the x402
CAIP-2 network to a Vervet chain and verifies that `payTo` matches the intended
recipient, chain, and asset.

```json
{
  "recipientIdentifier": "merchant@example",
  "asset": "USDC",
  "paymentRequirements": {
    "scheme": "exact",
    "network": "eip155:8453",
    "payTo": "0x7777777777777777777777777777777777777777",
    "maxAmountRequired": "1000000",
    "resource": "https://merchant.example/api/premium"
  },
  "clientReference": "payment-001"
}
```

Successful verification returns `readyToAcceptPayment: true` and
`recommendation: "accept_x402_payment"`. Failed verification returns the same
risk signals and recommendation model as Vervet's generic transfer verification.
Every response includes `coverageDecision`; unsupported assets, unmapped
networks, inactive corridors, and memo-required corridors return
`readyToAcceptPayment: false` before facilitator verification or settlement is
attempted.
`/agent-payments/verify` and `/payments/verify` use the same verification logic;
the agent route exists so agent integrations can target an explicit pre-payment
wallet-check endpoint.

## Encrypted Submission

Partners with encrypted submission enabled can send wallet-identifying x402
fields as encrypted envelopes instead of plaintext. This lets agent platforms
and resource servers ask Vervet to verify a `payTo` wallet without storing or
transporting raw destination details through every internal system.

Supported encrypted fields:

- `recipientIdentifierEncrypted`
- `payToEncrypted`
- `paymentRequirementsEncrypted`
- `paymentPayloadEncrypted`

`paymentRequirementsEncrypted` and `paymentPayloadEncrypted` must decrypt to
JSON objects. `paymentRequirementsEncrypted` can carry `network`, `asset`, and
`payTo`, so the caller does not need to send those fields separately unless it
wants them in plaintext.

For enterprise BYOK, include `encryptedDataKey` on each encrypted envelope.
Vervet decrypts that data key with the partner's configured AWS KMS customer key
before opening the x402 payment requirement or destination field.

```json
{
  "recipientIdentifierEncrypted": {
    "alg": "AES-256-GCM",
    "keyId": "partner-key-2026-05",
    "iv": "...",
    "ciphertext": "...",
    "encryptedDataKey": "..."
  },
  "paymentRequirementsEncrypted": {
    "alg": "AES-256-GCM",
    "keyId": "partner-key-2026-05",
    "iv": "...",
    "ciphertext": "...",
    "encryptedDataKey": "..."
  }
}
```

## Supported Network Mapping

The adapter currently maps these x402 CAIP-2 networks to Vervet chains:

- `eip155:1` -> `ethereum`
- `eip155:10` -> `optimism`
- `eip155:56` -> `bnb-smart-chain`
- `eip155:130` -> `unichain`
- `eip155:137` -> `polygon`
- `eip155:480` -> `world-chain`
- `eip155:8453` -> `base`
- `eip155:84532` -> `base-sepolia`
- `eip155:42161` -> `arbitrum`
- `eip155:43114` -> `avalanche`
- `eip155:11155111` -> `ethereum-sepolia`
- `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` -> `solana`
- `algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=` -> `algorand`
- `hedera:mainnet` -> `hedera`

For a newly seeded Vervet chain that does not yet have a built-in x402 mapping,
pass both `network` and `chain`. The adapter rejects mismatches when a built-in
mapping already exists.

## Placement In x402 Flow

Vervet should be called before payment acceptance:

1. Resource server prepares an x402 payment requirement.
2. Resource server calls Vervet with `recipientIdentifier`, `asset`, `network`,
   and `payTo`.
3. If Vervet returns `readyToAcceptPayment: true`, the server can return the
   x402 `402 Payment Required` response or continue facilitator verification.
4. If Vervet returns false, refresh or reject the payment requirement.

x402 facilitator `/verify` and `/settle` calls remain outside Vervet.

## Facilitator Verification And Settlement

Configure the facilitator before using these routes:

```bash
X402_FACILITATOR_URL="https://<facilitator-host>"
X402_FACILITATOR_API_KEY="<optional-api-key>"
X402_FACILITATOR_REQUEST_TIMEOUT_MS=10000
```

Facilitator verification:

```http
POST /v1/integrations/x402/payments/facilitator-verify
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

Facilitator settlement:

```http
POST /v1/integrations/x402/payments/facilitator-settle
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

Both routes accept the x402 facilitator request shape plus the intended Vervet
recipient:

```json
{
  "recipientIdentifier": "merchant@example",
  "x402Version": 2,
  "paymentRequirements": {
    "scheme": "exact",
    "network": "eip155:8453",
    "amount": "1000000",
    "asset": "USDC",
    "payTo": "0x7777777777777777777777777777777777777777",
    "maxTimeoutSeconds": 60,
    "extra": null
  },
  "paymentPayload": {
    "x402Version": 2,
    "accepted": {
      "scheme": "exact",
      "network": "eip155:8453",
      "amount": "1000000",
      "asset": "USDC",
      "payTo": "0x7777777777777777777777777777777777777777",
      "maxTimeoutSeconds": 60,
      "extra": null
    },
    "payload": {
      "authorization": "<x402-payment-authorization>"
    }
  }
}
```

Execution order is intentionally strict:

1. Vervet verifies `paymentRequirements.payTo` against the intended recipient,
   network, and asset.
2. If Vervet returns `readyToAcceptPayment: false`, the facilitator is not
   called.
3. If Vervet passes, `/facilitator-verify` forwards the x402 payload to
   facilitator `/verify`.
4. If Vervet passes, `/facilitator-settle` forwards the x402 payload to
   facilitator `/settle` and returns a base64 `paymentResponseHeader` value that
   can be used as an x402 payment response header.
