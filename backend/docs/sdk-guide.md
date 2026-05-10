# SDK Guide

The Vervet TypeScript SDK lives in `backend/sdk`. It wraps the production API
shape without adding runtime dependencies and is intended to become the
publishable `@vervet-network/sdk` package.

## What It Provides

- typed `VervetClient`
- `listCoverageChains`
- `listCoverageAssets`
- `listCoverageCorridors`
- `getCoverageCorridor`
- `verifyPaymentIntent`
- `enforcePaymentIntent`
- `verifyX402Payment`
- `enforceX402Payment`
- `verifyReceipt`
- Express-style middleware
- Fastify pre-handler

The enforcement helpers throw `VervetPolicyDecisionError` when the policy
decision is not `ALLOW`. The error includes the full Vervet response, including
`policyDecision` and `receipt`.

Encrypted-submission partners can pass encrypted envelope fields through the SDK
types, including `recipientIdentifierEncrypted`,
`destinationAddressEncrypted`, `payToEncrypted`,
`paymentRequirementsEncrypted`, and `paymentPayloadEncrypted`. The SDK does not
perform encryption for the caller; it preserves the API request shape so teams
can plug in their own key-management flow. Enterprise BYOK envelopes include
`encryptedDataKey` and optional `kmsEncryptionContext`; Vervet decrypts the data
key through the partner's configured AWS KMS customer key.

The SDK also includes envelope builders:

```ts
import {
  createByokEncryptedField,
  createByokEncryptedJsonField,
} from '@vervet-network/sdk';

const recipientIdentifierEncrypted = await createByokEncryptedField(
  'merchant@example',
  {
    keyId: 'partner-key-2026-05',
    plaintextDataKey,
    encryptedDataKey,
  },
);

const paymentRequirementsEncrypted = await createByokEncryptedJsonField(
  paymentRequirements,
  {
    keyId: 'partner-key-2026-05',
    plaintextDataKey,
    encryptedDataKey,
  },
);
```

## Local Build

```bash
npm run sdk:build
```

## Coverage Discovery Example

```ts
const baseUsdc = await vervet.getCoverageCorridor('base', 'USDC');

if (baseUsdc.rails.x402.supported) {
  console.log(baseUsdc.rails.x402.networks);
}

if (baseUsdc.rails.circle.supported) {
  console.log(baseUsdc.rails.circle.products);
}
```

Use coverage discovery before selecting a payment rail or Circle wrapper. EURC
corridors appear as Vervet verification coverage, while Circle transfer
products are only listed for corridors currently supported by the wrappers.

Verification responses include `coverageDecision` as the runtime version of this
check. Use `coverageDecision.blocking` and `coverageDecision.status` to explain
why a payment was blocked before recipient lookup.

## x402 Agent Payment Example

```ts
import { VervetClient } from '@vervet-network/sdk';

const vervet = new VervetClient({
  apiKey: process.env.VERVET_API_KEY!,
  baseUrl: process.env.VERVET_API_URL ?? 'http://localhost:3000',
});

const verification = await vervet.enforceX402Payment(
  {
    recipientIdentifier: 'merchant@example',
    paymentRequirements: {
      scheme: 'exact',
      network: 'eip155:8453',
      amount: '500000',
      asset: 'USDC',
      payTo: '0x2222222222222222222222222222222222222222',
      maxTimeoutSeconds: 60,
      extra: null,
    },
  },
  {
    idempotencyKey: 'agent-payment-001',
  },
);

await agentPaymentLog.write({
  policyDecision: verification.policyDecision,
  receipt: verification.receipt,
});
```

`enforceX402Payment` calls the unified payment intent route with
`intentType: "X402_PAYMENT"` and defaults to `policyProfile: "AGENT_SAFE"`.

## Middleware Behavior

The middleware helpers attach the successful Vervet response to the request as
`request.vervetPaymentIntent` by default. If the policy decision is not allowed,
they return:

```json
{
  "error": "vervet_policy_block",
  "message": "Agent-safe policy blocks x402 payments unless the recipient wallet is verified, ready, low-risk, and unflagged.",
  "policyDecision": {
    "profile": "AGENT_SAFE",
    "action": "BLOCK"
  },
  "receipt": {
    "receiptId": "vrcpt_..."
  }
}
```

Use `attachTo` if the application needs a different request property.
