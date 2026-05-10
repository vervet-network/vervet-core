# Vervet TypeScript SDK

Typed client and pre-payment enforcement helpers for Vervet Network.

## Create A Client

```ts
import { VervetClient } from '@vervet-network/sdk';

const vervet = new VervetClient({
  apiKey: process.env.VERVET_API_KEY!,
  baseUrl: process.env.VERVET_API_URL ?? 'http://localhost:3000',
});
```

## Verify A Payment Intent

```ts
const verification = await vervet.verifyPaymentIntent(
  {
    intentType: 'GENERIC_TRANSFER',
    recipientIdentifier: 'merchant@example',
    chain: 'base',
    asset: 'USDC',
    destinationAddress: '0x1111111111111111111111111111111111111111',
    amount: '5.00',
  },
  {
    idempotencyKey: 'payment-001',
  },
);

if (verification.policyDecision.action !== 'ALLOW') {
  throw new Error(verification.policyDecision.reason);
}
```

Encrypted-submission partners can pass encrypted envelope fields, such as
`recipientIdentifierEncrypted`, `destinationAddressEncrypted`,
`payToEncrypted`, `paymentRequirementsEncrypted`, and
`paymentPayloadEncrypted`. The SDK does not create the envelopes; it forwards
the typed request shape to Vervet. Enterprise BYOK envelopes include
`encryptedDataKey` and optional `kmsEncryptionContext`.

```ts
import { createByokEncryptedField } from '@vervet-network/sdk';

const recipientIdentifierEncrypted = await createByokEncryptedField(
  'merchant@example',
  {
    keyId: 'partner-key-2026-05',
    plaintextDataKey,
    encryptedDataKey,
  },
);
```

## Enforce x402 Before Payment

`enforceX402Payment` defaults to the `AGENT_SAFE` profile and throws
`VervetPolicyDecisionError` unless the Vervet policy decision is `ALLOW`.

```ts
import { VervetPolicyDecisionError } from '@vervet-network/sdk';

try {
  const verification = await vervet.enforceX402Payment({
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
  });

  console.log(verification.receipt);
} catch (error) {
  if (error instanceof VervetPolicyDecisionError) {
    console.error(error.response.policyDecision);
  }

  throw error;
}
```

## Verify A Receipt

```ts
const receiptCheck = await vervet.verifyReceipt(verification.receipt);

if (!receiptCheck.valid) {
  throw new Error(
    'Receipt is expired, malformed, or was not issued by Vervet.',
  );
}
```

## Express-Style Middleware

```ts
import { createPaymentIntentMiddleware } from '@vervet-network/sdk';

app.post(
  '/paid-action',
  createPaymentIntentMiddleware({
    client: vervet,
    buildIntent: (req) => ({
      intentType: 'X402_PAYMENT',
      recipientIdentifier: req.body.recipientIdentifier,
      paymentRequirements: req.body.paymentRequirements,
      policyProfile: 'AGENT_SAFE',
    }),
  }),
  async (req, res) => {
    res.json({
      status: 'accepted',
      receipt: req.vervetPaymentIntent.receipt,
    });
  },
);
```

The middleware responds with HTTP 403 and a `vervet_policy_block` body when
Vervet returns `BLOCK` or `REVIEW`.

## Fastify Pre-Handler

```ts
import { createFastifyPaymentIntentPreHandler } from '@vervet-network/sdk';

fastify.post('/paid-action', {
  preHandler: createFastifyPaymentIntentPreHandler({
    client: vervet,
    buildIntent: (request) => ({
      intentType: 'X402_PAYMENT',
      recipientIdentifier: request.body.recipientIdentifier,
      paymentRequirements: request.body.paymentRequirements,
      policyProfile: 'AGENT_SAFE',
    }),
  }),
  handler: async (request) => ({
    status: 'accepted',
    receipt: request.vervetPaymentIntent.receipt,
  }),
});
```
