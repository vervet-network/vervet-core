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

## Discover Coverage

```ts
const baseUsdc = await vervet.getCoverageCorridor('base', 'USDC');

if (baseUsdc.rails.circle.supported) {
  console.log(baseUsdc.rails.circle.products);
}

const x402Corridors = await vervet.listCoverageCorridors({
  asset: 'USDC',
});
```

Coverage responses describe Vervet generic verification, unified payment
intent support, x402 network mappings, Circle product wrappers, and memo/tag
requirements for each active chain/asset corridor.

Data partners can also inspect coverage demand signals from recent unresolved
verification activity:

```ts
const demand = await vervet.getCoverageDemandSignals({
  windowDays: 30,
  limit: 20,
});

for (const signal of demand.corridorDemand) {
  console.log(signal.chain, signal.asset, signal.recommendedAction.key);
}
```

## Submit Provider Attestations

Data partners can build the canonical attestation payload, sign it with their
registered Ed25519 private key, and submit single records or batches. The
client automatically adds `X-Request-Nonce` and `X-Request-Timestamp`.

Generate the signing key pair first, then register the public key in Vervet:

```bash
vervet-attestation generate-key \
  --key-id acme-key-2026-05 \
  --private-key-out ./acme-ed25519-private.pem \
  --public-key-out ./acme-ed25519-public.pem \
  --output ./acme-vervet-key.json
```

For sandbox onboarding, generate a complete local bundle instead. It writes the
private key to disk, creates a public-key registration payload, and creates a
signed sample import file you can paste into the dashboard import page:

```bash
vervet-attestation generate-sandbox-key \
  --partner-slug acme-pay \
  --output-dir ./vervet-sandbox-attestation
```

The private key remains local. Register
`./vervet-sandbox-attestation/register-signing-key.json` in Vervet, then paste
`./vervet-sandbox-attestation/import-attestations.json` into the attestation
import page.

```ts
import { VervetClient, createSignedAttestation } from '@vervet-network/sdk';

const attestation = createSignedAttestation(
  {
    partnerSlug: 'acme-pay',
    keyId: 'acme-key-2026-05',
    attestationType: 'DESTINATION_ASSIGNMENT',
    sequenceNumber: 1001,
    recipientExternalId: 'merchant-123',
    recipientDisplayName: 'Acme Merchant',
    recipientIdentifier: 'merchant@acme',
    identifierKind: 'PARTNER_HANDLE',
    chain: 'base',
    assetCode: 'usdc',
    assetSymbol: 'USDC',
    tokenStandard: 'ERC20',
    contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    decimals: 6,
    address: '0x1111111111111111111111111111111111111111',
    issuedAt: new Date().toISOString(),
    effectiveFrom: new Date().toISOString(),
  },
  {
    privateKeyPem: process.env.VERVET_ATTESTATION_PRIVATE_KEY_PEM!,
  },
);

const result = await vervet.submitAttestation(attestation);
console.log(result.status);
```

```ts
const batch = await vervet.submitAttestationBatch({
  attestations: [attestation],
});

console.log(batch.accepted, batch.failed);
```

The package also ships a Node CLI for file-based signing and submission:

```bash
vervet-attestation sign \
  --input unsigned-attestation.json \
  --private-key ./ed25519-private-key.pem \
  --output signed-attestation.json

vervet-attestation validate \
  --input signed-attestation.json \
  --public-key ./ed25519-public-key.pem \
  --require-signature

vervet-attestation submit \
  --input signed-attestation.json \
  --dry-run \
  --public-key ./ed25519-public-key.pem \
  --base-url "$VERVET_API_URL"

vervet-attestation submit \
  --input signed-attestation.json \
  --api-key "$VERVET_API_KEY" \
  --base-url "$VERVET_API_URL"
```

`--dry-run` does not send a network request. It prints the endpoint, replay
headers, canonical payload hash, local validation result, and body that would be
submitted. Use a sandbox API credential for the actual submit step when testing
partner onboarding.

For encrypted submission or BYOK, sign using the plaintext
`recipientIdentifier` and `address`, then submit the encrypted envelope fields
in their place. Vervet decrypts the fields before verifying the canonical
signature.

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

if (verification.coverageDecision?.blocking) {
  console.log(verification.coverageDecision.status);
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
