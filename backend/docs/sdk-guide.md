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
- attestation key generation
- canonical attestation signing and validation
- replay-header creation for attestation submissions
- no-network attestation dry-runs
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

## Attestation SDK And CLI

Data partners should use the SDK or CLI to avoid hand-building signatures. The
SDK canonicalizes the same fields the backend verifies: partner slug, key id,
attestation type, sequence number, recipient identifier, chain, asset,
destination address, memo, and validity window.

For sandbox onboarding, generate a complete bundle:

```bash
vervet-attestation generate-sandbox-key \
  --partner-slug acme-pay \
  --output-dir ./vervet-sandbox-attestation
```

This writes:

- `register-signing-key.json`: copy into the Vervet Signing Keys form
- `import-attestations.json`: paste into the Vervet attestation import page
- `sandbox-ed25519-*.private.pem`: keep local, never upload to Vervet
- `sandbox-ed25519-*.public.pem`: the public key Vervet verifies against
- signed and unsigned sample attestation files

For production keys, generate and store the private key inside the partner's
backend, signing service, HSM, or secret manager. Vervet should only receive the
public key and signed attestation rows.

```bash
vervet-attestation generate-key \
  --key-id acme-key-2026-05 \
  --private-key-out ./acme-private.pem \
  --public-key-out ./acme-public.pem \
  --output ./acme-key-metadata.json
```

Register `acme-public.pem` in the dashboard, keep `acme-private.pem` in the
partner backend or signing service, then sign an unsigned attestation:

```bash
vervet-attestation sign \
  --input ./unsigned-attestation.json \
  --private-key ./acme-private.pem \
  --output ./signed-attestation.json
```

Validate locally before a real request:

```bash
vervet-attestation validate \
  --input ./signed-attestation.json \
  --public-key ./acme-public.pem \
  --require-signature
```

Run a no-network sandbox dry-run:

```bash
vervet-attestation submit \
  --input ./signed-attestation.json \
  --dry-run \
  --public-key ./acme-public.pem \
  --base-url "$VERVET_API_URL"
```

The dry-run prints the exact attestation endpoint, generated replay headers,
payload hashes, validation result, and JSON body that would be sent. It does not
call Vervet. To exercise the real sandbox path, submit with a sandbox API key:

```bash
vervet-attestation submit \
  --input ./signed-attestation.json \
  --api-key "$VERVET_SANDBOX_API_KEY" \
  --base-url "$VERVET_API_URL"
```

Programmatic equivalents are exported from the SDK:

```ts
import {
  createAttestationSubmissionDryRun,
  createSignedAttestation,
  generateEd25519SigningKeyPair,
  validateAttestationRequest,
} from '@vervet-network/sdk';

const key = generateEd25519SigningKeyPair({ keyId: 'acme-key-2026-05' });
const signed = createSignedAttestation(unsignedAttestation, {
  privateKeyPem: key.privateKeyPem,
});
const validation = validateAttestationRequest(signed, {
  publicKeyPem: key.publicKeyPem,
  requireSignature: true,
});
const dryRun = createAttestationSubmissionDryRun(signed, {
  baseUrl: 'https://api.vervet.example',
  publicKeyPem: key.publicKeyPem,
});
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
