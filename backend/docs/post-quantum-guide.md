# Post-Quantum Cryptography Guide

Vervet Network supports NIST-standardized post-quantum cryptography (PQC) alongside classical primitives so partners can protect sensitive payloads against Harvest-Now-Decrypt-Later (HNDL) adversaries and sign destination attestations with quantum-resistant algorithms while remaining backward-compatible with existing clients.

## Cryptographic Overview

| Layer | Classical / Existing | Post-Quantum / Hybrid Support | Standard |
| --- | --- | --- | --- |
| Encrypted field submission | `AES-256-GCM` (shared secret or AWS KMS BYOK) | `X25519-ML-KEM-768-AES-256-GCM` *(recommended hybrid)*, `ML-KEM-768-AES-256-GCM` | NIST FIPS 203 + IETF X-Wing (`X25519 + ML-KEM-768`) + HKDF-SHA-256 + AES-256-GCM |
| Partner attestation signatures | `ED25519` | `ED25519_ML_DSA_65` *(recommended hybrid)*, `ML_DSA_65` | NIST FIPS 204 (ML-DSA-65) + Ed25519 |
| Storage sealing at rest | `AES-256-GCM` (`encv1`) | Already quantum-resistant (256-bit symmetric key) | NIST SP 800-38D |
| Blind indexes, webhooks, receipts | `HMAC-SHA256` | Already quantum-resistant (256-bit symmetric MAC) | FIPS 198-1 |

## 1. Post-Quantum Encrypted Field Submission (FIPS 203 ML-KEM)

Partners with encrypted submission enabled can encrypt sensitive fields (`recipientIdentifierEncrypted`, `addressEncrypted`, `destinationAddressEncrypted`, `payToEncrypted`, `paymentRequirementsEncrypted`, `paymentPayloadEncrypted`) directly against Vervet's published post-quantum public key — no shared symmetric secret is required on the client.

### Discover Server Public Keys

```http
GET /v1/encryption/public-keys
```

Example response:

```json
{
  "keyId": "vervet-pqc-kem-v1",
  "defaultAlgorithm": "X25519-ML-KEM-768-AES-256-GCM",
  "algorithms": [
    {
      "alg": "X25519-ML-KEM-768-AES-256-GCM",
      "kem": "X25519-ML-KEM-768",
      "aead": "AES-256-GCM",
      "nistStandard": "FIPS 203 + X25519 (X-Wing)",
      "securityLevel": "NIST Level 3 (Hybrid)",
      "publicKey": "<base64url>",
      "publicKeyFingerprint": "<sha256-hex>"
    },
    {
      "alg": "ML-KEM-768-AES-256-GCM",
      "kem": "ML-KEM-768",
      "aead": "AES-256-GCM",
      "nistStandard": "FIPS 203",
      "securityLevel": "NIST Level 3",
      "publicKey": "<base64url>",
      "publicKeyFingerprint": "<sha256-hex>"
    }
  ]
}
```

### Encrypt Fields with `@vervet-network/sdk`

```ts
import {
  VervetClient,
  createHybridPostQuantumEncryptedField,
} from '@vervet-network/sdk';

const vervet = new VervetClient({
  apiKey: process.env.VERVET_API_KEY!,
  baseUrl: process.env.VERVET_API_URL ?? 'http://localhost:3000',
});

const keys = await vervet.getEncryptionPublicKeys();
const hybridKey = keys.algorithms.find(
  (entry) => entry.alg === 'X25519-ML-KEM-768-AES-256-GCM',
)!;

const recipientIdentifierEncrypted = await createHybridPostQuantumEncryptedField(
  'merchant@example',
  {
    keyId: keys.keyId,
    publicKey: hybridKey.publicKey,
    aad: 'recipientIdentifier',
  },
);

const verification = await vervet.verifyPaymentIntent({
  intentType: 'GENERIC_TRANSFER',
  recipientIdentifierEncrypted,
  chain: 'base',
  asset: 'USDC',
  destinationAddress: '0x1111111111111111111111111111111111111111',
  amount: '5.00',
});
```

### Cryptographic Construction

1. **Key Encapsulation:** Encapsulates a fresh 32-byte shared secret using either IETF X-Wing (`X25519 + ML-KEM-768`, 1120-byte `encapsulatedKey`) or standalone NIST FIPS 203 `ML-KEM-768` (1088-byte `encapsulatedKey`).
2. **Key Derivation:** Derives the 256-bit AES-GCM key via `HKDF-SHA-256(ikm = sharedSecret, salt = SHA-256(encapsulatedKeyBytes), info = "vervet:pqc-encrypted-submission:v1:<alg>:<keyId>")`.
3. **Authenticated Encryption:** Encrypts UTF-8 plaintext with `AES-256-GCM` using a fresh 12-byte random IV and bound AAD `vervet:pqc-aad:v1:<alg>:<keyId>:<encapsulatedKey>:<aad>` to prevent algorithm-downgrade, keyId-swap, or AAD-tampering attacks.

### Server Configuration

Set dedicated production key-derivation environment variables in `backend/.env`:

```bash
PQC_ENCRYPTION_KEY_ID="vervet-pqc-kem-v1"
PQC_ENCRYPTION_MASTER_SEED="replace-with-high-entropy-secret"
```

When omitted in development/test, `PQC_ENCRYPTION_KEY_ID` defaults to `vervet-pqc-kem-v1` and `PQC_ENCRYPTION_MASTER_SEED` derives from `ENCRYPTED_SUBMISSION_MASTER_SECRET`.

## 2. Post-Quantum & Hybrid Attestation Signatures (FIPS 204 ML-DSA)

Vervet supports three attestation signing key algorithms:

- `ED25519_ML_DSA_65` *(recommended hybrid)*: combines classical Ed25519 (`64` bytes) with NIST FIPS 204 `ML-DSA-65` (`3309` bytes) using domain separation (`vervet:attestation:ed25519-ml-dsa-65:v1`). **Both** signatures must verify.
- `ML_DSA_65`: standalone NIST FIPS 204 `ML-DSA-65` (`1952`-byte public key, `3309`-byte signature) with FIPS 204 context `vervet:attestation:ml-dsa-65:v1`.
- `ED25519`: existing classical Ed25519 signing keys remain fully supported.

### Generate Keys & Sign with `@vervet-network/sdk`

```ts
import {
  createSignedAttestation,
  generateHybridSigningKeyPair,
} from '@vervet-network/sdk';

const keyPair = generateHybridSigningKeyPair({
  keyId: 'acme-pqc-2026-01',
});

// Register keyPair.publicKeyPem with algorithm: 'ED25519_ML_DSA_65'
const attestation = createSignedAttestation(
  {
    partnerSlug: 'acme-pay',
    keyId: keyPair.keyId,
    algorithm: 'ED25519_ML_DSA_65',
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
    privateKeyPem: keyPair.privateKeyPem,
  },
);
```

### CLI Usage (`vervet-attestation`)

```bash
# Generate a hybrid Ed25519 + ML-DSA-65 signing keypair
vervet-attestation generate-key \
  --algorithm ED25519_ML_DSA_65 \
  --key-id acme-pqc-2026-01 \
  --private-key-out ./acme-hybrid-private.pem \
  --public-key-out ./acme-hybrid-public.pem \
  --output ./acme-vervet-key.json

# Generate a standalone ML-DSA-65 sandbox bundle
vervet-attestation generate-sandbox-key \
  --algorithm ML_DSA_65 \
  --partner-slug acme-pay \
  --output-dir ./vervet-sandbox-attestation
```
