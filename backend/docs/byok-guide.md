# BYOK Guide

BYOK encrypted submission lets enterprise partners encrypt recipient and wallet
fields with a customer-controlled AWS KMS key. Vervet receives encrypted field
envelopes, decrypts the envelope data key through KMS, opens the field in memory,
and then continues the normal verification flow.

BYOK is not required to use Vervet. Partners can use plaintext requests, turn on
platform-managed encrypted submission, or adopt BYOK when their compliance
requirements call for customer-controlled key material.

## Runtime Permission

The backend runtime role needs decrypt permission on each configured customer
key:

```json
{
  "Effect": "Allow",
  "Action": ["kms:Decrypt"],
  "Resource": "arn:aws:kms:us-east-1:123456789012:key/example"
}
```

If the partner uses an encryption context, the KMS key policy can restrict
decrypt calls to expected context keys.

## Configure The Partner

```http
PATCH /v1/partners/me/security-settings
Authorization: Bearer <dashboard-session-token>
```

```json
{
  "enableEncryptedSubmission": true,
  "enterpriseByokEnabled": true,
  "customerKeyArn": "arn:aws:kms:us-east-1:123456789012:key/example",
  "customerKeyStatus": "PENDING_VALIDATION"
}
```

## Validate The Key

The partner generates a KMS encrypted data key with the customer key, keeps the
plaintext data key client-side for envelope encryption, and sends only the
encrypted data key probe to Vervet.

```http
POST /v1/partners/me/security-settings/byok/validate
Authorization: Bearer <dashboard-session-token>
```

```json
{
  "encryptedDataKey": "<base64-kms-ciphertext-blob>",
  "kmsEncryptionContext": {
    "partnerId": "partner_123"
  },
  "expectedPlaintextSha256": "<optional-hex-sha256-of-plaintext-data-key>"
}
```

If KMS decrypt succeeds and the optional hash matches, Vervet sets
`customerKeyStatus` to `ACTIVE`.

## Create Envelopes With The SDK

```ts
import { createByokEncryptedField } from '@vervet-network/sdk';

const recipientIdentifierEncrypted = await createByokEncryptedField(
  'merchant@example',
  {
    keyId: 'partner-key-2026-05',
    plaintextDataKey,
    encryptedDataKey,
    kmsEncryptionContext: {
      partnerId: 'partner_123',
    },
  },
);
```

Encrypted JSON payloads use the JSON helper:

```ts
import { createByokEncryptedJsonField } from '@vervet-network/sdk';

const paymentRequirementsEncrypted = await createByokEncryptedJsonField(
  {
    scheme: 'exact',
    network: 'eip155:8453',
    asset: 'USDC',
    payTo: '0x2222222222222222222222222222222222222222',
    amount: '500000',
  },
  {
    keyId: 'partner-key-2026-05',
    plaintextDataKey,
    encryptedDataKey,
  },
);
```

Platform-managed encrypted submission uses the same envelope format without
`encryptedDataKey`:

```ts
import { createPlatformManagedEncryptedField } from '@vervet-network/sdk';

const destinationAddressEncrypted = await createPlatformManagedEncryptedField(
  '0x1111111111111111111111111111111111111111',
  {
    keyId: 'partner-key-2026-05',
    masterSecret: process.env.VERVET_ENCRYPTED_SUBMISSION_SECRET!,
  },
);
```
