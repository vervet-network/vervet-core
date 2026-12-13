import { BadRequestException, ForbiddenException } from '@nestjs/common';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import {
  EncryptedSubmissionService,
  type PartnerEncryptedSubmissionPolicy,
} from './encrypted-submission.service';
import { sealPostQuantumEncryptedField } from './post-quantum.util';

describe('EncryptedSubmissionService', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('defaults to platform-managed decryption when BYOK is not configured', async () => {
    const prismaServiceMock = createPrismaServiceMock(null);
    const service = new EncryptedSubmissionService(
      prismaServiceMock as never,
      createConfigServiceMock({
        ENCRYPTED_SUBMISSION_MASTER_SECRET: 'test-master',
      }) as never,
      createKmsServiceMock() as never,
    );

    await expect(service.getPartnerPolicy('partner-1')).resolves.toEqual({
      enabled: false,
      keyProvider: {
        kind: 'PLATFORM_MANAGED',
      },
    });
  });

  it('surfaces the external-kms provider when BYOK is enabled for a partner', async () => {
    const prismaServiceMock = createPrismaServiceMock({
      enableEncryptedSubmission: true,
      enterpriseByokEnabled: true,
      customerKeyArn: ' arn:aws:kms:us-east-1:123456789012:key/example ',
      customerKeyStatus: ' ACTIVE ',
    });
    const service = new EncryptedSubmissionService(
      prismaServiceMock as never,
      createConfigServiceMock({
        ENCRYPTED_SUBMISSION_MASTER_SECRET: 'test-master',
      }) as never,
      createKmsServiceMock() as never,
    );

    await expect(service.getPartnerPolicy('partner-2')).resolves.toEqual({
      enabled: true,
      keyProvider: {
        kind: 'EXTERNAL_KMS',
        customerKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/example',
        customerKeyStatus: 'ACTIVE',
      },
    });
  });

  it('decrypts BYOK-configured envelopes through external KMS data keys', async () => {
    const kmsDataKey = Buffer.from('external-kms-data-key');
    const kmsServiceMock = createKmsServiceMock(kmsDataKey);
    const service = new EncryptedSubmissionService(
      createPrismaServiceMock(null) as never,
      createConfigServiceMock({
        ENCRYPTED_SUBMISSION_MASTER_SECRET: 'test-master',
      }) as never,
      kmsServiceMock as never,
    );
    const policy: PartnerEncryptedSubmissionPolicy = {
      enabled: true,
      keyProvider: {
        kind: 'EXTERNAL_KMS',
        customerKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/example',
        customerKeyStatus: 'ACTIVE',
      },
    };

    await expect(
      service.openField(
        {
          ...sealForTest('merchant@vervet.test', kmsDataKey, 'v1'),
          encryptedDataKey: 'encrypted-data-key',
          kmsEncryptionContext: {
            partnerId: 'partner-1',
          },
        },
        policy,
        'Recipient identifier',
      ),
    ).resolves.toBe('merchant@vervet.test');
    expect(kmsServiceMock.decryptDataKey).toHaveBeenCalledWith({
      customerKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/example',
      encryptedDataKey: 'encrypted-data-key',
      encryptionContext: {
        partnerId: 'partner-1',
      },
    });
  });

  it('requires encryptedDataKey for BYOK-configured envelopes', async () => {
    const service = new EncryptedSubmissionService(
      createPrismaServiceMock(null) as never,
      createConfigServiceMock({
        ENCRYPTED_SUBMISSION_MASTER_SECRET: 'test-master',
      }) as never,
      createKmsServiceMock() as never,
    );

    await expect(
      service.openField(
        sealForTest('merchant@vervet.test', 'test-master', 'v1'),
        {
          enabled: true,
          keyProvider: {
            kind: 'EXTERNAL_KMS',
            customerKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/example',
            customerKeyStatus: 'ACTIVE',
          },
        },
        'Recipient identifier',
      ),
    ).rejects.toThrow(BadRequestException);
  });

  it('rejects BYOK-configured envelopes when the customer key is inactive', async () => {
    const service = new EncryptedSubmissionService(
      createPrismaServiceMock(null) as never,
      createConfigServiceMock({
        ENCRYPTED_SUBMISSION_MASTER_SECRET: 'test-master',
      }) as never,
      createKmsServiceMock() as never,
    );

    await expect(
      service.openField(
        {
          ...sealForTest('merchant@vervet.test', 'test-master', 'v1'),
          encryptedDataKey: 'encrypted-data-key',
        },
        {
          enabled: true,
          keyProvider: {
            kind: 'EXTERNAL_KMS',
            customerKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/example',
            customerKeyStatus: 'DISABLED',
          },
        },
        'Recipient identifier',
      ),
    ).rejects.toThrow(ForbiddenException);
  });

  it('rejects encrypted submission when the partner setting is disabled', async () => {
    const service = new EncryptedSubmissionService(
      createPrismaServiceMock(null) as never,
      createConfigServiceMock({
        ENCRYPTED_SUBMISSION_MASTER_SECRET: 'test-master',
      }) as never,
      createKmsServiceMock() as never,
    );

    await expect(
      service.openField(
        sealForTest('merchant@vervet.test', 'test-master', 'v1'),
        {
          enabled: false,
          keyProvider: {
            kind: 'PLATFORM_MANAGED',
          },
        },
        'Recipient identifier',
      ),
    ).rejects.toThrow(ForbiddenException);
  });

  it('wraps undecryptable envelopes as bad requests', async () => {
    const service = new EncryptedSubmissionService(
      createPrismaServiceMock(null) as never,
      createConfigServiceMock({
        ENCRYPTED_SUBMISSION_MASTER_SECRET: 'test-master',
      }) as never,
      createKmsServiceMock() as never,
    );

    await expect(
      service.openField(
        sealForTest('merchant@vervet.test', 'different-master', 'v1'),
        {
          enabled: true,
          keyProvider: {
            kind: 'PLATFORM_MANAGED',
          },
        },
        'Recipient identifier',
      ),
    ).rejects.toThrow(BadRequestException);
  });

  it('publishes post-quantum public keys and decrypts hybrid and standalone ML-KEM-768 envelopes', async () => {
    const service = new EncryptedSubmissionService(
      createPrismaServiceMock(null) as never,
      createConfigServiceMock({
        ENCRYPTED_SUBMISSION_MASTER_SECRET: 'test-master',
        PQC_ENCRYPTION_KEY_ID: 'vervet-pqc-kem-v1',
        PQC_ENCRYPTION_MASTER_SEED: 'pqc-seed-for-unit-test',
      }) as never,
      createKmsServiceMock() as never,
    );
    const bundle = service.getPublicEncryptionKeys();
    const policy: PartnerEncryptedSubmissionPolicy = {
      enabled: true,
      keyProvider: {
        kind: 'PLATFORM_MANAGED',
      },
    };

    for (const descriptor of bundle.algorithms) {
      const envelope = sealPostQuantumEncryptedField('alice@vervet.test', {
        alg: descriptor.alg,
        keyId: bundle.keyId,
        publicKey: descriptor.publicKey,
        aad: 'recipientIdentifier',
      });

      await expect(
        service.openField(envelope, policy, 'Recipient identifier'),
      ).resolves.toBe('alice@vervet.test');
    }
  });

  it('rejects post-quantum envelopes with an unknown keyId', async () => {
    const service = new EncryptedSubmissionService(
      createPrismaServiceMock(null) as never,
      createConfigServiceMock({
        ENCRYPTED_SUBMISSION_MASTER_SECRET: 'test-master',
        PQC_ENCRYPTION_KEY_ID: 'vervet-pqc-kem-v1',
        PQC_ENCRYPTION_MASTER_SEED: 'pqc-seed-for-unit-test',
      }) as never,
      createKmsServiceMock() as never,
    );
    const bundle = service.getPublicEncryptionKeys();
    const envelope = sealPostQuantumEncryptedField('alice@vervet.test', {
      alg: 'X25519-ML-KEM-768-AES-256-GCM',
      keyId: 'stale-key-id',
      publicKey: bundle.algorithms[0].publicKey,
    });

    await expect(
      service.openField(
        envelope,
        {
          enabled: true,
          keyProvider: {
            kind: 'PLATFORM_MANAGED',
          },
        },
        'Recipient identifier',
      ),
    ).rejects.toThrow(BadRequestException);
  });
});

function createKmsServiceMock(
  dataKey: Buffer = Buffer.from('unused-data-key'),
) {
  return {
    decryptDataKey: jest.fn(() => Promise.resolve(dataKey)),
  };
}

function createConfigServiceMock(
  values: Partial<Record<string, boolean | number | string>>,
) {
  return {
    get: jest.fn((key: string) => values[key]),
  };
}

function createPrismaServiceMock(
  settings: {
    enableEncryptedSubmission: boolean;
    enterpriseByokEnabled: boolean;
    customerKeyArn: string | null;
    customerKeyStatus: string | null;
  } | null,
) {
  return {
    partnerSecuritySettings: {
      findUnique: jest.fn(() => Promise.resolve(settings)),
    },
  };
}

function sealForTest(
  value: string,
  masterSecret: string | Buffer,
  keyId: string,
) {
  const iv = randomBytes(12);
  const derivedKey = Buffer.isBuffer(masterSecret)
    ? createHash('sha256')
        .update(`vervet:encrypted-submission:${keyId}:`)
        .update(masterSecret)
        .digest()
    : createHash('sha256')
        .update(`vervet:encrypted-submission:${keyId}:${masterSecret}`)
        .digest();
  const cipher = createCipheriv('aes-256-gcm', derivedKey, iv);
  const ciphertext = Buffer.concat([
    cipher.update(value, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return {
    alg: 'AES-256-GCM' as const,
    keyId,
    iv: iv.toString('base64url'),
    ciphertext: Buffer.concat([ciphertext, authTag]).toString('base64url'),
  };
}
