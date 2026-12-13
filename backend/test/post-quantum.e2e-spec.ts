import { INestApplication } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { PrismaPg } from '@prisma/adapter-pg';
import {
  AttestationType,
  IdentifierKind,
  PartnerOnboardingStage,
  PartnerType,
  PrismaClient,
  SigningKeyAlgorithm,
  TokenStandard,
} from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import request from 'supertest';
import { App } from 'supertest/types';
import {
  buildCanonicalAttestationInput,
  serializeAttestationPayload,
} from '../src/attestations/attestation-payload';
import {
  generatePostQuantumSigningKeyPair,
  sealPostQuantumEncryptedField,
  signPostQuantumAttestation,
  type PostQuantumPublicKeysBundle,
} from '../src/common/security/post-quantum.util';
import { generateApiCredential } from '../src/partners/api-credential.util';

const databaseUrl =
  'postgresql://postgres:postgres@localhost:54329/vervet_network?schema=public';
const adminApiToken = 'pqc-e2e-admin-token';
const webhookSigningMasterSecret = 'test-webhook-signing-secret';

describe('Post-quantum cryptography (e2e)', () => {
  let app: INestApplication<App>;
  let prismaClient: PrismaClient;

  beforeAll(async () => {
    process.env.DATABASE_URL = databaseUrl;
    process.env.ADMIN_API_TOKEN = adminApiToken;
    process.env.WEBHOOK_SIGNING_MASTER_SECRET = webhookSigningMasterSecret;
    process.env.ENCRYPTED_SUBMISSION_MASTER_SECRET = webhookSigningMasterSecret;
    process.env.PQC_ENCRYPTION_KEY_ID = 'vervet-pqc-kem-v1';
    process.env.PQC_ENCRYPTION_MASTER_SEED = 'pqc-e2e-master-seed';
    process.env.WEBHOOK_DELIVERY_PROCESSOR_ENABLED = 'false';

    prismaClient = new PrismaClient({
      adapter: new PrismaPg({
        connectionString: databaseUrl,
      }),
    });
    await prismaClient.$connect();

    const requireModule = createRequire(__filename);
    const { AppModule } = requireModule(
      '../src/app.module',
    ) as typeof import('../src/app.module');
    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication();
    app.setGlobalPrefix('v1');
    await app.init();
  });

  afterAll(async () => {
    if (app) {
      await app.close();
    }

    if (prismaClient) {
      await prismaClient.$disconnect();
    }
  });

  it('publishes post-quantum KEM public keys via GET /v1/encryption/public-keys', async () => {
    const response = await request(app.getHttpServer())
      .get('/v1/encryption/public-keys')
      .expect(200);

    const body = response.body as {
      status: boolean;
      data: PostQuantumPublicKeysBundle;
    };
    expect(body.status).toBe(true);
    expect(body.data.keyId).toBe('vervet-pqc-kem-v1');
    expect(body.data.defaultAlgorithm).toBe('X25519-ML-KEM-768-AES-256-GCM');
    expect(body.data.algorithms.map((item) => item.alg)).toEqual([
      'X25519-ML-KEM-768-AES-256-GCM',
      'ML-KEM-768-AES-256-GCM',
    ]);
  });

  it('registers ED25519_ML_DSA_65 and ML_DSA_65 keys, ingests PQC-signed + PQC-encrypted attestations, and verifies destinations with ML-KEM', async () => {
    const suffix = randomBytes(4).toString('hex');
    const slug = `pqc-partner-${suffix}`;
    const generatedCredential = generateApiCredential();

    const partner = await prismaClient.partner.create({
      data: {
        slug,
        displayName: `PQC Partner ${suffix}`,
        partnerType: PartnerType.EXCHANGE,
        apiConsumerEnabled: true,
        dataPartnerEnabled: true,
        fullAttestationPartnerEnabled: true,
        onboardingStage: PartnerOnboardingStage.DATA_MAPPING_IN_PROGRESS,
      },
    });
    await prismaClient.partnerApiCredential.create({
      data: {
        partnerId: partner.id,
        label: 'PQC E2E',
        keyPrefix: generatedCredential.keyPrefix,
        secretHash: generatedCredential.secretHash,
        scopes: ['attestations:write', 'resolution:read'],
      },
    });
    await prismaClient.partnerSecuritySettings.create({
      data: {
        partnerId: partner.id,
        ipAllowlist: [],
        enableEncryptedSubmission: true,
      },
    });

    const publicKeysResponse = await request(app.getHttpServer())
      .get('/v1/encryption/public-keys')
      .expect(200);
    const keyBundle = (
      publicKeysResponse.body as { data: PostQuantumPublicKeysBundle }
    ).data;
    const hybridKemKey = keyBundle.algorithms.find(
      (entry) => entry.alg === 'X25519-ML-KEM-768-AES-256-GCM',
    )!;
    const standaloneKemKey = keyBundle.algorithms.find(
      (entry) => entry.alg === 'ML-KEM-768-AES-256-GCM',
    )!;

    const hybridSigningKey =
      generatePostQuantumSigningKeyPair('ED25519_ML_DSA_65');
    const hybridKeyId = `hybrid-key-${suffix}`;

    await request(app.getHttpServer())
      .post('/v1/partners/signing-keys')
      .set('X-Admin-Token', adminApiToken)
      .send({
        partnerSlug: slug,
        keyId: hybridKeyId,
        algorithm: SigningKeyAlgorithm.ED25519_ML_DSA_65,
        publicKeyPem: hybridSigningKey.publicKeyPem,
        validFrom: new Date().toISOString(),
      })
      .expect(201);

    const mlDsaSigningKey = generatePostQuantumSigningKeyPair('ML_DSA_65');
    const mlDsaKeyId = `mldsa-key-${suffix}`;

    await request(app.getHttpServer())
      .post('/v1/partners/signing-keys')
      .set('X-Admin-Token', adminApiToken)
      .send({
        partnerSlug: slug,
        keyId: mlDsaKeyId,
        algorithm: SigningKeyAlgorithm.ML_DSA_65,
        publicKeyPem: mlDsaSigningKey.publicKeyPem,
        validFrom: new Date().toISOString(),
      })
      .expect(201);

    const recipientIdentifier = `alice@${slug}`;
    const address = `0x${randomBytes(20).toString('hex')}`;
    const nowIso = new Date().toISOString();
    const contractAddress = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';

    const canonicalPayload = serializeAttestationPayload(
      buildCanonicalAttestationInput(
        {
          partnerSlug: slug,
          keyId: hybridKeyId,
          algorithm: SigningKeyAlgorithm.ED25519_ML_DSA_65,
          attestationType: AttestationType.DESTINATION_ASSIGNMENT,
          sequenceNumber: 1,
          recipientExternalId: `ext-${suffix}`,
          recipientDisplayName: 'Alice PQC',
          recipientIdentifier,
          identifierKind: IdentifierKind.PARTNER_HANDLE,
          chain: 'ethereum',
          assetCode: 'usdc',
          assetSymbol: 'USDC',
          tokenStandard: TokenStandard.ERC20,
          contractAddress,
          decimals: 6,
          address,
          memo: '',
          issuedAt: nowIso,
          effectiveFrom: nowIso,
          signature: '',
        },
        {
          partnerSlug: slug,
          recipientIdentifier,
          chain: 'ethereum',
          assetCode: 'usdc',
          assetSymbol: 'USDC',
          contractAddress,
          address,
          memo: '',
        },
      ),
    );
    const hybridSignature = signPostQuantumAttestation(
      'ED25519_ML_DSA_65',
      hybridSigningKey.privateKeyPem,
      canonicalPayload,
    );

    const recipientIdentifierEncrypted = sealPostQuantumEncryptedField(
      recipientIdentifier,
      {
        alg: 'X25519-ML-KEM-768-AES-256-GCM',
        keyId: keyBundle.keyId,
        publicKey: hybridKemKey.publicKey,
        aad: 'recipientIdentifier',
      },
    );
    const addressEncrypted = sealPostQuantumEncryptedField(address, {
      alg: 'X25519-ML-KEM-768-AES-256-GCM',
      keyId: keyBundle.keyId,
      publicKey: hybridKemKey.publicKey,
      aad: 'address',
    });

    await request(app.getHttpServer())
      .post('/v1/attestations')
      .set('Authorization', `Bearer ${generatedCredential.secret}`)
      .set('X-Request-Nonce', `pqc-nonce-${suffix}-1`)
      .set('X-Request-Timestamp', new Date().toISOString())
      .send({
        partnerSlug: slug,
        keyId: hybridKeyId,
        algorithm: SigningKeyAlgorithm.ED25519_ML_DSA_65,
        attestationType: AttestationType.DESTINATION_ASSIGNMENT,
        sequenceNumber: 1,
        recipientExternalId: `ext-${suffix}`,
        recipientDisplayName: 'Alice PQC',
        recipientIdentifierEncrypted,
        identifierKind: IdentifierKind.PARTNER_HANDLE,
        chain: 'ethereum',
        assetCode: 'usdc',
        assetSymbol: 'USDC',
        tokenStandard: TokenStandard.ERC20,
        contractAddress,
        decimals: 6,
        addressEncrypted,
        memo: '',
        issuedAt: nowIso,
        effectiveFrom: nowIso,
        signature: hybridSignature,
      })
      .expect(201);

    const verifyResponse = await request(app.getHttpServer())
      .post('/v1/resolution/verify')
      .set('Authorization', `Bearer ${generatedCredential.secret}`)
      .send({
        recipientIdentifierEncrypted: sealPostQuantumEncryptedField(
          recipientIdentifier,
          {
            alg: 'ML-KEM-768-AES-256-GCM',
            keyId: keyBundle.keyId,
            publicKey: standaloneKemKey.publicKey,
          },
        ),
        chain: 'ethereum',
        asset: 'USDC',
        addressEncrypted: sealPostQuantumEncryptedField(address, {
          alg: 'ML-KEM-768-AES-256-GCM',
          keyId: keyBundle.keyId,
          publicKey: standaloneKemKey.publicKey,
        }),
      })
      .expect(201);

    const verifyBody = verifyResponse.body as {
      status: boolean;
      data: { verified: boolean; match: boolean; recommendation: string };
    };
    expect(verifyBody.status).toBe(true);
    expect(verifyBody.data.verified).toBe(true);
    expect(verifyBody.data.match).toBe(true);

    // Also verify standalone ML_DSA_65 attestation ingestion succeeds.
    const mlDsaCanonicalPayload = serializeAttestationPayload(
      buildCanonicalAttestationInput(
        {
          partnerSlug: slug,
          keyId: mlDsaKeyId,
          algorithm: SigningKeyAlgorithm.ML_DSA_65,
          attestationType: AttestationType.DESTINATION_ASSIGNMENT,
          sequenceNumber: 2,
          recipientExternalId: `ext-mldsa-${suffix}`,
          recipientDisplayName: 'Bob PQC',
          recipientIdentifier: `bob@${slug}`,
          identifierKind: IdentifierKind.PARTNER_HANDLE,
          chain: 'ethereum',
          assetCode: 'usdc',
          assetSymbol: 'USDC',
          tokenStandard: TokenStandard.ERC20,
          contractAddress,
          decimals: 6,
          address,
          memo: '',
          issuedAt: nowIso,
          effectiveFrom: nowIso,
          signature: '',
        },
        {
          partnerSlug: slug,
          recipientIdentifier: `bob@${slug}`,
          chain: 'ethereum',
          assetCode: 'usdc',
          assetSymbol: 'USDC',
          contractAddress,
          address,
          memo: '',
        },
      ),
    );
    const mlDsaSignature = signPostQuantumAttestation(
      'ML_DSA_65',
      mlDsaSigningKey.privateKeyPem,
      mlDsaCanonicalPayload,
    );

    await request(app.getHttpServer())
      .post('/v1/attestations')
      .set('Authorization', `Bearer ${generatedCredential.secret}`)
      .set('X-Request-Nonce', `pqc-nonce-${suffix}-2`)
      .set('X-Request-Timestamp', new Date().toISOString())
      .send({
        partnerSlug: slug,
        keyId: mlDsaKeyId,
        algorithm: SigningKeyAlgorithm.ML_DSA_65,
        attestationType: AttestationType.DESTINATION_ASSIGNMENT,
        sequenceNumber: 2,
        recipientExternalId: `ext-mldsa-${suffix}`,
        recipientDisplayName: 'Bob PQC',
        recipientIdentifier: `bob@${slug}`,
        identifierKind: IdentifierKind.PARTNER_HANDLE,
        chain: 'ethereum',
        assetCode: 'usdc',
        assetSymbol: 'USDC',
        tokenStandard: TokenStandard.ERC20,
        contractAddress,
        decimals: 6,
        address,
        memo: '',
        issuedAt: nowIso,
        effectiveFrom: nowIso,
        signature: mlDsaSignature,
      })
      .expect(201);

    // Tampered ML-DSA-65 half of an otherwise valid hybrid signature must be rejected with 401.
    const seq3Canonical = serializeAttestationPayload(
      buildCanonicalAttestationInput(
        {
          partnerSlug: slug,
          keyId: hybridKeyId,
          algorithm: SigningKeyAlgorithm.ED25519_ML_DSA_65,
          attestationType: AttestationType.DESTINATION_ASSIGNMENT,
          sequenceNumber: 3,
          recipientExternalId: `ext-${suffix}`,
          recipientDisplayName: 'Alice PQC',
          recipientIdentifier,
          identifierKind: IdentifierKind.PARTNER_HANDLE,
          chain: 'ethereum',
          assetCode: 'usdc',
          assetSymbol: 'USDC',
          tokenStandard: TokenStandard.ERC20,
          contractAddress,
          decimals: 6,
          address,
          memo: '',
          issuedAt: nowIso,
          effectiveFrom: nowIso,
          signature: '',
        },
        {
          partnerSlug: slug,
          recipientIdentifier,
          chain: 'ethereum',
          assetCode: 'usdc',
          assetSymbol: 'USDC',
          contractAddress,
          address,
          memo: '',
        },
      ),
    );
    const validSeq3HybridSig = signPostQuantumAttestation(
      'ED25519_ML_DSA_65',
      hybridSigningKey.privateKeyPem,
      seq3Canonical,
    );
    const badSignature = Buffer.from(validSeq3HybridSig, 'base64');
    badSignature[badSignature.length - 1] ^= 0xff;

    await request(app.getHttpServer())
      .post('/v1/attestations')
      .set('Authorization', `Bearer ${generatedCredential.secret}`)
      .set('X-Request-Nonce', `pqc-nonce-${suffix}-3`)
      .set('X-Request-Timestamp', new Date().toISOString())
      .send({
        partnerSlug: slug,
        keyId: hybridKeyId,
        algorithm: SigningKeyAlgorithm.ED25519_ML_DSA_65,
        attestationType: AttestationType.DESTINATION_ASSIGNMENT,
        sequenceNumber: 3,
        recipientExternalId: `ext-${suffix}`,
        recipientDisplayName: 'Alice PQC',
        recipientIdentifier,
        identifierKind: IdentifierKind.PARTNER_HANDLE,
        chain: 'ethereum',
        assetCode: 'usdc',
        assetSymbol: 'USDC',
        tokenStandard: TokenStandard.ERC20,
        contractAddress,
        decimals: 6,
        address,
        memo: '',
        issuedAt: nowIso,
        effectiveFrom: nowIso,
        signature: badSignature.toString('base64'),
      })
      .expect(401);
  });
});
