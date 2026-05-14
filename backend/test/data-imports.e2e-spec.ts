import { INestApplication } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { PrismaPg } from '@prisma/adapter-pg';
import {
  AttestationType,
  ChainFamily,
  DataPartnerImportRowStatus,
  DataPartnerImportStatus,
  IdentifierKind,
  PartnerOnboardingStage,
  PartnerType,
  PrismaClient,
  SigningKeyAlgorithm,
  TokenStandard,
} from '@prisma/client';
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign,
  type KeyObject,
} from 'node:crypto';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import {
  buildCanonicalAttestationInput,
  serializeAttestationPayload,
} from '../src/attestations/attestation-payload';
import { generateApiCredential } from '../src/partners/api-credential.util';

interface PartnerContext {
  credentialSecret: string;
  id: string;
  keyId: string;
  privateKey: KeyObject;
  slug: string;
}

interface CorridorContext {
  assetCode: string;
  assetNetworkId: string;
  assetSymbol: string;
  chainId: string;
  chainSlug: string;
  assetId: string;
}

interface DataImportJobResponse {
  id: string;
  status: DataPartnerImportStatus;
  summary: {
    total: number;
    valid: number;
    accepted: number;
    duplicates: number;
    failed: number;
  };
  rows: Array<{
    rowIndex: number;
    status: DataPartnerImportRowStatus;
    sequenceNumber: string | null;
    attestationId: string | null;
    errorMessage: string | null;
  }>;
}

interface DataImportJobListResponse {
  id: string;
  status: DataPartnerImportStatus;
  rowCount: number;
}

const databaseUrl =
  'postgresql://postgres:postgres@localhost:54329/vervet_network?schema=public';
const adminApiToken = 'phase-imports-admin-token';
const webhookSigningMasterSecret = 'phase-imports-webhook-signing-secret';

describe('Data partner import jobs API (e2e)', () => {
  let app: INestApplication<App>;
  let prismaClient: PrismaClient;
  const createdPartnerIds = new Set<string>();
  const createdAssetNetworkIds = new Set<string>();
  const createdAssetIds = new Set<string>();
  const createdChainIds = new Set<string>();

  beforeAll(async () => {
    process.env.DATABASE_URL = databaseUrl;
    process.env.ADMIN_API_TOKEN = adminApiToken;
    process.env.WEBHOOK_SIGNING_MASTER_SECRET = webhookSigningMasterSecret;
    process.env.WEBHOOK_DELIVERY_PROCESSOR_ENABLED = 'false';

    prismaClient = new PrismaClient({
      adapter: new PrismaPg({
        connectionString: databaseUrl,
      }),
    });
    await prismaClient.$connect();

    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication();
    app.setGlobalPrefix('v1');
    await app.init();
  });

  afterAll(async () => {
    await prismaClient.partner.deleteMany({
      where: {
        id: {
          in: Array.from(createdPartnerIds),
        },
      },
    });
    await prismaClient.assetNetwork.deleteMany({
      where: {
        id: {
          in: Array.from(createdAssetNetworkIds),
        },
      },
    });
    await prismaClient.asset.deleteMany({
      where: {
        id: {
          in: Array.from(createdAssetIds),
        },
      },
    });
    await prismaClient.chain.deleteMany({
      where: {
        id: {
          in: Array.from(createdChainIds),
        },
      },
    });

    if (app) {
      await app.close();
    }

    if (prismaClient) {
      await prismaClient.$disconnect();
    }
  });

  it('previews, tracks, and submits signed JSON attestation rows', async () => {
    const corridor = await createCorridorContext();
    const partner = await createPartnerContext([
      'attestations:read',
      'attestations:write',
    ]);
    const payload = createSignedAttestationPayload({
      address: `destination-${createUniqueSuffix()}`,
      corridor,
      partner,
      recipientExternalId: `merchant-${createUniqueSuffix()}`,
      recipientIdentifier: `merchant-${createUniqueSuffix()}@${partner.slug}`,
      sequenceNumber: 1001,
    });

    const previewResponse = await request(app.getHttpServer())
      .post('/v1/data-imports/preview')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .send({
        format: 'JSON',
        content: JSON.stringify([payload]),
        originalFilename: 'signed-attestations.json',
      })
      .expect(201);
    const preview = readApiObject<DataImportJobResponse>(previewResponse.body);

    expect(preview.status).toBe(DataPartnerImportStatus.PREVIEWED);
    expect(preview.summary).toMatchObject({
      total: 1,
      valid: 1,
      failed: 0,
    });
    expect(preview.rows[0]).toMatchObject({
      rowIndex: 1,
      status: DataPartnerImportRowStatus.VALID,
      sequenceNumber: '1001',
    });

    const listResponse = await request(app.getHttpServer())
      .get('/v1/data-imports')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .expect(200);
    const importJobs = readApiArray<DataImportJobListResponse>(
      listResponse.body,
    );
    expect(importJobs.some((job) => job.id === preview.id)).toBe(true);

    const submitResponse = await request(app.getHttpServer())
      .post(`/v1/data-imports/${preview.id}/submit`)
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .expect(201);
    const submitted = readApiObject<DataImportJobResponse>(submitResponse.body);

    expect(submitted.status).toBe(DataPartnerImportStatus.COMPLETED);
    expect(submitted.summary).toMatchObject({
      total: 1,
      accepted: 1,
      duplicates: 0,
      failed: 0,
    });
    expect(submitted.rows[0]).toMatchObject({
      status: DataPartnerImportRowStatus.ACCEPTED,
      sequenceNumber: '1001',
    });
    expect(submitted.rows[0].attestationId).toEqual(expect.any(String));
  });

  it('stores CSV row-level validation failures without ingesting attestations', async () => {
    const corridor = await createCorridorContext();
    const partner = await createPartnerContext([
      'attestations:read',
      'attestations:write',
    ]);
    const payload = createSignedAttestationPayload({
      address: `destination-${createUniqueSuffix()}`,
      corridor,
      partner,
      recipientExternalId: `merchant-${createUniqueSuffix()}`,
      recipientIdentifier: `merchant-${createUniqueSuffix()}@${partner.slug}`,
      sequenceNumber: 2001,
    });
    const csvPayload = {
      ...payload,
      signature: 'invalid-signature',
    };

    const previewResponse = await request(app.getHttpServer())
      .post('/v1/data-imports/preview')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .send({
        format: 'CSV',
        content: toCsv([csvPayload]),
      })
      .expect(201);
    const preview = readApiObject<DataImportJobResponse>(previewResponse.body);

    expect(preview.status).toBe(DataPartnerImportStatus.PREVIEWED);
    expect(preview.summary).toMatchObject({
      total: 1,
      valid: 0,
      failed: 1,
    });
    expect(preview.rows[0]).toMatchObject({
      rowIndex: 2,
      status: DataPartnerImportRowStatus.FAILED,
      sequenceNumber: '2001',
    });
    expect(preview.rows[0].errorMessage).toContain(
      'Attestation signature verification failed',
    );
  });

  async function createPartnerContext(
    scopes: string[],
  ): Promise<PartnerContext> {
    const slug = `imports-${createUniqueSuffix()}`;
    const generatedCredential = generateApiCredential();
    const partner = await prismaClient.partner.create({
      data: {
        slug,
        displayName: `Imports ${slug}`,
        partnerType: PartnerType.EXCHANGE,
        dataPartnerEnabled: true,
        fullAttestationPartnerEnabled: true,
        onboardingStage: PartnerOnboardingStage.DATA_MAPPING_IN_PROGRESS,
      },
    });
    createdPartnerIds.add(partner.id);

    await prismaClient.partnerApiCredential.create({
      data: {
        partnerId: partner.id,
        label: 'Import test credential',
        keyPrefix: generatedCredential.keyPrefix,
        secretHash: generatedCredential.secretHash,
        scopes,
      },
    });

    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const keyId = `key-${createUniqueSuffix()}`;
    const publicKeyPem = publicKey
      .export({
        format: 'pem',
        type: 'spki',
      })
      .toString();

    await prismaClient.partnerSigningKey.create({
      data: {
        partnerId: partner.id,
        keyId,
        algorithm: SigningKeyAlgorithm.ED25519,
        publicKeyPem,
        fingerprint: createHash('sha256').update(publicKeyPem).digest('hex'),
        validFrom: new Date(),
      },
    });

    return {
      credentialSecret: generatedCredential.secret,
      id: partner.id,
      keyId,
      privateKey,
      slug,
    };
  }

  async function createCorridorContext(): Promise<CorridorContext> {
    const suffix = createUniqueSuffix();
    const chain = await prismaClient.chain.create({
      data: {
        slug: `imports-chain-${suffix}`,
        displayName: `Imports Chain ${suffix}`,
        family: ChainFamily.OTHER,
      },
    });
    const asset = await prismaClient.asset.create({
      data: {
        code: `imports-asset-${suffix}`,
        symbol: `I${suffix.slice(0, 5).toUpperCase()}`,
        displayName: `Imports Asset ${suffix}`,
      },
    });
    const assetNetwork = await prismaClient.assetNetwork.create({
      data: {
        assetId: asset.id,
        chainId: chain.id,
        standard: TokenStandard.OTHER,
      },
    });

    createdChainIds.add(chain.id);
    createdAssetIds.add(asset.id);
    createdAssetNetworkIds.add(assetNetwork.id);

    return {
      assetCode: asset.code,
      assetId: asset.id,
      assetNetworkId: assetNetwork.id,
      assetSymbol: asset.symbol,
      chainId: chain.id,
      chainSlug: chain.slug,
    };
  }
});

function createSignedAttestationPayload(params: {
  address: string;
  corridor: CorridorContext;
  partner: PartnerContext;
  recipientExternalId: string;
  recipientIdentifier: string;
  sequenceNumber: number;
}) {
  const issuedAt = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 86_400_000).toISOString();
  const payload = {
    partnerSlug: params.partner.slug,
    keyId: params.partner.keyId,
    algorithm: SigningKeyAlgorithm.ED25519,
    attestationType: AttestationType.DESTINATION_ASSIGNMENT,
    sequenceNumber: params.sequenceNumber,
    recipientExternalId: params.recipientExternalId,
    recipientDisplayName: 'Import Merchant',
    recipientIdentifier: params.recipientIdentifier,
    identifierKind: IdentifierKind.PARTNER_HANDLE,
    chain: params.corridor.chainSlug,
    assetCode: params.corridor.assetCode,
    assetSymbol: params.corridor.assetSymbol,
    tokenStandard: TokenStandard.OTHER,
    contractAddress: '',
    decimals: undefined,
    address: params.address,
    memo: '',
    issuedAt,
    effectiveFrom: issuedAt,
    expiresAt,
    signature: '',
  };
  const canonicalPayload = serializeAttestationPayload(
    buildCanonicalAttestationInput(payload, {
      partnerSlug: params.partner.slug,
      recipientIdentifier: params.recipientIdentifier.toLowerCase(),
      chain: params.corridor.chainSlug,
      assetCode: params.corridor.assetCode,
      assetSymbol: params.corridor.assetSymbol,
      contractAddress: '',
      address: params.address,
      memo: '',
    }),
  );
  const signature = sign(
    null,
    Buffer.from(canonicalPayload, 'utf8'),
    params.partner.privateKey,
  ).toString('base64');

  return {
    ...payload,
    signature,
  };
}

function toCsv(rows: Array<Record<string, string | number | undefined>>) {
  const headers = Object.keys(rows[0] ?? {});
  const serializedRows = rows.map((row) =>
    headers.map((header) => escapeCsvCell(row[header])).join(','),
  );

  return [headers.join(','), ...serializedRows].join('\n');
}

function escapeCsvCell(value: string | number | undefined): string {
  if (value === undefined) {
    return '';
  }

  const serializedValue = String(value);

  if (
    serializedValue.includes(',') ||
    serializedValue.includes('"') ||
    serializedValue.includes('\n')
  ) {
    return `"${serializedValue.replaceAll('"', '""')}"`;
  }

  return serializedValue;
}

function readApiObject<T>(value: unknown): T {
  if (typeof value === 'object' && value !== null && 'data' in value) {
    return value.data as T;
  }

  throw new Error('Expected API response body with an object data field.');
}

function readApiArray<T>(value: unknown): T[] {
  if (
    typeof value === 'object' &&
    value !== null &&
    'data' in value &&
    Array.isArray(value.data)
  ) {
    return value.data as T[];
  }

  throw new Error('Expected API response body with an array data field.');
}

function createUniqueSuffix(): string {
  return `${Date.now()}-${randomBytes(4).toString('hex')}`;
}
