import { INestApplication } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { PrismaPg } from '@prisma/adapter-pg';
import {
  ChainFamily,
  PartnerOnboardingStage,
  PartnerStatus,
  PartnerType,
  PrismaClient,
  TokenStandard,
} from '@prisma/client';
import { randomBytes } from 'node:crypto';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { generateApiCredential } from '../src/partners/api-credential.util';

interface ApiEnvelope<T> {
  data: T;
  status: true;
}

const databaseUrl =
  'postgresql://postgres:postgres@localhost:54329/vervet_network?schema=public';
const adminApiToken = 'coverage-admin-token';
const webhookSigningMasterSecret = 'coverage-webhook-secret';

describe('Coverage Discovery API (e2e)', () => {
  let app: INestApplication<App>;
  let prismaClient: PrismaClient;
  const createdPartnerIds = new Set<string>();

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

    if (app) {
      await app.close();
    }

    if (prismaClient) {
      await prismaClient.$disconnect();
    }
  });

  it('requires the resolution:read scope to inspect coverage', async () => {
    const requester = await createRequesterPartner(['partners:read']);

    await request(app.getHttpServer())
      .get('/v1/coverage/corridors')
      .set('Authorization', `Bearer ${requester.secret}`)
      .expect(403);
  });

  it('lists chains, assets, and corridor rail coverage', async () => {
    const requester = await createRequesterPartner(['resolution:read']);

    await ensureStablecoinCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      assetCode: 'usdc',
      assetSymbol: 'USDC',
      assetDisplayName: 'USD Coin',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    await ensureStablecoinCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      assetCode: 'eurc',
      assetSymbol: 'EURC',
      assetDisplayName: 'Euro Coin',
      contractAddress: '0x0000000000000000000000000000000000000e8c',
    });

    const chainsResponse = await request(app.getHttpServer())
      .get('/v1/coverage/chains')
      .set('Authorization', `Bearer ${requester.secret}`)
      .expect(200);
    const chains = readApiArray<{
      slug: string;
      verificationSupported: boolean;
      x402Supported: boolean;
      circleSupported: boolean;
      circleProducts: string[];
    }>(chainsResponse.body);
    const baseChain = chains.find((chain) => chain.slug === 'base');

    expect(baseChain).toEqual(
      expect.objectContaining({
        verificationSupported: true,
        x402Supported: true,
        circleSupported: true,
      }),
    );
    expect(baseChain?.circleProducts).toEqual(
      expect.arrayContaining([
        'CCTP',
        'BRIDGE_KIT',
        'GATEWAY',
        'PAYMASTER',
        'WALLETS',
        'CONTRACTS',
      ]),
    );

    const assetsResponse = await request(app.getHttpServer())
      .get('/v1/coverage/assets')
      .set('Authorization', `Bearer ${requester.secret}`)
      .expect(200);
    const assets = readApiArray<{
      symbol: string;
      verificationSupported: boolean;
      circleVerificationOnly: boolean;
    }>(assetsResponse.body);

    expect(assets).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          symbol: 'USDC',
          verificationSupported: true,
          circleVerificationOnly: false,
        }),
        expect.objectContaining({
          symbol: 'EURC',
          verificationSupported: true,
          circleVerificationOnly: true,
        }),
      ]),
    );

    const corridorResponse = await request(app.getHttpServer())
      .get('/v1/coverage/corridors/base/USDC')
      .set('Authorization', `Bearer ${requester.secret}`)
      .expect(200);
    const corridor = readApiObject<{
      chain: { slug: string };
      asset: { symbol: string };
      verificationSupported: boolean;
      paymentIntentSupported: boolean;
      x402Supported: boolean;
      circleSupported: boolean;
      circleProducts: string[];
      memoRequired: boolean;
      supportLevel: string;
      rails: {
        generic: { supported: boolean; verificationOnly: boolean };
        x402: {
          supported: boolean;
          verificationOnly: boolean;
          networks: string[];
        };
        circle: {
          supported: boolean;
          verificationOnly: boolean;
          products: string[];
        };
      };
    }>(corridorResponse.body);

    expect(corridor).toEqual(
      expect.objectContaining({
        chain: expect.objectContaining({ slug: 'base' }) as unknown,
        asset: expect.objectContaining({ symbol: 'USDC' }) as unknown,
        verificationSupported: true,
        paymentIntentSupported: true,
        x402Supported: true,
        circleSupported: true,
        memoRequired: false,
        supportLevel: 'ACTIVE_CORRIDOR',
      }),
    );
    expect(corridor.circleProducts).toEqual(
      expect.arrayContaining(['CCTP', 'BRIDGE_KIT', 'GATEWAY']),
    );
    expect(corridor.rails.generic).toEqual({
      supported: true,
      verificationOnly: false,
    });
    expect(corridor.rails.x402).toEqual(
      expect.objectContaining({
        supported: true,
        verificationOnly: true,
        networks: ['eip155:8453'],
      }),
    );
    expect(corridor.rails.circle).toEqual(
      expect.objectContaining({
        supported: true,
        verificationOnly: false,
        products: expect.arrayContaining(['CCTP', 'BRIDGE_KIT']) as unknown,
      }),
    );
  });

  it('marks EURC Circle coverage as verification-only', async () => {
    const requester = await createRequesterPartner(['resolution:read']);

    await ensureStablecoinCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      assetCode: 'eurc',
      assetSymbol: 'EURC',
      assetDisplayName: 'Euro Coin',
      contractAddress: '0x0000000000000000000000000000000000000e8c',
    });

    const response = await request(app.getHttpServer())
      .get('/v1/coverage/corridors')
      .query({ chain: 'Base Mainnet', asset: 'EURC' })
      .set('Authorization', `Bearer ${requester.secret}`)
      .expect(200);
    const corridors = readApiArray<{
      chain: { slug: string };
      asset: { symbol: string };
      circleSupported: boolean;
      rails: {
        circle: {
          supported: boolean;
          verificationOnly: boolean;
          products: string[];
        };
      };
    }>(response.body);

    const eurcBaseCorridor = corridors.find(
      (corridor) =>
        corridor.chain.slug === 'base' && corridor.asset.symbol === 'EURC',
    );

    expect(eurcBaseCorridor).toEqual(
      expect.objectContaining({
        chain: expect.objectContaining({ slug: 'base' }) as unknown,
        asset: expect.objectContaining({ symbol: 'EURC' }) as unknown,
        circleSupported: false,
      }),
    );
    expect(eurcBaseCorridor?.rails.circle).toEqual({
      supported: false,
      verificationOnly: true,
      products: [],
    });
  });

  it('returns 404 for an unknown corridor', async () => {
    const requester = await createRequesterPartner(['resolution:read']);

    await request(app.getHttpServer())
      .get('/v1/coverage/corridors/base/NOPE')
      .set('Authorization', `Bearer ${requester.secret}`)
      .expect(404);
  });

  async function createRequesterPartner(scopes: string[]) {
    const partner = await prismaClient.partner.create({
      data: {
        slug: `coverage-requester-${createUniqueSuffix()}`,
        displayName: 'Coverage Requester',
        partnerType: PartnerType.EXCHANGE,
        status: PartnerStatus.ACTIVE,
        apiConsumerEnabled: true,
        dataPartnerEnabled: false,
        fullAttestationPartnerEnabled: false,
        webhooksEnabled: false,
        batchVerificationEnabled: true,
        auditExportsEnabled: false,
        sandboxEnabled: true,
        productionEnabled: false,
        onboardingStage: PartnerOnboardingStage.API_ACCESS_READY,
      },
    });
    createdPartnerIds.add(partner.id);

    const generatedCredential = generateApiCredential();
    await prismaClient.partnerApiCredential.create({
      data: {
        partnerId: partner.id,
        label: 'Coverage credential',
        keyPrefix: generatedCredential.keyPrefix,
        secretHash: generatedCredential.secretHash,
        scopes,
        status: PartnerStatus.ACTIVE,
      },
    });

    return {
      partnerId: partner.id,
      secret: generatedCredential.secret,
    };
  }

  async function ensureStablecoinCorridor(params: {
    chainSlug: string;
    chainDisplayName: string;
    assetCode: string;
    assetSymbol: string;
    assetDisplayName: string;
    contractAddress: string;
  }) {
    const existingCorridor = await prismaClient.assetNetwork.findFirst({
      where: {
        chain: {
          slug: params.chainSlug,
        },
        asset: {
          OR: [{ code: params.assetCode }, { symbol: params.assetSymbol }],
        },
      },
      select: {
        id: true,
      },
    });

    if (existingCorridor) {
      return prismaClient.assetNetwork.update({
        where: {
          id: existingCorridor.id,
        },
        data: {
          isActive: true,
          chain: {
            update: {
              displayName: params.chainDisplayName,
              family: ChainFamily.EVM,
              isActive: true,
            },
          },
          asset: {
            update: {
              symbol: params.assetSymbol,
              displayName: params.assetDisplayName,
              isActive: true,
            },
          },
        },
      });
    }

    const chain = await prismaClient.chain.upsert({
      where: {
        slug: params.chainSlug,
      },
      update: {
        displayName: params.chainDisplayName,
        family: ChainFamily.EVM,
        isActive: true,
      },
      create: {
        slug: params.chainSlug,
        displayName: params.chainDisplayName,
        family: ChainFamily.EVM,
      },
    });
    const asset = await prismaClient.asset.upsert({
      where: {
        code: params.assetCode,
      },
      update: {
        symbol: params.assetSymbol,
        displayName: params.assetDisplayName,
        isActive: true,
      },
      create: {
        code: params.assetCode,
        symbol: params.assetSymbol,
        displayName: params.assetDisplayName,
      },
    });
    const contractAddressNormalized = params.contractAddress.toLowerCase();

    return prismaClient.assetNetwork.upsert({
      where: {
        assetId_chainId_contractAddressNormalized: {
          assetId: asset.id,
          chainId: chain.id,
          contractAddressNormalized,
        },
      },
      update: {
        standard: TokenStandard.ERC20,
        contractAddressRaw: params.contractAddress,
        decimals: 6,
        isActive: true,
      },
      create: {
        assetId: asset.id,
        chainId: chain.id,
        standard: TokenStandard.ERC20,
        contractAddressRaw: params.contractAddress,
        contractAddressNormalized,
        decimals: 6,
      },
    });
  }
});

function readApiObject<T>(value: unknown) {
  const envelope = value as ApiEnvelope<T>;

  return envelope.data;
}

function readApiArray<T>(value: unknown) {
  return readApiObject<T[]>(value);
}

function createUniqueSuffix() {
  return randomBytes(6).toString('hex');
}
