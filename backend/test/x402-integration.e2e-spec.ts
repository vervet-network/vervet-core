import { INestApplication } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { PrismaPg } from '@prisma/adapter-pg';
import {
  ChainFamily,
  DestinationStatus,
  IdentifierKind,
  IdentifierStatus,
  IdentifierVisibility,
  PartnerStatus,
  PartnerType,
  PrismaClient,
  RecipientStatus,
  TokenStandard,
} from '@prisma/client';
import { randomBytes } from 'node:crypto';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { buildBlindIndex } from '../src/common/security/blind-index.util';
import { generateApiCredential } from '../src/partners/api-credential.util';

interface ApiEnvelope<T> {
  data: T;
  status: true;
}

const databaseUrl =
  'postgresql://postgres:postgres@localhost:54329/vervet_network?schema=public';
const adminApiToken = 'x402-integration-admin-token';
const webhookSigningMasterSecret = 'x402-integration-webhook-secret';

describe('x402 integration adapter (e2e)', () => {
  let app: INestApplication<App>;
  let prismaClient: PrismaClient;
  const createdPartnerIds = new Set<string>();

  beforeAll(async () => {
    process.env.DATABASE_URL = databaseUrl;
    process.env.ADMIN_API_TOKEN = adminApiToken;
    process.env.WEBHOOK_SIGNING_MASTER_SECRET = webhookSigningMasterSecret;
    process.env.BLIND_INDEX_MASTER_SECRET = webhookSigningMasterSecret;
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
    if (createdPartnerIds.size > 0) {
      await prismaClient.partner.deleteMany({
        where: {
          id: {
            in: Array.from(createdPartnerIds),
          },
        },
      });
    }

    if (app) {
      await app.close();
    }

    if (prismaClient) {
      await prismaClient.$disconnect();
    }
  });

  it('verifies an x402 payment requirement payTo address before accepting payment', async () => {
    const requester = await createRequesterPartner();
    const baseUsdcNetwork = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x7777777777777777777777777777777777777777';
    const recipientIdentifier = `x402-${createUniqueSuffix()}@merchant`;

    await createAttestedDestination({
      assetNetworkId: baseUsdcNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/integrations/x402/payments/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `x402-${createUniqueSuffix()}`)
      .send({
        recipientIdentifier,
        asset: 'USDC',
        clientReference: 'x402-payment-1',
        paymentRequirements: {
          scheme: 'exact',
          network: 'eip155:8453',
          payTo: destinationAddress,
          maxAmountRequired: '1000000',
          resource: 'https://merchant.example/api/premium',
        },
      })
      .expect(201);

    const payload = readApiObject<{
      integration: string;
      protocol: string;
      verificationType: string;
      scheme: string;
      network: string;
      chain: string;
      asset: string;
      payTo: string;
      amount: string;
      resource: string;
      readyToAcceptPayment: boolean;
      recommendation: string;
      verification: {
        verified: boolean;
        match: boolean;
        recommendation: string;
      };
      x402: {
        networkMapping: {
          chainSlug: string;
          ecosystem: string;
        };
        paymentRequirement: {
          scheme: string;
          network: string;
          payTo: string;
          asset: string;
          amount: string;
          resource: string;
        };
        nextAction: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        integration: 'X402',
        protocol: 'x402',
        verificationType: 'PAYMENT_RECIPIENT',
        scheme: 'exact',
        network: 'eip155:8453',
        chain: 'base',
        asset: 'USDC',
        payTo: destinationAddress,
        amount: '1000000',
        resource: 'https://merchant.example/api/premium',
        readyToAcceptPayment: true,
        recommendation: 'accept_x402_payment',
      }),
    );
    expect(payload.verification).toEqual(
      expect.objectContaining({
        verified: true,
        match: true,
        recommendation: 'safe_to_send',
      }),
    );
    expect(payload.x402.networkMapping).toEqual(
      expect.objectContaining({
        chainSlug: 'base',
        ecosystem: 'EVM',
      }),
    );
    expect(payload.x402.paymentRequirement).toEqual({
      scheme: 'exact',
      network: 'eip155:8453',
      payTo: destinationAddress,
      asset: 'USDC',
      amount: '1000000',
      resource: 'https://merchant.example/api/premium',
    });
    expect(payload.x402.nextAction).toBe('verify_or_settle_payment_payload');
  });

  it('rejects an x402 payment requirement when payTo does not match the recipient', async () => {
    const requester = await createRequesterPartner();
    const baseUsdcNetwork = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x8888888888888888888888888888888888888888';
    const submittedPayTo = '0x9999999999999999999999999999999999999999';
    const recipientIdentifier = `x402-mismatch-${createUniqueSuffix()}@merchant`;

    await createAttestedDestination({
      assetNetworkId: baseUsdcNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/integrations/x402/payments/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `x402-mismatch-${createUniqueSuffix()}`)
      .send({
        recipientIdentifier,
        network: 'eip155:8453',
        asset: 'USDC',
        payTo: submittedPayTo,
        paymentPayload: {
          scheme: 'exact',
          network: 'eip155:8453',
        },
      })
      .expect(201);

    const payload = readApiObject<{
      readyToAcceptPayment: boolean;
      recommendation: string;
      verification: {
        verified: boolean;
        match: boolean;
        riskLevel: string;
        flags: string[];
      };
      x402: {
        nextAction: string;
      };
    }>(response.body as unknown);

    expect(payload.readyToAcceptPayment).toBe(false);
    expect(payload.recommendation).toBe('do_not_send');
    expect(payload.verification).toEqual(
      expect.objectContaining({
        verified: false,
        match: false,
        riskLevel: 'HIGH',
      }),
    );
    expect(payload.verification.flags).toContain('ADDRESS_MISMATCH');
    expect(payload.x402.nextAction).toBe(
      'reject_or_refresh_payment_requirement',
    );
  });

  it('rejects conflicting x402 network values', async () => {
    const requester = await createRequesterPartner();

    await request(app.getHttpServer())
      .post('/v1/integrations/x402/payments/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        recipientIdentifier: `x402-conflict-${createUniqueSuffix()}@merchant`,
        network: 'eip155:8453',
        asset: 'USDC',
        payTo: '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        paymentRequirements: {
          scheme: 'exact',
          network: 'eip155:137',
          payTo: '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        },
      })
      .expect(400);
  });

  async function createRequesterPartner() {
    const generatedCredential = generateApiCredential();
    const partner = await prismaClient.partner.create({
      data: {
        slug: `x402-requester-${createUniqueSuffix()}`,
        displayName: 'x402 Integration Requester',
        partnerType: PartnerType.PAYMENT_PROCESSOR,
        status: PartnerStatus.ACTIVE,
        apiConsumerEnabled: true,
        dataPartnerEnabled: false,
        fullAttestationPartnerEnabled: false,
        sandboxEnabled: true,
        productionEnabled: false,
        apiCredentials: {
          create: {
            label: 'x402 payment verification test',
            keyPrefix: generatedCredential.keyPrefix,
            secretHash: generatedCredential.secretHash,
            scopes: ['resolution:read'],
          },
        },
      },
      select: {
        id: true,
      },
    });
    createdPartnerIds.add(partner.id);

    return {
      partnerId: partner.id,
      secret: generatedCredential.secret,
    };
  }

  async function createAttestedDestination(params: {
    assetNetworkId: string;
    address: string;
    recipientIdentifier: string;
  }) {
    const partner = await prismaClient.partner.create({
      data: {
        slug: `x402-data-${createUniqueSuffix()}`,
        displayName: 'x402 Integration Data Partner',
        partnerType: PartnerType.WALLET,
        status: PartnerStatus.ACTIVE,
        apiConsumerEnabled: false,
        dataPartnerEnabled: true,
        fullAttestationPartnerEnabled: true,
        sandboxEnabled: true,
        productionEnabled: false,
      },
      select: {
        id: true,
      },
    });
    createdPartnerIds.add(partner.id);

    const recipient = await prismaClient.recipient.create({
      data: {
        partnerId: partner.id,
        externalRecipientId: `x402-recipient-${createUniqueSuffix()}`,
        displayName: 'x402 Demo Recipient',
        status: RecipientStatus.ACTIVE,
      },
    });

    await prismaClient.recipientIdentifier.create({
      data: {
        partnerId: partner.id,
        recipientId: recipient.id,
        kind: IdentifierKind.PARTNER_HANDLE,
        rawValue: params.recipientIdentifier,
        normalizedValue: params.recipientIdentifier.toLowerCase(),
        status: IdentifierStatus.ACTIVE,
        visibility: IdentifierVisibility.RESOLVABLE,
        isPrimary: true,
      },
    });

    const addressNormalized = params.address.toLowerCase();

    await prismaClient.recipientDestination.create({
      data: {
        recipientId: recipient.id,
        assetNetworkId: params.assetNetworkId,
        addressRaw: params.address,
        addressNormalized,
        addressNormalizedBlindIndex: buildBlindIndex(
          addressNormalized,
          webhookSigningMasterSecret,
        ),
        status: DestinationStatus.ACTIVE,
        isDefault: true,
        effectiveFrom: new Date(),
        memoValue: '',
      },
    });
  }

  async function ensureUsdcCorridor(params: {
    chainSlug: string;
    chainDisplayName: string;
    contractAddress: string;
  }) {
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
        code: 'usdc',
      },
      update: {
        symbol: 'USDC',
        displayName: 'USD Coin',
        isActive: true,
      },
      create: {
        code: 'usdc',
        symbol: 'USDC',
        displayName: 'USD Coin',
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
      select: {
        id: true,
      },
    });
  }
});

function createUniqueSuffix() {
  return randomBytes(6).toString('hex');
}

function readApiObject<T>(value: unknown) {
  const envelope = value as ApiEnvelope<T>;

  return envelope.data;
}
