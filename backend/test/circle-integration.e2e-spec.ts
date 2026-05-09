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
import { generateApiCredential } from '../src/partners/api-credential.util';

interface ApiEnvelope<T> {
  data: T;
  status: true;
}

const databaseUrl =
  'postgresql://postgres:postgres@localhost:54329/vervet_network?schema=public';
const adminApiToken = 'circle-integration-admin-token';
const webhookSigningMasterSecret = 'circle-integration-webhook-secret';

describe('Circle integration adapter (e2e)', () => {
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

  it('verifies a Bridge Kit pre-send transfer through the generic Vervet corridor model', async () => {
    const requester = await createRequesterPartner();
    const sourceNetwork = await ensureUsdcCorridor({
      chainSlug: 'ethereum',
      chainDisplayName: 'Ethereum',
      contractAddress: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    });
    const destinationNetwork = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x1111111111111111111111111111111111111111';
    const recipientIdentifier = `recipient-${createUniqueSuffix()}@wallet`;

    await createAttestedDestination({
      assetNetworkId: destinationNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/integrations/circle/pre-send-verification')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `circle-${createUniqueSuffix()}`)
      .send({
        product: 'BRIDGE_KIT',
        sourceChain: sourceNetwork.chain.slug,
        destinationChain: 'Base Mainnet',
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        amount: '25.50',
        clientReference: 'bridge-kit-demo-1',
      })
      .expect(201);

    const payload = readApiObject<{
      product: string;
      transferType: string;
      sourceChain: string;
      destinationChain: string;
      asset: string;
      readyToInitiate: boolean;
      recommendation: string;
      verification: {
        verified: boolean;
        match: boolean;
        platform: string | null;
        recommendation: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        product: 'BRIDGE_KIT',
        transferType: 'CROSS_CHAIN_USDC',
        sourceChain: 'ethereum',
        destinationChain: 'base',
        asset: 'USDC',
        readyToInitiate: true,
        recommendation: 'initiate_circle_transfer',
      }),
    );
    expect(payload.verification).toEqual(
      expect.objectContaining({
        verified: true,
        match: true,
        recommendation: 'safe_to_send',
      }),
    );

    const bridgeKitResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/bridge-kit/transfers')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `bridge-kit-${createUniqueSuffix()}`)
      .send({
        sourceChain: sourceNetwork.chain.slug,
        destinationChain: destinationNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        amount: '25.50',
        mode: 'PREPARE',
        bridgeConfig: {
          transferSpeed: 'FAST',
          maxFee: '0.25',
        },
        clientReference: 'bridge-kit-demo-1',
      })
      .expect(201);

    const bridgeKitPayload = readApiObject<{
      product: string;
      readyToInitiate: boolean;
      bridgeKit: {
        plan: {
          packageName: string;
          adapterPackageName: string;
          method: string;
          mode: string;
          params: {
            amount: string;
            token: string;
            from: {
              adapter: string;
              chain: string;
              address: string;
            };
            to: {
              adapter: string;
              chain: string;
              address: string;
              recipientAddress: string;
            };
            config: {
              transferSpeed: string;
              maxFee: string;
            };
          };
        };
        operation: {
          status: string;
          result: unknown;
        };
      };
    }>(bridgeKitResponse.body as unknown);

    expect(bridgeKitPayload).toEqual(
      expect.objectContaining({
        product: 'BRIDGE_KIT',
        readyToInitiate: true,
      }),
    );
    expect(bridgeKitPayload.bridgeKit.plan).toEqual(
      expect.objectContaining({
        packageName: '@circle-fin/app-kit',
        adapterPackageName: '@circle-fin/adapter-circle-wallets',
        method: 'bridge',
        mode: 'PREPARE',
      }),
    );
    expect(bridgeKitPayload.bridgeKit.plan.params.amount).toBe('25.50');
    expect(bridgeKitPayload.bridgeKit.plan.params.token).toBe('USDC');
    expect(bridgeKitPayload.bridgeKit.plan.params.from.chain).toBe('Ethereum');
    expect(bridgeKitPayload.bridgeKit.plan.params.from.address).toBe(
      '<source-wallet-address>',
    );
    expect(bridgeKitPayload.bridgeKit.plan.params.to.chain).toBe('Base');
    expect(bridgeKitPayload.bridgeKit.plan.params.to.address).toBe(
      destinationAddress,
    );
    expect(bridgeKitPayload.bridgeKit.plan.params.to.recipientAddress).toBe(
      destinationAddress,
    );
    expect(bridgeKitPayload.bridgeKit.plan.params.config).toEqual({
      transferSpeed: 'FAST',
      maxFee: '0.25',
    });
    expect(bridgeKitPayload.bridgeKit.operation).toEqual({
      status: 'NOT_RUN',
      result: null,
    });

    const cctpResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/cctp/transfers')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `cctp-${createUniqueSuffix()}`)
      .send({
        sourceChain: sourceNetwork.chain.slug,
        destinationChain: destinationNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        amount: '25.50',
        finality: 'FAST',
        maxFee: '500',
        clientReference: 'cctp-demo-1',
      })
      .expect(201);

    const cctpPayload = readApiObject<{
      product: string;
      readyToInitiate: boolean;
      cctp: {
        protocol: string;
        sourceDomain: {
          domain: number;
          chainSlug: string;
        };
        destinationDomain: {
          domain: number;
          chainSlug: string;
        };
        verifiedRecipientAddress: string;
        encodedMintRecipient: string;
        sourceBurnToken: string;
        minFinalityThreshold: number;
        maxFee: string;
        sdkReadyPayload: {
          tokenMessengerV2: {
            method: string;
            contractAddress: string;
            params: {
              amount: string;
              destinationDomain: number;
              mintRecipient: string;
              burnToken: string;
              maxFee: string;
              minFinalityThreshold: number;
            };
          };
          irisApi: {
            host: string;
            feePath: string;
            messagesPath: string;
          };
          messageTransmitterV2: {
            method: string;
            contractAddress: string;
          };
        };
      };
    }>(cctpResponse.body as unknown);

    expect(cctpPayload.product).toBe('CCTP');
    expect(cctpPayload.readyToInitiate).toBe(true);
    expect(cctpPayload.cctp.protocol).toBe('CCTP_V2');
    expect(cctpPayload.cctp.sourceDomain).toEqual(
      expect.objectContaining({
        chainSlug: 'ethereum',
        domain: 0,
      }),
    );
    expect(cctpPayload.cctp.destinationDomain).toEqual(
      expect.objectContaining({
        chainSlug: 'base',
        domain: 6,
      }),
    );
    expect(cctpPayload.cctp.verifiedRecipientAddress).toBe(destinationAddress);
    expect(cctpPayload.cctp.encodedMintRecipient).toBe(
      `0x${destinationAddress.slice(2).padStart(64, '0')}`,
    );
    expect(cctpPayload.cctp.sourceBurnToken).toBe(
      '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    );
    expect(cctpPayload.cctp.minFinalityThreshold).toBe(1000);
    expect(cctpPayload.cctp.maxFee).toBe('500');
    expect(cctpPayload.cctp.sdkReadyPayload.tokenMessengerV2).toEqual(
      expect.objectContaining({
        method: 'depositForBurn',
        contractAddress: '0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d',
      }),
    );
    expect(cctpPayload.cctp.sdkReadyPayload.tokenMessengerV2.params).toEqual(
      expect.objectContaining({
        amount: '25.50',
        destinationDomain: 6,
        mintRecipient: cctpPayload.cctp.encodedMintRecipient,
        burnToken: cctpPayload.cctp.sourceBurnToken,
        maxFee: '500',
        minFinalityThreshold: 1000,
      }),
    );
    expect(cctpPayload.cctp.sdkReadyPayload.irisApi).toEqual({
      host: 'https://iris-api.circle.com',
      feePath: '/v2/burn/USDC/fees/0/6',
      messagesPath: '/v2/messages/0?transactionHash=<burnTxHash>',
    });
    expect(cctpPayload.cctp.sdkReadyPayload.messageTransmitterV2).toEqual(
      expect.objectContaining({
        method: 'receiveMessage',
        contractAddress: '0x81D40F21F12A8F0E3252Bccb954D722d4c464B64',
      }),
    );
  });

  it('verifies EURC destinations through the generic Vervet verification flow', async () => {
    const requester = await createRequesterPartner();
    const eurcNetwork = await ensureEurcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42',
    });
    const destinationAddress = '0x2222222222222222222222222222222222222222';
    const recipientIdentifier = `eurc-${createUniqueSuffix()}@wallet`;

    await createAttestedDestination({
      assetNetworkId: eurcNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/resolution/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        recipientIdentifier,
        chain: 'Base Mainnet',
        asset: 'EURC',
        address: destinationAddress,
      })
      .expect(201);

    const payload = readApiObject<{
      verified: boolean;
      match: boolean;
      recommendation: string;
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        verified: true,
        match: true,
        recommendation: 'safe_to_send',
      }),
    );
  });

  async function createRequesterPartner() {
    const generatedCredential = generateApiCredential();
    const partner = await prismaClient.partner.create({
      data: {
        slug: `circle-requester-${createUniqueSuffix()}`,
        displayName: 'Circle Integration Requester',
        partnerType: PartnerType.PAYMENT_PROCESSOR,
        status: PartnerStatus.ACTIVE,
        apiConsumerEnabled: true,
        dataPartnerEnabled: false,
        fullAttestationPartnerEnabled: false,
        sandboxEnabled: true,
        productionEnabled: false,
        apiCredentials: {
          create: {
            label: 'Circle pre-send test',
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
        slug: `circle-data-${createUniqueSuffix()}`,
        displayName: 'Circle Integration Data Partner',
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
        externalRecipientId: `circle-recipient-${createUniqueSuffix()}`,
        displayName: 'Circle Demo Recipient',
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

    await prismaClient.recipientDestination.create({
      data: {
        recipientId: recipient.id,
        assetNetworkId: params.assetNetworkId,
        addressRaw: params.address,
        addressNormalized: params.address.toLowerCase(),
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
    return ensureStablecoinCorridor({
      ...params,
      assetCode: 'usdc',
      assetSymbol: 'USDC',
      assetDisplayName: 'USD Coin',
    });
  }

  async function ensureEurcCorridor(params: {
    chainSlug: string;
    chainDisplayName: string;
    contractAddress: string;
  }) {
    return ensureStablecoinCorridor({
      ...params,
      assetCode: 'eurc',
      assetSymbol: 'EURC',
      assetDisplayName: 'EURC',
    });
  }

  async function ensureStablecoinCorridor(params: {
    chainSlug: string;
    chainDisplayName: string;
    contractAddress: string;
    assetCode: string;
    assetSymbol: string;
    assetDisplayName: string;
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
      select: {
        id: true,
        chain: {
          select: {
            slug: true,
          },
        },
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
