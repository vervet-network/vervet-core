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
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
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
const adminApiToken = 'circle-integration-admin-token';
const webhookSigningMasterSecret = 'circle-integration-webhook-secret';
const encryptedSubmissionMasterSecret = 'test-webhook-signing-secret';

describe('Circle integration adapter (e2e)', () => {
  let app: INestApplication<App>;
  let prismaClient: PrismaClient;
  const createdPartnerIds = new Set<string>();

  beforeAll(async () => {
    process.env.DATABASE_URL = databaseUrl;
    process.env.ADMIN_API_TOKEN = adminApiToken;
    process.env.WEBHOOK_SIGNING_MASTER_SECRET = webhookSigningMasterSecret;
    process.env.ENCRYPTED_SUBMISSION_MASTER_SECRET =
      encryptedSubmissionMasterSecret;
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
      await prismaClient.circleIntegrationEvent.deleteMany({
        where: {
          partnerId: {
            in: Array.from(createdPartnerIds),
          },
        },
      });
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
      coverageDecision: {
        source: {
          status: string;
          rail: string;
          circleProduct: string;
        };
        destination: {
          status: string;
          rail: string;
          circleProduct: string;
        };
      };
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
        coverageDecision: {
          source: expect.objectContaining({
            status: 'supported',
            rail: 'CIRCLE',
            circleProduct: 'BRIDGE_KIT',
          }) as unknown,
          destination: expect.objectContaining({
            status: 'supported',
            rail: 'CIRCLE',
            circleProduct: 'BRIDGE_KIT',
          }) as unknown,
        },
      }),
    );
    expect(payload.verification).toEqual(
      expect.objectContaining({
        verified: true,
        match: true,
        recommendation: 'safe_to_send',
      }),
    );

    const usageSourceLog =
      await prismaClient.resolutionRequest.findFirstOrThrow({
        where: {
          requesterPartnerId: requester.partnerId,
        },
        orderBy: {
          requestedAt: 'desc',
        },
      });
    expect(usageSourceLog.sourceProductArea).toBe('INTEGRATION');
    expect(usageSourceLog.sourcePaymentRail).toBe('CIRCLE');
    expect(usageSourceLog.sourceIntegration).toBe('CIRCLE');
    expect(usageSourceLog.sourceIntentType).toBe('BRIDGE_KIT');

    const bridgeKitIdempotencyKey = `bridge-kit-${createUniqueSuffix()}`;
    const bridgeKitResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/bridge-kit/transfers')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', bridgeKitIdempotencyKey)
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

    const bridgeKitEvent =
      await prismaClient.circleIntegrationEvent.findFirstOrThrow({
        where: {
          partnerId: requester.partnerId,
          product: 'BRIDGE_KIT',
          eventType: 'BRIDGE_KIT_TRANSFER',
        },
        orderBy: {
          createdAt: 'desc',
        },
        select: {
          amount: true,
          amountCiphertext: true,
          clientReference: true,
          clientReferenceCiphertext: true,
          idempotencyKey: true,
          idempotencyKeyCiphertext: true,
          metadata: true,
          metadataCiphertext: true,
        },
      });

    expect(bridgeKitEvent).toEqual(
      expect.objectContaining({
        amount: null,
        clientReference: null,
        idempotencyKey: null,
        metadata: null,
      }),
    );
    expect(bridgeKitEvent.amountCiphertext).toMatch(/^encv1:/u);
    expect(bridgeKitEvent.clientReferenceCiphertext).toMatch(/^encv1:/u);
    expect(bridgeKitEvent.idempotencyKeyCiphertext).toMatch(/^encv1:/u);
    expect(bridgeKitEvent.metadataCiphertext).toMatch(/^encv1:/u);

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

    const analyticsResponse = await request(app.getHttpServer())
      .get('/v1/integrations/circle/analytics?days=30')
      .set('Authorization', `Bearer ${requester.secret}`)
      .expect(200);

    const analyticsPayload = readApiObject<{
      funnel: {
        totalEvents: number;
        readyToInitiateEvents: number;
        byProduct: Array<{
          key: string;
          count: number;
        }>;
        byEventType: Array<{
          key: string;
          count: number;
        }>;
        byCorridor: Array<{
          sourceChain: string;
          destinationChain: string;
          asset: string;
          count: number;
          readyToInitiateCount: number;
        }>;
      };
    }>(analyticsResponse.body as unknown);

    expect(analyticsPayload.funnel.totalEvents).toBeGreaterThanOrEqual(3);
    expect(
      analyticsPayload.funnel.readyToInitiateEvents,
    ).toBeGreaterThanOrEqual(3);
    expect(analyticsPayload.funnel.byProduct).toContainEqual(
      expect.objectContaining({
        key: 'BRIDGE_KIT',
      }),
    );
    expect(analyticsPayload.funnel.byProduct).toContainEqual(
      expect.objectContaining({
        key: 'CCTP',
      }),
    );
    expect(analyticsPayload.funnel.byEventType).toContainEqual(
      expect.objectContaining({
        key: 'PRE_SEND_VERIFICATION',
      }),
    );
    expect(analyticsPayload.funnel.byEventType).toContainEqual(
      expect.objectContaining({
        key: 'BRIDGE_KIT_TRANSFER',
      }),
    );
    expect(analyticsPayload.funnel.byEventType).toContainEqual(
      expect.objectContaining({
        key: 'CCTP_TRANSFER',
      }),
    );

    const corridorAnalytics = analyticsPayload.funnel.byCorridor.find(
      (entry) =>
        entry.sourceChain === 'ethereum' &&
        entry.destinationChain === 'base' &&
        entry.asset === 'USDC',
    );

    expect(corridorAnalytics?.count).toBeGreaterThanOrEqual(3);
    expect(corridorAnalytics?.readyToInitiateCount).toBeGreaterThanOrEqual(3);
  });

  it('accepts encrypted recipient and destination fields on direct Circle wrappers', async () => {
    const requester = await createRequesterPartner({
      enableEncryptedSubmission: true,
    });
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
    const destinationAddress = '0x7777777777777777777777777777777777777777';
    const recipientIdentifier = `circle-encrypted-${createUniqueSuffix()}@wallet`;

    await createAttestedDestination({
      assetNetworkId: destinationNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const cctpResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/cctp/transfers')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `circle-encrypted-cctp-${createUniqueSuffix()}`)
      .send({
        sourceChain: sourceNetwork.chain.slug,
        destinationChain: destinationNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifierEncrypted: encryptField(recipientIdentifier),
        destinationAddressEncrypted: encryptField(destinationAddress),
        amount: '3.50',
        finality: 'FAST',
      })
      .expect(201);

    const cctpPayload = readApiObject<{
      readyToInitiate: boolean;
      cctp: {
        verifiedRecipientAddress: string;
      };
      verification: {
        verified: boolean;
        match: boolean;
      };
    }>(cctpResponse.body as unknown);

    expect(cctpPayload.readyToInitiate).toBe(true);
    expect(cctpPayload.cctp.verifiedRecipientAddress).toBe(destinationAddress);
    expect(cctpPayload.verification).toEqual(
      expect.objectContaining({
        verified: true,
        match: true,
      }),
    );

    const walletsResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/wallets/transfers')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set(
        'Idempotency-Key',
        `circle-encrypted-wallets-${createUniqueSuffix()}`,
      )
      .send({
        chain: destinationNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifierEncrypted: encryptField(recipientIdentifier),
        destinationAddressEncrypted: encryptField(destinationAddress),
        walletId: 'wallet-encrypted-1',
        amount: '3.50',
      })
      .expect(201);

    const walletsPayload = readApiObject<{
      readyToInitiate: boolean;
      wallets: {
        verifiedRecipientAddress: string;
        apiReadyPayload: {
          body: {
            destinationAddress: string;
          };
        };
      };
    }>(walletsResponse.body as unknown);

    expect(walletsPayload.readyToInitiate).toBe(true);
    expect(walletsPayload.wallets.verifiedRecipientAddress).toBe(
      destinationAddress,
    );
    expect(walletsPayload.wallets.apiReadyPayload.body.destinationAddress).toBe(
      destinationAddress,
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

    const analyticsResponse = await request(app.getHttpServer())
      .get('/v1/integrations/circle/analytics?days=30')
      .set('Authorization', `Bearer ${requester.secret}`)
      .expect(200);

    const analyticsPayload = readApiObject<{
      integration: string;
      volume: {
        total: number;
        verified: number;
      };
      byAsset: Array<{
        key: string;
        count: number;
      }>;
      coverage: {
        cctp: {
          activeChainCount: number;
          directedCorridorCount: number;
        };
        bridgeKit: {
          activeChainCount: number;
          directedCorridorCount: number;
        };
        eurc: {
          activeChainCount: number;
          transferWrapperStatus: string;
        };
      };
    }>(analyticsResponse.body as unknown);

    expect(analyticsPayload.integration).toBe('CIRCLE');
    expect(analyticsPayload.volume.total).toBeGreaterThanOrEqual(1);
    expect(analyticsPayload.volume.verified).toBeGreaterThanOrEqual(1);
    const eurcAnalytics = analyticsPayload.byAsset.find(
      (entry) => entry.key === 'EURC',
    );

    expect(eurcAnalytics?.count).toBeGreaterThanOrEqual(1);
    expect(analyticsPayload.coverage.cctp.activeChainCount).toBeGreaterThan(0);
    expect(
      analyticsPayload.coverage.cctp.directedCorridorCount,
    ).toBeGreaterThan(0);
    expect(
      analyticsPayload.coverage.bridgeKit.activeChainCount,
    ).toBeGreaterThan(0);
    expect(analyticsPayload.coverage.eurc.activeChainCount).toBeGreaterThan(0);
    expect(analyticsPayload.coverage.eurc.transferWrapperStatus).toBe(
      'VERIFICATION_ONLY',
    );
  });

  it('verifies Tron USDT destinations through the generic Vervet verification flow', async () => {
    const requester = await createRequesterPartner();
    const usdtNetwork = await ensureStablecoinCorridor({
      chainSlug: 'tron',
      chainDisplayName: 'Tron',
      chainFamily: ChainFamily.TRON,
      contractAddress: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
      tokenStandard: TokenStandard.TRC20,
      assetCode: 'usdt',
      assetSymbol: 'USDT',
      assetDisplayName: 'Tether USD',
    });
    const destinationAddress = 'TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj';
    const recipientIdentifier = `tron-usdt-${createUniqueSuffix()}@wallet`;

    await createAttestedDestination({
      assetNetworkId: usdtNetwork.id,
      address: destinationAddress,
      addressNormalized: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/resolution/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        recipientIdentifier,
        chain: 'TRC20',
        asset: 'USDT',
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

  it('prepares Arc Testnet Circle plans through same-environment testnet corridors', async () => {
    const requester = await createRequesterPartner();
    const sourceNetwork = await ensureUsdcCorridor({
      chainSlug: 'base-sepolia',
      chainDisplayName: 'Base Sepolia',
      contractAddress: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
    });
    const destinationNetwork = await ensureUsdcCorridor({
      chainSlug: 'arc-testnet',
      chainDisplayName: 'Arc Testnet',
      contractAddress: '0x3600000000000000000000000000000000000000',
    });
    const destinationAddress = '0x3333333333333333333333333333333333333333';
    const recipientIdentifier = `arc-${createUniqueSuffix()}@wallet`;

    await createAttestedDestination({
      assetNetworkId: destinationNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const bridgeKitResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/bridge-kit/transfers')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `arc-bridge-kit-${createUniqueSuffix()}`)
      .send({
        sourceChain: sourceNetwork.chain.slug,
        destinationChain: 'Arc',
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        amount: '10',
        mode: 'PREPARE',
      })
      .expect(201);

    const bridgeKitPayload = readApiObject<{
      sourceChain: string;
      destinationChain: string;
      bridgeKit: {
        plan: {
          params: {
            from: {
              chain: string;
            };
            to: {
              chain: string;
            };
          };
        };
      };
    }>(bridgeKitResponse.body as unknown);

    expect(bridgeKitPayload.sourceChain).toBe('base-sepolia');
    expect(bridgeKitPayload.destinationChain).toBe('arc-testnet');
    expect(bridgeKitPayload.bridgeKit.plan.params.from.chain).toBe(
      'Base_Sepolia',
    );
    expect(bridgeKitPayload.bridgeKit.plan.params.to.chain).toBe('Arc_Testnet');

    const cctpResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/cctp/transfers')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `arc-cctp-${createUniqueSuffix()}`)
      .send({
        sourceChain: sourceNetwork.chain.slug,
        destinationChain: destinationNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        amount: '10',
        finality: 'FAST',
      })
      .expect(201);

    const cctpPayload = readApiObject<{
      sourceChain: string;
      destinationChain: string;
      cctp: {
        sourceDomain: {
          domain: number;
          environment: string;
        };
        destinationDomain: {
          domain: number;
          environment: string;
        };
        sourceBurnToken: string;
        sdkReadyPayload: {
          tokenMessengerV2: {
            contractAddress: string;
            params: {
              destinationDomain: number;
            };
          };
          messageTransmitterV2: {
            contractAddress: string;
          };
        };
      };
    }>(cctpResponse.body as unknown);

    expect(cctpPayload.sourceChain).toBe('base-sepolia');
    expect(cctpPayload.destinationChain).toBe('arc-testnet');
    expect(cctpPayload.cctp.sourceDomain).toEqual(
      expect.objectContaining({
        domain: 6,
        environment: 'TESTNET',
      }),
    );
    expect(cctpPayload.cctp.destinationDomain).toEqual(
      expect.objectContaining({
        domain: 26,
        environment: 'TESTNET',
      }),
    );
    expect(cctpPayload.cctp.sourceBurnToken).toBe(
      '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
    );
    expect(
      cctpPayload.cctp.sdkReadyPayload.tokenMessengerV2.contractAddress,
    ).toBe('0x8FE6B999Dc680CcFDD5Bf7EB0974218be2542DAA');
    expect(
      cctpPayload.cctp.sdkReadyPayload.tokenMessengerV2.params
        .destinationDomain,
    ).toBe(26);
    expect(
      cctpPayload.cctp.sdkReadyPayload.messageTransmitterV2.contractAddress,
    ).toBe('0xE737e5cEBEEBa77EFE34D4aa090756590b1CE275');

    const gatewayResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/gateway/transfers')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `arc-gateway-${createUniqueSuffix()}`)
      .send({
        sourceChain: sourceNetwork.chain.slug,
        destinationChain: destinationNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        depositorAddress: '0x5555555555555555555555555555555555555555',
        amount: '10.25',
      })
      .expect(201);

    const gatewayPayload = readApiObject<{
      product: string;
      transferType: string;
      sourceChain: string;
      destinationChain: string;
      readyToInitiate: boolean;
      gateway: {
        environment: string;
        sourceDomain: {
          domain: number;
        };
        destinationDomain: {
          domain: number;
        };
        verifiedRecipientAddress: string;
        depositorAddress: string;
        valueBaseUnits: string;
        api: {
          host: string;
        };
        contracts: {
          sourceGatewayWallet: string;
          destinationGatewayMinter: string;
          sourceUsdc: string;
          destinationUsdc: string;
        };
        apiReadyPayload: {
          transfer: {
            body: Array<{
              burnIntent: {
                spec: {
                  sourceDomain: number;
                  destinationDomain: number;
                  destinationRecipient: string;
                  value: string;
                };
              };
            }>;
          };
        };
      };
    }>(gatewayResponse.body as unknown);

    expect(gatewayPayload).toEqual(
      expect.objectContaining({
        product: 'GATEWAY',
        transferType: 'UNIFIED_BALANCE_USDC',
        sourceChain: 'base-sepolia',
        destinationChain: 'arc-testnet',
        readyToInitiate: true,
      }),
    );
    expect(gatewayPayload.gateway.environment).toBe('TESTNET');
    expect(gatewayPayload.gateway.sourceDomain.domain).toBe(6);
    expect(gatewayPayload.gateway.destinationDomain.domain).toBe(26);
    expect(gatewayPayload.gateway.verifiedRecipientAddress).toBe(
      destinationAddress,
    );
    expect(gatewayPayload.gateway.depositorAddress).toBe(
      '0x5555555555555555555555555555555555555555',
    );
    expect(gatewayPayload.gateway.valueBaseUnits).toBe('10250000');
    expect(gatewayPayload.gateway.api.host).toBe(
      'https://gateway-api-testnet.circle.com',
    );
    expect(gatewayPayload.gateway.contracts).toEqual(
      expect.objectContaining({
        sourceGatewayWallet: '0x0077777d7EBA4688BDeF3E311b846F25870A19B9',
        destinationGatewayMinter: '0x0022222ABE238Cc2C7Bb1f21003F0a260052475B',
        sourceUsdc: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
        destinationUsdc: '0x3600000000000000000000000000000000000000',
      }),
    );
    expect(
      gatewayPayload.gateway.apiReadyPayload.transfer.body[0].burnIntent.spec,
    ).toEqual(
      expect.objectContaining({
        sourceDomain: 6,
        destinationDomain: 26,
        destinationRecipient: destinationAddress,
        value: '10250000',
      }),
    );

    const paymasterResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/paymaster/user-operations')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `arc-paymaster-${createUniqueSuffix()}`)
      .send({
        chain: destinationNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        senderAddress: '0x6666666666666666666666666666666666666666',
        amount: '1.50',
        entryPointVersion: 'V0_8',
      })
      .expect(201);

    const paymasterPayload = readApiObject<{
      product: string;
      chain: string;
      readyToInitiate: boolean;
      recommendation: string;
      paymaster: {
        entryPointVersion: string;
        environment: string;
        circleSymbol: string;
        paymasterContractAddress: string;
        usdcTokenAddress: string;
        verifiedRecipientAddress: string;
        valueBaseUnits: string;
        calls: Array<{
          functionName: string;
          args: [string, string];
        }>;
      };
    }>(paymasterResponse.body as unknown);

    expect(paymasterPayload).toEqual(
      expect.objectContaining({
        product: 'PAYMASTER',
        chain: 'arc-testnet',
        readyToInitiate: true,
        recommendation: 'prepare_user_operation',
      }),
    );
    expect(paymasterPayload.paymaster).toEqual(
      expect.objectContaining({
        entryPointVersion: 'V0_8',
        environment: 'TESTNET',
        circleSymbol: 'ARC-TESTNET',
        paymasterContractAddress: '0x3BA9A96eE3eFf3A69E2B18886AcF52027EFF8966',
        usdcTokenAddress: '0x3600000000000000000000000000000000000000',
        verifiedRecipientAddress: destinationAddress,
        valueBaseUnits: '1500000',
      }),
    );
    expect(paymasterPayload.paymaster.calls[0]).toEqual({
      to: '0x3600000000000000000000000000000000000000',
      functionName: 'transfer',
      args: [destinationAddress, '1500000'],
    });

    const walletsResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/wallets/transfers')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `arc-wallets-${createUniqueSuffix()}`)
      .send({
        chain: destinationNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        walletId: 'wallet-arc-1',
        amount: '2.00',
        feeLevel: 'HIGH',
      })
      .expect(201);

    const walletsPayload = readApiObject<{
      product: string;
      chain: string;
      readyToInitiate: boolean;
      wallets: {
        endpoint: {
          url: string;
        };
        circleChain: {
          circleChainCode: string;
        };
        tokenAddress: string;
        apiReadyPayload: {
          body: {
            blockchain: string;
            destinationAddress: string;
            amounts: string[];
            walletId: string;
            tokenAddress: string;
          };
        };
      };
    }>(walletsResponse.body as unknown);

    expect(walletsPayload).toEqual(
      expect.objectContaining({
        product: 'WALLETS',
        chain: 'arc-testnet',
        readyToInitiate: true,
      }),
    );
    expect(walletsPayload.wallets.endpoint.url).toBe(
      'https://api.circle.com/v1/w3s/developer/transactions/transfer',
    );
    expect(walletsPayload.wallets.circleChain.circleChainCode).toBe(
      'ARC-TESTNET',
    );
    expect(walletsPayload.wallets.tokenAddress).toBe(
      '0x3600000000000000000000000000000000000000',
    );
    expect(walletsPayload.wallets.apiReadyPayload.body).toEqual(
      expect.objectContaining({
        blockchain: 'ARC-TESTNET',
        destinationAddress,
        amounts: ['2.00'],
        walletId: 'wallet-arc-1',
        tokenAddress: '0x3600000000000000000000000000000000000000',
      }),
    );

    const contractsResponse = await request(app.getHttpServer())
      .post('/v1/integrations/circle/contracts/executions')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `arc-contracts-${createUniqueSuffix()}`)
      .send({
        chain: destinationNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        contractAddress: '0x3600000000000000000000000000000000000000',
        abiFunctionSignature: 'transfer(address,uint256)',
        abiParameters: [destinationAddress, '1000000'],
        amount: '1.00',
        walletId: 'wallet-arc-1',
      })
      .expect(201);

    const contractsPayload = readApiObject<{
      product: string;
      chain: string;
      readyToInitiate: boolean;
      contracts: {
        endpoint: {
          url: string;
        };
        circleChain: {
          circleChainCode: string;
        };
        contractAddress: string;
        verifiedRecipientAddress: string;
        apiReadyPayload: {
          body: {
            blockchain: string;
            contractAddress: string;
            abiFunctionSignature: string;
            abiParameters: string[];
            walletId: string;
          };
        };
      };
    }>(contractsResponse.body as unknown);

    expect(contractsPayload).toEqual(
      expect.objectContaining({
        product: 'CONTRACTS',
        chain: 'arc-testnet',
        readyToInitiate: true,
      }),
    );
    expect(contractsPayload.contracts.endpoint.url).toBe(
      'https://api.circle.com/v1/w3s/developer/transactions/contractExecution',
    );
    expect(contractsPayload.contracts.circleChain.circleChainCode).toBe(
      'ARC-TESTNET',
    );
    expect(contractsPayload.contracts.contractAddress).toBe(
      '0x3600000000000000000000000000000000000000',
    );
    expect(contractsPayload.contracts.verifiedRecipientAddress).toBe(
      destinationAddress,
    );
    expect(contractsPayload.contracts.apiReadyPayload.body).toEqual(
      expect.objectContaining({
        blockchain: 'ARC-TESTNET',
        contractAddress: '0x3600000000000000000000000000000000000000',
        abiFunctionSignature: 'transfer(address,uint256)',
        abiParameters: [destinationAddress, '1000000'],
        walletId: 'wallet-arc-1',
      }),
    );

    const analyticsResponse = await request(app.getHttpServer())
      .get('/v1/integrations/circle/analytics?days=30')
      .set('Authorization', `Bearer ${requester.secret}`)
      .expect(200);

    const analyticsPayload = readApiObject<{
      funnel: {
        byProduct: Array<{
          key: string;
        }>;
        byEventType: Array<{
          key: string;
        }>;
      };
      coverage: {
        gateway: {
          activeChainCount: number;
          directedCorridorCount: number;
        };
        paymaster: {
          activeChainCount: number;
        };
        wallets: {
          activeChainCount: number;
        };
        contracts: {
          activeChainCount: number;
        };
      };
    }>(analyticsResponse.body as unknown);

    for (const product of [
      'BRIDGE_KIT',
      'CCTP',
      'GATEWAY',
      'PAYMASTER',
      'WALLETS',
      'CONTRACTS',
    ]) {
      expect(analyticsPayload.funnel.byProduct).toContainEqual(
        expect.objectContaining({
          key: product,
        }),
      );
    }

    for (const eventType of [
      'BRIDGE_KIT_TRANSFER',
      'CCTP_TRANSFER',
      'GATEWAY_TRANSFER',
      'PAYMASTER_USER_OPERATION',
      'WALLETS_TRANSFER',
      'CONTRACT_EXECUTION',
    ]) {
      expect(analyticsPayload.funnel.byEventType).toContainEqual(
        expect.objectContaining({
          key: eventType,
        }),
      );
    }

    expect(analyticsPayload.coverage.gateway.activeChainCount).toBeGreaterThan(
      0,
    );
    expect(
      analyticsPayload.coverage.gateway.directedCorridorCount,
    ).toBeGreaterThan(0);
    expect(
      analyticsPayload.coverage.paymaster.activeChainCount,
    ).toBeGreaterThan(0);
    expect(analyticsPayload.coverage.wallets.activeChainCount).toBeGreaterThan(
      0,
    );
    expect(
      analyticsPayload.coverage.contracts.activeChainCount,
    ).toBeGreaterThan(0);
  });

  it('blocks Circle transfer plans that mix mainnet and testnet chains', async () => {
    const requester = await createRequesterPartner();
    const mainnetNetwork = await ensureUsdcCorridor({
      chainSlug: 'ethereum',
      chainDisplayName: 'Ethereum',
      contractAddress: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    });
    const arcNetwork = await ensureUsdcCorridor({
      chainSlug: 'arc-testnet',
      chainDisplayName: 'Arc Testnet',
      contractAddress: '0x3600000000000000000000000000000000000000',
    });
    const destinationAddress = '0x4444444444444444444444444444444444444444';
    const recipientIdentifier = `mixed-env-${createUniqueSuffix()}@wallet`;

    await createAttestedDestination({
      assetNetworkId: arcNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    await request(app.getHttpServer())
      .post('/v1/integrations/circle/pre-send-verification')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `mixed-env-${createUniqueSuffix()}`)
      .send({
        product: 'CCTP',
        sourceChain: mainnetNetwork.chain.slug,
        destinationChain: arcNetwork.chain.slug,
        asset: 'USDC',
        recipientIdentifier,
        destinationAddress,
        amount: '10',
      })
      .expect(400);
  });

  async function createRequesterPartner(
    params: {
      enableEncryptedSubmission?: boolean;
    } = {},
  ) {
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

    if (params.enableEncryptedSubmission) {
      await prismaClient.partnerSecuritySettings.create({
        data: {
          partnerId: partner.id,
          enableEncryptedSubmission: true,
        },
      });
    }

    return {
      partnerId: partner.id,
      secret: generatedCredential.secret,
    };
  }

  async function createAttestedDestination(params: {
    assetNetworkId: string;
    address: string;
    addressNormalized?: string;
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

    const addressNormalized =
      params.addressNormalized ?? params.address.toLowerCase();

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
    chainFamily?: ChainFamily;
    contractAddress: string;
    contractAddressNormalized?: string;
    tokenStandard?: TokenStandard;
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
        family: params.chainFamily ?? ChainFamily.EVM,
        isActive: true,
      },
      create: {
        slug: params.chainSlug,
        displayName: params.chainDisplayName,
        family: params.chainFamily ?? ChainFamily.EVM,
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
    const contractAddressNormalized =
      params.contractAddressNormalized ??
      (params.chainFamily === ChainFamily.TRON
        ? params.contractAddress
        : params.contractAddress.toLowerCase());

    return prismaClient.assetNetwork.upsert({
      where: {
        assetId_chainId_contractAddressNormalized: {
          assetId: asset.id,
          chainId: chain.id,
          contractAddressNormalized,
        },
      },
      update: {
        standard: params.tokenStandard ?? TokenStandard.ERC20,
        contractAddressRaw: params.contractAddress,
        decimals: 6,
        isActive: true,
      },
      create: {
        assetId: asset.id,
        chainId: chain.id,
        standard: params.tokenStandard ?? TokenStandard.ERC20,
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

function encryptField(value: string) {
  const keyId = 'test-key-1';
  const key = createHash('sha256')
    .update(
      `vervet:encrypted-submission:${keyId}:${encryptedSubmissionMasterSecret}`,
    )
    .digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(value, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return {
    alg: 'AES-256-GCM',
    keyId,
    iv: iv.toString('base64url'),
    ciphertext: Buffer.concat([ciphertext, authTag]).toString('base64url'),
  };
}
