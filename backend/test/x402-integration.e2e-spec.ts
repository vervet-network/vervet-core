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
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http';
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
const encryptedSubmissionMasterSecret = 'test-webhook-signing-secret';

describe('x402 integration adapter (e2e)', () => {
  let app: INestApplication<App>;
  let prismaClient: PrismaClient;
  let facilitatorServer: Server;
  let facilitatorBaseUrl: string;
  const createdPartnerIds = new Set<string>();
  const facilitatorRequests: Array<{
    url: string | undefined;
    body: Record<string, unknown>;
  }> = [];

  beforeAll(async () => {
    facilitatorServer = createMockFacilitatorServer(facilitatorRequests);
    facilitatorBaseUrl = await listenOnRandomPort(facilitatorServer);

    process.env.DATABASE_URL = databaseUrl;
    process.env.ADMIN_API_TOKEN = adminApiToken;
    process.env.WEBHOOK_SIGNING_MASTER_SECRET = webhookSigningMasterSecret;
    process.env.ENCRYPTED_SUBMISSION_MASTER_SECRET =
      encryptedSubmissionMasterSecret;
    process.env.BLIND_INDEX_MASTER_SECRET = webhookSigningMasterSecret;
    process.env.WEBHOOK_DELIVERY_PROCESSOR_ENABLED = 'false';
    process.env.X402_FACILITATOR_URL = facilitatorBaseUrl;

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

    if (facilitatorServer) {
      await closeServer(facilitatorServer);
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
      receipt: {
        receiptId: string;
        version: number;
        verificationType: string;
        intentType: string;
        paymentRail: string;
        recipientIdentifierHash: string;
        destinationAddressHash: string;
        destinationChain: string;
        asset: string;
        verified: boolean;
        signature: string;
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
    expect(payload.receipt).toEqual(
      expect.objectContaining({
        version: 1,
        verificationType: 'PAYMENT_RECIPIENT',
        intentType: 'X402_PAYMENT',
        paymentRail: 'X402',
        destinationChain: 'base',
        asset: 'USDC',
        verified: true,
      }),
    );
    expect(payload.receipt.receiptId).toMatch(/^vrcpt_/u);
    expect(payload.receipt.signature).toMatch(/^v1=[a-f0-9]{64}$/u);
    expect(payload.receipt.recipientIdentifierHash).not.toBe(
      recipientIdentifier,
    );
    expect(payload.receipt.destinationAddressHash).not.toBe(destinationAddress);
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
    expect(usageSourceLog.sourcePaymentRail).toBe('X402');
    expect(usageSourceLog.sourceIntegration).toBe('X402');
    expect(usageSourceLog.sourceIntentType).toBe('X402_PAYMENT');
  });

  it('returns an x402 coverage decision before accepting an unsupported asset', async () => {
    const requester = await createRequesterPartner();

    const response = await request(app.getHttpServer())
      .post('/v1/integrations/x402/payments/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        recipientIdentifier: `x402-unsupported-${createUniqueSuffix()}@merchant`,
        paymentRequirements: {
          scheme: 'exact',
          network: 'eip155:8453',
          asset: `NOPE${createUniqueSuffix()}`,
          payTo: '0x1212121212121212121212121212121212121212',
          maxAmountRequired: '1000000',
        },
      })
      .expect(201);

    const payload = readApiObject<{
      readyToAcceptPayment: boolean;
      recommendation: string;
      coverageDecision: {
        status: string;
        blocking: boolean;
        rail: string;
        chain: string;
      };
      verification: {
        verified: boolean;
        recommendation: string;
        coverageDecision: {
          status: string;
        };
      };
      x402: {
        nextAction: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        readyToAcceptPayment: false,
        recommendation: 'unsupported_asset',
        coverageDecision: expect.objectContaining({
          status: 'unsupported_asset',
          blocking: true,
          rail: 'X402',
          chain: 'base',
        }) as unknown,
      }),
    );
    expect(payload.verification).toEqual(
      expect.objectContaining({
        verified: false,
        recommendation: 'unsupported_asset',
        coverageDecision: expect.objectContaining({
          status: 'unsupported_asset',
        }) as unknown,
      }),
    );
    expect(payload.x402.nextAction).toBe(
      'reject_or_refresh_payment_requirement',
    );
  });

  it('accepts encrypted x402 recipient and payment requirement payloads', async () => {
    const requester = await createRequesterPartner({
      enableEncryptedSubmission: true,
    });
    const baseUsdcNetwork = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x9999999999999999999999999999999999990999';
    const recipientIdentifier = `x402-encrypted-${createUniqueSuffix()}@merchant`;

    await createAttestedDestination({
      assetNetworkId: baseUsdcNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/integrations/x402/payments/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        recipientIdentifierEncrypted: encryptField(recipientIdentifier),
        paymentRequirementsEncrypted: encryptField(
          JSON.stringify({
            scheme: 'exact',
            network: 'eip155:8453',
            amount: '500000',
            asset: 'USDC',
            payTo: destinationAddress,
          }),
        ),
      })
      .expect(201);

    const payload = readApiObject<{
      readyToAcceptPayment: boolean;
      recommendation: string;
      x402: {
        paymentRequirement: {
          payTo: string;
          asset: string;
          amount: string;
        };
      };
      receipt: {
        recipientIdentifierHash: string;
        destinationAddressHash: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        readyToAcceptPayment: true,
        recommendation: 'accept_x402_payment',
      }),
    );
    expect(payload.x402.paymentRequirement).toEqual(
      expect.objectContaining({
        payTo: destinationAddress,
        asset: 'USDC',
        amount: '500000',
      }),
    );
    expect(payload.receipt.recipientIdentifierHash).not.toBe(
      recipientIdentifier,
    );
    expect(payload.receipt.destinationAddressHash).not.toBe(destinationAddress);
  });

  it('exposes an agent-facing x402 wallet verification route before payment signing', async () => {
    const requester = await createRequesterPartner();
    const baseUsdcNetwork = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x1010101010101010101010101010101010101010';
    const recipientIdentifier = `x402-agent-${createUniqueSuffix()}@merchant`;

    await createAttestedDestination({
      assetNetworkId: baseUsdcNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/integrations/x402/agent-payments/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `x402-agent-${createUniqueSuffix()}`)
      .send({
        recipientIdentifier,
        asset: 'USDC',
        paymentRequirements: {
          scheme: 'exact',
          network: 'eip155:8453',
          amount: '500000',
          asset: 'USDC',
          payTo: destinationAddress,
          maxTimeoutSeconds: 60,
          extra: null,
        },
      })
      .expect(201);

    const payload = readApiObject<{
      readyToAcceptPayment: boolean;
      recommendation: string;
      chain: string;
      x402: {
        nextAction: string;
      };
      verification: {
        verified: boolean;
        match: boolean;
      };
      receipt: {
        receiptId: string;
        signature: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        readyToAcceptPayment: true,
        recommendation: 'accept_x402_payment',
        chain: 'base',
      }),
    );
    expect(payload.verification).toEqual(
      expect.objectContaining({
        verified: true,
        match: true,
      }),
    );
    expect(payload.receipt.receiptId).toMatch(/^vrcpt_/u);
    expect(payload.receipt.signature).toMatch(/^v1=[a-f0-9]{64}$/u);
    expect(payload.x402.nextAction).toBe('verify_or_settle_payment_payload');
  });

  it('verifies an x402 payment payload with the configured facilitator after Vervet payTo verification', async () => {
    facilitatorRequests.length = 0;
    const requester = await createRequesterPartner();
    const baseUsdcNetwork = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x1212121212121212121212121212121212121212';
    const recipientIdentifier = `x402-facilitator-${createUniqueSuffix()}@merchant`;
    const paymentRequirements = {
      scheme: 'exact',
      network: 'eip155:8453',
      amount: '1000000',
      asset: 'USDC',
      payTo: destinationAddress,
      maxTimeoutSeconds: 60,
      extra: null,
    };

    await createAttestedDestination({
      assetNetworkId: baseUsdcNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/integrations/x402/payments/facilitator-verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `x402-facilitator-${createUniqueSuffix()}`)
      .send({
        recipientIdentifier,
        x402Version: 2,
        paymentRequirements,
        paymentPayload: {
          x402Version: 2,
          accepted: paymentRequirements,
          payload: {
            authorization: '0xpaymentauthorization',
          },
        },
      })
      .expect(201);

    const payload = readApiObject<{
      action: string;
      readyToAcceptPayment: boolean;
      readyToFulfillResource: boolean;
      recommendation: string;
      recipientVerification: {
        readyToAcceptPayment: boolean;
        verification: {
          verified: boolean;
          match: boolean;
        };
      };
      facilitator: {
        endpoint: string;
        called: boolean;
        statusCode: number;
        response: {
          isValid: boolean;
          payer: string;
        };
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        action: 'FACILITATOR_VERIFY',
        readyToAcceptPayment: true,
        readyToFulfillResource: true,
        recommendation: 'perform_paid_work_then_settle',
      }),
    );
    expect(payload.recipientVerification.readyToAcceptPayment).toBe(true);
    expect(payload.recipientVerification.verification).toEqual(
      expect.objectContaining({
        verified: true,
        match: true,
      }),
    );
    expect(payload.facilitator).toEqual(
      expect.objectContaining({
        endpoint: '/verify',
        called: true,
        statusCode: 200,
      }),
    );
    expect(payload.facilitator.response).toEqual(
      expect.objectContaining({
        isValid: true,
        payer: '0xfacilitatorpayer',
      }),
    );
    expect(facilitatorRequests).toHaveLength(1);
    expect(facilitatorRequests[0]).toEqual(
      expect.objectContaining({
        url: '/verify',
      }),
    );
  });

  it('settles an x402 payment with the facilitator and returns a PAYMENT-RESPONSE header payload', async () => {
    facilitatorRequests.length = 0;
    const requester = await createRequesterPartner();
    const baseUsdcNetwork = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x3434343434343434343434343434343434343434';
    const recipientIdentifier = `x402-settle-${createUniqueSuffix()}@merchant`;
    const paymentRequirements = {
      scheme: 'exact',
      network: 'eip155:8453',
      amount: '2000000',
      asset: 'USDC',
      payTo: destinationAddress,
      maxTimeoutSeconds: 60,
      extra: null,
    };

    await createAttestedDestination({
      assetNetworkId: baseUsdcNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/integrations/x402/payments/facilitator-settle')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `x402-settle-${createUniqueSuffix()}`)
      .send({
        recipientIdentifier,
        x402Version: 2,
        paymentRequirements,
        paymentPayload: {
          x402Version: 2,
          accepted: paymentRequirements,
          payload: {
            authorization: '0xpaymentauthorization',
          },
        },
      })
      .expect(201);

    const payload = readApiObject<{
      action: string;
      readyToAcceptPayment: boolean;
      readyToFulfillResource: boolean;
      recommendation: string;
      facilitator: {
        endpoint: string;
        called: boolean;
        response: {
          success: boolean;
          transaction: string;
          network: string;
          amount: string;
        };
        paymentResponseHeader: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        action: 'FACILITATOR_SETTLE',
        readyToAcceptPayment: true,
        readyToFulfillResource: true,
        recommendation: 'fulfill_resource',
      }),
    );
    expect(payload.facilitator).toEqual(
      expect.objectContaining({
        endpoint: '/settle',
        called: true,
      }),
    );
    expect(payload.facilitator.response).toEqual(
      expect.objectContaining({
        success: true,
        transaction: '0xsettled',
        network: 'eip155:8453',
        amount: '2000000',
      }),
    );
    expect(
      JSON.parse(
        Buffer.from(
          payload.facilitator.paymentResponseHeader,
          'base64',
        ).toString('utf8'),
      ),
    ).toEqual(payload.facilitator.response);
    expect(facilitatorRequests).toHaveLength(1);
    expect(facilitatorRequests[0]?.url).toBe('/settle');
  });

  it('does not call the facilitator when Vervet payTo verification fails', async () => {
    facilitatorRequests.length = 0;
    const requester = await createRequesterPartner();
    const baseUsdcNetwork = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x5656565656565656565656565656565656565656';
    const submittedPayTo = '0x7878787878787878787878787878787878787878';
    const recipientIdentifier = `x402-skip-${createUniqueSuffix()}@merchant`;
    const paymentRequirements = {
      scheme: 'exact',
      network: 'eip155:8453',
      amount: '3000000',
      asset: 'USDC',
      payTo: submittedPayTo,
      maxTimeoutSeconds: 60,
      extra: null,
    };

    await createAttestedDestination({
      assetNetworkId: baseUsdcNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/integrations/x402/payments/facilitator-verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `x402-skip-${createUniqueSuffix()}`)
      .send({
        recipientIdentifier,
        x402Version: 2,
        paymentRequirements,
        paymentPayload: {
          x402Version: 2,
          accepted: paymentRequirements,
          payload: {
            authorization: '0xpaymentauthorization',
          },
        },
      })
      .expect(201);

    const payload = readApiObject<{
      readyToAcceptPayment: boolean;
      recommendation: string;
      facilitator: {
        called: boolean;
        response: null;
      };
      recipientVerification: {
        verification: {
          flags: string[];
        };
      };
    }>(response.body as unknown);

    expect(payload.readyToAcceptPayment).toBe(false);
    expect(payload.recommendation).toBe('do_not_send');
    expect(payload.facilitator).toEqual(
      expect.objectContaining({
        called: false,
        response: null,
      }),
    );
    expect(payload.recipientVerification.verification.flags).toContain(
      'ADDRESS_MISMATCH',
    );
    expect(facilitatorRequests).toHaveLength(0);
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

  async function createRequesterPartner(
    params: {
      enableEncryptedSubmission?: boolean;
    } = {},
  ) {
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

function encryptField(value: string) {
  const keyId = `test-key-${createUniqueSuffix()}`;
  const iv = randomBytes(12);
  const cipher = createCipheriv(
    'aes-256-gcm',
    createHash('sha256')
      .update(
        `vervet:encrypted-submission:${keyId}:${encryptedSubmissionMasterSecret}`,
      )
      .digest(),
    iv,
  );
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

function createMockFacilitatorServer(
  requests: Array<{ url: string | undefined; body: Record<string, unknown> }>,
) {
  return createServer(
    (requestMessage: IncomingMessage, response: ServerResponse) => {
      void (async () => {
        const body = await readRequestBody(requestMessage);
        requests.push({
          url: requestMessage.url,
          body,
        });

        const paymentRequirements = body.paymentRequirements as
          | Record<string, unknown>
          | undefined;

        response.setHeader('Content-Type', 'application/json');

        if (requestMessage.url === '/verify') {
          response.end(
            JSON.stringify({
              isValid: true,
              payer: '0xfacilitatorpayer',
            }),
          );
          return;
        }

        if (requestMessage.url === '/settle') {
          response.end(
            JSON.stringify({
              success: true,
              transaction: '0xsettled',
              network: paymentRequirements?.network ?? 'eip155:8453',
              amount:
                paymentRequirements?.amount ??
                paymentRequirements?.maxAmountRequired ??
                '0',
              payer: '0xfacilitatorpayer',
            }),
          );
          return;
        }

        response.statusCode = 404;
        response.end(JSON.stringify({ error: 'not_found' }));
      })().catch(() => {
        response.statusCode = 500;
        response.end(JSON.stringify({ error: 'mock_facilitator_error' }));
      });
    },
  );
}

function readRequestBody(
  requestMessage: IncomingMessage,
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];

    requestMessage.on('data', (chunk: Buffer) => chunks.push(chunk));
    requestMessage.on('error', reject);
    requestMessage.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');

      if (rawBody.trim().length === 0) {
        resolve({});
        return;
      }

      resolve(JSON.parse(rawBody) as Record<string, unknown>);
    });
  });
}

function listenOnRandomPort(server: Server): Promise<string> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();

      if (!address || typeof address === 'string') {
        reject(new Error('Unable to read mock facilitator address.'));
        return;
      }

      resolve(`http://127.0.0.1:${address.port}`);
    });
  });
}

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error?: Error) => {
      if (error) {
        reject(error);
        return;
      }

      resolve();
    });
  });
}
