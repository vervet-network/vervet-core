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
const adminApiToken = 'payment-intents-admin-token';
const webhookSigningMasterSecret = 'payment-intents-webhook-secret';
const encryptedSubmissionMasterSecret = 'test-webhook-signing-secret';

describe('Unified payment intent verification (e2e)', () => {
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

  it('uses the partner default policy profile for a generic transfer intent', async () => {
    const requester = await createRequesterPartner({
      defaultPaymentPolicyProfile: 'STRICT',
    });
    const network = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x1111111111111111111111111111111111110111';
    const recipientIdentifier = `intent-generic-${createUniqueSuffix()}@wallet`;

    await createAttestedDestination({
      assetNetworkId: network.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/payment-intents/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `intent-generic-${createUniqueSuffix()}`)
      .send({
        intentType: 'GENERIC_TRANSFER',
        recipientIdentifier,
        chain: 'Base Mainnet',
        asset: 'USDC',
        destinationAddress,
        amount: '5.00',
        clientReference: 'generic-intent-1',
      })
      .expect(201);

    const payload = readApiObject<{
      integration: string;
      verificationType: string;
      intentType: string;
      paymentRail: string;
      destinationChain: string;
      asset: string;
      destinationAddress: string;
      amount: string;
      verified: boolean;
      readyToSend: boolean;
      recommendation: string;
      policyDecision: {
        profile: string;
        action: string;
        matchedRules: string[];
        requiresReview: boolean;
      };
      verification: {
        verified: boolean;
        match: boolean;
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
        amount: string;
        verified: boolean;
        policyDecision: {
          profile: string;
          action: string;
          matchedRules: string[];
          requiresReview: boolean;
        };
        signature: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        integration: 'VERVET',
        verificationType: 'PAYMENT_INTENT',
        intentType: 'GENERIC_TRANSFER',
        paymentRail: 'GENERIC',
        destinationChain: 'base',
        asset: 'USDC',
        destinationAddress,
        amount: '5.00',
        verified: true,
        readyToSend: true,
        recommendation: 'safe_to_send',
        policyDecision: expect.objectContaining({
          profile: 'STRICT',
          action: 'ALLOW',
          matchedRules: ['strict.allow_low_risk_verified_destination'],
          requiresReview: false,
        }) as unknown,
      }),
    );
    expect(payload.verification).toEqual(
      expect.objectContaining({
        verified: true,
        match: true,
      }),
    );
    expect(payload.receipt).toEqual(
      expect.objectContaining({
        version: 1,
        verificationType: 'PAYMENT_INTENT',
        intentType: 'GENERIC_TRANSFER',
        paymentRail: 'GENERIC',
        destinationChain: 'base',
        asset: 'USDC',
        amount: '5.00',
        verified: true,
        policyDecision: {
          profile: 'STRICT',
          action: 'ALLOW',
          matchedRules: ['strict.allow_low_risk_verified_destination'],
          requiresReview: false,
        },
      }),
    );
    expect(payload.receipt.receiptId).toMatch(/^vrcpt_/u);
    expect(payload.receipt.signature).toMatch(/^v1=[a-f0-9]{64}$/u);
    expect(payload.receipt.recipientIdentifierHash).not.toBe(
      recipientIdentifier,
    );
    expect(payload.receipt.destinationAddressHash).not.toBe(destinationAddress);

    const usageSourceLog =
      await prismaClient.resolutionRequest.findFirstOrThrow({
        where: {
          requesterPartnerId: requester.partnerId,
        },
        orderBy: {
          requestedAt: 'desc',
        },
      });
    expect(usageSourceLog.sourceProductArea).toBe('PAYMENT_INTENT');
    expect(usageSourceLog.sourcePaymentRail).toBe('GENERIC');
    expect(usageSourceLog.sourceIntegration).toBeNull();
    expect(usageSourceLog.sourceIntentType).toBe('GENERIC_TRANSFER');

    const receiptVerificationResponse = await request(app.getHttpServer())
      .post('/v1/verification-receipts/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        receipt: payload.receipt,
      })
      .expect(201);

    const receiptVerificationPayload = readApiObject<{
      valid: boolean;
      expired: boolean;
      signatureValid: boolean;
      malformed: boolean;
      receiptId: string;
      verificationType: string;
      intentType: string;
      paymentRail: string;
      destinationChain: string;
      asset: string;
      verified: boolean;
      policyDecision: {
        profile: string;
        action: string;
        requiresReview: boolean;
      };
    }>(receiptVerificationResponse.body as unknown);

    expect(receiptVerificationPayload).toEqual(
      expect.objectContaining({
        valid: true,
        expired: false,
        signatureValid: true,
        malformed: false,
        receiptId: payload.receipt.receiptId,
        verificationType: 'PAYMENT_INTENT',
        intentType: 'GENERIC_TRANSFER',
        paymentRail: 'GENERIC',
        destinationChain: 'base',
        asset: 'USDC',
        verified: true,
        policyDecision: expect.objectContaining({
          profile: 'STRICT',
          action: 'ALLOW',
          requiresReview: false,
        }) as unknown,
      }),
    );

    const tamperedReceiptResponse = await request(app.getHttpServer())
      .post('/v1/verification-receipts/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        receipt: {
          ...payload.receipt,
          asset: 'EURC',
        },
      })
      .expect(201);

    const tamperedReceiptPayload = readApiObject<{
      valid: boolean;
      expired: boolean;
      signatureValid: boolean;
      malformed: boolean;
      receiptId: string;
    }>(tamperedReceiptResponse.body as unknown);

    expect(tamperedReceiptPayload).toEqual(
      expect.objectContaining({
        valid: false,
        expired: false,
        signatureValid: false,
        malformed: false,
        receiptId: payload.receipt.receiptId,
      }),
    );
  });

  it('blocks an unverified payment intent with the default policy profile', async () => {
    const requester = await createRequesterPartner();

    const response = await request(app.getHttpServer())
      .post('/v1/payment-intents/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        intentType: 'GENERIC_TRANSFER',
        recipientIdentifier: `missing-${createUniqueSuffix()}@wallet`,
        chain: 'base',
        asset: 'USDC',
        destinationAddress: '0x4444444444444444444444444444444444440444',
        amount: '750.00',
      })
      .expect(201);

    const payload = readApiObject<{
      verified: boolean;
      readyToSend: boolean;
      riskLevel: string;
      recommendation: string;
      policyDecision: {
        profile: string;
        action: string;
        matchedRules: string[];
        reason: string;
        requiresReview: boolean;
      };
      receipt: {
        policyDecision: {
          profile: string;
          action: string;
          matchedRules: string[];
          requiresReview: boolean;
        };
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        verified: false,
        readyToSend: false,
        riskLevel: 'HIGH',
        recommendation: 'recipient_not_found',
        policyDecision: {
          profile: 'STANDARD',
          action: 'BLOCK',
          matchedRules: ['standard.block_unverified_or_high_risk'],
          reason:
            'The destination is not verified as safe for this recipient, asset, and network.',
          requiresReview: false,
        },
      }),
    );
    expect(payload.receipt.policyDecision).toEqual({
      profile: 'STANDARD',
      action: 'BLOCK',
      matchedRules: ['standard.block_unverified_or_high_risk'],
      requiresReview: false,
    });
  });

  it('blocks a payment intent before recipient lookup when the corridor is not covered', async () => {
    const requester = await createRequesterPartner();

    const response = await request(app.getHttpServer())
      .post('/v1/payment-intents/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        intentType: 'GENERIC_TRANSFER',
        recipientIdentifier: `unsupported-${createUniqueSuffix()}@wallet`,
        chain: `unknown-chain-${createUniqueSuffix()}`,
        asset: 'USDC',
        destinationAddress: '0x4545454545454545454545454545454545454545',
        amount: '21.00',
      })
      .expect(201);

    const payload = readApiObject<{
      verified: boolean;
      readyToSend: boolean;
      recommendation: string;
      coverageDecision: {
        status: string;
        blocking: boolean;
        verificationSupported: boolean;
        rail: string;
        chain: string;
        asset: string;
      };
      policyDecision: {
        action: string;
        matchedRules: string[];
        reason: string;
      };
      verification: {
        recommendation: string;
        coverageDecision: {
          status: string;
        };
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        verified: false,
        readyToSend: false,
        recommendation: 'unsupported_chain',
        coverageDecision: expect.objectContaining({
          status: 'unsupported_chain',
          blocking: true,
          verificationSupported: false,
          rail: 'GENERIC',
          asset: 'USDC',
        }) as unknown,
        policyDecision: expect.objectContaining({
          action: 'BLOCK',
          matchedRules: ['coverage.block_unavailable_corridor'],
        }) as unknown,
      }),
    );
    expect(payload.policyDecision.reason).toContain(
      'not enabled for Vervet verification coverage',
    );
    expect(payload.verification.coverageDecision.status).toBe(
      'unsupported_chain',
    );
  });

  it('accepts encrypted recipient and destination fields for payment intents', async () => {
    const requester = await createRequesterPartner({
      enableEncryptedSubmission: true,
    });
    const network = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x5555555555555555555555555555555555550555';
    const recipientIdentifier = `intent-encrypted-${createUniqueSuffix()}@wallet`;

    await createAttestedDestination({
      assetNetworkId: network.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/payment-intents/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .send({
        intentType: 'GENERIC_TRANSFER',
        recipientIdentifierEncrypted: encryptField(recipientIdentifier),
        chain: 'base',
        asset: 'USDC',
        destinationAddressEncrypted: encryptField(destinationAddress),
        amount: '11.00',
      })
      .expect(201);

    const payload = readApiObject<{
      verified: boolean;
      readyToSend: boolean;
      policyDecision: {
        action: string;
      };
      receipt: {
        recipientIdentifierHash: string;
        destinationAddressHash: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        verified: true,
        readyToSend: true,
        policyDecision: expect.objectContaining({
          action: 'ALLOW',
        }) as unknown,
      }),
    );
    expect(payload.receipt.recipientIdentifierHash).not.toBe(
      recipientIdentifier,
    );
    expect(payload.receipt.destinationAddressHash).not.toBe(destinationAddress);
  });

  it('verifies an x402 payment intent through the unified endpoint', async () => {
    const requester = await createRequesterPartner();
    const network = await ensureUsdcCorridor({
      chainSlug: 'base',
      chainDisplayName: 'Base',
      contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    });
    const destinationAddress = '0x2222222222222222222222222222222222220222';
    const recipientIdentifier = `intent-x402-${createUniqueSuffix()}@merchant`;

    await createAttestedDestination({
      assetNetworkId: network.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/payment-intents/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `intent-x402-${createUniqueSuffix()}`)
      .send({
        intentType: 'X402_PAYMENT',
        recipientIdentifier,
        policyProfile: 'AGENT_SAFE',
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
      intentType: string;
      paymentRail: string;
      destinationChain: string;
      destinationAddress: string;
      readyToSend: boolean;
      recommendation: string;
      policyDecision: {
        profile: string;
        action: string;
        matchedRules: string[];
      };
      source: {
        response: {
          x402: {
            nextAction: string;
          };
        };
      };
      receipt: {
        intentType: string;
        paymentRail: string;
        signature: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        intentType: 'X402_PAYMENT',
        paymentRail: 'X402',
        destinationChain: 'base',
        destinationAddress,
        readyToSend: true,
        recommendation: 'accept_x402_payment',
        policyDecision: expect.objectContaining({
          profile: 'AGENT_SAFE',
          action: 'ALLOW',
          matchedRules: ['agent_safe.allow_verified_low_risk_destination'],
        }) as unknown,
      }),
    );
    expect(payload.source.response.x402.nextAction).toBe(
      'verify_or_settle_payment_payload',
    );
    expect(payload.receipt).toEqual(
      expect.objectContaining({
        intentType: 'X402_PAYMENT',
        paymentRail: 'X402',
      }),
    );
    expect(payload.receipt.signature).toMatch(/^v1=[a-f0-9]{64}$/u);
  });

  it('verifies a Circle transfer intent through the unified endpoint', async () => {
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
    const destinationAddress = '0x3333333333333333333333333333333333330333';
    const recipientIdentifier = `intent-circle-${createUniqueSuffix()}@merchant`;

    await createAttestedDestination({
      assetNetworkId: destinationNetwork.id,
      address: destinationAddress,
      recipientIdentifier,
    });

    const response = await request(app.getHttpServer())
      .post('/v1/payment-intents/verify')
      .set('Authorization', `Bearer ${requester.secret}`)
      .set('Idempotency-Key', `intent-circle-${createUniqueSuffix()}`)
      .send({
        intentType: 'CIRCLE_TRANSFER',
        circleProduct: 'BRIDGE_KIT',
        recipientIdentifier,
        policyProfile: 'STRICT',
        sourceChain: sourceNetwork.chain.slug,
        destinationChain: destinationNetwork.chain.slug,
        asset: 'USDC',
        destinationAddress,
        amount: '15.00',
      })
      .expect(201);

    const payload = readApiObject<{
      intentType: string;
      paymentRail: string;
      sourceChain: string;
      destinationChain: string;
      destinationAddress: string;
      readyToSend: boolean;
      recommendation: string;
      policyDecision: {
        profile: string;
        action: string;
        matchedRules: string[];
      };
      source: {
        response: {
          product: string;
          readyToInitiate: boolean;
        };
      };
      receipt: {
        intentType: string;
        paymentRail: string;
        signature: string;
      };
    }>(response.body as unknown);

    expect(payload).toEqual(
      expect.objectContaining({
        intentType: 'CIRCLE_TRANSFER',
        paymentRail: 'CIRCLE',
        sourceChain: 'ethereum',
        destinationChain: 'base',
        destinationAddress,
        readyToSend: true,
        recommendation: 'initiate_circle_transfer',
        policyDecision: expect.objectContaining({
          profile: 'STRICT',
          action: 'ALLOW',
          matchedRules: ['strict.allow_low_risk_verified_destination'],
        }) as unknown,
      }),
    );
    expect(payload.source.response).toEqual(
      expect.objectContaining({
        product: 'BRIDGE_KIT',
        readyToInitiate: true,
      }),
    );
    expect(payload.receipt).toEqual(
      expect.objectContaining({
        intentType: 'CIRCLE_TRANSFER',
        paymentRail: 'CIRCLE',
      }),
    );
    expect(payload.receipt.signature).toMatch(/^v1=[a-f0-9]{64}$/u);
  });

  async function createRequesterPartner(
    params: {
      defaultPaymentPolicyProfile?: string;
      enableEncryptedSubmission?: boolean;
    } = {},
  ) {
    const generatedCredential = generateApiCredential();
    const partner = await prismaClient.partner.create({
      data: {
        slug: `intent-requester-${createUniqueSuffix()}`,
        displayName: 'Payment Intent Requester',
        partnerType: PartnerType.PAYMENT_PROCESSOR,
        status: PartnerStatus.ACTIVE,
        apiConsumerEnabled: true,
        dataPartnerEnabled: false,
        fullAttestationPartnerEnabled: false,
        sandboxEnabled: true,
        productionEnabled: false,
        apiCredentials: {
          create: {
            label: 'Payment intent verification test',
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

    if (
      params.defaultPaymentPolicyProfile ||
      params.enableEncryptedSubmission
    ) {
      await prismaClient.partnerSecuritySettings.create({
        data: {
          partnerId: partner.id,
          defaultPaymentPolicyProfile: params.defaultPaymentPolicyProfile,
          enableEncryptedSubmission: params.enableEncryptedSubmission ?? false,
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
        slug: `intent-data-${createUniqueSuffix()}`,
        displayName: 'Payment Intent Data Partner',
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
        externalRecipientId: `intent-recipient-${createUniqueSuffix()}`,
        displayName: 'Payment Intent Recipient',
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
