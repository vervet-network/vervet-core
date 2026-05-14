import { INestApplication } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { PrismaPg } from '@prisma/adapter-pg';
import {
  ChainFamily,
  PartnerEnvironment,
  PartnerOnboardingStage,
  PartnerStatus,
  PartnerType,
  PrismaClient,
  SigningKeyAlgorithm,
  SigningKeyStatus,
  TokenStandard,
  WebhookEventType,
  WebhookStatus,
} from '@prisma/client';
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  type KeyObject,
} from 'node:crypto';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import { hashSecret } from '../src/common/security/secret-hash.util';
import { generateApiCredential } from '../src/partners/api-credential.util';

interface PartnerContext {
  credentialId: string;
  credentialSecret: string;
  partnerId: string;
  partnerSlug: string;
}

interface ApiDataEnvelope<T> {
  data: T;
  status: true;
}

interface PartnerProfileResponse {
  id: string;
  slug: string;
  displayName: string;
  partnerType: string;
  status: string;
  activeCredentialCount: number;
  activeSigningKeyCount: number;
  capabilities: {
    apiConsumerEnabled: boolean;
    dataPartnerEnabled: boolean;
    productionEnabled: boolean;
    profileLabel: string;
  };
  onboarding: {
    stage: string;
    completedTasks: string[];
    blockedTasks: string[];
    nextRecommendedAction: string | null;
  };
  readiness: {
    environment: string;
    feedHealthStatus: string;
    statusLabel: string;
  };
  authenticatedActor: {
    type: 'API_CREDENTIAL' | 'PARTNER_USER';
    identifier: string;
    environment: string;
    scopes: string[];
  };
  authenticatedCredential: {
    id: string;
    scopes: string[];
  } | null;
  authenticatedUser: {
    id: string;
    email: string;
    fullName: string;
    role: string;
    scopes: string[];
    status: string;
    lastLoginAt: string | null;
    createdAt: string;
  } | null;
}

interface ApiCredentialResponse {
  id: string;
  label: string;
  keyPrefix: string;
  scopes: string[];
  status: string;
  lastUsedAt: string | null;
  createdAt: string;
  revokedAt: string | null;
  isCurrent: boolean;
  partner?: string;
  secret?: string;
}

interface SigningKeyResponse {
  id: string;
  keyId: string;
  algorithm: string;
  fingerprint: string;
  status: string;
  validFrom: string;
  validTo: string | null;
  rotatesAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

interface DashboardLoginResponse {
  accessToken: string;
  environment: string;
  expiresAt: string;
  partner: {
    id: string;
    slug: string;
    displayName: string;
  };
  user: {
    id: string;
    email: string;
    fullName: string;
    role: string;
    scopes: string[];
  };
}

interface RecipientResponse {
  id: string;
  externalRecipientId: string;
  displayName: string | null;
}

interface DestinationResponse {
  id: string;
  address: string;
}

interface SandboxPromotionResponse {
  applied: boolean;
  status: 'READY' | 'BLOCKED' | 'APPLIED';
  summary: {
    recipientsToCreate: number;
    identifiersToCreate: number;
    destinationsToCreate: number;
    webhooksToCreate: number;
    conflicts: number;
    blockers: number;
  };
  recipients: Array<{
    action: string;
    externalRecipientId: string;
    sourceId: string;
    targetId?: string;
  }>;
  createdWebhookSecrets: Array<{
    endpointId: string;
    label: string;
    signingSecret: string;
  }>;
}

const databaseUrl =
  'postgresql://postgres:postgres@localhost:54329/vervet_network?schema=public';
const adminApiToken = 'phase14-admin-token';
const webhookSigningMasterSecret = 'phase14-webhook-signing-secret';

describe('Partner access operations (e2e)', () => {
  let app: INestApplication<App>;
  let prismaClient: PrismaClient;

  beforeAll(async () => {
    process.env.DATABASE_URL = databaseUrl;
    process.env.ADMIN_API_TOKEN = adminApiToken;
    process.env.WEBHOOK_SIGNING_MASTER_SECRET = webhookSigningMasterSecret;
    process.env.WEBHOOK_DELIVERY_PROCESSOR_ENABLED = 'false';
    process.env.ATTESTATION_REQUEST_MAX_AGE_MS = '300000';
    process.env.ATTESTATION_REQUEST_NONCE_TTL_MS = '600000';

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
    if (app) {
      await app.close();
    }

    if (prismaClient) {
      await prismaClient.$disconnect();
    }
  });

  it('requires partners:read to access the partner profile', async () => {
    const partner = await createPartnerContext(['recipients:read']);

    await request(app.getHttpServer())
      .get('/v1/partners/me')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .expect(403);
  });

  it('does not make webhooks a blocker for API-only partners', async () => {
    const partner = await createPartnerContext(['partners:read']);

    const profileResponse = await request(app.getHttpServer())
      .get('/v1/partners/me')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .expect(200);
    const profile = readApiObject<PartnerProfileResponse>(
      profileResponse.body as unknown,
    );

    expect(profile.activeCredentialCount).toBe(1);
    expect(profile.capabilities.profileLabel).toBe('API_CONSUMER');
    expect(profile.onboarding.nextRecommendedAction).toBe(
      'run_sandbox_request',
    );
    expect(profile.onboarding.nextRecommendedAction).not.toBe(
      'configure_webhook',
    );
  });

  it('supports partner-scoped profile, credential lifecycle, and signing-key lifecycle', async () => {
    const partner = await createPartnerContext(
      ['partners:read', 'partners:write'],
      {
        dataPartnerEnabled: true,
        fullAttestationPartnerEnabled: true,
        onboardingStage: PartnerOnboardingStage.DATA_MAPPING_IN_PROGRESS,
      },
    );
    await createInitialSigningKey(partner.partnerId);

    const profileResponse = await request(app.getHttpServer())
      .get('/v1/partners/me')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .expect(200);
    const profile = readApiObject<PartnerProfileResponse>(
      profileResponse.body as unknown,
    );

    expect(profile).toMatchObject({
      id: partner.partnerId,
      slug: partner.partnerSlug,
      activeCredentialCount: 1,
      activeSigningKeyCount: 1,
      capabilities: {
        apiConsumerEnabled: true,
        dataPartnerEnabled: true,
        productionEnabled: false,
        profileLabel: 'FULL_ATTESTATION_PARTNER',
      },
      onboarding: {
        stage: 'DATA_MAPPING_IN_PROGRESS',
      },
      readiness: {
        environment: 'SANDBOX_ONLY',
        feedHealthStatus: 'UNKNOWN',
      },
      authenticatedCredential: {
        id: partner.credentialId,
        scopes: ['partners:read', 'partners:write'],
      },
    });

    const createCredentialResponse = await request(app.getHttpServer())
      .post('/v1/partners/me/api-credentials')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .send({
        label: 'Dashboard secondary credential',
        scopes: ['resolution:read', 'webhooks:read'],
      })
      .expect(201);
    const createdCredential = readApiObject<ApiCredentialResponse>(
      createCredentialResponse.body as unknown,
    );

    expect(createdCredential.secret).toMatch(/^vpk_/);
    expect(createdCredential.partner).toBe(partner.partnerSlug);
    expect(createdCredential.isCurrent).toBe(false);

    const listCredentialsResponse = await request(app.getHttpServer())
      .get('/v1/partners/me/api-credentials')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .expect(200);
    const credentials = readApiArray<ApiCredentialResponse>(
      listCredentialsResponse.body as unknown,
    );

    expect(credentials).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: partner.credentialId,
          isCurrent: true,
          status: PartnerStatus.ACTIVE,
        }),
        expect.objectContaining({
          id: createdCredential.id,
          label: 'Dashboard secondary credential',
          status: PartnerStatus.ACTIVE,
        }),
      ]),
    );

    const revokeCredentialResponse = await request(app.getHttpServer())
      .post(`/v1/partners/me/api-credentials/${createdCredential.id}/revoke`)
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .expect(201);
    const revokedCredential = readApiObject<ApiCredentialResponse>(
      revokeCredentialResponse.body as unknown,
    );

    expect(revokedCredential.status).toBe(PartnerStatus.DISABLED);
    expect(revokedCredential.revokedAt).not.toBeNull();

    const { publicKey, keyId } = generateSigningKeyMaterial();
    const registerSigningKeyResponse = await request(app.getHttpServer())
      .post('/v1/partners/me/signing-keys')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .send({
        algorithm: SigningKeyAlgorithm.ED25519,
        keyId,
        publicKeyPem: exportPublicKeyPem(publicKey),
        validFrom: new Date().toISOString(),
      })
      .expect(201);
    const registeredSigningKey = readApiObject<SigningKeyResponse>(
      registerSigningKeyResponse.body as unknown,
    );

    expect(registeredSigningKey.keyId).toBe(keyId);
    expect(registeredSigningKey.status).toBe(SigningKeyStatus.ACTIVE);

    const listSigningKeysResponse = await request(app.getHttpServer())
      .get('/v1/partners/me/signing-keys')
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .expect(200);
    const signingKeys = readApiArray<SigningKeyResponse>(
      listSigningKeysResponse.body as unknown,
    );

    expect(signingKeys).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          keyId: registeredSigningKey.keyId,
        }),
      ]),
    );

    const revokeSigningKeyResponse = await request(app.getHttpServer())
      .post(`/v1/partners/me/signing-keys/${registeredSigningKey.id}/revoke`)
      .set('Authorization', `Bearer ${partner.credentialSecret}`)
      .expect(201);
    const revokedSigningKey = readApiObject<SigningKeyResponse>(
      revokeSigningKeyResponse.body as unknown,
    );

    expect(revokedSigningKey.status).toBe(SigningKeyStatus.REVOKED);
    expect(revokedSigningKey.revokedAt).not.toBeNull();
  });

  it('supports partner user dashboard login and logout', async () => {
    const partnerSlug = `phase16-${createUniqueSuffix()}`;
    const email = `${partnerSlug}@example.com`;
    const password = `phase16-password-${createUniqueSuffix()}`;
    const partner = await prismaClient.partner.create({
      data: {
        slug: partnerSlug,
        displayName: `Phase 16 ${partnerSlug}`,
        partnerType: PartnerType.EXCHANGE,
        productionEnabled: true,
      },
    });

    await prismaClient.partnerUser.create({
      data: {
        partnerId: partner.id,
        email,
        fullName: 'Phase 16 Owner',
        passwordHash: hashSecret(password),
        scopes: [
          'partners:read',
          'partners:write',
          'attestations:read',
          'recipients:read',
          'resolution:read',
          'webhooks:read',
          'webhooks:write',
          'audit:read',
        ],
      },
    });

    const loginResponse = await request(app.getHttpServer())
      .post('/v1/dashboard-auth/login')
      .send({
        email,
        password,
      })
      .expect(201);
    const login = readApiObject<DashboardLoginResponse>(
      loginResponse.body as unknown,
    );

    expect(login.accessToken).toMatch(/^vds_/);
    expect(login.environment).toBe('SANDBOX');
    expect(login.partner).toMatchObject({
      id: partner.id,
      slug: partnerSlug,
    });
    expect(login.user).toMatchObject({
      email,
      fullName: 'Phase 16 Owner',
      role: 'OWNER',
    });

    const profileResponse = await request(app.getHttpServer())
      .get('/v1/partners/me')
      .set('Authorization', `Bearer ${login.accessToken}`)
      .expect(200);
    const profile = readApiObject<PartnerProfileResponse>(
      profileResponse.body as unknown,
    );

    expect(profile.authenticatedActor).toMatchObject({
      type: 'PARTNER_USER',
      identifier: email,
      environment: 'SANDBOX',
    });
    expect(profile.authenticatedCredential).toBeNull();
    expect(profile.authenticatedUser).toMatchObject({
      email,
      fullName: 'Phase 16 Owner',
      role: 'OWNER',
    });

    const selectedEnvironmentResponse = await request(app.getHttpServer())
      .post('/v1/dashboard-auth/environment')
      .set('Authorization', `Bearer ${login.accessToken}`)
      .send({
        environment: 'PRODUCTION',
      })
      .expect(201);
    const selectedEnvironment = readApiObject<{ environment: string }>(
      selectedEnvironmentResponse.body as unknown,
    );

    expect(selectedEnvironment.environment).toBe('PRODUCTION');

    const productionProfileResponse = await request(app.getHttpServer())
      .get('/v1/partners/me')
      .set('Authorization', `Bearer ${login.accessToken}`)
      .expect(200);
    const productionProfile = readApiObject<PartnerProfileResponse>(
      productionProfileResponse.body as unknown,
    );

    expect(productionProfile.authenticatedActor.environment).toBe('PRODUCTION');

    await request(app.getHttpServer())
      .post('/v1/dashboard-auth/logout')
      .set('Authorization', `Bearer ${login.accessToken}`)
      .expect(201);

    await request(app.getHttpServer())
      .get('/v1/partners/me')
      .set('Authorization', `Bearer ${login.accessToken}`)
      .expect(401);
  });

  it('isolates sandbox and production operational data by credential and dashboard environment', async () => {
    const suffix = createUniqueSuffix();
    const partnerSlug = `phase16-env-${suffix}`;
    const email = `${partnerSlug}@example.com`;
    const password = `phase16-env-password-${suffix}`;
    const assetNetwork = await createIsolationAssetNetwork(suffix);
    const partner = await prismaClient.partner.create({
      data: {
        slug: partnerSlug,
        displayName: `Phase 16 Environment ${partnerSlug}`,
        partnerType: PartnerType.PAYMENT_PROCESSOR,
        dataPartnerEnabled: true,
        onboardingStage: PartnerOnboardingStage.DATA_MAPPING_IN_PROGRESS,
        productionEnabled: true,
      },
    });
    const sandboxCredential = await createApiCredentialForPartner(
      partner.id,
      PartnerEnvironment.SANDBOX,
      [
        'partners:read',
        'recipients:read',
        'recipients:write',
        'destinations:read',
        'destinations:write',
      ],
    );
    const productionCredential = await createApiCredentialForPartner(
      partner.id,
      PartnerEnvironment.PRODUCTION,
      [
        'partners:read',
        'recipients:read',
        'recipients:write',
        'destinations:read',
        'destinations:write',
      ],
    );

    await prismaClient.partnerUser.create({
      data: {
        partnerId: partner.id,
        email,
        fullName: 'Phase 16 Environment Owner',
        passwordHash: hashSecret(password),
        scopes: ['partners:read', 'recipients:read', 'destinations:read'],
      },
    });

    const sandboxRecipient = await createRecipientViaApi(
      sandboxCredential.secret,
      {
        externalRecipientId: `shared-${suffix}`,
        displayName: 'Sandbox Recipient',
        primaryIdentifier: `sandbox-${suffix}@example`,
      },
    );
    const productionRecipient = await createRecipientViaApi(
      productionCredential.secret,
      {
        externalRecipientId: `shared-${suffix}`,
        displayName: 'Production Recipient',
        primaryIdentifier: `production-${suffix}@example`,
      },
    );

    expect(await listRecipientsViaApi(sandboxCredential.secret)).toEqual([
      expect.objectContaining({
        id: sandboxRecipient.id,
        displayName: 'Sandbox Recipient',
      }),
    ]);
    expect(await listRecipientsViaApi(productionCredential.secret)).toEqual([
      expect.objectContaining({
        id: productionRecipient.id,
        displayName: 'Production Recipient',
      }),
    ]);

    await request(app.getHttpServer())
      .get(`/v1/recipients/${sandboxRecipient.id}`)
      .set('Authorization', `Bearer ${productionCredential.secret}`)
      .expect(404);
    await request(app.getHttpServer())
      .get(`/v1/recipients/${productionRecipient.id}`)
      .set('Authorization', `Bearer ${sandboxCredential.secret}`)
      .expect(404);

    const sandboxDestination = await createDestinationViaApi(
      sandboxCredential.secret,
      {
        recipientId: sandboxRecipient.id,
        chain: assetNetwork.chainSlug,
        asset: assetNetwork.assetSymbol,
        address: `0x${'1'.repeat(40)}`,
      },
    );
    const productionDestination = await createDestinationViaApi(
      productionCredential.secret,
      {
        recipientId: productionRecipient.id,
        chain: assetNetwork.chainSlug,
        asset: assetNetwork.assetSymbol,
        address: `0x${'2'.repeat(40)}`,
      },
    );

    expect(await listDestinationsViaApi(sandboxCredential.secret)).toEqual([
      expect.objectContaining({ id: sandboxDestination.id }),
    ]);
    expect(await listDestinationsViaApi(productionCredential.secret)).toEqual([
      expect.objectContaining({ id: productionDestination.id }),
    ]);

    await request(app.getHttpServer())
      .get(`/v1/destinations/${sandboxDestination.id}`)
      .set('Authorization', `Bearer ${productionCredential.secret}`)
      .expect(404);
    await request(app.getHttpServer())
      .get(`/v1/destinations/${productionDestination.id}`)
      .set('Authorization', `Bearer ${sandboxCredential.secret}`)
      .expect(404);

    const loginResponse = await request(app.getHttpServer())
      .post('/v1/dashboard-auth/login')
      .send({
        email,
        password,
      })
      .expect(201);
    const dashboardSession = readApiObject<DashboardLoginResponse>(
      loginResponse.body as unknown,
    );

    expect(dashboardSession.environment).toBe('SANDBOX');
    expect(await listRecipientsViaApi(dashboardSession.accessToken)).toEqual([
      expect.objectContaining({ id: sandboxRecipient.id }),
    ]);

    await request(app.getHttpServer())
      .post('/v1/dashboard-auth/environment')
      .set('Authorization', `Bearer ${dashboardSession.accessToken}`)
      .send({
        environment: 'PRODUCTION',
      })
      .expect(201);

    expect(await listRecipientsViaApi(dashboardSession.accessToken)).toEqual([
      expect.objectContaining({ id: productionRecipient.id }),
    ]);
  });

  it('promotes sandbox recipients, destinations, and webhooks into production without exposing API credential access', async () => {
    const suffix = createUniqueSuffix();
    const partnerSlug = `phase16-promote-${suffix}`;
    const email = `${partnerSlug}@example.com`;
    const password = `phase16-promote-password-${suffix}`;
    const assetNetwork = await createIsolationAssetNetwork(suffix);
    const partner = await prismaClient.partner.create({
      data: {
        slug: partnerSlug,
        displayName: `Phase 16 Promotion ${partnerSlug}`,
        partnerType: PartnerType.PAYMENT_PROCESSOR,
        dataPartnerEnabled: true,
        onboardingStage: PartnerOnboardingStage.DATA_MAPPING_IN_PROGRESS,
        productionEnabled: true,
      },
    });
    const sandboxCredential = await createApiCredentialForPartner(
      partner.id,
      PartnerEnvironment.SANDBOX,
      [
        'partners:read',
        'recipients:read',
        'recipients:write',
        'destinations:read',
        'destinations:write',
      ],
    );
    const productionCredential = await createApiCredentialForPartner(
      partner.id,
      PartnerEnvironment.PRODUCTION,
      ['recipients:read', 'destinations:read'],
    );
    const sandboxRecipient = await createRecipientViaApi(
      sandboxCredential.secret,
      {
        externalRecipientId: `promote-${suffix}`,
        displayName: 'Sandbox Merchant',
        primaryIdentifier: `promote-${suffix}@example`,
      },
    );
    await createDestinationViaApi(sandboxCredential.secret, {
      recipientId: sandboxRecipient.id,
      chain: assetNetwork.chainSlug,
      asset: assetNetwork.assetSymbol,
      address: `0x${'3'.repeat(40)}`,
    });
    await createSandboxWebhook(partner.id, suffix);
    const dashboardSession = await createDashboardSession(
      partner.id,
      email,
      password,
      ['partners:read', 'partners:write'],
    );

    await request(app.getHttpServer())
      .post('/v1/partners/me/promote-sandbox/preview')
      .set('Authorization', `Bearer ${sandboxCredential.secret}`)
      .expect(403);

    const previewResponse = await request(app.getHttpServer())
      .post('/v1/partners/me/promote-sandbox/preview')
      .set('Authorization', `Bearer ${dashboardSession.accessToken}`)
      .expect(201);
    const preview = readApiObject<SandboxPromotionResponse>(
      previewResponse.body as unknown,
    );

    expect(preview.status).toBe('READY');
    expect(preview.summary).toMatchObject({
      recipientsToCreate: 1,
      identifiersToCreate: 1,
      destinationsToCreate: 1,
      webhooksToCreate: 1,
      conflicts: 0,
      blockers: 0,
    });

    await request(app.getHttpServer())
      .post('/v1/partners/me/promote-sandbox')
      .set('Authorization', `Bearer ${dashboardSession.accessToken}`)
      .send({
        confirmProductionWrite: false,
      })
      .expect(400);

    const promoteResponse = await request(app.getHttpServer())
      .post('/v1/partners/me/promote-sandbox')
      .set('Authorization', `Bearer ${dashboardSession.accessToken}`)
      .send({
        confirmProductionWrite: true,
      })
      .expect(201);
    const promotion = readApiObject<SandboxPromotionResponse>(
      promoteResponse.body as unknown,
    );

    expect(promotion.status).toBe('APPLIED');
    expect(promotion.applied).toBe(true);
    expect(promotion.createdWebhookSecrets).toHaveLength(1);
    expect(await listRecipientsViaApi(productionCredential.secret)).toEqual([
      expect.objectContaining({
        displayName: 'Sandbox Merchant',
        externalRecipientId: `promote-${suffix}`,
      }),
    ]);
    expect(await listDestinationsViaApi(productionCredential.secret)).toEqual([
      expect.objectContaining({
        address: `0x${'3'.repeat(40)}`,
      }),
    ]);
    await expectProductionWebhookCount(partner.id, 1);
  });

  it('reports promotion blockers and does not overwrite existing production recipients', async () => {
    const suffix = createUniqueSuffix();
    const partnerSlug = `phase16-promote-existing-${suffix}`;
    const email = `${partnerSlug}@example.com`;
    const password = `phase16-promote-password-${suffix}`;
    const partner = await prismaClient.partner.create({
      data: {
        slug: partnerSlug,
        displayName: `Phase 16 Promotion Existing ${partnerSlug}`,
        partnerType: PartnerType.PAYMENT_PROCESSOR,
        dataPartnerEnabled: true,
        onboardingStage: PartnerOnboardingStage.DATA_MAPPING_IN_PROGRESS,
        productionEnabled: true,
      },
    });
    const sandboxCredential = await createApiCredentialForPartner(
      partner.id,
      PartnerEnvironment.SANDBOX,
      ['recipients:read', 'recipients:write'],
    );
    const productionCredential = await createApiCredentialForPartner(
      partner.id,
      PartnerEnvironment.PRODUCTION,
      ['recipients:read', 'recipients:write'],
    );
    await createRecipientViaApi(sandboxCredential.secret, {
      externalRecipientId: `existing-${suffix}`,
      displayName: 'Sandbox Name',
      primaryIdentifier: `sandbox-existing-${suffix}@example`,
    });
    const productionRecipient = await createRecipientViaApi(
      productionCredential.secret,
      {
        externalRecipientId: `existing-${suffix}`,
        displayName: 'Production Name',
        primaryIdentifier: `production-existing-${suffix}@example`,
      },
    );
    const dashboardSession = await createDashboardSession(
      partner.id,
      email,
      password,
      ['partners:read', 'partners:write'],
    );

    const promoteResponse = await request(app.getHttpServer())
      .post('/v1/partners/me/promote-sandbox')
      .set('Authorization', `Bearer ${dashboardSession.accessToken}`)
      .send({
        confirmProductionWrite: true,
      })
      .expect(201);
    const promotion = readApiObject<SandboxPromotionResponse>(
      promoteResponse.body as unknown,
    );

    expect(promotion.status).toBe('APPLIED');
    expect(promotion.summary.recipientsToCreate).toBe(0);
    expect(promotion.recipients).toEqual([
      expect.objectContaining({
        action: 'ALREADY_PRESENT',
        targetId: productionRecipient.id,
      }),
    ]);
    expect(await listRecipientsViaApi(productionCredential.secret)).toEqual([
      expect.objectContaining({
        id: productionRecipient.id,
        displayName: 'Production Name',
      }),
    ]);
  });

  it('blocks sandbox promotion when production access is not enabled', async () => {
    const suffix = createUniqueSuffix();
    const partnerSlug = `phase16-promote-blocked-${suffix}`;
    const email = `${partnerSlug}@example.com`;
    const password = `phase16-promote-password-${suffix}`;
    const partner = await prismaClient.partner.create({
      data: {
        slug: partnerSlug,
        displayName: `Phase 16 Promotion Blocked ${partnerSlug}`,
        partnerType: PartnerType.PAYMENT_PROCESSOR,
        dataPartnerEnabled: true,
        onboardingStage: PartnerOnboardingStage.DATA_MAPPING_IN_PROGRESS,
        productionEnabled: false,
      },
    });
    const dashboardSession = await createDashboardSession(
      partner.id,
      email,
      password,
      ['partners:read', 'partners:write'],
    );
    const response = await request(app.getHttpServer())
      .post('/v1/partners/me/promote-sandbox')
      .set('Authorization', `Bearer ${dashboardSession.accessToken}`)
      .send({
        confirmProductionWrite: true,
      })
      .expect(201);
    const promotion = readApiObject<SandboxPromotionResponse>(
      response.body as unknown,
    );

    expect(promotion.status).toBe('BLOCKED');
    expect(promotion.summary.blockers).toBeGreaterThan(0);
  });

  it('prioritizes signing keys and API credentials for attestation partners', async () => {
    const partnerSlug = `phase14-attestation-${createUniqueSuffix()}`;
    const email = `${partnerSlug}@example.com`;
    const password = `phase14-password-${createUniqueSuffix()}`;
    const partner = await prismaClient.partner.create({
      data: {
        slug: partnerSlug,
        displayName: `Phase 14 Attestation ${partnerSlug}`,
        partnerType: PartnerType.PAYMENT_PROCESSOR,
        apiConsumerEnabled: false,
        fullAttestationPartnerEnabled: true,
        onboardingStage: PartnerOnboardingStage.ACCOUNT_CREATED,
      },
    });

    await prismaClient.partnerUser.create({
      data: {
        partnerId: partner.id,
        email,
        fullName: 'Phase 14 Attestation Owner',
        passwordHash: hashSecret(password),
        scopes: ['partners:read', 'partners:write'],
      },
    });

    const loginResponse = await request(app.getHttpServer())
      .post('/v1/dashboard-auth/login')
      .send({
        email,
        password,
      })
      .expect(201);
    const login = readApiObject<DashboardLoginResponse>(
      loginResponse.body as unknown,
    );

    const initialProfileResponse = await request(app.getHttpServer())
      .get('/v1/partners/me')
      .set('Authorization', `Bearer ${login.accessToken}`)
      .expect(200);
    const initialProfile = readApiObject<PartnerProfileResponse>(
      initialProfileResponse.body as unknown,
    );

    expect(initialProfile.activeCredentialCount).toBe(0);
    expect(initialProfile.activeSigningKeyCount).toBe(0);
    expect(initialProfile.onboarding.nextRecommendedAction).toBe(
      'register_signing_key',
    );
    expect(initialProfile.onboarding.blockedTasks).not.toContain(
      'api_consumer_capability_disabled',
    );

    await createInitialSigningKey(partner.id);

    const signedProfileResponse = await request(app.getHttpServer())
      .get('/v1/partners/me')
      .set('Authorization', `Bearer ${login.accessToken}`)
      .expect(200);
    const signedProfile = readApiObject<PartnerProfileResponse>(
      signedProfileResponse.body as unknown,
    );

    expect(signedProfile.activeSigningKeyCount).toBe(1);
    expect(signedProfile.onboarding.nextRecommendedAction).toBe(
      'create_api_key',
    );
    expect(signedProfile.onboarding.completedTasks).toContain(
      'register_signing_key',
    );
  });

  async function createPartnerContext(
    scopes: string[],
    options?: {
      dataPartnerEnabled?: boolean;
      fullAttestationPartnerEnabled?: boolean;
      onboardingStage?: PartnerOnboardingStage;
    },
  ): Promise<PartnerContext> {
    const partnerSlug = `phase14-${createUniqueSuffix()}`;
    const generatedCredential = generateApiCredential();
    const partner = await prismaClient.partner.create({
      data: {
        slug: partnerSlug,
        displayName: `Phase 14 ${partnerSlug}`,
        partnerType: PartnerType.EXCHANGE,
        dataPartnerEnabled: options?.dataPartnerEnabled ?? false,
        fullAttestationPartnerEnabled:
          options?.fullAttestationPartnerEnabled ?? false,
        onboardingStage:
          options?.onboardingStage ?? PartnerOnboardingStage.ACCOUNT_CREATED,
      },
    });
    const credential = await prismaClient.partnerApiCredential.create({
      data: {
        partnerId: partner.id,
        label: 'Phase 14 primary credential',
        keyPrefix: generatedCredential.keyPrefix,
        secretHash: generatedCredential.secretHash,
        scopes,
      },
    });

    return {
      credentialId: credential.id,
      credentialSecret: generatedCredential.secret,
      partnerId: partner.id,
      partnerSlug,
    };
  }

  async function createApiCredentialForPartner(
    partnerId: string,
    environment: PartnerEnvironment,
    scopes: string[],
  ): Promise<{ id: string; secret: string }> {
    const generatedCredential = generateApiCredential();
    const credential = await prismaClient.partnerApiCredential.create({
      data: {
        partnerId,
        environment,
        label: `${environment.toLowerCase()} credential`,
        keyPrefix: generatedCredential.keyPrefix,
        secretHash: generatedCredential.secretHash,
        scopes,
      },
    });

    return {
      id: credential.id,
      secret: generatedCredential.secret,
    };
  }

  async function createDashboardSession(
    partnerId: string,
    email: string,
    password: string,
    scopes: string[],
  ): Promise<DashboardLoginResponse> {
    await prismaClient.partnerUser.create({
      data: {
        partnerId,
        email,
        fullName: 'Phase 16 Promotion Owner',
        passwordHash: hashSecret(password),
        scopes,
      },
    });

    const loginResponse = await request(app.getHttpServer())
      .post('/v1/dashboard-auth/login')
      .send({
        email,
        password,
      })
      .expect(201);

    return readApiObject<DashboardLoginResponse>(loginResponse.body as unknown);
  }

  async function createIsolationAssetNetwork(suffix: string): Promise<{
    assetSymbol: string;
    chainSlug: string;
  }> {
    const chainSlug = `phase16-env-${suffix}`;
    const assetCode = `phase16env${suffix}`;
    const assetSymbol = `P16${suffix.slice(0, 8).toUpperCase()}`;
    const chain = await prismaClient.chain.create({
      data: {
        slug: chainSlug,
        displayName: `Phase 16 Environment ${suffix}`,
        family: ChainFamily.EVM,
      },
    });
    const asset = await prismaClient.asset.create({
      data: {
        code: assetCode,
        symbol: assetSymbol,
        displayName: `Phase 16 Environment ${suffix}`,
      },
    });

    await prismaClient.assetNetwork.create({
      data: {
        assetId: asset.id,
        chainId: chain.id,
        standard: TokenStandard.ERC20,
        contractAddressNormalized: `0x${suffix.padEnd(40, '0').slice(0, 40)}`,
        decimals: 6,
      },
    });

    return {
      assetSymbol,
      chainSlug,
    };
  }

  async function createRecipientViaApi(
    accessToken: string,
    body: {
      displayName: string;
      externalRecipientId: string;
      primaryIdentifier: string;
    },
  ): Promise<RecipientResponse> {
    const response = await request(app.getHttpServer())
      .post('/v1/recipients')
      .set('Authorization', `Bearer ${accessToken}`)
      .send(body)
      .expect(201);

    return readApiObject<RecipientResponse>(response.body as unknown);
  }

  async function listRecipientsViaApi(
    accessToken: string,
  ): Promise<RecipientResponse[]> {
    const response = await request(app.getHttpServer())
      .get('/v1/recipients')
      .set('Authorization', `Bearer ${accessToken}`)
      .expect(200);

    return readApiArray<RecipientResponse>(response.body as unknown);
  }

  async function createDestinationViaApi(
    accessToken: string,
    body: {
      address: string;
      asset: string;
      chain: string;
      recipientId: string;
    },
  ): Promise<DestinationResponse> {
    const response = await request(app.getHttpServer())
      .post('/v1/destinations')
      .set('Authorization', `Bearer ${accessToken}`)
      .send(body)
      .expect(201);

    return readApiObject<DestinationResponse>(response.body as unknown);
  }

  async function listDestinationsViaApi(
    accessToken: string,
  ): Promise<DestinationResponse[]> {
    const response = await request(app.getHttpServer())
      .get('/v1/destinations')
      .set('Authorization', `Bearer ${accessToken}`)
      .expect(200);

    return readApiArray<DestinationResponse>(response.body as unknown);
  }

  async function createSandboxWebhook(
    partnerId: string,
    suffix: string,
  ): Promise<void> {
    await prismaClient.webhookEndpoint.create({
      data: {
        partnerId,
        environment: PartnerEnvironment.SANDBOX,
        label: `Sandbox webhook ${suffix}`,
        url: `https://example.com/webhooks/${suffix}`,
        eventTypes: [WebhookEventType.DESTINATION_UPDATED],
        signingSecretHash: `sandbox-secret-${suffix}`,
        signingSecretVersion: 1,
        status: WebhookStatus.ACTIVE,
      },
    });
  }

  async function expectProductionWebhookCount(
    partnerId: string,
    count: number,
  ): Promise<void> {
    await expect(
      prismaClient.webhookEndpoint.count({
        where: {
          partnerId,
          environment: PartnerEnvironment.PRODUCTION,
        },
      }),
    ).resolves.toBe(count);
  }

  async function createInitialSigningKey(partnerId: string): Promise<void> {
    const { publicKey, keyId } = generateSigningKeyMaterial();
    const publicKeyPem = exportPublicKeyPem(publicKey);

    await prismaClient.partnerSigningKey.create({
      data: {
        partnerId,
        keyId,
        algorithm: SigningKeyAlgorithm.ED25519,
        publicKeyPem,
        fingerprint: createHash('sha256').update(publicKeyPem).digest('hex'),
        status: SigningKeyStatus.ACTIVE,
        validFrom: new Date(),
      },
    });
  }
});

function generateSigningKeyMaterial(): { keyId: string; publicKey: KeyObject } {
  const { publicKey } = generateKeyPairSync('ed25519');

  return {
    keyId: `phase14-key-${createUniqueSuffix()}`,
    publicKey,
  };
}

function exportPublicKeyPem(publicKey: KeyObject): string {
  return publicKey.export({
    format: 'pem',
    type: 'spki',
  }) as string;
}

function readApiObject<T>(value: unknown): T {
  if (!isApiDataEnvelope(value)) {
    throw new Error('Expected API response envelope.');
  }

  return value.data as T;
}

function readApiArray<T>(value: unknown): T[] {
  const payload = readApiObject<unknown>(value);

  if (!Array.isArray(payload)) {
    throw new Error('Expected API response array.');
  }

  return payload as T[];
}

function isApiDataEnvelope(value: unknown): value is ApiDataEnvelope<unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    'status' in value &&
    value.status === true &&
    'data' in value
  );
}

function createUniqueSuffix(): string {
  return randomBytes(5).toString('hex');
}
