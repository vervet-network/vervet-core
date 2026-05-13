import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  AttestationType,
  DeliveryStatus,
  DestinationStatus,
  IdentifierStatus,
  PartnerEnvironment,
  PartnerFeedHealthStatus,
  PartnerStatus,
  Prisma,
  QueryType,
  ResolutionOutcome,
  RiskLevel,
  RiskSignalKind,
  SigningKeyStatus,
  VerificationStatus,
  WebhookStatus,
} from '@prisma/client';
import { NormalizationService } from '../common/normalization/normalization.service';
import { openSealedString } from '../common/security/sealed-data.util';
import type { EnvironmentVariables } from '../config/environment';
import { PrismaService } from '../prisma/prisma.service';

const destinationFreshnessWindowDays = 14;
const attestationExpiryWindowDays = 7;
const recentOperationalWindowDays = 7;
const defaultDemandSignalReadLimit = 5000;

interface CoverageDemandSignalParams {
  windowDays: number;
  limit: number;
}

interface CorridorDemandAccumulator {
  chain: string;
  asset: string;
  requestCount: number;
  noMatchCount: number;
  unverifiedCount: number;
  mismatchCount: number;
  ambiguousCount: number;
  blockedCount: number;
  unsupportedAssetNetworkCount: number;
  highRiskCount: number;
  lastRequestedAt: Date;
  requesterPartnerIds: Set<string>;
  productAreas: Map<string, number>;
  paymentRails: Map<string, number>;
  integrations: Map<string, number>;
}

interface RecipientDemandAccumulator {
  recipientId: string;
  externalRecipientId: string;
  displayName: string | null;
  chain: string;
  asset: string;
  requestCount: number;
  noMatchCount: number;
  unverifiedCount: number;
  mismatchCount: number;
  ambiguousCount: number;
  blockedCount: number;
  unsupportedAssetNetworkCount: number;
  lastRequestedAt: Date;
  queryTypes: Map<string, number>;
  paymentRails: Map<string, number>;
}

interface CoverageDemandRequest {
  requesterPartnerId: string | null;
  recipientIdentifierNormalizedBlindIndex: string | null;
  queryType: QueryType;
  chainInput: string;
  assetInput: string;
  outcome: ResolutionOutcome;
  riskLevel: RiskLevel;
  recommendation: string | null;
  flags: string[];
  sourceProductArea: string | null;
  sourcePaymentRail: string | null;
  sourceIntegration: string | null;
  sourceIntentType: string | null;
  requestedAt: Date;
}

@Injectable()
export class DataFeedHealthService {
  constructor(
    private readonly prismaService: PrismaService,
    private readonly normalizationService: NormalizationService,
    private readonly configService: ConfigService<EnvironmentVariables, true>,
  ) {}

  async getPartnerDataFeedHealth(
    partnerId: string,
    environment: PartnerEnvironment,
  ) {
    const now = new Date();
    const recentWindowStart = new Date(
      now.getTime() - recentOperationalWindowDays * 24 * 60 * 60 * 1000,
    );
    const destinationFreshnessThreshold = new Date(
      now.getTime() - destinationFreshnessWindowDays * 24 * 60 * 60 * 1000,
    );
    const attestationExpiryThreshold = new Date(
      now.getTime() + attestationExpiryWindowDays * 24 * 60 * 60 * 1000,
    );

    const activeDestinationWhere: Prisma.RecipientDestinationWhereInput = {
      environment,
      recipient: {
        partnerId,
        environment,
      },
      status: DestinationStatus.ACTIVE,
      OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
    };

    const staleDestinationWhere: Prisma.RecipientDestinationWhereInput = {
      environment,
      recipient: {
        partnerId,
        environment,
      },
      status: DestinationStatus.ACTIVE,
      OR: [
        { lastAttestedAt: null },
        { lastAttestedAt: { lt: destinationFreshnessThreshold } },
        {
          expiresAt: {
            not: null,
            lte: attestationExpiryThreshold,
          },
        },
      ],
    };

    const activeVerifiedAttestationWhere: Prisma.AttestationWhereInput = {
      partnerId,
      environment,
      verificationStatus: VerificationStatus.VERIFIED,
      revokedAt: null,
      OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
    };

    const staleAttestationWhere: Prisma.AttestationWhereInput = {
      partnerId,
      environment,
      OR: [
        {
          verificationStatus: VerificationStatus.EXPIRED,
        },
        {
          verificationStatus: VerificationStatus.VERIFIED,
          revokedAt: null,
          expiresAt: {
            not: null,
            lte: attestationExpiryThreshold,
          },
        },
      ],
    };

    const [
      partner,
      activeDestinationCount,
      activeAttestationCount,
      activeSigningKeyCount,
      activeWebhookCount,
      lastAttestation,
      lastRevocation,
      staleDestinationCount,
      staleDestinations,
      staleAttestationCount,
      staleAttestations,
      totalDeliveryCount7d,
      failedDeliveryCount7d,
      pendingDeliveryCount,
      recentTrustEvents,
      recentDeliveryFailures,
      recentIngestionAuditLogs,
      recentIngestionSuccessCount7d,
      recentIngestionFailureCount7d,
      recentWebhookTestFailures,
      grantedProductionCorridors,
      activeDestinationCountsByCorridor,
      staleDestinationCountsByCorridor,
      verifiedAttestationCountsByCorridor,
      staleAttestationCountsByCorridor,
      recentIngestionCountsByCorridor,
      lastAttestationByCorridor,
      lastRevocationByCorridor,
    ] = await Promise.all([
      this.prismaService.partner.findUniqueOrThrow({
        where: {
          id: partnerId,
        },
        select: {
          id: true,
          slug: true,
          displayName: true,
          onboardingStage: true,
          feedHealthStatus: true,
          productionEnabled: true,
          sandboxEnabled: true,
          webhooksEnabled: true,
        },
      }),
      this.prismaService.recipientDestination.count({
        where: activeDestinationWhere,
      }),
      this.prismaService.attestation.count({
        where: activeVerifiedAttestationWhere,
      }),
      this.prismaService.partnerSigningKey.count({
        where: {
          partnerId,
          status: SigningKeyStatus.ACTIVE,
          revokedAt: null,
        },
      }),
      this.prismaService.webhookEndpoint.count({
        where: {
          partnerId,
          environment,
          status: {
            in: [WebhookStatus.ACTIVE, WebhookStatus.PAUSED],
          },
        },
      }),
      this.prismaService.attestation.findFirst({
        where: {
          partnerId,
          environment,
        },
        orderBy: {
          ingestedAt: 'desc',
        },
        select: {
          ingestedAt: true,
        },
      }),
      this.prismaService.attestation.findFirst({
        where: {
          partnerId,
          environment,
          revokedAt: {
            not: null,
          },
        },
        orderBy: {
          revokedAt: 'desc',
        },
        select: {
          revokedAt: true,
        },
      }),
      this.prismaService.recipientDestination.count({
        where: staleDestinationWhere,
      }),
      this.prismaService.recipientDestination.findMany({
        where: staleDestinationWhere,
        include: {
          recipient: {
            select: {
              id: true,
              externalRecipientId: true,
              displayName: true,
              displayNameCiphertext: true,
            },
          },
          assetNetwork: {
            include: {
              asset: {
                select: {
                  code: true,
                  symbol: true,
                },
              },
              chain: {
                select: {
                  slug: true,
                },
              },
            },
          },
        },
        orderBy: [{ lastAttestedAt: 'asc' }, { updatedAt: 'asc' }],
        take: 8,
      }),
      this.prismaService.attestation.count({
        where: staleAttestationWhere,
      }),
      this.prismaService.attestation.findMany({
        where: staleAttestationWhere,
        select: {
          id: true,
          attestationType: true,
          verificationStatus: true,
          recipientIdentifierSnapshot: true,
          recipientIdentifierSnapshotCiphertext: true,
          displayNameSnapshot: true,
          displayNameSnapshotCiphertext: true,
          issuedAt: true,
          ingestedAt: true,
          expiresAt: true,
          revokedAt: true,
          assetNetwork: {
            select: {
              asset: {
                select: {
                  code: true,
                  symbol: true,
                },
              },
              chain: {
                select: {
                  slug: true,
                },
              },
            },
          },
        },
        orderBy: [{ expiresAt: 'asc' }, { ingestedAt: 'desc' }],
        take: 8,
      }),
      this.prismaService.webhookDelivery.count({
        where: {
          environment,
          endpoint: {
            partnerId,
            environment,
          },
          createdAt: {
            gte: recentWindowStart,
          },
        },
      }),
      this.prismaService.webhookDelivery.count({
        where: {
          environment,
          endpoint: {
            partnerId,
            environment,
          },
          createdAt: {
            gte: recentWindowStart,
          },
          status: {
            in: [DeliveryStatus.FAILED, DeliveryStatus.ABANDONED],
          },
        },
      }),
      this.prismaService.webhookDelivery.count({
        where: {
          environment,
          endpoint: {
            partnerId,
            environment,
          },
          status: {
            in: [DeliveryStatus.PENDING, DeliveryStatus.PROCESSING],
          },
        },
      }),
      this.prismaService.attestation.findMany({
        where: {
          partnerId,
          environment,
        },
        orderBy: {
          ingestedAt: 'desc',
        },
        take: 10,
        select: {
          id: true,
          attestationType: true,
          verificationStatus: true,
          recipientIdentifierSnapshot: true,
          recipientIdentifierSnapshotCiphertext: true,
          displayNameSnapshot: true,
          displayNameSnapshotCiphertext: true,
          addressRaw: true,
          addressRawCiphertext: true,
          issuedAt: true,
          verifiedAt: true,
          revokedAt: true,
          ingestedAt: true,
          assetNetwork: {
            select: {
              asset: {
                select: {
                  symbol: true,
                },
              },
              chain: {
                select: {
                  slug: true,
                },
              },
            },
          },
        },
      }),
      this.prismaService.webhookDelivery.findMany({
        where: {
          environment,
          endpoint: {
            partnerId,
            environment,
          },
          createdAt: {
            gte: recentWindowStart,
          },
          status: {
            in: [DeliveryStatus.FAILED, DeliveryStatus.ABANDONED],
          },
        },
        include: {
          endpoint: {
            select: {
              label: true,
              url: true,
            },
          },
        },
        orderBy: {
          updatedAt: 'desc',
        },
        take: 8,
      }),
      this.prismaService.auditLog.findMany({
        where: {
          subjectPartnerId: partnerId,
          action: {
            in: ['attestation.ingested', 'attestation.ingest_failed'],
          },
        },
        orderBy: {
          createdAt: 'desc',
        },
        take: 20,
        select: {
          id: true,
          action: true,
          entityId: true,
          summary: true,
          metadata: true,
          metadataCiphertext: true,
          createdAt: true,
        },
      }),
      this.prismaService.auditLog.count({
        where: {
          subjectPartnerId: partnerId,
          action: 'attestation.ingested',
          createdAt: {
            gte: recentWindowStart,
          },
        },
      }),
      this.prismaService.auditLog.count({
        where: {
          subjectPartnerId: partnerId,
          action: 'attestation.ingest_failed',
          createdAt: {
            gte: recentWindowStart,
          },
        },
      }),
      this.prismaService.auditLog.findMany({
        where: {
          subjectPartnerId: partnerId,
          action: 'webhook.endpoint.test_failed',
          createdAt: {
            gte: recentWindowStart,
          },
        },
        orderBy: {
          createdAt: 'desc',
        },
        take: 6,
        select: {
          id: true,
          entityId: true,
          summary: true,
          metadata: true,
          metadataCiphertext: true,
          createdAt: true,
        },
      }),
      this.prismaService.partnerProductionCorridor.findMany({
        where: {
          partnerId,
          status: 'GRANTED',
        },
        select: {
          assetNetworkId: true,
        },
      }),
      this.prismaService.recipientDestination.groupBy({
        by: ['assetNetworkId'],
        where: activeDestinationWhere,
        _count: {
          _all: true,
        },
      }),
      this.prismaService.recipientDestination.groupBy({
        by: ['assetNetworkId'],
        where: staleDestinationWhere,
        _count: {
          _all: true,
        },
      }),
      this.prismaService.attestation.groupBy({
        by: ['assetNetworkId'],
        where: {
          ...activeVerifiedAttestationWhere,
          assetNetworkId: {
            not: null,
          },
        },
        _count: {
          _all: true,
        },
      }),
      this.prismaService.attestation.groupBy({
        by: ['assetNetworkId'],
        where: {
          ...staleAttestationWhere,
          assetNetworkId: {
            not: null,
          },
        },
        _count: {
          _all: true,
        },
      }),
      this.prismaService.attestation.groupBy({
        by: ['assetNetworkId'],
        where: {
          partnerId,
          environment,
          assetNetworkId: {
            not: null,
          },
          ingestedAt: {
            gte: recentWindowStart,
          },
        },
        _count: {
          _all: true,
        },
      }),
      this.prismaService.attestation.groupBy({
        by: ['assetNetworkId'],
        where: {
          partnerId,
          environment,
          assetNetworkId: {
            not: null,
          },
        },
        _max: {
          ingestedAt: true,
        },
      }),
      this.prismaService.attestation.groupBy({
        by: ['assetNetworkId'],
        where: {
          partnerId,
          environment,
          assetNetworkId: {
            not: null,
          },
          revokedAt: {
            not: null,
          },
        },
        _max: {
          revokedAt: true,
        },
      }),
    ]);

    const activeDestinationCounts = this.buildCountMap(
      activeDestinationCountsByCorridor,
    );
    const staleDestinationCounts = this.buildCountMap(
      staleDestinationCountsByCorridor,
    );
    const verifiedAttestationCounts = this.buildCountMap(
      verifiedAttestationCountsByCorridor,
    );
    const staleAttestationCounts = this.buildCountMap(
      staleAttestationCountsByCorridor,
    );
    const recentIngestionCounts = this.buildCountMap(
      recentIngestionCountsByCorridor,
    );
    const lastAttestationDates = this.buildDateMap(
      lastAttestationByCorridor,
      (record) => record._max.ingestedAt,
    );
    const lastRevocationDates = this.buildDateMap(
      lastRevocationByCorridor,
      (record) => record._max.revokedAt,
    );
    const grantedProductionCorridorIds = new Set(
      grantedProductionCorridors.map((corridor) => corridor.assetNetworkId),
    );

    const corridorIds = new Set<string>([
      ...activeDestinationCounts.keys(),
      ...staleDestinationCounts.keys(),
      ...verifiedAttestationCounts.keys(),
      ...staleAttestationCounts.keys(),
      ...recentIngestionCounts.keys(),
      ...lastAttestationDates.keys(),
      ...lastRevocationDates.keys(),
      ...grantedProductionCorridorIds,
    ]);

    const assetNetworks =
      corridorIds.size === 0
        ? []
        : await this.prismaService.assetNetwork.findMany({
            where: {
              id: {
                in: Array.from(corridorIds),
              },
            },
            select: {
              id: true,
              contractAddressRaw: true,
              chain: {
                select: {
                  slug: true,
                  displayName: true,
                },
              },
              asset: {
                select: {
                  symbol: true,
                  displayName: true,
                },
              },
            },
          });

    const corridors = assetNetworks
      .map((assetNetwork) => {
        const activeDestinationTotal =
          activeDestinationCounts.get(assetNetwork.id) ?? 0;
        const staleDestinationTotal =
          staleDestinationCounts.get(assetNetwork.id) ?? 0;
        const verifiedAttestationTotal =
          verifiedAttestationCounts.get(assetNetwork.id) ?? 0;
        const staleAttestationTotal =
          staleAttestationCounts.get(assetNetwork.id) ?? 0;
        const recentIngestionTotal =
          recentIngestionCounts.get(assetNetwork.id) ?? 0;
        const productionGranted = grantedProductionCorridorIds.has(
          assetNetwork.id,
        );
        const status = this.resolveCorridorHealthStatus({
          activeDestinationCount: activeDestinationTotal,
          productionGranted,
          staleAttestationCount: staleAttestationTotal,
          staleDestinationCount: staleDestinationTotal,
          verifiedAttestationCount: verifiedAttestationTotal,
        });

        return {
          assetNetworkId: assetNetwork.id,
          chain: assetNetwork.chain.slug,
          chainDisplayName: assetNetwork.chain.displayName,
          asset: assetNetwork.asset.symbol,
          assetDisplayName: assetNetwork.asset.displayName,
          contractAddress: assetNetwork.contractAddressRaw?.trim() || null,
          productionGranted,
          activeDestinationCount: activeDestinationTotal,
          staleDestinationCount: staleDestinationTotal,
          verifiedAttestationCount: verifiedAttestationTotal,
          staleAttestationCount: staleAttestationTotal,
          recentIngestionCount7d: recentIngestionTotal,
          lastAttestationReceivedAt:
            lastAttestationDates.get(assetNetwork.id) ?? null,
          lastRevocationReceivedAt:
            lastRevocationDates.get(assetNetwork.id) ?? null,
          status,
          statusLabel: this.resolveCorridorHealthStatusLabel(
            status,
            productionGranted,
          ),
        };
      })
      .sort((left, right) => {
        const leftSeverity = this.resolveCorridorStatusSeverity(left.status);
        const rightSeverity = this.resolveCorridorStatusSeverity(right.status);

        if (leftSeverity !== rightSeverity) {
          return leftSeverity - rightSeverity;
        }

        if (left.productionGranted !== right.productionGranted) {
          return left.productionGranted ? -1 : 1;
        }

        return (
          right.activeDestinationCount +
          right.verifiedAttestationCount -
          (left.activeDestinationCount + left.verifiedAttestationCount)
        );
      });

    const degradedCorridorCount = corridors.filter(
      (corridor) => corridor.status === PartnerFeedHealthStatus.DEGRADED,
    ).length;
    const disconnectedCorridorCount = corridors.filter(
      (corridor) => corridor.status === PartnerFeedHealthStatus.DISCONNECTED,
    ).length;

    return {
      partner: {
        id: partner.id,
        slug: partner.slug,
        displayName: partner.displayName,
      },
      feed: {
        status: partner.feedHealthStatus,
        statusLabel: this.resolveFeedStatusLabel(partner.feedHealthStatus),
        onboardingStage: partner.onboardingStage,
        environment: this.resolveEnvironment(
          partner.productionEnabled,
          partner.sandboxEnabled,
        ),
        lastAttestationReceivedAt:
          lastAttestation?.ingestedAt.toISOString() ?? null,
        lastRevocationReceivedAt:
          lastRevocation?.revokedAt?.toISOString() ?? null,
      },
      metrics: {
        activeDestinationCount,
        activeAttestationCount,
        activeSigningKeyCount,
        activeWebhookCount,
        staleDestinationCount,
        staleAttestationCount,
        failedDeliveryCount7d,
        pendingDeliveryCount,
        deliverySuccessRate7d: this.calculateDeliverySuccessRate(
          totalDeliveryCount7d,
          failedDeliveryCount7d,
        ),
        recentIngestionSuccessCount7d,
        recentIngestionFailureCount7d,
        degradedCorridorCount,
        disconnectedCorridorCount,
      },
      freshness: {
        destinationFreshnessWindowDays,
        attestationExpiryWindowDays,
        staleDestinations: staleDestinations.map((destination) => ({
          id: destination.id,
          recipientId: destination.recipient.id,
          recipientIdentifier: destination.recipient.externalRecipientId,
          recipientDisplayName:
            this.readProtectedString(
              destination.recipient.displayName,
              destination.recipient.displayNameCiphertext,
            ) ?? destination.recipient.externalRecipientId,
          address: this.readProtectedString(
            destination.addressRaw,
            destination.addressRawCiphertext,
          ),
          chain: destination.assetNetwork.chain.slug,
          asset: destination.assetNetwork.asset.symbol,
          status: destination.status,
          lastAttestedAt: destination.lastAttestedAt?.toISOString() ?? null,
          expiresAt: destination.expiresAt?.toISOString() ?? null,
          updatedAt: destination.updatedAt.toISOString(),
        })),
        staleAttestations: staleAttestations.map((attestation) => {
          const recipientIdentifier = this.readProtectedString(
            attestation.recipientIdentifierSnapshot,
            attestation.recipientIdentifierSnapshotCiphertext,
          );

          return {
            id: attestation.id,
            attestationType: attestation.attestationType,
            verificationStatus: attestation.verificationStatus,
            recipientIdentifier,
            recipientDisplayName:
              this.readProtectedString(
                attestation.displayNameSnapshot,
                attestation.displayNameSnapshotCiphertext,
              ) ?? recipientIdentifier,
            chain: attestation.assetNetwork?.chain.slug ?? null,
            asset: attestation.assetNetwork?.asset.symbol ?? null,
            issuedAt: attestation.issuedAt.toISOString(),
            ingestedAt: attestation.ingestedAt.toISOString(),
            expiresAt: attestation.expiresAt?.toISOString() ?? null,
            revokedAt: attestation.revokedAt?.toISOString() ?? null,
          };
        }),
      },
      ingestion: {
        recentActivity: recentIngestionAuditLogs
          .filter((record) => record.action === 'attestation.ingested')
          .map((record) =>
            this.buildIngestionHistoryRecord(record, 'SUCCEEDED'),
          ),
        recentFailures: recentIngestionAuditLogs
          .filter((record) => record.action === 'attestation.ingest_failed')
          .map((record) => this.buildIngestionHistoryRecord(record, 'FAILED')),
      },
      corridors,
      recentTrustEvents: recentTrustEvents.map((attestation) => {
        const recipientIdentifier = this.readProtectedString(
          attestation.recipientIdentifierSnapshot,
          attestation.recipientIdentifierSnapshotCiphertext,
        );

        return {
          id: attestation.id,
          eventType: this.resolveTrustEventType(attestation.attestationType),
          verificationStatus: attestation.verificationStatus,
          recipientIdentifier,
          recipientDisplayName:
            this.readProtectedString(
              attestation.displayNameSnapshot,
              attestation.displayNameSnapshotCiphertext,
            ) ?? recipientIdentifier,
          address: this.readProtectedString(
            attestation.addressRaw,
            attestation.addressRawCiphertext,
          ),
          chain: attestation.assetNetwork?.chain.slug ?? null,
          asset: attestation.assetNetwork?.asset.symbol ?? null,
          occurredAt: this.resolveTrustEventTimestamp(attestation),
        };
      }),
      deliveryFailures: recentDeliveryFailures.map((delivery) => ({
        id: delivery.id,
        endpointLabel: delivery.endpoint.label,
        endpointUrl: delivery.endpoint.url,
        eventType: delivery.eventType,
        status: delivery.status,
        attemptCount: delivery.attemptCount,
        responseCode: delivery.responseCode,
        lastAttemptAt: delivery.lastAttemptAt?.toISOString() ?? null,
        nextAttemptAt: delivery.nextAttemptAt?.toISOString() ?? null,
      })),
      eventHealth: {
        webhookTestFailures: recentWebhookTestFailures.map((record) =>
          this.buildWebhookTestFailureRecord(record),
        ),
      },
      recommendedActions: this.buildRecommendedActions({
        activeSigningKeyCount,
        activeWebhookCount,
        degradedCorridorCount,
        disconnectedCorridorCount,
        failedDeliveryCount7d,
        partnerFeedHealthStatus: partner.feedHealthStatus,
        recentIngestionFailureCount7d,
        staleAttestationCount,
        staleDestinationCount,
        webhooksEnabled: partner.webhooksEnabled,
      }),
    };
  }

  async getPartnerCoverageDemandSignals(
    partnerId: string,
    environment: PartnerEnvironment,
    params: CoverageDemandSignalParams,
  ) {
    const now = new Date();
    const windowDays = Math.min(Math.max(params.windowDays, 1), 90);
    const limit = Math.min(Math.max(params.limit, 1), 50);
    const windowStart = new Date(
      now.getTime() - windowDays * 24 * 60 * 60 * 1000,
    );

    const [
      demandRequests,
      activeAssetNetworks,
      providerDestinations,
      providerAttestations,
      partnerIdentifiers,
    ] = await Promise.all([
      this.prismaService.resolutionRequest.findMany({
        where: {
          environment,
          requesterPartner: {
            status: PartnerStatus.ACTIVE,
          },
          requestedAt: {
            gte: windowStart,
          },
          OR: [
            {
              outcome: {
                in: [
                  ResolutionOutcome.NO_MATCH,
                  ResolutionOutcome.UNVERIFIED,
                  ResolutionOutcome.MISMATCH,
                  ResolutionOutcome.AMBIGUOUS,
                ],
              },
            },
            {
              flags: {
                has: RiskSignalKind.UNSUPPORTED_ASSET_NETWORK,
              },
            },
          ],
        },
        orderBy: {
          requestedAt: 'desc',
        },
        take: defaultDemandSignalReadLimit,
        select: {
          id: true,
          requesterPartnerId: true,
          recipientIdentifierNormalizedBlindIndex: true,
          queryType: true,
          chainInput: true,
          assetInput: true,
          outcome: true,
          riskLevel: true,
          recommendation: true,
          flags: true,
          sourceProductArea: true,
          sourcePaymentRail: true,
          sourceIntegration: true,
          sourceIntentType: true,
          requestedAt: true,
        },
      }),
      this.prismaService.assetNetwork.findMany({
        where: {
          isActive: true,
          chain: {
            isActive: true,
          },
          asset: {
            isActive: true,
          },
        },
        select: {
          id: true,
          chain: {
            select: {
              slug: true,
            },
          },
          asset: {
            select: {
              code: true,
              symbol: true,
            },
          },
        },
      }),
      this.prismaService.recipientDestination.findMany({
        where: {
          environment,
          recipient: {
            partnerId,
            environment,
          },
          status: DestinationStatus.ACTIVE,
          OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
        },
        select: {
          recipientId: true,
          assetNetwork: {
            select: {
              chain: {
                select: {
                  slug: true,
                },
              },
              asset: {
                select: {
                  code: true,
                  symbol: true,
                },
              },
            },
          },
        },
      }),
      this.prismaService.attestation.findMany({
        where: {
          partnerId,
          environment,
          verificationStatus: VerificationStatus.VERIFIED,
          revokedAt: null,
          assetNetworkId: {
            not: null,
          },
          OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
        },
        select: {
          assetNetwork: {
            select: {
              chain: {
                select: {
                  slug: true,
                },
              },
              asset: {
                select: {
                  code: true,
                  symbol: true,
                },
              },
            },
          },
        },
      }),
      this.prismaService.recipientIdentifier.findMany({
        where: {
          partnerId,
          environment,
          status: {
            in: [IdentifierStatus.ACTIVE],
          },
          OR: [
            {
              normalizedValueBlindIndex: {
                not: null,
              },
            },
            {
              normalizedValue: {
                not: null,
              },
            },
          ],
        },
        select: {
          id: true,
          kind: true,
          normalizedValue: true,
          normalizedValueBlindIndex: true,
          recipient: {
            select: {
              id: true,
              externalRecipientId: true,
              displayName: true,
              displayNameCiphertext: true,
            },
          },
        },
      }),
    ]);

    const activeCorridorKeys = new Set<string>();

    for (const assetNetwork of activeAssetNetworks) {
      activeCorridorKeys.add(
        this.buildDemandCorridorKey(
          assetNetwork.chain.slug,
          assetNetwork.asset.symbol,
        ),
      );
      activeCorridorKeys.add(
        this.buildDemandCorridorKey(
          assetNetwork.chain.slug,
          assetNetwork.asset.code,
        ),
      );
    }

    const providerDestinationCorridorCounts = new Map<string, number>();
    const providerDestinationRecipientKeys = new Set<string>();

    for (const destination of providerDestinations) {
      const chain = destination.assetNetwork.chain.slug;
      const assetKeys = new Set([
        destination.assetNetwork.asset.symbol,
        destination.assetNetwork.asset.code,
      ]);

      for (const asset of assetKeys) {
        this.incrementMap(
          providerDestinationCorridorCounts,
          this.buildDemandCorridorKey(chain, asset),
        );
        providerDestinationRecipientKeys.add(
          this.buildRecipientDemandKey(destination.recipientId, chain, asset),
        );
      }
    }

    const providerAttestationCorridorCounts = new Map<string, number>();

    for (const attestation of providerAttestations) {
      if (!attestation.assetNetwork) {
        continue;
      }

      const chain = attestation.assetNetwork.chain.slug;
      const assetKeys = new Set([
        attestation.assetNetwork.asset.symbol,
        attestation.assetNetwork.asset.code,
      ]);

      for (const asset of assetKeys) {
        this.incrementMap(
          providerAttestationCorridorCounts,
          this.buildDemandCorridorKey(chain, asset),
        );
      }
    }

    const identifiersByBlindIndex = new Map<
      string,
      (typeof partnerIdentifiers)[number]
    >();

    for (const identifier of partnerIdentifiers) {
      if (identifier.normalizedValueBlindIndex) {
        identifiersByBlindIndex.set(
          identifier.normalizedValueBlindIndex,
          identifier,
        );
      }
    }

    const corridorDemand = new Map<string, CorridorDemandAccumulator>();
    const recipientDemand = new Map<string, RecipientDemandAccumulator>();

    for (const request of demandRequests) {
      const chain = this.normalizeDemandChain(request.chainInput);
      const asset = this.normalizeDemandAsset(request.assetInput);
      const corridorKey = this.buildDemandCorridorKey(chain, asset);
      const corridorAccumulator =
        corridorDemand.get(corridorKey) ??
        this.createCorridorDemandAccumulator(chain, asset, request.requestedAt);

      this.addResolutionDemand(corridorAccumulator, request);
      corridorDemand.set(corridorKey, corridorAccumulator);

      const matchingIdentifier = request.recipientIdentifierNormalizedBlindIndex
        ? identifiersByBlindIndex.get(
            request.recipientIdentifierNormalizedBlindIndex,
          )
        : null;

      if (!matchingIdentifier) {
        continue;
      }

      const recipientKey = this.buildRecipientDemandKey(
        matchingIdentifier.recipient.id,
        chain,
        asset,
      );
      const recipientAccumulator =
        recipientDemand.get(recipientKey) ??
        this.createRecipientDemandAccumulator(
          matchingIdentifier.recipient.id,
          matchingIdentifier.recipient.externalRecipientId,
          this.readProtectedString(
            matchingIdentifier.recipient.displayName,
            matchingIdentifier.recipient.displayNameCiphertext,
          ),
          chain,
          asset,
          request.requestedAt,
        );

      this.addRecipientResolutionDemand(recipientAccumulator, request);
      recipientDemand.set(recipientKey, recipientAccumulator);
    }

    const allCorridorDemandSignals = Array.from(corridorDemand.values()).map(
      (signal) =>
        this.serializeCorridorDemandSignal(signal, {
          activeCorridorKeys,
          providerAttestationCorridorCounts,
          providerDestinationCorridorCounts,
        }),
    );
    const corridorDemandSignals = allCorridorDemandSignals
      .sort((left, right) => this.sortDemandSignals(left, right))
      .slice(0, limit);

    const recipientDemandSignals = Array.from(recipientDemand.values())
      .map((signal) =>
        this.serializeRecipientDemandSignal(signal, {
          activeCorridorKeys,
          providerDestinationRecipientKeys,
        }),
      )
      .sort((left, right) => this.sortDemandSignals(left, right))
      .slice(0, limit);

    const unsupportedCorridorRequests = Array.from(
      corridorDemand.values(),
    ).reduce((total, signal) => total + signal.unsupportedAssetNetworkCount, 0);
    const uncoveredByProviderRequests = allCorridorDemandSignals
      .filter((signal) => signal.providerStatus === 'NO_PROVIDER_COVERAGE')
      .reduce((total, signal) => total + signal.requestCount, 0);

    return {
      window: {
        days: windowDays,
        from: windowStart.toISOString(),
        to: now.toISOString(),
        sampledRequestCount: demandRequests.length,
        sampleLimit: defaultDemandSignalReadLimit,
      },
      summary: {
        totalDemandRequests: demandRequests.length,
        unsupportedCorridorRequests,
        knownRecipientDemandRequests: Array.from(
          recipientDemand.values(),
        ).reduce((total, signal) => total + signal.requestCount, 0),
        uncoveredByProviderRequests,
        corridorSignalCount: corridorDemand.size,
        recipientSignalCount: recipientDemand.size,
      },
      corridorDemand: corridorDemandSignals,
      recipientDemand: recipientDemandSignals,
    };
  }

  private createCorridorDemandAccumulator(
    chain: string,
    asset: string,
    requestedAt: Date,
  ): CorridorDemandAccumulator {
    return {
      chain,
      asset,
      requestCount: 0,
      noMatchCount: 0,
      unverifiedCount: 0,
      mismatchCount: 0,
      ambiguousCount: 0,
      blockedCount: 0,
      unsupportedAssetNetworkCount: 0,
      highRiskCount: 0,
      lastRequestedAt: requestedAt,
      requesterPartnerIds: new Set<string>(),
      productAreas: new Map<string, number>(),
      paymentRails: new Map<string, number>(),
      integrations: new Map<string, number>(),
    };
  }

  private createRecipientDemandAccumulator(
    recipientId: string,
    externalRecipientId: string,
    displayName: string | null,
    chain: string,
    asset: string,
    requestedAt: Date,
  ): RecipientDemandAccumulator {
    return {
      recipientId,
      externalRecipientId,
      displayName,
      chain,
      asset,
      requestCount: 0,
      noMatchCount: 0,
      unverifiedCount: 0,
      mismatchCount: 0,
      ambiguousCount: 0,
      blockedCount: 0,
      unsupportedAssetNetworkCount: 0,
      lastRequestedAt: requestedAt,
      queryTypes: new Map<string, number>(),
      paymentRails: new Map<string, number>(),
    };
  }

  private addResolutionDemand(
    accumulator: CorridorDemandAccumulator,
    request: CoverageDemandRequest,
  ) {
    accumulator.requestCount += 1;
    accumulator.lastRequestedAt =
      request.requestedAt > accumulator.lastRequestedAt
        ? request.requestedAt
        : accumulator.lastRequestedAt;

    if (request.requesterPartnerId) {
      accumulator.requesterPartnerIds.add(request.requesterPartnerId);
    }

    if (
      request.riskLevel === RiskLevel.HIGH ||
      request.riskLevel === RiskLevel.CRITICAL
    ) {
      accumulator.highRiskCount += 1;
    }

    this.addOutcomeDemand(accumulator, request);
    this.incrementMap(
      accumulator.productAreas,
      request.sourceProductArea ?? 'CORE_API',
    );
    this.incrementMap(
      accumulator.paymentRails,
      request.sourcePaymentRail ?? 'UNSPECIFIED',
    );

    if (request.sourceIntegration) {
      this.incrementMap(accumulator.integrations, request.sourceIntegration);
    }
  }

  private addRecipientResolutionDemand(
    accumulator: RecipientDemandAccumulator,
    request: CoverageDemandRequest,
  ) {
    accumulator.requestCount += 1;
    accumulator.lastRequestedAt =
      request.requestedAt > accumulator.lastRequestedAt
        ? request.requestedAt
        : accumulator.lastRequestedAt;

    this.addOutcomeDemand(accumulator, request);
    this.incrementMap(accumulator.queryTypes, request.queryType);
    this.incrementMap(
      accumulator.paymentRails,
      request.sourcePaymentRail ?? 'UNSPECIFIED',
    );
  }

  private addOutcomeDemand(
    accumulator: Pick<
      CorridorDemandAccumulator,
      | 'ambiguousCount'
      | 'blockedCount'
      | 'mismatchCount'
      | 'noMatchCount'
      | 'unverifiedCount'
      | 'unsupportedAssetNetworkCount'
    >,
    request: CoverageDemandRequest,
  ) {
    if (request.outcome === ResolutionOutcome.NO_MATCH) {
      accumulator.noMatchCount += 1;
    }

    if (request.outcome === ResolutionOutcome.UNVERIFIED) {
      accumulator.unverifiedCount += 1;
    }

    if (request.outcome === ResolutionOutcome.MISMATCH) {
      accumulator.mismatchCount += 1;
    }

    if (request.outcome === ResolutionOutcome.AMBIGUOUS) {
      accumulator.ambiguousCount += 1;
    }

    if (request.outcome === ResolutionOutcome.BLOCKED) {
      accumulator.blockedCount += 1;
    }

    if (request.flags.includes(RiskSignalKind.UNSUPPORTED_ASSET_NETWORK)) {
      accumulator.unsupportedAssetNetworkCount += 1;
    }
  }

  private serializeCorridorDemandSignal(
    accumulator: CorridorDemandAccumulator,
    context: {
      activeCorridorKeys: Set<string>;
      providerAttestationCorridorCounts: Map<string, number>;
      providerDestinationCorridorCounts: Map<string, number>;
    },
  ) {
    const corridorKey = this.buildDemandCorridorKey(
      accumulator.chain,
      accumulator.asset,
    );
    const activeDestinationCount =
      context.providerDestinationCorridorCounts.get(corridorKey) ?? 0;
    const activeAttestationCount =
      context.providerAttestationCorridorCounts.get(corridorKey) ?? 0;
    const systemSupported = context.activeCorridorKeys.has(corridorKey);
    const providerStatus = this.resolveProviderDemandStatus({
      activeAttestationCount,
      activeDestinationCount,
      systemSupported,
    });

    return {
      chain: accumulator.chain,
      asset: accumulator.asset,
      requestCount: accumulator.requestCount,
      requesterPartnerCount: accumulator.requesterPartnerIds.size,
      noMatchCount: accumulator.noMatchCount,
      unverifiedCount: accumulator.unverifiedCount,
      mismatchCount: accumulator.mismatchCount,
      ambiguousCount: accumulator.ambiguousCount,
      blockedCount: accumulator.blockedCount,
      unsupportedAssetNetworkCount: accumulator.unsupportedAssetNetworkCount,
      highRiskCount: accumulator.highRiskCount,
      lastRequestedAt: accumulator.lastRequestedAt.toISOString(),
      systemSupported,
      providerStatus,
      providerActiveDestinationCount: activeDestinationCount,
      providerActiveAttestationCount: activeAttestationCount,
      productAreas: this.serializeRankedMap(accumulator.productAreas),
      paymentRails: this.serializeRankedMap(accumulator.paymentRails),
      integrations: this.serializeRankedMap(accumulator.integrations),
      recommendedAction: this.resolveCorridorDemandRecommendedAction({
        providerStatus,
        unsupportedAssetNetworkCount: accumulator.unsupportedAssetNetworkCount,
        mismatchCount: accumulator.mismatchCount,
        ambiguousCount: accumulator.ambiguousCount,
      }),
    };
  }

  private serializeRecipientDemandSignal(
    accumulator: RecipientDemandAccumulator,
    context: {
      activeCorridorKeys: Set<string>;
      providerDestinationRecipientKeys: Set<string>;
    },
  ) {
    const recipientCorridorKey = this.buildRecipientDemandKey(
      accumulator.recipientId,
      accumulator.chain,
      accumulator.asset,
    );
    const systemSupported = context.activeCorridorKeys.has(
      this.buildDemandCorridorKey(accumulator.chain, accumulator.asset),
    );
    const hasActiveDestination =
      context.providerDestinationRecipientKeys.has(recipientCorridorKey);
    const providerDestinationStatus = hasActiveDestination
      ? 'HAS_ACTIVE_DESTINATION'
      : 'MISSING_DESTINATION';

    return {
      recipientId: accumulator.recipientId,
      externalRecipientId: accumulator.externalRecipientId,
      displayName: accumulator.displayName,
      chain: accumulator.chain,
      asset: accumulator.asset,
      requestCount: accumulator.requestCount,
      noMatchCount: accumulator.noMatchCount,
      unverifiedCount: accumulator.unverifiedCount,
      mismatchCount: accumulator.mismatchCount,
      ambiguousCount: accumulator.ambiguousCount,
      blockedCount: accumulator.blockedCount,
      unsupportedAssetNetworkCount: accumulator.unsupportedAssetNetworkCount,
      lastRequestedAt: accumulator.lastRequestedAt.toISOString(),
      systemSupported,
      providerDestinationStatus,
      queryTypes: this.serializeRankedMap(accumulator.queryTypes),
      paymentRails: this.serializeRankedMap(accumulator.paymentRails),
      recommendedAction: this.resolveRecipientDemandRecommendedAction({
        hasActiveDestination,
        systemSupported,
        mismatchCount: accumulator.mismatchCount,
        ambiguousCount: accumulator.ambiguousCount,
      }),
    };
  }

  private resolveProviderDemandStatus(params: {
    activeAttestationCount: number;
    activeDestinationCount: number;
    systemSupported: boolean;
  }) {
    if (!params.systemSupported) {
      return 'SYSTEM_CORRIDOR_UNSUPPORTED';
    }

    if (params.activeDestinationCount > 0) {
      return 'HAS_ACTIVE_DESTINATIONS';
    }

    if (params.activeAttestationCount > 0) {
      return 'HAS_ATTESTATIONS_ONLY';
    }

    return 'NO_PROVIDER_COVERAGE';
  }

  private resolveCorridorDemandRecommendedAction(params: {
    ambiguousCount: number;
    mismatchCount: number;
    providerStatus: string;
    unsupportedAssetNetworkCount: number;
  }) {
    if (params.providerStatus === 'SYSTEM_CORRIDOR_UNSUPPORTED') {
      return {
        key: 'request_corridor_enablement',
        label: 'Request corridor enablement',
        detail:
          'Customers are asking for this chain/asset, but Vervet has not enabled the corridor yet.',
      };
    }

    if (params.providerStatus === 'NO_PROVIDER_COVERAGE') {
      return {
        key: 'submit_destination_attestations',
        label: 'Submit destination attestations',
        detail:
          'Customers are asking for this supported corridor and your feed has no active destinations for it.',
      };
    }

    if (params.mismatchCount > 0 || params.ambiguousCount > 0) {
      return {
        key: 'review_conflicting_destinations',
        label: 'Review conflicting destinations',
        detail:
          'Requests are reaching a corridor you cover, but mismatch or ambiguity signals still appear.',
      };
    }

    if (params.unsupportedAssetNetworkCount > 0) {
      return {
        key: 'confirm_corridor_metadata',
        label: 'Confirm corridor metadata',
        detail:
          'Some requests still report unsupported coverage; check chain, asset, and contract metadata.',
      };
    }

    return {
      key: 'monitor_demand',
      label: 'Monitor demand',
      detail:
        'Demand exists for this corridor and your current feed has coverage.',
    };
  }

  private resolveRecipientDemandRecommendedAction(params: {
    ambiguousCount: number;
    hasActiveDestination: boolean;
    mismatchCount: number;
    systemSupported: boolean;
  }) {
    if (!params.systemSupported) {
      return {
        key: 'request_corridor_enablement',
        label: 'Request corridor enablement',
        detail:
          'Customers are trying to verify one of your recipients on a corridor Vervet has not enabled.',
      };
    }

    if (!params.hasActiveDestination) {
      return {
        key: 'attest_recipient_destination',
        label: 'Attest recipient destination',
        detail:
          'This recipient is being requested, but your feed has no active destination for the requested corridor.',
      };
    }

    if (params.mismatchCount > 0 || params.ambiguousCount > 0) {
      return {
        key: 'refresh_recipient_destination',
        label: 'Refresh recipient destination',
        detail:
          'This recipient has an active destination, but customer requests are still seeing mismatch or ambiguity.',
      };
    }

    return {
      key: 'monitor_recipient_demand',
      label: 'Monitor recipient demand',
      detail:
        'This recipient is receiving verification demand and has active coverage.',
    };
  }

  private normalizeDemandChain(value: string) {
    try {
      return this.normalizationService.normalizeChain(value);
    } catch {
      return value.trim().toLowerCase();
    }
  }

  private normalizeDemandAsset(value: string) {
    try {
      return this.normalizationService.normalizeAssetSymbol(value);
    } catch {
      return value.trim().toUpperCase();
    }
  }

  private buildDemandCorridorKey(chain: string, asset: string) {
    return `${this.normalizeDemandChain(chain)}:${this.normalizeDemandAsset(
      asset,
    )}`;
  }

  private buildRecipientDemandKey(
    recipientId: string,
    chain: string,
    asset: string,
  ) {
    return `${recipientId}:${this.buildDemandCorridorKey(chain, asset)}`;
  }

  private incrementMap(map: Map<string, number>, key: string) {
    map.set(key, (map.get(key) ?? 0) + 1);
  }

  private serializeRankedMap(map: Map<string, number>) {
    return Array.from(map.entries())
      .map(([key, count]) => ({
        key,
        count,
      }))
      .sort(
        (left, right) =>
          right.count - left.count || left.key.localeCompare(right.key),
      );
  }

  private sortDemandSignals(
    left: { requestCount: number; lastRequestedAt: string },
    right: { requestCount: number; lastRequestedAt: string },
  ) {
    return (
      right.requestCount - left.requestCount ||
      right.lastRequestedAt.localeCompare(left.lastRequestedAt)
    );
  }

  private calculateDeliverySuccessRate(
    totalDeliveryCount: number,
    failedDeliveryCount: number,
  ) {
    if (totalDeliveryCount === 0) {
      return 100;
    }

    return Math.max(
      0,
      Math.round(
        ((totalDeliveryCount - failedDeliveryCount) / totalDeliveryCount) * 100,
      ),
    );
  }

  private resolveEnvironment(
    productionEnabled: boolean,
    sandboxEnabled: boolean,
  ) {
    if (productionEnabled) {
      return 'PRODUCTION_APPROVED';
    }

    if (sandboxEnabled) {
      return 'SANDBOX_ONLY';
    }

    return 'RESTRICTED';
  }

  private resolveFeedStatusLabel(status: PartnerFeedHealthStatus) {
    switch (status) {
      case PartnerFeedHealthStatus.HEALTHY:
        return 'Healthy feed';
      case PartnerFeedHealthStatus.DEGRADED:
        return 'Degraded feed health';
      case PartnerFeedHealthStatus.DISCONNECTED:
        return 'Feed disconnected';
      case PartnerFeedHealthStatus.UNKNOWN:
      default:
        return 'Feed health unknown';
    }
  }

  private resolveTrustEventType(attestationType: AttestationType) {
    switch (attestationType) {
      case AttestationType.DESTINATION_ASSIGNMENT:
        return 'Destination assignment';
      case AttestationType.DESTINATION_ROTATION:
        return 'Destination rotation';
      case AttestationType.DESTINATION_REVOCATION:
        return 'Destination revocation';
      case AttestationType.IDENTIFIER_BINDING:
      default:
        return 'Identifier binding';
    }
  }

  private resolveTrustEventTimestamp(attestation: {
    ingestedAt: Date;
    revokedAt: Date | null;
    verifiedAt: Date | null;
  }) {
    return (
      attestation.revokedAt?.toISOString() ??
      attestation.verifiedAt?.toISOString() ??
      attestation.ingestedAt.toISOString()
    );
  }

  private resolveCorridorHealthStatus(params: {
    activeDestinationCount: number;
    productionGranted: boolean;
    staleAttestationCount: number;
    staleDestinationCount: number;
    verifiedAttestationCount: number;
  }) {
    if (
      params.activeDestinationCount === 0 &&
      params.verifiedAttestationCount === 0
    ) {
      return params.productionGranted
        ? PartnerFeedHealthStatus.DISCONNECTED
        : PartnerFeedHealthStatus.UNKNOWN;
    }

    if (params.staleDestinationCount > 0 || params.staleAttestationCount > 0) {
      return PartnerFeedHealthStatus.DEGRADED;
    }

    return PartnerFeedHealthStatus.HEALTHY;
  }

  private resolveCorridorHealthStatusLabel(
    status: PartnerFeedHealthStatus,
    productionGranted: boolean,
  ) {
    switch (status) {
      case PartnerFeedHealthStatus.HEALTHY:
        return 'Fresh destinations and verified attestations are available for this corridor.';
      case PartnerFeedHealthStatus.DEGRADED:
        return 'This corridor has stale destinations or attestations that need review.';
      case PartnerFeedHealthStatus.DISCONNECTED:
        return productionGranted
          ? 'Production access is granted, but no live trust data is currently flowing for this corridor.'
          : 'This corridor has no live trust data.';
      case PartnerFeedHealthStatus.UNKNOWN:
      default:
        return 'This corridor has not built enough trust data to assess freshness yet.';
    }
  }

  private resolveCorridorStatusSeverity(status: PartnerFeedHealthStatus) {
    switch (status) {
      case PartnerFeedHealthStatus.DISCONNECTED:
        return 0;
      case PartnerFeedHealthStatus.DEGRADED:
        return 1;
      case PartnerFeedHealthStatus.HEALTHY:
        return 2;
      case PartnerFeedHealthStatus.UNKNOWN:
      default:
        return 3;
    }
  }

  private buildRecommendedActions(params: {
    partnerFeedHealthStatus: PartnerFeedHealthStatus;
    activeSigningKeyCount: number;
    activeWebhookCount: number;
    staleDestinationCount: number;
    staleAttestationCount: number;
    failedDeliveryCount7d: number;
    recentIngestionFailureCount7d: number;
    degradedCorridorCount: number;
    disconnectedCorridorCount: number;
    webhooksEnabled: boolean;
  }) {
    const recommendations = [];

    if (params.activeSigningKeyCount === 0) {
      recommendations.push({
        key: 'register_signing_key',
        title: 'Register a signing key',
        description:
          'Trust updates cannot be verified until at least one active signing key is registered.',
        href: '/access/signing-keys',
      });
    }

    if (params.webhooksEnabled && params.activeWebhookCount === 0) {
      recommendations.push({
        key: 'configure_webhook',
        title: 'Configure feed webhooks',
        description:
          'Create at least one webhook endpoint so feed lifecycle issues are surfaced immediately.',
        href: '/webhooks',
      });
    }

    if (params.recentIngestionFailureCount7d > 0) {
      recommendations.push({
        key: 'review_ingestion_failures',
        title: 'Review ingestion failures',
        description:
          'Recent attestation-ingestion failures may indicate signing, corridor, or payload issues upstream.',
        href: '/data-feed-health',
      });
    }

    if (
      params.degradedCorridorCount > 0 ||
      params.disconnectedCorridorCount > 0
    ) {
      recommendations.push({
        key: 'review_corridor_health',
        title: 'Review corridor health',
        description:
          'One or more production or mapped corridors are degraded or disconnected.',
        href: '/data-feed-health',
      });
    }

    if (params.staleDestinationCount > 0) {
      recommendations.push({
        key: 'review_stale_destinations',
        title: 'Review stale destinations',
        description:
          'Some active destinations have not been refreshed recently or are approaching expiry.',
        href: '/destinations',
      });
    }

    if (params.staleAttestationCount > 0) {
      recommendations.push({
        key: 'review_stale_attestations',
        title: 'Review stale attestations',
        description:
          'Verified attestations are nearing expiry or have already expired and need attention.',
        href: '/attestations',
      });
    }

    if (params.failedDeliveryCount7d > 0) {
      recommendations.push({
        key: 'review_delivery_failures',
        title: 'Investigate delivery failures',
        description:
          'Recent webhook delivery failures may hide downstream feed-health problems.',
        href: '/webhooks/deliveries',
      });
    }

    if (
      params.partnerFeedHealthStatus === PartnerFeedHealthStatus.DEGRADED ||
      params.partnerFeedHealthStatus === PartnerFeedHealthStatus.DISCONNECTED
    ) {
      recommendations.unshift({
        key: 'resolve_feed_health',
        title: 'Resolve degraded feed health',
        description:
          'Your organization is currently marked as degraded or disconnected. Review stale data, delivery failures, and readiness before going live.',
        href: '/setup',
      });
    }

    return recommendations.slice(0, 6);
  }

  private buildCountMap(
    records: Array<{
      assetNetworkId: string | null;
      _count: {
        _all: number;
      };
    }>,
  ) {
    const map = new Map<string, number>();

    for (const record of records) {
      if (!record.assetNetworkId) {
        continue;
      }

      map.set(record.assetNetworkId, record._count._all);
    }

    return map;
  }

  private buildDateMap<T extends { assetNetworkId: string | null }>(
    records: T[],
    getDate: (record: T) => Date | null | undefined,
  ) {
    const map = new Map<string, string | null>();

    for (const record of records) {
      if (!record.assetNetworkId) {
        continue;
      }

      map.set(record.assetNetworkId, getDate(record)?.toISOString() ?? null);
    }

    return map;
  }

  private buildIngestionHistoryRecord(
    record: {
      id: string;
      entityId: string;
      summary: string | null;
      metadata: Prisma.JsonValue | null;
      metadataCiphertext: string | null;
      createdAt: Date;
    },
    status: 'FAILED' | 'SUCCEEDED',
  ) {
    const metadata = this.readMetadataRecord(
      this.readProtectedJsonValue(record.metadata, record.metadataCiphertext),
    );

    return {
      id: record.id,
      entityId: record.entityId,
      status,
      summary: record.summary,
      attestationType: this.readMetadataString(metadata, 'attestationType'),
      recipientIdentifier: this.readMetadataString(
        metadata,
        'recipientIdentifier',
      ),
      chain: this.readMetadataString(metadata, 'chain'),
      asset: this.readMetadataString(metadata, 'asset'),
      keyId: this.readMetadataString(metadata, 'keyId'),
      sequenceNumber: this.readMetadataString(metadata, 'sequenceNumber'),
      failureReason: this.readMetadataString(metadata, 'error'),
      occurredAt: record.createdAt.toISOString(),
    };
  }

  private buildWebhookTestFailureRecord(record: {
    id: string;
    entityId: string;
    summary: string | null;
    metadata: Prisma.JsonValue | null;
    metadataCiphertext: string | null;
    createdAt: Date;
  }) {
    const metadata = this.readMetadataRecord(
      this.readProtectedJsonValue(record.metadata, record.metadataCiphertext),
    );

    return {
      id: record.id,
      endpointId: record.entityId,
      summary: record.summary,
      error: this.readMetadataString(metadata, 'error'),
      occurredAt: record.createdAt.toISOString(),
    };
  }

  private readProtectedString(
    plaintextValue: string | null | undefined,
    ciphertextValue: string | null | undefined,
  ): string | null {
    if (typeof plaintextValue === 'string' && plaintextValue.length > 0) {
      return plaintextValue;
    }

    if (!ciphertextValue) {
      return null;
    }

    return openSealedString(
      ciphertextValue,
      this.configService.get('DATA_ENCRYPTION_MASTER_SECRET', {
        infer: true,
      }),
    );
  }

  private readMetadataRecord(metadata: Prisma.JsonValue) {
    if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
      return {} as Record<string, Prisma.JsonValue>;
    }

    return metadata as Record<string, Prisma.JsonValue>;
  }

  private readProtectedJsonValue(
    plaintextValue: Prisma.JsonValue | null | undefined,
    ciphertextValue: string | null | undefined,
  ): Prisma.JsonValue | null {
    if (ciphertextValue) {
      return JSON.parse(
        openSealedString(
          ciphertextValue,
          this.configService.get('DATA_ENCRYPTION_MASTER_SECRET', {
            infer: true,
          }),
        ),
      ) as Prisma.JsonValue;
    }

    return plaintextValue ?? null;
  }

  private readMetadataString(
    metadata: Record<string, Prisma.JsonValue>,
    key: string,
  ) {
    const value = metadata[key];

    if (typeof value === 'string' && value.length > 0) {
      return value;
    }

    if (typeof value === 'number') {
      return String(value);
    }

    return null;
  }
}
