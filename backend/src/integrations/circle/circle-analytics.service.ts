import { Injectable } from '@nestjs/common';
import {
  Prisma,
  QueryType,
  ResolutionOutcome,
  RiskLevel,
} from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';
import {
  listCircleAppKitChains,
  listCircleAppKitVervetChainSlugs,
  resolveCircleAppKitChainMetadata,
} from './circle-app-kit-chains';
import {
  listCircleCctpDomains,
  listCircleCctpVervetChainSlugs,
  resolveCircleCctpDomain,
} from './circle-cctp-domains';
import {
  listCircleGatewayDomains,
  listCircleGatewayVervetChainSlugs,
  resolveCircleGatewayDomain,
} from './circle-gateway-domains';
import { listCirclePaymasterChains } from './circle-paymaster-chains';
import { listCircleWalletChains } from './circle-wallet-chains';

const circleAssets = ['USDC', 'EURC'] as const;

@Injectable()
export class CircleAnalyticsService {
  constructor(private readonly prismaService: PrismaService) {}

  async getAnalytics(partnerId: string, params: { days?: number }) {
    const windowDays = params.days ?? 30;
    const generatedAt = new Date();
    const startAt = new Date(
      generatedAt.getTime() - windowDays * 24 * 60 * 60 * 1000,
    );
    const baseWhere = this.buildCircleVerificationWhere(partnerId, startAt);
    const eventWhere = this.buildCircleEventWhere(partnerId, startAt);
    const [
      total,
      verified,
      blocked,
      highRisk,
      byAssetRows,
      byDestinationChainRows,
      eventTotal,
      eventReady,
      byProductRows,
      byEventTypeRows,
      byCorridorRows,
      byReadyCorridorRows,
      coverage,
    ] = await Promise.all([
      this.prismaService.resolutionRequest.count({ where: baseWhere }),
      this.prismaService.resolutionRequest.count({
        where: {
          ...baseWhere,
          outcome: ResolutionOutcome.RESOLVED,
        },
      }),
      this.prismaService.resolutionRequest.count({
        where: {
          ...baseWhere,
          outcome: ResolutionOutcome.BLOCKED,
        },
      }),
      this.prismaService.resolutionRequest.count({
        where: {
          ...baseWhere,
          riskLevel: {
            in: [RiskLevel.HIGH, RiskLevel.CRITICAL],
          },
        },
      }),
      this.prismaService.resolutionRequest.groupBy({
        by: ['assetInput'],
        where: baseWhere,
        _count: {
          _all: true,
        },
      }),
      this.prismaService.resolutionRequest.groupBy({
        by: ['chainInput'],
        where: baseWhere,
        _count: {
          _all: true,
        },
      }),
      this.prismaService.circleIntegrationEvent.count({ where: eventWhere }),
      this.prismaService.circleIntegrationEvent.count({
        where: {
          ...eventWhere,
          readyToInitiate: true,
        },
      }),
      this.prismaService.circleIntegrationEvent.groupBy({
        by: ['product'],
        where: eventWhere,
        _count: {
          _all: true,
        },
      }),
      this.prismaService.circleIntegrationEvent.groupBy({
        by: ['eventType'],
        where: eventWhere,
        _count: {
          _all: true,
        },
      }),
      this.prismaService.circleIntegrationEvent.groupBy({
        by: ['sourceChain', 'destinationChain', 'assetSymbol'],
        where: eventWhere,
        _count: {
          _all: true,
        },
      }),
      this.prismaService.circleIntegrationEvent.groupBy({
        by: ['sourceChain', 'destinationChain', 'assetSymbol'],
        where: {
          ...eventWhere,
          readyToInitiate: true,
        },
        _count: {
          _all: true,
        },
      }),
      this.getCoverageMetrics(),
    ]);

    return {
      integration: 'CIRCLE',
      window: {
        days: windowDays,
        startAt: startAt.toISOString(),
        endAt: generatedAt.toISOString(),
      },
      volume: {
        total,
        verified,
        blocked,
        highRisk,
        verificationRate: this.toRate(verified, total),
      },
      byAsset: this.normalizeGroupedCounts(byAssetRows, 'assetInput', (asset) =>
        asset.toUpperCase(),
      ),
      byDestinationChain: this.normalizeGroupedCounts(
        byDestinationChainRows,
        'chainInput',
        (chain) => chain,
      ),
      funnel: {
        totalEvents: eventTotal,
        readyToInitiateEvents: eventReady,
        readinessRate: this.toRate(eventReady, eventTotal),
        byProduct: this.normalizeGroupedCounts(
          byProductRows,
          'product',
          (product) => product,
        ),
        byEventType: this.normalizeGroupedCounts(
          byEventTypeRows,
          'eventType',
          (eventType) => eventType,
        ),
        byCorridor: this.normalizeCorridorCounts(
          byCorridorRows,
          byReadyCorridorRows,
        ),
      },
      coverage,
      notes: [
        'Volume is based on partner-scoped Vervet verification requests for USDC and EURC.',
        'Funnel metrics are based on Circle adapter events recorded after this release.',
      ],
    };
  }

  private buildCircleVerificationWhere(
    partnerId: string,
    startAt: Date,
  ): Prisma.ResolutionRequestWhereInput {
    return {
      requesterPartnerId: partnerId,
      requestedAt: {
        gte: startAt,
      },
      queryType: QueryType.VERIFY_ADDRESS,
      OR: circleAssets.map((asset) => ({
        assetInput: {
          equals: asset,
          mode: Prisma.QueryMode.insensitive,
        },
      })),
    };
  }

  private buildCircleEventWhere(
    partnerId: string,
    startAt: Date,
  ): Prisma.CircleIntegrationEventWhereInput {
    return {
      partnerId,
      createdAt: {
        gte: startAt,
      },
    };
  }

  private async getCoverageMetrics() {
    const [usdcNetworks, eurcNetworks] = await Promise.all([
      this.listActiveAssetNetworks('USDC'),
      this.listActiveAssetNetworks('EURC'),
    ]);
    const bridgeKitChains = this.intersectChainSlugs(
      usdcNetworks.map((network) => network.chain.slug),
      listCircleAppKitVervetChainSlugs(),
    );
    const cctpChains = this.intersectChainSlugs(
      usdcNetworks.map((network) => network.chain.slug),
      listCircleCctpVervetChainSlugs(),
    );
    const gatewayChains = this.intersectChainSlugs(
      usdcNetworks.map((network) => network.chain.slug),
      listCircleGatewayVervetChainSlugs(),
    );
    const paymasterChains = this.intersectChainSlugs(
      usdcNetworks.map((network) => network.chain.slug),
      listCirclePaymasterChains().map((chain) => chain.chainSlug),
    );
    const walletsChains = this.intersectChainSlugs(
      usdcNetworks.map((network) => network.chain.slug),
      listCircleWalletChains()
        .filter((chain) => chain.supportsWalletTransfers)
        .map((chain) => chain.chainSlug),
    );
    const contractsChains = this.intersectChainSlugs(
      usdcNetworks.map((network) => network.chain.slug),
      listCircleWalletChains()
        .filter((chain) => chain.supportsContractExecution)
        .map((chain) => chain.chainSlug),
    );

    return {
      usdc: {
        activeChains: usdcNetworks.map((network) => network.chain.slug).sort(),
        activeChainCount: usdcNetworks.length,
      },
      eurc: {
        activeChains: eurcNetworks.map((network) => network.chain.slug).sort(),
        activeChainCount: eurcNetworks.length,
        transferWrapperStatus: 'VERIFICATION_ONLY',
      },
      bridgeKit: {
        activeChains: bridgeKitChains,
        activeChainCount: bridgeKitChains.length,
        directedCorridorCount: this.countDirectedCorridorsByEnvironment(
          bridgeKitChains,
          (chain) => resolveCircleAppKitChainMetadata(chain)?.environment,
        ),
        environments: this.countEnabledChainsByEnvironment(
          bridgeKitChains,
          listCircleAppKitChains(),
        ),
      },
      cctp: {
        activeChains: cctpChains,
        activeChainCount: cctpChains.length,
        directedCorridorCount: this.countDirectedCorridorsByEnvironment(
          cctpChains,
          (chain) => resolveCircleCctpDomain(chain)?.environment,
        ),
        environments: this.countEnabledChainsByEnvironment(
          cctpChains,
          listCircleCctpDomains(),
        ),
      },
      gateway: {
        activeChains: gatewayChains,
        activeChainCount: gatewayChains.length,
        directedCorridorCount: this.countDirectedCorridorsByEnvironment(
          gatewayChains,
          (chain) => resolveCircleGatewayDomain(chain)?.environment,
        ),
        environments: this.countEnabledChainsByEnvironment(
          gatewayChains,
          listCircleGatewayDomains(),
        ),
      },
      paymaster: {
        activeChains: paymasterChains,
        activeChainCount: paymasterChains.length,
        workflow: 'SAME_CHAIN_USDC_GAS_PAYMENT',
        environments: this.countEnabledChainsByEnvironment(
          paymasterChains,
          listCirclePaymasterChains(),
        ),
      },
      wallets: {
        activeChains: walletsChains,
        activeChainCount: walletsChains.length,
        workflow: 'SAME_CHAIN_USDC_SEND',
        environments: this.countEnabledChainsByEnvironment(
          walletsChains,
          listCircleWalletChains().filter(
            (chain) => chain.supportsWalletTransfers,
          ),
        ),
      },
      contracts: {
        activeChains: contractsChains,
        activeChainCount: contractsChains.length,
        workflow: 'CONTRACT_EXECUTION_WITH_VERIFIED_RECIPIENT',
        environments: this.countEnabledChainsByEnvironment(
          contractsChains,
          listCircleWalletChains().filter(
            (chain) => chain.supportsContractExecution,
          ),
        ),
      },
    };
  }

  private listActiveAssetNetworks(assetSymbol: string) {
    return this.prismaService.assetNetwork.findMany({
      where: {
        isActive: true,
        asset: {
          symbol: assetSymbol,
          isActive: true,
        },
        chain: {
          isActive: true,
        },
      },
      select: {
        chain: {
          select: {
            slug: true,
          },
        },
      },
      orderBy: {
        chain: {
          slug: 'asc',
        },
      },
    });
  }

  private normalizeGroupedCounts<T extends string>(
    rows: Array<{ _count: { _all: number } } & Record<T, string>>,
    keyField: T,
    normalizeKey: (key: string) => string,
  ) {
    return rows
      .map((row) => {
        const key = normalizeKey(row[keyField]);

        return {
          key,
          count: row._count._all,
        };
      })
      .sort(
        (left, right) =>
          right.count - left.count || left.key.localeCompare(right.key),
      );
  }

  private normalizeCorridorCounts(
    totalRows: Array<{
      sourceChain: string;
      destinationChain: string;
      assetSymbol: string;
      _count: {
        _all: number;
      };
    }>,
    readyRows: Array<{
      sourceChain: string;
      destinationChain: string;
      assetSymbol: string;
      _count: {
        _all: number;
      };
    }>,
  ) {
    const readyCounts = new Map(
      readyRows.map((row) => [this.buildCorridorKey(row), row._count._all]),
    );

    return totalRows
      .map((row) => {
        const readyToInitiateCount =
          readyCounts.get(this.buildCorridorKey(row)) ?? 0;

        return {
          sourceChain: row.sourceChain,
          destinationChain: row.destinationChain,
          asset: row.assetSymbol,
          count: row._count._all,
          readyToInitiateCount,
          readinessRate: this.toRate(readyToInitiateCount, row._count._all),
        };
      })
      .sort(
        (left, right) =>
          right.count - left.count ||
          left.sourceChain.localeCompare(right.sourceChain) ||
          left.destinationChain.localeCompare(right.destinationChain) ||
          left.asset.localeCompare(right.asset),
      );
  }

  private buildCorridorKey(row: {
    sourceChain: string;
    destinationChain: string;
    assetSymbol: string;
  }) {
    return `${row.sourceChain}:${row.destinationChain}:${row.assetSymbol}`;
  }

  private intersectChainSlugs(left: string[], right: string[]) {
    const rightSet = new Set(right);

    return Array.from(
      new Set(left.filter((chain) => rightSet.has(chain))),
    ).sort();
  }

  private countDirectedCorridorsByEnvironment(
    chains: string[],
    getEnvironment: (chain: string) => string | undefined,
  ) {
    const chainCountsByEnvironment = new Map<string, number>();

    for (const chain of chains) {
      const environment = getEnvironment(chain);

      if (!environment) {
        continue;
      }

      chainCountsByEnvironment.set(
        environment,
        (chainCountsByEnvironment.get(environment) ?? 0) + 1,
      );
    }

    return Array.from(chainCountsByEnvironment.values()).reduce(
      (total, count) => total + count * Math.max(count - 1, 0),
      0,
    );
  }

  private countEnabledChainsByEnvironment(
    activeChains: string[],
    supportedChains: Array<{ chainSlug: string; environment: string }>,
  ) {
    const activeChainSet = new Set(activeChains);
    const counts = new Map<string, number>();

    for (const chain of supportedChains) {
      if (!activeChainSet.has(chain.chainSlug)) {
        continue;
      }

      counts.set(chain.environment, (counts.get(chain.environment) ?? 0) + 1);
    }

    return Array.from(counts.entries())
      .map(([environment, activeChainCount]) => ({
        environment,
        activeChainCount,
      }))
      .sort((left, right) => left.environment.localeCompare(right.environment));
  }

  private toRate(numerator: number, denominator: number) {
    if (denominator === 0) {
      return 0;
    }

    return Number((numerator / denominator).toFixed(4));
  }
}
