import { Injectable, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { NormalizationService } from '../common/normalization/normalization.service';
import { resolveCircleAppKitChainMetadata } from '../integrations/circle/circle-app-kit-chains';
import { resolveCircleCctpDomain } from '../integrations/circle/circle-cctp-domains';
import { resolveCircleGatewayDomain } from '../integrations/circle/circle-gateway-domains';
import { resolveCirclePaymasterChain } from '../integrations/circle/circle-paymaster-chains';
import { resolveCircleWalletChain } from '../integrations/circle/circle-wallet-chains';
import { listX402NetworkMappings } from '../integrations/x402/x402-network-map';
import { PrismaService } from '../prisma/prisma.service';

const coverageAssetNetworkSelect = {
  id: true,
  standard: true,
  contractAddressRaw: true,
  decimals: true,
  memoPolicy: true,
  memoLabel: true,
  chain: {
    select: {
      id: true,
      slug: true,
      displayName: true,
      family: true,
      caip2: true,
    },
  },
  asset: {
    select: {
      id: true,
      code: true,
      symbol: true,
      displayName: true,
    },
  },
} satisfies Prisma.AssetNetworkSelect;

type CoverageAssetNetwork = Prisma.AssetNetworkGetPayload<{
  select: typeof coverageAssetNetworkSelect;
}>;

export const coverageDecisionStatuses = [
  'supported',
  'verification_only',
  'unsupported_chain',
  'unsupported_asset',
  'unsupported_corridor',
  'requires_memo',
  'testnet_only',
] as const;

export type CoverageDecisionStatus = (typeof coverageDecisionStatuses)[number];

export type CoverageDecisionRail = 'GENERIC' | 'X402' | 'CIRCLE';

export type CoverageDecisionCircleProduct =
  | 'CCTP'
  | 'BRIDGE_KIT'
  | 'GATEWAY'
  | 'PAYMASTER'
  | 'WALLETS'
  | 'CONTRACTS';

export interface CoverageDecision extends Record<string, Prisma.JsonValue> {
  status: CoverageDecisionStatus;
  supported: boolean;
  blocking: boolean;
  verificationSupported: boolean;
  transferSupported: boolean;
  rail: CoverageDecisionRail;
  chain: string;
  asset: string;
  corridorId: string | null;
  reason: string;
  flags: string[];
  memoRequired: boolean;
  memoLabel: string | null;
  x402Networks: string[];
  circleProducts: CoverageDecisionCircleProduct[];
  circleProduct: CoverageDecisionCircleProduct | null;
}

interface ListCoverageCorridorsParams {
  chain?: string;
  asset?: string;
}

interface EvaluateCoverageParams {
  chain: string;
  asset: string;
  rail?: CoverageDecisionRail;
  circleProduct?: CoverageDecisionCircleProduct | null;
  x402Network?: string | null;
  memoProvided?: boolean;
}

@Injectable()
export class CoverageService {
  private readonly x402MappingsByChain = new Map(
    listX402NetworkMappings().map((mapping) => [mapping.chainSlug, mapping]),
  );

  constructor(
    private readonly prismaService: PrismaService,
    private readonly normalizationService: NormalizationService,
  ) {}

  async listChains() {
    const chains = await this.prismaService.chain.findMany({
      where: {
        isActive: true,
      },
      orderBy: [{ displayName: 'asc' }, { slug: 'asc' }],
      select: {
        id: true,
        slug: true,
        displayName: true,
        family: true,
        caip2: true,
        _count: {
          select: {
            assetNetworks: {
              where: {
                isActive: true,
                asset: {
                  isActive: true,
                },
              },
            },
          },
        },
      },
    });

    return chains.map((chain) => {
      const circleProducts = this.getCircleProductsForChainAsset(
        chain.slug,
        'USDC',
      );
      const x402Mapping = this.x402MappingsByChain.get(chain.slug) ?? null;

      return {
        id: chain.id,
        slug: chain.slug,
        displayName: chain.displayName,
        family: chain.family,
        caip2: chain.caip2,
        activeCorridorCount: chain._count.assetNetworks,
        verificationSupported: chain._count.assetNetworks > 0,
        paymentIntentSupported: chain._count.assetNetworks > 0,
        x402Supported: Boolean(x402Mapping),
        x402Networks: x402Mapping ? [x402Mapping.network] : [],
        circleSupported: circleProducts.length > 0,
        circleProducts,
      };
    });
  }

  async listAssets() {
    const assets = await this.prismaService.asset.findMany({
      where: {
        isActive: true,
      },
      orderBy: [{ displayName: 'asc' }, { symbol: 'asc' }],
      select: {
        id: true,
        code: true,
        symbol: true,
        displayName: true,
        _count: {
          select: {
            assetNetworks: {
              where: {
                isActive: true,
                chain: {
                  isActive: true,
                },
              },
            },
          },
        },
      },
    });

    return assets.map((asset) => ({
      id: asset.id,
      code: asset.code,
      symbol: asset.symbol,
      displayName: asset.displayName,
      activeCorridorCount: asset._count.assetNetworks,
      verificationSupported: asset._count.assetNetworks > 0,
      paymentIntentSupported: asset._count.assetNetworks > 0,
      circleVerificationOnly:
        asset.symbol.toUpperCase() === 'EURC' && asset._count.assetNetworks > 0,
    }));
  }

  async listCorridors(params: ListCoverageCorridorsParams = {}) {
    const corridors = await this.prismaService.assetNetwork.findMany({
      where: this.buildAssetNetworkWhere(params),
      orderBy: [
        {
          chain: {
            displayName: 'asc',
          },
        },
        {
          asset: {
            displayName: 'asc',
          },
        },
        {
          id: 'asc',
        },
      ],
      select: coverageAssetNetworkSelect,
    });

    return corridors.map((corridor) => this.buildCorridorCoverage(corridor));
  }

  async getCorridor(chain: string, asset: string) {
    const [corridor] = await this.listCorridors({ chain, asset });

    if (!corridor) {
      throw new NotFoundException(
        `Coverage corridor '${chain.trim()}/${asset.trim()}' was not found.`,
      );
    }

    return corridor;
  }

  async evaluatePaymentCoverage(
    params: EvaluateCoverageParams,
  ): Promise<CoverageDecision> {
    const rail = params.rail ?? 'GENERIC';
    const chain = this.normalizationService.normalizeChain(params.chain);
    const asset = this.normalizationService.normalizeAssetSymbol(params.asset);
    const baseDecision = {
      rail,
      chain,
      asset,
      corridorId: null,
      memoRequired: false,
      memoLabel: null,
      x402Networks: [] as string[],
      circleProducts: [] as CoverageDecisionCircleProduct[],
      circleProduct: params.circleProduct ?? null,
    };
    const chainRecord = await this.prismaService.chain.findFirst({
      where: {
        slug: chain,
        isActive: true,
      },
      select: {
        id: true,
      },
    });

    if (!chainRecord) {
      const testnetDecision = await this.evaluateTestnetOnlyCoverage({
        ...params,
        rail,
        chain,
        asset,
      });

      if (testnetDecision) {
        return testnetDecision;
      }

      return this.buildCoverageDecision({
        ...baseDecision,
        status: 'unsupported_chain',
        reason: `The chain '${chain}' is not enabled for Vervet verification coverage.`,
      });
    }

    const assetRecord = await this.prismaService.asset.findFirst({
      where: {
        isActive: true,
        OR: [
          {
            code: this.normalizationService.normalizeAssetCode(params.asset),
          },
          {
            symbol: asset,
          },
        ],
      },
      select: {
        id: true,
        symbol: true,
      },
    });

    if (!assetRecord) {
      return this.buildCoverageDecision({
        ...baseDecision,
        status: 'unsupported_asset',
        reason: `The asset '${asset}' is not enabled for Vervet verification coverage.`,
      });
    }

    const corridor = await this.prismaService.assetNetwork.findFirst({
      where: {
        isActive: true,
        chainId: chainRecord.id,
        assetId: assetRecord.id,
      },
      select: {
        id: true,
        memoPolicy: true,
        memoLabel: true,
      },
    });

    if (!corridor) {
      return this.buildCoverageDecision({
        ...baseDecision,
        status: 'unsupported_corridor',
        reason: `The corridor '${chain}/${assetRecord.symbol}' is not enabled for Vervet verification coverage.`,
      });
    }

    const x402Mapping = this.x402MappingsByChain.get(chain);
    const x402Networks = x402Mapping ? [x402Mapping.network] : [];
    const circleProducts = this.getCircleProductsForChainAsset(
      chain,
      assetRecord.symbol,
    ) as CoverageDecisionCircleProduct[];
    const corridorDecision = {
      ...baseDecision,
      asset: assetRecord.symbol,
      corridorId: corridor.id,
      memoRequired: corridor.memoPolicy === 'REQUIRED',
      memoLabel: corridor.memoLabel,
      x402Networks,
      circleProducts,
    };

    if (corridorDecision.memoRequired && !params.memoProvided) {
      return this.buildCoverageDecision({
        ...corridorDecision,
        status: 'requires_memo',
        reason: `The corridor '${chain}/${assetRecord.symbol}' requires ${corridor.memoLabel ?? 'a memo or destination tag'} before funds move.`,
      });
    }

    if (rail === 'X402') {
      if (!x402Mapping) {
        return this.buildCoverageDecision({
          ...corridorDecision,
          status: 'unsupported_chain',
          reason: `The chain '${chain}' is not mapped to an x402 network in Vervet coverage.`,
        });
      }

      const normalizedX402Network = params.x402Network?.trim().toLowerCase();

      if (
        normalizedX402Network &&
        normalizedX402Network !== x402Mapping.network
      ) {
        return this.buildCoverageDecision({
          ...corridorDecision,
          status: 'unsupported_chain',
          reason: `The x402 network '${normalizedX402Network}' is not enabled for '${chain}'. Expected '${x402Mapping.network}'.`,
        });
      }

      return this.buildCoverageDecision({
        ...corridorDecision,
        status: 'supported',
        transferSupported: false,
        reason: `The corridor '${chain}/${assetRecord.symbol}' is supported for x402 recipient verification.`,
      });
    }

    if (rail === 'CIRCLE') {
      const circleProduct = params.circleProduct ?? null;

      if (!circleProduct || circleProducts.includes(circleProduct)) {
        return this.buildCoverageDecision({
          ...corridorDecision,
          status: 'supported',
          circleProduct,
          transferSupported: true,
          reason: circleProduct
            ? `The corridor '${chain}/${assetRecord.symbol}' is supported for Circle ${circleProduct}.`
            : `The corridor '${chain}/${assetRecord.symbol}' has Circle transfer coverage.`,
        });
      }

      return this.buildCoverageDecision({
        ...corridorDecision,
        status: 'verification_only',
        circleProduct,
        reason:
          `The corridor '${chain}/${assetRecord.symbol}' can be verified by Vervet, ` +
          `but Circle ${circleProduct} transfer planning is not enabled for this corridor.`,
      });
    }

    return this.buildCoverageDecision({
      ...corridorDecision,
      status: 'supported',
      transferSupported: false,
      reason: `The corridor '${chain}/${assetRecord.symbol}' is supported for Vervet verification.`,
    });
  }

  private buildAssetNetworkWhere(
    params: ListCoverageCorridorsParams,
  ): Prisma.AssetNetworkWhereInput {
    const where: Prisma.AssetNetworkWhereInput = {
      isActive: true,
      chain: {
        isActive: true,
      },
      asset: {
        isActive: true,
      },
    };
    const chain = params.chain?.trim();
    const asset = params.asset?.trim();

    if (chain) {
      where.chain = {
        slug: this.normalizationService.normalizeChain(chain),
        isActive: true,
      };
    }

    if (asset) {
      where.asset = {
        isActive: true,
        OR: [
          {
            code: this.normalizationService.normalizeAssetCode(asset),
          },
          {
            symbol: this.normalizationService.normalizeAssetSymbol(asset),
          },
        ],
      };
    }

    return where;
  }

  private buildCorridorCoverage(corridor: CoverageAssetNetwork) {
    const circleProducts = this.getCircleProductsForChainAsset(
      corridor.chain.slug,
      corridor.asset.symbol,
    );
    const x402Mapping = this.x402MappingsByChain.get(corridor.chain.slug);
    const memoRequired = corridor.memoPolicy === 'REQUIRED';
    const circleVerificationOnly =
      corridor.asset.symbol.toUpperCase() === 'EURC' &&
      circleProducts.length === 0;

    return {
      id: corridor.id,
      chain: {
        id: corridor.chain.id,
        slug: corridor.chain.slug,
        displayName: corridor.chain.displayName,
        family: corridor.chain.family,
        caip2: corridor.chain.caip2,
      },
      asset: {
        id: corridor.asset.id,
        code: corridor.asset.code,
        symbol: corridor.asset.symbol,
        displayName: corridor.asset.displayName,
      },
      standard: corridor.standard,
      contractAddress: corridor.contractAddressRaw,
      decimals: corridor.decimals,
      memoPolicy: corridor.memoPolicy,
      memoLabel: corridor.memoLabel,
      memoRequired,
      verificationSupported: true,
      paymentIntentSupported: true,
      x402Supported: Boolean(x402Mapping),
      circleSupported: circleProducts.length > 0,
      circleProducts,
      supportLevel: 'ACTIVE_CORRIDOR',
      rails: {
        generic: {
          supported: true,
          verificationOnly: false,
        },
        x402: {
          supported: Boolean(x402Mapping),
          verificationOnly: true,
          networks: x402Mapping ? [x402Mapping.network] : [],
          ecosystem: x402Mapping?.ecosystem ?? null,
        },
        circle: {
          supported: circleProducts.length > 0,
          verificationOnly: circleVerificationOnly,
          products: circleProducts,
        },
      },
    };
  }

  private async evaluateTestnetOnlyCoverage(
    params: EvaluateCoverageParams & {
      rail: CoverageDecisionRail;
      chain: string;
      asset: string;
    },
  ): Promise<CoverageDecision | null> {
    const testnetChain = await this.prismaService.chain.findFirst({
      where: {
        slug: `${params.chain}-testnet`,
        isActive: true,
      },
      select: {
        id: true,
        slug: true,
      },
    });

    if (!testnetChain) {
      return null;
    }

    const assetRecord = await this.prismaService.asset.findFirst({
      where: {
        isActive: true,
        OR: [
          {
            code: this.normalizationService.normalizeAssetCode(params.asset),
          },
          {
            symbol: params.asset,
          },
        ],
      },
      select: {
        id: true,
        symbol: true,
      },
    });

    if (!assetRecord) {
      return null;
    }

    const corridor = await this.prismaService.assetNetwork.findFirst({
      where: {
        isActive: true,
        chainId: testnetChain.id,
        assetId: assetRecord.id,
      },
      select: {
        id: true,
      },
    });

    if (!corridor) {
      return null;
    }

    return this.buildCoverageDecision({
      rail: params.rail,
      chain: params.chain,
      asset: assetRecord.symbol,
      corridorId: null,
      memoRequired: false,
      memoLabel: null,
      x402Networks: [],
      circleProducts: [],
      circleProduct: params.circleProduct ?? null,
      status: 'testnet_only',
      reason: `The chain '${params.chain}' is not enabled on mainnet; '${testnetChain.slug}' is the enabled testnet corridor.`,
    });
  }

  private buildCoverageDecision(params: {
    status: CoverageDecisionStatus;
    rail: CoverageDecisionRail;
    chain: string;
    asset: string;
    corridorId: string | null;
    reason: string;
    memoRequired: boolean;
    memoLabel: string | null;
    x402Networks: string[];
    circleProducts: CoverageDecisionCircleProduct[];
    circleProduct: CoverageDecisionCircleProduct | null;
    transferSupported?: boolean;
  }): CoverageDecision {
    const verificationSupported =
      params.status === 'supported' ||
      params.status === 'verification_only' ||
      params.status === 'requires_memo';
    const transferSupported =
      params.transferSupported ??
      (params.status === 'supported' && params.rail === 'CIRCLE');
    const blocking = params.status !== 'supported';

    return {
      status: params.status,
      supported: params.status === 'supported',
      blocking,
      verificationSupported,
      transferSupported,
      rail: params.rail,
      chain: params.chain,
      asset: params.asset,
      corridorId: params.corridorId,
      reason: params.reason,
      flags: blocking ? [params.status] : [],
      memoRequired: params.memoRequired,
      memoLabel: params.memoLabel,
      x402Networks: params.x402Networks,
      circleProducts: params.circleProducts,
      circleProduct: params.circleProduct,
    };
  }

  private getCircleProductsForChainAsset(
    chainSlug: string,
    assetSymbol: string,
  ) {
    if (assetSymbol.toUpperCase() !== 'USDC') {
      return [];
    }

    const products: string[] = [];
    const walletChain = resolveCircleWalletChain(chainSlug);

    if (resolveCircleCctpDomain(chainSlug)?.supportsUsdc) {
      products.push('CCTP');
    }

    if (resolveCircleAppKitChainMetadata(chainSlug)) {
      products.push('BRIDGE_KIT');
    }

    if (resolveCircleGatewayDomain(chainSlug)) {
      products.push('GATEWAY');
    }

    if (resolveCirclePaymasterChain(chainSlug)) {
      products.push('PAYMASTER');
    }

    if (walletChain?.supportsWalletTransfers) {
      products.push('WALLETS');
    }

    if (walletChain?.supportsContractExecution) {
      products.push('CONTRACTS');
    }

    return products;
  }
}
