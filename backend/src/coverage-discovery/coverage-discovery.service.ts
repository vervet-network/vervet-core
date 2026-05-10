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

interface ListCoverageCorridorsParams {
  chain?: string;
  asset?: string;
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
