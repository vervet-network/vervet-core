import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { NormalizationService } from '../../common/normalization/normalization.service';
import { PrismaService } from '../../prisma/prisma.service';
import {
  ResolutionService,
  type VerifyResponse,
} from '../../resolution/resolution.service';
import {
  CirclePreSendVerificationDto,
  type CircleTransferProduct,
} from './dto/pre-send-verification.dto';
import {
  resolveCircleAppKitChain,
  resolveCircleAppKitChainMetadata,
} from './circle-app-kit-chains';
import { resolveCircleCctpDomain } from './circle-cctp-domains';
import { resolveCircleGatewayDomain } from './circle-gateway-domains';
import { CircleIntegrationEventsService } from './circle-integration-events.service';

export interface CirclePreSendVerificationResponse {
  integration: 'CIRCLE';
  product: CircleTransferProduct;
  transferType: 'CROSS_CHAIN_USDC' | 'UNIFIED_BALANCE_USDC';
  sourceChain: string;
  destinationChain: string;
  asset: 'USDC';
  amount: string | null;
  clientReference: string | null;
  readyToInitiate: boolean;
  recommendation: string;
  verification: VerifyResponse;
}

@Injectable()
export class CircleIntegrationService {
  constructor(
    private readonly prismaService: PrismaService,
    private readonly normalizationService: NormalizationService,
    private readonly resolutionService: ResolutionService,
    private readonly circleIntegrationEventsService: CircleIntegrationEventsService,
  ) {}

  async verifyPreSendTransfer(
    dto: CirclePreSendVerificationDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
    options: {
      recordEvent?: boolean;
    } = {},
  ): Promise<CirclePreSendVerificationResponse> {
    const product = dto.product ?? 'CCTP';
    const sourceChain = this.normalizationService.normalizeChain(
      dto.sourceChain,
    );
    const destinationChain = this.normalizationService.normalizeChain(
      dto.destinationChain,
    );
    const asset = this.normalizeCircleAsset(dto.asset);

    if (sourceChain === destinationChain && product !== 'GATEWAY') {
      throw new BadRequestException(
        'Circle pre-send verification requires different source and destination chains.',
      );
    }

    this.assertCircleTransferChainSupported(sourceChain, product, 'source');
    this.assertCircleTransferChainSupported(
      destinationChain,
      product,
      'destination',
    );
    this.assertCircleTransferEnvironmentsCompatible(
      sourceChain,
      destinationChain,
      product,
    );

    await Promise.all([
      this.assertSupportedStablecoinCorridor(sourceChain, asset, 'source'),
      this.assertSupportedStablecoinCorridor(
        destinationChain,
        asset,
        'destination',
      ),
    ]);

    const verification = await this.resolutionService.verify(
      {
        recipientIdentifier: dto.recipientIdentifier,
        chain: destinationChain,
        asset,
        address: dto.destinationAddress,
      },
      context,
    );

    const response: CirclePreSendVerificationResponse = {
      integration: 'CIRCLE',
      product,
      transferType:
        product === 'GATEWAY' ? 'UNIFIED_BALANCE_USDC' : 'CROSS_CHAIN_USDC',
      sourceChain,
      destinationChain,
      asset,
      amount: dto.amount?.trim() || null,
      clientReference: dto.clientReference?.trim() || null,
      readyToInitiate: verification.verified,
      recommendation: verification.verified
        ? 'initiate_circle_transfer'
        : verification.recommendation,
      verification,
    };

    if (options.recordEvent !== false) {
      await this.circleIntegrationEventsService.recordEvent({
        partnerId: context.authenticatedPartner.partnerId,
        product,
        eventType: 'PRE_SEND_VERIFICATION',
        sourceChain,
        destinationChain,
        assetSymbol: asset,
        amount: response.amount,
        clientReference: response.clientReference,
        idempotencyKey: context.idempotencyKey,
        readyToInitiate: response.readyToInitiate,
        verified: verification.verified,
        match: verification.match,
        riskLevel: verification.riskLevel,
        recommendation: response.recommendation,
      });
    }

    return response;
  }

  normalizeUsdcAsset(asset: string | undefined): 'USDC' {
    return this.normalizeCircleAsset(asset);
  }

  normalizeChain(value: string): string {
    return this.normalizationService.normalizeChain(value);
  }

  async verifyUsdcDestinationOnChain(
    params: {
      chain: string;
      asset?: string;
      recipientIdentifier: string;
      destinationAddress: string;
    },
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ) {
    const chain = this.normalizeChain(params.chain);
    const asset = this.normalizeUsdcAsset(params.asset);

    await this.assertSupportedStablecoinCorridor(chain, asset, 'destination');

    const verification = await this.resolutionService.verify(
      {
        recipientIdentifier: params.recipientIdentifier,
        chain,
        asset,
        address: params.destinationAddress,
      },
      context,
    );

    return {
      chain,
      asset,
      verification,
    };
  }

  async getStablecoinContractAddress(chain: string, asset: 'USDC' | 'EURC') {
    const corridor = await this.prismaService.assetNetwork.findFirst({
      where: {
        isActive: true,
        chain: {
          slug: chain,
          isActive: true,
        },
        asset: {
          symbol: asset,
          isActive: true,
        },
      },
      select: {
        contractAddressRaw: true,
        contractAddressNormalized: true,
      },
    });

    const contractAddress =
      corridor?.contractAddressRaw || corridor?.contractAddressNormalized;

    if (!contractAddress) {
      throw new BadRequestException(
        `The chain '${chain}' is missing a ${asset} token address.`,
      );
    }

    return contractAddress;
  }

  private normalizeCircleAsset(asset: string | undefined): 'USDC' {
    const normalizedAsset = this.normalizationService.normalizeAssetSymbol(
      asset ?? 'USDC',
    );

    if (normalizedAsset !== 'USDC') {
      throw new BadRequestException(
        'Circle transfer wrappers currently support USDC transfers.',
      );
    }

    return 'USDC';
  }

  private assertCircleTransferChainSupported(
    chain: string,
    product: CircleTransferProduct,
    role: 'source' | 'destination',
  ) {
    const supported = this.isCircleTransferChainSupported(chain, product);

    if (supported) {
      return;
    }

    throw new BadRequestException(
      `The ${role} chain '${chain}' is not supported by the Circle ${product} wrapper.`,
    );
  }

  private assertCircleTransferEnvironmentsCompatible(
    sourceChain: string,
    destinationChain: string,
    product: CircleTransferProduct,
  ) {
    const sourceEnvironment =
      product === 'CCTP'
        ? resolveCircleCctpDomain(sourceChain)?.environment
        : product === 'GATEWAY'
          ? resolveCircleGatewayDomain(sourceChain)?.environment
          : resolveCircleAppKitChainMetadata(sourceChain)?.environment;
    const destinationEnvironment =
      product === 'CCTP'
        ? resolveCircleCctpDomain(destinationChain)?.environment
        : product === 'GATEWAY'
          ? resolveCircleGatewayDomain(destinationChain)?.environment
          : resolveCircleAppKitChainMetadata(destinationChain)?.environment;

    if (
      !sourceEnvironment ||
      !destinationEnvironment ||
      sourceEnvironment === destinationEnvironment
    ) {
      return;
    }

    throw new BadRequestException(
      `Circle ${product} transfers must stay within the same environment. ` +
        `Received ${sourceChain} (${sourceEnvironment}) to ${destinationChain} (${destinationEnvironment}).`,
    );
  }

  private async assertSupportedStablecoinCorridor(
    chain: string,
    asset: 'USDC',
    role: 'source' | 'destination',
  ) {
    const corridor = await this.prismaService.assetNetwork.findFirst({
      where: {
        isActive: true,
        chain: {
          slug: chain,
          isActive: true,
        },
        asset: {
          symbol: asset,
          isActive: true,
        },
      },
      select: {
        id: true,
      },
    });

    if (!corridor) {
      throw new BadRequestException(
        `The ${role} chain '${chain}' is not enabled for ${asset} transfer verification.`,
      );
    }
  }

  private isCircleTransferChainSupported(
    chain: string,
    product: CircleTransferProduct,
  ) {
    if (product === 'CCTP') {
      return Boolean(resolveCircleCctpDomain(chain)?.supportsUsdc);
    }

    if (product === 'GATEWAY') {
      return Boolean(resolveCircleGatewayDomain(chain));
    }

    return Boolean(resolveCircleAppKitChain(chain));
  }
}
