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
import { resolveCircleAppKitChain } from './circle-app-kit-chains';
import { resolveCircleCctpDomain } from './circle-cctp-domains';

export interface CirclePreSendVerificationResponse {
  integration: 'CIRCLE';
  product: CircleTransferProduct;
  transferType: 'CROSS_CHAIN_USDC';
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
  ) {}

  async verifyPreSendTransfer(
    dto: CirclePreSendVerificationDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<CirclePreSendVerificationResponse> {
    const product = dto.product ?? 'CCTP';
    const sourceChain = this.normalizationService.normalizeChain(
      dto.sourceChain,
    );
    const destinationChain = this.normalizationService.normalizeChain(
      dto.destinationChain,
    );
    const asset = this.normalizeCircleAsset(dto.asset);

    if (sourceChain === destinationChain) {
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

    return {
      integration: 'CIRCLE',
      product,
      transferType: 'CROSS_CHAIN_USDC',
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
  }

  private normalizeCircleAsset(asset: string | undefined): 'USDC' {
    const normalizedAsset = this.normalizationService.normalizeAssetSymbol(
      asset ?? 'USDC',
    );

    if (normalizedAsset !== 'USDC') {
      throw new BadRequestException(
        'Circle CCTP and Bridge Kit pre-send verification currently supports USDC transfers.',
      );
    }

    return 'USDC';
  }

  private assertCircleTransferChainSupported(
    chain: string,
    product: CircleTransferProduct,
    role: 'source' | 'destination',
  ) {
    const supported =
      product === 'CCTP'
        ? Boolean(resolveCircleCctpDomain(chain)?.supportsUsdc)
        : Boolean(resolveCircleAppKitChain(chain));

    if (supported) {
      return;
    }

    throw new BadRequestException(
      `The ${role} chain '${chain}' is not supported by the Circle ${product} wrapper.`,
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
}
