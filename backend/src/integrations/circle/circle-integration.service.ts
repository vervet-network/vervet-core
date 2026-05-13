import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { NormalizationService } from '../../common/normalization/normalization.service';
import type { EncryptedFieldDto } from '../../common/security/encrypted-field.dto';
import {
  EncryptedSubmissionService,
  type PartnerEncryptedSubmissionPolicy,
} from '../../common/security/encrypted-submission.service';
import {
  CoverageService,
  type CoverageDecision,
  type CoverageDecisionCircleProduct,
} from '../../coverage-discovery/coverage-discovery.service';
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
  verifiedRecipientAddress: string;
  amount: string | null;
  clientReference: string | null;
  readyToInitiate: boolean;
  recommendation: string;
  coverageDecision: {
    source: CoverageDecision;
    destination: CoverageDecision;
  };
  verification: VerifyResponse;
}

@Injectable()
export class CircleIntegrationService {
  constructor(
    private readonly prismaService: PrismaService,
    private readonly normalizationService: NormalizationService,
    private readonly resolutionService: ResolutionService,
    private readonly circleIntegrationEventsService: CircleIntegrationEventsService,
    private readonly encryptedSubmissionService: EncryptedSubmissionService,
    private readonly coverageService: CoverageService,
  ) {}

  async verifyPreSendTransfer(
    dto: CirclePreSendVerificationDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
      usageSource?: {
        productArea: 'PAYMENT_INTENT' | 'INTEGRATION';
        paymentRail?: 'GENERIC' | 'X402' | 'CIRCLE';
        integration?: 'X402' | 'CIRCLE';
        intentType?: string;
      };
    },
    options: {
      recordEvent?: boolean;
    } = {},
  ): Promise<CirclePreSendVerificationResponse> {
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        context.authenticatedPartner.partnerId,
      );
    const recipientIdentifier = await this.resolveSensitiveString(
      'recipientIdentifier',
      [dto.recipientIdentifier],
      [dto.recipientIdentifierEncrypted],
      loadEncryptedSubmissionPolicy,
    );
    const destinationAddress = await this.resolveSensitiveString(
      'destinationAddress',
      [dto.destinationAddress],
      [dto.destinationAddressEncrypted],
      loadEncryptedSubmissionPolicy,
    );
    const product = dto.product ?? 'CCTP';
    const sourceChain = this.normalizationService.normalizeChain(
      dto.sourceChain,
    );
    const destinationChain = this.normalizationService.normalizeChain(
      dto.destinationChain,
    );
    const requestedAsset = this.normalizationService.normalizeAssetSymbol(
      dto.asset ?? 'USDC',
    );
    const [sourceCoverageDecision, destinationCoverageDecision] =
      await Promise.all([
        this.coverageService.evaluatePaymentCoverage({
          chain: sourceChain,
          asset: requestedAsset,
          rail: 'CIRCLE',
          circleProduct: product,
        }),
        this.coverageService.evaluatePaymentCoverage({
          chain: destinationChain,
          asset: requestedAsset,
          rail: 'CIRCLE',
          circleProduct: product,
        }),
      ]);

    this.assertCoverageDecisionSupported(sourceCoverageDecision, 'source');
    this.assertCoverageDecisionSupported(
      destinationCoverageDecision,
      'destination',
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
        recipientIdentifier,
        chain: destinationChain,
        asset,
        address: destinationAddress,
      },
      {
        ...context,
        usageSource: context.usageSource ?? {
          productArea: 'INTEGRATION',
          paymentRail: 'CIRCLE',
          integration: 'CIRCLE',
          intentType: product,
        },
      },
    );

    const response: CirclePreSendVerificationResponse = {
      integration: 'CIRCLE',
      product,
      transferType:
        product === 'GATEWAY' ? 'UNIFIED_BALANCE_USDC' : 'CROSS_CHAIN_USDC',
      sourceChain,
      destinationChain,
      asset,
      verifiedRecipientAddress: destinationAddress,
      amount: dto.amount?.trim() || null,
      clientReference: dto.clientReference?.trim() || null,
      readyToInitiate: verification.verified,
      recommendation: verification.verified
        ? 'initiate_circle_transfer'
        : verification.recommendation,
      coverageDecision: {
        source: sourceCoverageDecision,
        destination: destinationCoverageDecision,
      },
      verification,
    };

    if (options.recordEvent !== false) {
      await this.circleIntegrationEventsService.recordEvent({
        partnerId: context.authenticatedPartner.partnerId,
        environment: context.authenticatedPartner.environment,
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
      recipientIdentifier?: string;
      recipientIdentifierEncrypted?: EncryptedFieldDto;
      destinationAddress?: string;
      destinationAddressEncrypted?: EncryptedFieldDto;
      circleProduct?: CoverageDecisionCircleProduct;
    },
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
      usageSource?: {
        productArea: 'PAYMENT_INTENT' | 'INTEGRATION';
        paymentRail?: 'GENERIC' | 'X402' | 'CIRCLE';
        integration?: 'X402' | 'CIRCLE';
        intentType?: string;
      };
    },
  ) {
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        context.authenticatedPartner.partnerId,
      );
    const recipientIdentifier = await this.resolveSensitiveString(
      'recipientIdentifier',
      [params.recipientIdentifier],
      [params.recipientIdentifierEncrypted],
      loadEncryptedSubmissionPolicy,
    );
    const destinationAddress = await this.resolveSensitiveString(
      'destinationAddress',
      [params.destinationAddress],
      [params.destinationAddressEncrypted],
      loadEncryptedSubmissionPolicy,
    );
    const chain = this.normalizeChain(params.chain);
    const requestedAsset = this.normalizationService.normalizeAssetSymbol(
      params.asset ?? 'USDC',
    );
    const coverageDecision = await this.coverageService.evaluatePaymentCoverage(
      {
        chain,
        asset: requestedAsset,
        rail: 'CIRCLE',
        circleProduct: params.circleProduct ?? null,
      },
    );

    this.assertCoverageDecisionSupported(coverageDecision, 'destination');

    const asset = this.normalizeUsdcAsset(params.asset);

    await this.assertSupportedStablecoinCorridor(chain, asset, 'destination');

    const verification = await this.resolutionService.verify(
      {
        recipientIdentifier,
        chain,
        asset,
        address: destinationAddress,
      },
      {
        ...context,
        usageSource: context.usageSource ?? {
          productArea: 'INTEGRATION',
          paymentRail: 'CIRCLE',
          integration: 'CIRCLE',
          intentType: 'CIRCLE_USDC_DESTINATION',
        },
      },
    );

    return {
      chain,
      asset,
      recipientIdentifier,
      destinationAddress,
      coverageDecision,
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

  private assertCoverageDecisionSupported(
    coverageDecision: CoverageDecision,
    role: 'source' | 'destination',
  ) {
    if (!coverageDecision.blocking) {
      return;
    }

    throw new BadRequestException({
      message: `${role} coverage is not ready: ${coverageDecision.reason}`,
      coverageDecision,
      role,
    });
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

  private async resolveSensitiveString(
    fieldName: string,
    plainValues: Array<string | null | undefined>,
    encryptedValues: Array<EncryptedFieldDto | null | undefined>,
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>,
  ) {
    const providedPlainValues = plainValues
      .map((value) => (typeof value === 'string' ? value.trim() : ''))
      .filter((value) => value.length > 0);
    const uniquePlainValues = [...new Set(providedPlainValues)];
    const providedEncryptedValues = encryptedValues.filter(
      (value): value is EncryptedFieldDto => Boolean(value),
    );

    if (uniquePlainValues.length > 1) {
      throw new BadRequestException(
        `${fieldName} includes conflicting plaintext values.`,
      );
    }

    if (uniquePlainValues.length > 0 && providedEncryptedValues.length > 0) {
      throw new BadRequestException(
        `${fieldName} must be submitted either as plaintext or encrypted, not both.`,
      );
    }

    if (providedEncryptedValues.length > 1) {
      throw new BadRequestException(
        `${fieldName} must include only one encrypted value.`,
      );
    }

    const value = providedEncryptedValues[0]
      ? await this.encryptedSubmissionService.openField(
          providedEncryptedValues[0],
          await loadEncryptedSubmissionPolicy(),
          fieldName,
        )
      : uniquePlainValues[0];

    const normalizedValue = value?.trim();

    if (!normalizedValue) {
      throw new BadRequestException(
        `${fieldName} is required as plaintext or encrypted.`,
      );
    }

    return normalizedValue;
  }

  private createEncryptedSubmissionPolicyLoader(partnerId: string) {
    let encryptedSubmissionPolicyPromise: Promise<PartnerEncryptedSubmissionPolicy> | null =
      null;

    return () => {
      if (!encryptedSubmissionPolicyPromise) {
        encryptedSubmissionPolicyPromise =
          this.encryptedSubmissionService.getPartnerPolicy(partnerId);
      }

      return encryptedSubmissionPolicyPromise;
    };
  }
}
