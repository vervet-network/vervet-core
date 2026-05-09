import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../auth/authenticated-partner.interface';
import { NormalizationService } from '../common/normalization/normalization.service';
import {
  VerificationReceiptsService,
  type VerificationReceipt,
} from '../common/verification-receipts/verification-receipts.service';
import {
  CircleIntegrationService,
  type CirclePreSendVerificationResponse,
} from '../integrations/circle/circle-integration.service';
import {
  circleTransferProducts,
  type CircleTransferProduct,
} from '../integrations/circle/dto/pre-send-verification.dto';
import {
  X402PaymentVerificationService,
  type X402PaymentVerificationResponse,
} from '../integrations/x402/x402-payment-verification.service';
import {
  ResolutionService,
  type VerifyResponse,
} from '../resolution/resolution.service';
import {
  type PaymentIntentType,
  VerifyPaymentIntentDto,
} from './dto/verify-payment-intent.dto';
import {
  paymentPolicyProfiles,
  type PaymentIntentPolicyDecision,
  type PaymentPolicyProfile,
} from './payment-intent-policy.types';
import { PaymentIntentPolicyService } from './payment-intent-policy.service';

type PaymentRail = 'GENERIC' | 'X402' | 'CIRCLE';

interface PaymentIntentSource {
  type: PaymentRail;
  response: unknown;
}

export interface PaymentIntentVerificationResponse {
  integration: 'VERVET';
  verificationType: 'PAYMENT_INTENT';
  intentType: PaymentIntentType;
  paymentRail: PaymentRail;
  recipientIdentifier: string;
  sourceChain: string | null;
  destinationChain: string;
  asset: string;
  destinationAddress: string;
  amount: string | null;
  clientReference: string | null;
  verified: boolean;
  readyToSend: boolean;
  recommendation: string;
  riskLevel: string;
  flags: string[];
  policyDecision: PaymentIntentPolicyDecision;
  verification: VerifyResponse;
  receipt: VerificationReceipt;
  source: PaymentIntentSource;
}

@Injectable()
export class PaymentIntentsService {
  private readonly circleTransferProductSet = new Set<string>(
    circleTransferProducts,
  );

  constructor(
    private readonly normalizationService: NormalizationService,
    private readonly resolutionService: ResolutionService,
    private readonly circleIntegrationService: CircleIntegrationService,
    private readonly x402PaymentVerificationService: X402PaymentVerificationService,
    private readonly verificationReceiptsService: VerificationReceiptsService,
    private readonly paymentIntentPolicyService: PaymentIntentPolicyService,
  ) {}

  async verifyPaymentIntent(
    dto: VerifyPaymentIntentDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<PaymentIntentVerificationResponse> {
    if (dto.intentType === 'GENERIC_TRANSFER') {
      return this.verifyGenericTransfer(dto, context);
    }

    if (dto.intentType === 'X402_PAYMENT') {
      return this.verifyX402Payment(dto, context);
    }

    return this.verifyCircleTransfer(dto, context);
  }

  private async verifyGenericTransfer(
    dto: VerifyPaymentIntentDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ) {
    const intent = this.intentRecord(dto);
    const recipientIdentifier = this.resolveString(
      'recipientIdentifier',
      dto.recipientIdentifier,
    );
    const chain = this.normalizationService.normalizeChain(
      this.resolveString('chain', dto.chain, intent.chain),
    );
    const asset = this.normalizationService.normalizeAssetSymbol(
      this.resolveString('asset', dto.asset, intent.asset),
    );
    const destinationAddress = this.resolveString(
      'destinationAddress',
      dto.destinationAddress,
      intent.destinationAddress,
      intent.address,
      intent.payTo,
    );
    const amount = this.resolveOptionalString(
      'amount',
      dto.amount,
      intent.amount,
    );
    const verification = await this.resolutionService.verify(
      {
        recipientIdentifier,
        chain,
        asset,
        address: destinationAddress,
      },
      context,
    );

    return this.buildResponse({
      intentType: dto.intentType,
      paymentRail: 'GENERIC',
      recipientIdentifier,
      sourceChain: null,
      destinationChain: chain,
      asset,
      destinationAddress,
      amount: amount ?? null,
      clientReference:
        this.resolveOptionalString(
          'clientReference',
          dto.clientReference,
          intent.clientReference,
        ) ?? null,
      ready: verification.verified,
      recommendation: verification.recommendation,
      policyProfile: this.resolvePolicyProfile(dto),
      verification,
      partnerId: context.authenticatedPartner.partnerId,
      source: {
        type: 'GENERIC',
        response: verification,
      },
    });
  }

  private async verifyX402Payment(
    dto: VerifyPaymentIntentDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ) {
    const intent = this.intentRecord(dto);
    const paymentRequirements = this.resolveRecord(
      'paymentRequirements',
      dto.paymentRequirements,
      intent.paymentRequirements,
    );
    const paymentPayload = this.resolveOptionalRecord(
      'paymentPayload',
      dto.paymentPayload,
      intent.paymentPayload,
    );
    const asset = this.resolveString(
      'asset',
      dto.asset,
      intent.asset,
      paymentRequirements.asset,
    );
    const x402Response =
      await this.x402PaymentVerificationService.verifyPaymentRecipient(
        {
          recipientIdentifier: dto.recipientIdentifier,
          asset,
          chain: this.resolveOptionalString('chain', dto.chain, intent.chain),
          network: this.resolveOptionalString(
            'network',
            dto.x402Network,
            intent.network,
            paymentRequirements.network,
          ),
          scheme: this.resolveOptionalString(
            'scheme',
            dto.x402Scheme,
            intent.scheme,
            paymentRequirements.scheme,
          ),
          payTo: this.resolveOptionalString(
            'payTo',
            dto.payTo,
            dto.destinationAddress,
            intent.payTo,
            paymentRequirements.payTo,
          ),
          amount: this.resolveOptionalString(
            'amount',
            dto.amount,
            intent.amount,
            paymentRequirements.amount,
            paymentRequirements.maxAmountRequired,
          ),
          resource: this.resolveOptionalString(
            'resource',
            dto.resource,
            intent.resource,
            paymentRequirements.resource,
          ),
          clientReference: this.resolveOptionalString(
            'clientReference',
            dto.clientReference,
            intent.clientReference,
          ),
          paymentRequirements,
          paymentPayload,
        },
        context,
      );

    return this.buildResponseFromX402(
      dto.intentType,
      dto.recipientIdentifier,
      context.authenticatedPartner.partnerId,
      this.resolvePolicyProfile(dto),
      x402Response,
    );
  }

  private async verifyCircleTransfer(
    dto: VerifyPaymentIntentDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ) {
    const intent = this.intentRecord(dto);
    const circleProduct = this.resolveCircleProduct(
      dto.circleProduct,
      intent.circleProduct,
      intent.product,
    );
    const destinationAddress = this.resolveString(
      'destinationAddress',
      dto.destinationAddress,
      dto.payTo,
      intent.destinationAddress,
      intent.payTo,
    );
    const circleResponse =
      await this.circleIntegrationService.verifyPreSendTransfer(
        {
          product: circleProduct,
          sourceChain: this.resolveString(
            'sourceChain',
            dto.sourceChain,
            intent.sourceChain,
          ),
          destinationChain: this.resolveString(
            'destinationChain',
            dto.destinationChain,
            dto.chain,
            intent.destinationChain,
            intent.chain,
          ),
          asset: this.resolveOptionalString('asset', dto.asset, intent.asset),
          recipientIdentifier: dto.recipientIdentifier,
          destinationAddress,
          amount: this.resolveOptionalString(
            'amount',
            dto.amount,
            intent.amount,
          ),
          clientReference: this.resolveOptionalString(
            'clientReference',
            dto.clientReference,
            intent.clientReference,
          ),
        },
        context,
      );

    return this.buildResponseFromCircle(
      dto.intentType,
      dto.recipientIdentifier,
      context.authenticatedPartner.partnerId,
      this.resolvePolicyProfile(dto),
      destinationAddress,
      circleResponse,
    );
  }

  private buildResponseFromX402(
    intentType: PaymentIntentType,
    recipientIdentifier: string,
    partnerId: string,
    policyProfile: PaymentPolicyProfile,
    sourceResponse: X402PaymentVerificationResponse,
  ): PaymentIntentVerificationResponse {
    return this.buildResponse({
      intentType,
      paymentRail: 'X402',
      recipientIdentifier,
      sourceChain: null,
      destinationChain: sourceResponse.chain,
      asset: sourceResponse.asset,
      destinationAddress: sourceResponse.payTo,
      amount: sourceResponse.amount,
      clientReference: sourceResponse.clientReference,
      ready: sourceResponse.readyToAcceptPayment,
      recommendation: sourceResponse.recommendation,
      policyProfile,
      verification: sourceResponse.verification,
      partnerId,
      source: {
        type: 'X402',
        response: sourceResponse,
      },
    });
  }

  private buildResponseFromCircle(
    intentType: PaymentIntentType,
    recipientIdentifier: string,
    partnerId: string,
    policyProfile: PaymentPolicyProfile,
    destinationAddress: string,
    sourceResponse: CirclePreSendVerificationResponse,
  ): PaymentIntentVerificationResponse {
    return this.buildResponse({
      intentType,
      paymentRail: 'CIRCLE',
      recipientIdentifier,
      sourceChain: sourceResponse.sourceChain,
      destinationChain: sourceResponse.destinationChain,
      asset: sourceResponse.asset,
      destinationAddress,
      amount: sourceResponse.amount,
      clientReference: sourceResponse.clientReference,
      ready: sourceResponse.readyToInitiate,
      recommendation: sourceResponse.recommendation,
      policyProfile,
      verification: sourceResponse.verification,
      partnerId,
      source: {
        type: 'CIRCLE',
        response: sourceResponse,
      },
    });
  }

  private buildResponse(params: {
    intentType: PaymentIntentType;
    paymentRail: PaymentRail;
    recipientIdentifier: string;
    sourceChain: string | null;
    destinationChain: string;
    asset: string;
    destinationAddress: string;
    amount: string | null;
    clientReference: string | null;
    ready: boolean;
    recommendation: string;
    policyProfile: PaymentPolicyProfile;
    verification: VerifyResponse;
    partnerId: string;
    source: PaymentIntentSource;
  }): PaymentIntentVerificationResponse {
    const policyDecision = this.paymentIntentPolicyService.evaluate({
      profile: params.policyProfile,
      paymentRail: params.paymentRail,
      verified: params.verification.verified,
      readyToSend: params.ready,
      riskLevel: params.verification.riskLevel,
      recommendation: params.recommendation,
      flags: params.verification.flags,
    });
    const receipt = this.verificationReceiptsService.issueReceipt({
      partnerId: params.partnerId,
      verificationType: 'PAYMENT_INTENT',
      intentType: params.intentType,
      paymentRail: params.paymentRail,
      recipientIdentifier: params.recipientIdentifier,
      sourceChain: params.sourceChain,
      destinationChain: params.destinationChain,
      asset: params.asset,
      destinationAddress: params.destinationAddress,
      amount: params.amount,
      clientReference: params.clientReference,
      verified: params.verification.verified,
      riskLevel: params.verification.riskLevel,
      recommendation: params.recommendation,
      policyDecision: {
        profile: policyDecision.profile,
        action: policyDecision.action,
        matchedRules: policyDecision.matchedRules,
        requiresReview: policyDecision.requiresReview,
      },
    });

    return {
      integration: 'VERVET',
      verificationType: 'PAYMENT_INTENT',
      intentType: params.intentType,
      paymentRail: params.paymentRail,
      recipientIdentifier: params.recipientIdentifier,
      sourceChain: params.sourceChain,
      destinationChain: params.destinationChain,
      asset: params.asset,
      destinationAddress: params.destinationAddress,
      amount: params.amount,
      clientReference: params.clientReference,
      verified: params.verification.verified,
      readyToSend: params.ready,
      recommendation: params.recommendation,
      riskLevel: params.verification.riskLevel,
      flags: params.verification.flags,
      policyDecision,
      verification: params.verification,
      receipt,
      source: params.source,
    };
  }

  private resolveCircleProduct(...values: unknown[]): CircleTransferProduct {
    const value =
      this.resolveOptionalString('circleProduct', ...values) ?? 'CCTP';

    if (!this.circleTransferProductSet.has(value)) {
      throw new BadRequestException(
        `circleProduct must be one of: ${circleTransferProducts.join(', ')}.`,
      );
    }

    return value as CircleTransferProduct;
  }

  private resolvePolicyProfile(
    dto: VerifyPaymentIntentDto,
  ): PaymentPolicyProfile {
    const policyProfile =
      dto.policyProfile ??
      this.resolveOptionalString(
        'policyProfile',
        this.intentRecord(dto).policyProfile,
      ) ??
      'STANDARD';

    if (
      !paymentPolicyProfiles.includes(policyProfile as PaymentPolicyProfile)
    ) {
      throw new BadRequestException(
        `policyProfile must be one of: ${paymentPolicyProfiles.join(', ')}.`,
      );
    }

    return policyProfile as PaymentPolicyProfile;
  }

  private intentRecord(dto: VerifyPaymentIntentDto): Record<string, unknown> {
    return dto.intent ?? {};
  }

  private resolveRecord(fieldName: string, ...values: unknown[]) {
    const value = values.find((candidate) => candidate !== undefined);

    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new BadRequestException(`${fieldName} must be an object.`);
    }

    return value as Record<string, unknown>;
  }

  private resolveOptionalRecord(fieldName: string, ...values: unknown[]) {
    const value = values.find((candidate) => candidate !== undefined);

    if (value === undefined || value === null) {
      return {};
    }

    if (typeof value !== 'object' || Array.isArray(value)) {
      throw new BadRequestException(`${fieldName} must be an object.`);
    }

    return value as Record<string, unknown>;
  }

  private resolveString(fieldName: string, ...values: unknown[]) {
    const value = this.resolveOptionalString(fieldName, ...values);

    if (!value) {
      throw new BadRequestException(`${fieldName} is required.`);
    }

    return value;
  }

  private resolveOptionalString(_fieldName: string, ...values: unknown[]) {
    for (const value of values) {
      if (typeof value !== 'string') {
        continue;
      }

      const trimmedValue = value.trim();

      if (trimmedValue.length > 0) {
        return trimmedValue;
      }
    }

    return undefined;
  }
}
