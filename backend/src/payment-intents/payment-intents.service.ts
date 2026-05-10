import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../auth/authenticated-partner.interface';
import { NormalizationService } from '../common/normalization/normalization.service';
import type { EncryptedFieldDto } from '../common/security/encrypted-field.dto';
import {
  EncryptedSubmissionService,
  type PartnerEncryptedSubmissionPolicy,
} from '../common/security/encrypted-submission.service';
import {
  VerificationReceiptsService,
  type VerificationReceipt,
} from '../common/verification-receipts/verification-receipts.service';
import type { CoverageDecision } from '../coverage-discovery/coverage-discovery.service';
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
import { PartnersService } from '../partners/partners.service';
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
  coverageDecision: CoverageDecision | null;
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
    private readonly partnersService: PartnersService,
    private readonly encryptedSubmissionService: EncryptedSubmissionService,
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
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        context.authenticatedPartner.partnerId,
      );
    const intent = await this.intentRecord(dto, loadEncryptedSubmissionPolicy);
    const recipientIdentifier = await this.resolveSensitiveString(
      'recipientIdentifier',
      [dto.recipientIdentifier, intent.recipientIdentifier],
      [dto.recipientIdentifierEncrypted],
      loadEncryptedSubmissionPolicy,
      128,
    );
    const chain = this.normalizationService.normalizeChain(
      this.resolveString('chain', dto.chain, intent.chain),
    );
    const asset = this.normalizationService.normalizeAssetSymbol(
      this.resolveString('asset', dto.asset, intent.asset),
    );
    const destinationAddress = await this.resolveSensitiveString(
      'destinationAddress',
      [
        dto.destinationAddress,
        dto.payTo,
        intent.destinationAddress,
        intent.address,
        intent.payTo,
      ],
      [dto.destinationAddressEncrypted, dto.payToEncrypted],
      loadEncryptedSubmissionPolicy,
      200,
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
      {
        ...context,
        usageSource: {
          productArea: 'PAYMENT_INTENT',
          paymentRail: 'GENERIC',
          intentType: dto.intentType,
        },
      },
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
      policyProfile: await this.resolvePolicyProfile(
        dto,
        intent,
        context.authenticatedPartner.partnerId,
      ),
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
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        context.authenticatedPartner.partnerId,
      );
    const intent = await this.intentRecord(dto, loadEncryptedSubmissionPolicy);
    const paymentRequirements = await this.resolveRecord(
      'paymentRequirements',
      [dto.paymentRequirements, intent.paymentRequirements],
      dto.paymentRequirementsEncrypted,
      loadEncryptedSubmissionPolicy,
    );
    const paymentPayload = await this.resolveOptionalRecord(
      'paymentPayload',
      [dto.paymentPayload, intent.paymentPayload],
      dto.paymentPayloadEncrypted,
      loadEncryptedSubmissionPolicy,
    );
    const recipientIdentifier = await this.resolveSensitiveString(
      'recipientIdentifier',
      [dto.recipientIdentifier, intent.recipientIdentifier],
      [dto.recipientIdentifierEncrypted],
      loadEncryptedSubmissionPolicy,
      128,
    );
    const payTo = await this.resolveSensitiveString(
      'payTo',
      [
        dto.payTo,
        dto.destinationAddress,
        intent.payTo,
        paymentRequirements.payTo,
      ],
      [dto.payToEncrypted, dto.destinationAddressEncrypted],
      loadEncryptedSubmissionPolicy,
      200,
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
          recipientIdentifier,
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
          payTo,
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
        {
          ...context,
          usageSource: {
            productArea: 'PAYMENT_INTENT',
            paymentRail: 'X402',
            integration: 'X402',
            intentType: dto.intentType,
          },
        },
      );

    return this.buildResponseFromX402(
      dto.intentType,
      recipientIdentifier,
      context.authenticatedPartner.partnerId,
      await this.resolvePolicyProfile(
        dto,
        intent,
        context.authenticatedPartner.partnerId,
      ),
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
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        context.authenticatedPartner.partnerId,
      );
    const intent = await this.intentRecord(dto, loadEncryptedSubmissionPolicy);
    const circleProduct = this.resolveCircleProduct(
      dto.circleProduct,
      intent.circleProduct,
      intent.product,
    );
    const recipientIdentifier = await this.resolveSensitiveString(
      'recipientIdentifier',
      [dto.recipientIdentifier, intent.recipientIdentifier],
      [dto.recipientIdentifierEncrypted],
      loadEncryptedSubmissionPolicy,
      128,
    );
    const destinationAddress = await this.resolveSensitiveString(
      'destinationAddress',
      [
        dto.destinationAddress,
        dto.payTo,
        intent.destinationAddress,
        intent.payTo,
      ],
      [dto.destinationAddressEncrypted, dto.payToEncrypted],
      loadEncryptedSubmissionPolicy,
      200,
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
          recipientIdentifier,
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
        {
          ...context,
          usageSource: {
            productArea: 'PAYMENT_INTENT',
            paymentRail: 'CIRCLE',
            integration: 'CIRCLE',
            intentType: dto.intentType,
          },
        },
      );

    return this.buildResponseFromCircle(
      dto.intentType,
      recipientIdentifier,
      context.authenticatedPartner.partnerId,
      await this.resolvePolicyProfile(
        dto,
        intent,
        context.authenticatedPartner.partnerId,
      ),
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
      coverageDecision: sourceResponse.coverageDecision,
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
      coverageDecision: sourceResponse.coverageDecision.destination,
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
    coverageDecision?: CoverageDecision | null;
    policyProfile: PaymentPolicyProfile;
    verification: VerifyResponse;
    partnerId: string;
    source: PaymentIntentSource;
  }): PaymentIntentVerificationResponse {
    const coverageDecision =
      params.coverageDecision ?? params.verification.coverageDecision ?? null;
    const readyToSend = params.ready && !coverageDecision?.blocking;
    const recommendation = coverageDecision?.blocking
      ? coverageDecision.status
      : params.recommendation;
    const policyDecision = this.paymentIntentPolicyService.evaluate({
      profile: params.policyProfile,
      paymentRail: params.paymentRail,
      verified: params.verification.verified,
      readyToSend,
      riskLevel: params.verification.riskLevel,
      recommendation,
      flags: params.verification.flags,
      coverageDecision,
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
      recommendation,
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
      readyToSend,
      recommendation,
      riskLevel: params.verification.riskLevel,
      flags: params.verification.flags,
      coverageDecision,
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

  private async resolvePolicyProfile(
    dto: VerifyPaymentIntentDto,
    intent: Record<string, unknown>,
    partnerId: string,
  ): Promise<PaymentPolicyProfile> {
    const policyProfile =
      dto.policyProfile ??
      this.resolveOptionalString('policyProfile', intent.policyProfile);

    if (policyProfile) {
      return this.assertPolicyProfile(policyProfile);
    }

    return this.partnersService.getPartnerDefaultPaymentPolicyProfile(
      partnerId,
    );
  }

  private assertPolicyProfile(value: string): PaymentPolicyProfile {
    if (paymentPolicyProfiles.includes(value as PaymentPolicyProfile)) {
      return value as PaymentPolicyProfile;
    }

    throw new BadRequestException(
      `policyProfile must be one of: ${paymentPolicyProfiles.join(', ')}.`,
    );
  }

  private async intentRecord(
    dto: VerifyPaymentIntentDto,
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>,
  ): Promise<Record<string, unknown>> {
    return this.resolveOptionalRecord(
      'intent',
      [dto.intent],
      dto.intentEncrypted,
      loadEncryptedSubmissionPolicy,
    );
  }

  private async resolveRecord(
    fieldName: string,
    values: unknown[],
    encryptedValue: EncryptedFieldDto | null | undefined,
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>,
  ) {
    const value = await this.resolveOptionalRecord(
      fieldName,
      values,
      encryptedValue,
      loadEncryptedSubmissionPolicy,
    );

    if (Object.keys(value).length === 0) {
      throw new BadRequestException(`${fieldName} must be an object.`);
    }

    return value;
  }

  private async resolveOptionalRecord(
    fieldName: string,
    values: unknown[],
    encryptedValue: EncryptedFieldDto | null | undefined,
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>,
  ) {
    const value = values.find((candidate) => candidate !== undefined);

    if (value !== undefined && encryptedValue) {
      throw new BadRequestException(
        `${fieldName} must be submitted either as plaintext or encrypted, not both.`,
      );
    }

    if (encryptedValue) {
      return this.openEncryptedRecord(
        fieldName,
        encryptedValue,
        await loadEncryptedSubmissionPolicy(),
      );
    }

    if (value === undefined || value === null) {
      return {};
    }

    if (typeof value !== 'object' || Array.isArray(value)) {
      throw new BadRequestException(`${fieldName} must be an object.`);
    }

    return value as Record<string, unknown>;
  }

  private async resolveSensitiveString(
    fieldName: string,
    values: unknown[],
    encryptedValues: Array<EncryptedFieldDto | null | undefined>,
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>,
    maxLength: number,
  ) {
    const plainValue = this.resolveOptionalString(fieldName, ...values);
    const providedEncryptedValues = encryptedValues.filter(
      (value): value is EncryptedFieldDto =>
        value !== undefined && value !== null,
    );

    if (plainValue && providedEncryptedValues.length > 0) {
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
      : plainValue;

    if (!value || value.trim().length === 0) {
      throw new BadRequestException(`${fieldName} is required.`);
    }

    const trimmedValue = value.trim();

    if (trimmedValue.length > maxLength) {
      throw new BadRequestException(
        `${fieldName} must be at most ${maxLength} characters.`,
      );
    }

    return trimmedValue;
  }

  private async openEncryptedRecord(
    fieldName: string,
    encryptedValue: EncryptedFieldDto,
    encryptedSubmissionPolicy: PartnerEncryptedSubmissionPolicy,
  ) {
    const serializedValue = await this.encryptedSubmissionService.openField(
      encryptedValue,
      encryptedSubmissionPolicy,
      fieldName,
    );

    try {
      const parsedValue = JSON.parse(serializedValue) as unknown;

      if (
        !parsedValue ||
        typeof parsedValue !== 'object' ||
        Array.isArray(parsedValue)
      ) {
        throw new Error('Encrypted value did not decode to an object.');
      }

      return parsedValue as Record<string, unknown>;
    } catch (error: unknown) {
      throw new BadRequestException(
        `${fieldName} encrypted payload must be a JSON object.`,
        {
          cause: error,
        },
      );
    }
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
