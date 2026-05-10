import { BadRequestException, Injectable } from '@nestjs/common';
import { RiskLevel, RiskSignalKind } from '@prisma/client';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { NormalizationService } from '../../common/normalization/normalization.service';
import type { EncryptedFieldDto } from '../../common/security/encrypted-field.dto';
import {
  EncryptedSubmissionService,
  type PartnerEncryptedSubmissionPolicy,
} from '../../common/security/encrypted-submission.service';
import {
  VerificationReceiptsService,
  type VerificationReceipt,
} from '../../common/verification-receipts/verification-receipts.service';
import {
  CoverageService,
  type CoverageDecision,
} from '../../coverage-discovery/coverage-discovery.service';
import {
  ResolutionService,
  type VerifyResponse,
} from '../../resolution/resolution.service';
import { X402PaymentVerificationDto } from './dto/x402-payment-verification.dto';
import {
  listX402NetworkMappings,
  normalizeX402Network,
  resolveX402Network,
  type X402NetworkMapping,
} from './x402-network-map';

export interface X402PaymentVerificationResponse {
  integration: 'X402';
  protocol: 'x402';
  verificationType: 'PAYMENT_RECIPIENT';
  scheme: string;
  network: string;
  chain: string;
  asset: string;
  payTo: string;
  amount: string | null;
  resource: string | null;
  clientReference: string | null;
  readyToAcceptPayment: boolean;
  recommendation: string;
  coverageDecision: CoverageDecision;
  verification: VerifyResponse;
  receipt: VerificationReceipt;
  x402: {
    networkMapping: X402NetworkMapping | null;
    paymentRequirement: {
      scheme: string;
      network: string;
      payTo: string;
      asset: string;
      amount: string | null;
      resource: string | null;
    };
    nextAction:
      | 'verify_or_settle_payment_payload'
      | 'reject_or_refresh_payment_requirement';
  };
}

@Injectable()
export class X402PaymentVerificationService {
  constructor(
    private readonly normalizationService: NormalizationService,
    private readonly resolutionService: ResolutionService,
    private readonly verificationReceiptsService: VerificationReceiptsService,
    private readonly encryptedSubmissionService: EncryptedSubmissionService,
    private readonly coverageService: CoverageService,
  ) {}

  async verifyPaymentRecipient(
    dto: X402PaymentVerificationDto,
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
  ): Promise<X402PaymentVerificationResponse> {
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        context.authenticatedPartner.partnerId,
      );
    const paymentRequirements = await this.resolveOptionalRecord(
      'paymentRequirements',
      dto.paymentRequirements,
      dto.paymentRequirementsEncrypted,
      loadEncryptedSubmissionPolicy,
    );
    const paymentPayload = await this.resolveOptionalRecord(
      'paymentPayload',
      dto.paymentPayload,
      dto.paymentPayloadEncrypted,
      loadEncryptedSubmissionPolicy,
    );
    const recipientIdentifier = await this.resolveSensitiveString(
      'recipientIdentifier',
      [dto.recipientIdentifier],
      [dto.recipientIdentifierEncrypted],
      loadEncryptedSubmissionPolicy,
      128,
    );
    const scheme = this.resolveScheme(dto, paymentRequirements, paymentPayload);
    const network = this.resolveNetwork(
      dto,
      paymentRequirements,
      paymentPayload,
    );
    const payTo = await this.resolvePayTo(
      dto,
      paymentRequirements,
      loadEncryptedSubmissionPolicy,
    );
    const asset = this.normalizationService.normalizeAssetSymbol(
      this.resolveString('asset', dto.asset, paymentRequirements.asset),
    );
    const chain = this.resolveChain(dto.chain, network);
    const normalizedNetwork = normalizeX402Network(network);
    const amount =
      dto.amount?.trim() ||
      this.extractString(paymentRequirements.amount) ||
      this.extractString(paymentRequirements.maxAmountRequired) ||
      null;
    const resource =
      dto.resource?.trim() ||
      this.extractString(paymentRequirements.resource) ||
      this.extractNestedString(paymentPayload.resource, 'url') ||
      null;
    const coverageDecision = await this.coverageService.evaluatePaymentCoverage(
      {
        chain,
        asset,
        rail: 'X402',
        x402Network: normalizedNetwork,
      },
    );
    const networkMapping = resolveX402Network(normalizedNetwork);

    if (coverageDecision.blocking) {
      return this.buildCoverageBlockedResponse({
        context,
        recipientIdentifier,
        scheme,
        network: normalizedNetwork,
        chain,
        asset,
        payTo,
        amount,
        resource,
        clientReference: dto.clientReference?.trim() || null,
        paymentRequirement: {
          scheme,
          network: normalizedNetwork,
          payTo,
          asset,
          amount,
          resource,
        },
        networkMapping,
        coverageDecision,
      });
    }

    const verification = await this.resolutionService.verify(
      {
        recipientIdentifier,
        chain,
        asset,
        address: payTo,
      },
      {
        ...context,
        usageSource: context.usageSource ?? {
          productArea: 'INTEGRATION',
          paymentRail: 'X402',
          integration: 'X402',
          intentType: 'X402_PAYMENT',
        },
      },
    );
    const readyToAcceptPayment = verification.verified;
    const recommendation = readyToAcceptPayment
      ? 'accept_x402_payment'
      : verification.recommendation;
    const receipt = this.verificationReceiptsService.issueReceipt({
      partnerId: context.authenticatedPartner.partnerId,
      verificationType: 'PAYMENT_RECIPIENT',
      intentType: 'X402_PAYMENT',
      paymentRail: 'X402',
      recipientIdentifier,
      sourceChain: null,
      destinationChain: chain,
      asset,
      destinationAddress: payTo,
      amount,
      clientReference: dto.clientReference?.trim() || null,
      verified: verification.verified,
      riskLevel: verification.riskLevel,
      recommendation,
    });

    return {
      integration: 'X402',
      protocol: 'x402',
      verificationType: 'PAYMENT_RECIPIENT',
      scheme,
      network: normalizedNetwork,
      chain,
      asset,
      payTo,
      amount,
      resource,
      clientReference: dto.clientReference?.trim() || null,
      readyToAcceptPayment,
      recommendation,
      coverageDecision,
      verification,
      receipt,
      x402: {
        networkMapping,
        paymentRequirement: {
          scheme,
          network: normalizedNetwork,
          payTo,
          asset,
          amount,
          resource,
        },
        nextAction: readyToAcceptPayment
          ? 'verify_or_settle_payment_payload'
          : 'reject_or_refresh_payment_requirement',
      },
    };
  }

  private buildCoverageBlockedResponse(params: {
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    };
    recipientIdentifier: string;
    scheme: string;
    network: string;
    chain: string;
    asset: string;
    payTo: string;
    amount: string | null;
    resource: string | null;
    clientReference: string | null;
    paymentRequirement: {
      scheme: string;
      network: string;
      payTo: string;
      asset: string;
      amount: string | null;
      resource: string | null;
    };
    networkMapping: X402NetworkMapping | null;
    coverageDecision: CoverageDecision;
  }): X402PaymentVerificationResponse {
    const verification: VerifyResponse = {
      lookupDirection: 'TRANSFER_VERIFICATION',
      disclosureMode: 'VERIFICATION_ONLY',
      match: false,
      verified: false,
      recipientDisplayName: null,
      platform: null,
      riskLevel: RiskLevel.HIGH,
      flags: [RiskSignalKind.UNSUPPORTED_ASSET_NETWORK],
      recommendation: params.coverageDecision.status,
      coverageDecision: params.coverageDecision,
    };
    const receipt = this.verificationReceiptsService.issueReceipt({
      partnerId: params.context.authenticatedPartner.partnerId,
      verificationType: 'PAYMENT_RECIPIENT',
      intentType: 'X402_PAYMENT',
      paymentRail: 'X402',
      recipientIdentifier: params.recipientIdentifier,
      sourceChain: null,
      destinationChain: params.chain,
      asset: params.asset,
      destinationAddress: params.payTo,
      amount: params.amount,
      clientReference: params.clientReference,
      verified: false,
      riskLevel: verification.riskLevel,
      recommendation: params.coverageDecision.status,
    });

    return {
      integration: 'X402',
      protocol: 'x402',
      verificationType: 'PAYMENT_RECIPIENT',
      scheme: params.scheme,
      network: params.network,
      chain: params.chain,
      asset: params.asset,
      payTo: params.payTo,
      amount: params.amount,
      resource: params.resource,
      clientReference: params.clientReference,
      readyToAcceptPayment: false,
      recommendation: params.coverageDecision.status,
      coverageDecision: params.coverageDecision,
      verification,
      receipt,
      x402: {
        networkMapping: params.networkMapping,
        paymentRequirement: params.paymentRequirement,
        nextAction: 'reject_or_refresh_payment_requirement',
      },
    };
  }

  private resolveScheme(
    dto: X402PaymentVerificationDto,
    paymentRequirements: Record<string, unknown>,
    paymentPayload: Record<string, unknown>,
  ) {
    const scheme =
      dto.scheme?.trim() ||
      this.extractString(paymentRequirements.scheme) ||
      this.extractString(paymentPayload.scheme) ||
      'exact';

    this.assertConsistentString(
      'scheme',
      scheme,
      this.extractString(paymentRequirements.scheme),
    );
    this.assertConsistentString(
      'scheme',
      scheme,
      this.extractString(paymentPayload.scheme),
    );

    return scheme.toLowerCase();
  }

  private resolveNetwork(
    dto: X402PaymentVerificationDto,
    paymentRequirements: Record<string, unknown>,
    paymentPayload: Record<string, unknown>,
  ) {
    const network =
      dto.network?.trim() ||
      this.extractString(paymentRequirements.network) ||
      this.extractString(paymentPayload.network);

    if (!network) {
      throw new BadRequestException(
        'network is required, either top-level or in paymentRequirements.',
      );
    }

    this.assertConsistentString(
      'network',
      network,
      this.extractString(paymentRequirements.network),
    );
    this.assertConsistentString(
      'network',
      network,
      this.extractString(paymentPayload.network),
    );

    return network;
  }

  private async resolvePayTo(
    dto: X402PaymentVerificationDto,
    paymentRequirements: Record<string, unknown>,
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>,
  ) {
    const payTo = await this.resolveSensitiveString(
      'payTo',
      [dto.payTo, paymentRequirements.payTo],
      [dto.payToEncrypted],
      loadEncryptedSubmissionPolicy,
      200,
    );

    this.assertConsistentString(
      'payTo',
      payTo,
      this.extractString(paymentRequirements.payTo),
    );

    return payTo;
  }

  private resolveChain(chainInput: string | undefined, networkInput: string) {
    const mappedNetwork = resolveX402Network(networkInput);

    if (chainInput) {
      const normalizedChain =
        this.normalizationService.normalizeChain(chainInput);

      if (mappedNetwork && mappedNetwork.chainSlug !== normalizedChain) {
        throw new BadRequestException(
          `x402 network '${networkInput}' maps to '${mappedNetwork.chainSlug}', not '${normalizedChain}'.`,
        );
      }

      const knownNetworkForChain = listX402NetworkMappings().find(
        (mapping) => mapping.chainSlug === normalizedChain,
      );

      if (
        !mappedNetwork &&
        knownNetworkForChain &&
        normalizeX402Network(networkInput) !== knownNetworkForChain.network
      ) {
        throw new BadRequestException(
          `x402 network '${networkInput}' does not match Vervet chain '${normalizedChain}'. ` +
            `Expected '${knownNetworkForChain.network}'.`,
        );
      }

      return normalizedChain;
    }

    if (!mappedNetwork) {
      throw new BadRequestException(
        `x402 network '${networkInput}' is not mapped to a Vervet chain. ` +
          'Pass chain when the network is already seeded in Vervet.',
      );
    }

    return mappedNetwork.chainSlug;
  }

  private assertConsistentString(
    fieldName: string,
    canonicalValue: string,
    candidateValue: string | null,
  ) {
    if (
      candidateValue &&
      candidateValue.trim().toLowerCase() !==
        canonicalValue.trim().toLowerCase()
    ) {
      throw new BadRequestException(
        `Conflicting x402 ${fieldName} values were provided.`,
      );
    }
  }

  private extractString(value: unknown) {
    if (typeof value !== 'string') {
      return null;
    }

    const trimmedValue = value.trim();

    return trimmedValue.length > 0 ? trimmedValue : null;
  }

  private extractNestedString(value: unknown, key: string) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      return null;
    }

    return this.extractString((value as Record<string, unknown>)[key]);
  }

  private resolveString(fieldName: string, ...values: unknown[]) {
    const value = values.find(
      (candidate): candidate is string =>
        typeof candidate === 'string' && candidate.trim().length > 0,
    );

    if (!value) {
      throw new BadRequestException(`${fieldName} is required.`);
    }

    return value.trim();
  }

  private async resolveOptionalRecord(
    fieldName: string,
    value: Record<string, unknown> | undefined,
    encryptedValue: EncryptedFieldDto | null | undefined,
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>,
  ) {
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

    return value ?? {};
  }

  private async resolveSensitiveString(
    fieldName: string,
    values: unknown[],
    encryptedValues: Array<EncryptedFieldDto | null | undefined>,
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>,
    maxLength: number,
  ) {
    const plainValue = this.extractString(
      values.find(
        (candidate) =>
          typeof candidate === 'string' && candidate.trim().length > 0,
      ),
    );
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
}
