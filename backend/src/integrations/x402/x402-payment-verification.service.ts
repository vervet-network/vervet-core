import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { NormalizationService } from '../../common/normalization/normalization.service';
import {
  VerificationReceiptsService,
  type VerificationReceipt,
} from '../../common/verification-receipts/verification-receipts.service';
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
  ) {}

  async verifyPaymentRecipient(
    dto: X402PaymentVerificationDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<X402PaymentVerificationResponse> {
    const paymentRequirements = dto.paymentRequirements ?? {};
    const paymentPayload = dto.paymentPayload ?? {};
    const scheme = this.resolveScheme(dto, paymentRequirements, paymentPayload);
    const network = this.resolveNetwork(
      dto,
      paymentRequirements,
      paymentPayload,
    );
    const payTo = this.resolvePayTo(dto, paymentRequirements);
    const asset = this.normalizationService.normalizeAssetSymbol(dto.asset);
    const chain = this.resolveChain(dto.chain, network);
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
    const verification = await this.resolutionService.verify(
      {
        recipientIdentifier: dto.recipientIdentifier,
        chain,
        asset,
        address: payTo,
      },
      context,
    );
    const readyToAcceptPayment = verification.verified;
    const normalizedNetwork = normalizeX402Network(network);
    const networkMapping = resolveX402Network(normalizedNetwork);
    const recommendation = readyToAcceptPayment
      ? 'accept_x402_payment'
      : verification.recommendation;
    const receipt = this.verificationReceiptsService.issueReceipt({
      partnerId: context.authenticatedPartner.partnerId,
      verificationType: 'PAYMENT_RECIPIENT',
      intentType: 'X402_PAYMENT',
      paymentRail: 'X402',
      recipientIdentifier: dto.recipientIdentifier,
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

  private resolvePayTo(
    dto: X402PaymentVerificationDto,
    paymentRequirements: Record<string, unknown>,
  ) {
    const payTo =
      dto.payTo?.trim() || this.extractString(paymentRequirements.payTo);

    if (!payTo) {
      throw new BadRequestException(
        'payTo is required, either top-level or in paymentRequirements.',
      );
    }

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
}
