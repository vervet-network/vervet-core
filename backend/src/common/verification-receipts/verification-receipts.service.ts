import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { EnvironmentVariables } from '../../config/environment';

interface VerificationReceiptPolicyDecision {
  profile: string;
  action: string;
  matchedRules: string[];
  requiresReview: boolean;
}

export interface VerificationReceiptInput {
  partnerId: string;
  verificationType: string;
  intentType: string;
  paymentRail: string;
  recipientIdentifier: string;
  sourceChain: string | null;
  destinationChain: string;
  asset: string;
  destinationAddress: string;
  amount: string | null;
  clientReference: string | null;
  verified: boolean;
  riskLevel: string;
  recommendation: string;
  policyDecision?: VerificationReceiptPolicyDecision | null;
}

export interface VerificationReceipt {
  receiptId: string;
  version: 1;
  issuedAt: string;
  expiresAt: string;
  verificationType: string;
  intentType: string;
  paymentRail: string;
  partnerIdHash: string;
  recipientIdentifierHash: string;
  destinationAddressHash: string;
  sourceChain: string | null;
  destinationChain: string;
  asset: string;
  amount: string | null;
  clientReference: string | null;
  verified: boolean;
  riskLevel: string;
  recommendation: string;
  policyDecision?: VerificationReceiptPolicyDecision | null;
  signature: string;
}

export interface VerificationReceiptValidationResult {
  valid: boolean;
  expired: boolean;
  signatureValid: boolean;
  malformed: boolean;
  receiptId: string | null;
  issuedAt: string | null;
  expiresAt: string | null;
  verificationType: string | null;
  intentType: string | null;
  paymentRail: string | null;
  destinationChain: string | null;
  asset: string | null;
  verified: boolean | null;
  riskLevel: string | null;
  recommendation: string | null;
  policyDecision: VerificationReceiptPolicyDecision | null;
}

@Injectable()
export class VerificationReceiptsService {
  constructor(
    private readonly configService: ConfigService<EnvironmentVariables, true>,
  ) {}

  issueReceipt(input: VerificationReceiptInput): VerificationReceipt {
    const issuedAt = new Date();
    const expiresAt = new Date(
      issuedAt.getTime() +
        this.configService.get('VERIFICATION_RECEIPT_TTL_MS', { infer: true }),
    );
    const unsignedReceipt: Omit<VerificationReceipt, 'signature'> = {
      receiptId: `vrcpt_${randomUUID()}`,
      version: 1 as const,
      issuedAt: issuedAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      verificationType: input.verificationType,
      intentType: input.intentType,
      paymentRail: input.paymentRail,
      partnerIdHash: this.hashValue(input.partnerId),
      recipientIdentifierHash: this.hashValue(input.recipientIdentifier),
      destinationAddressHash: this.hashValue(input.destinationAddress),
      sourceChain: input.sourceChain,
      destinationChain: input.destinationChain,
      asset: input.asset,
      amount: input.amount,
      clientReference: input.clientReference,
      verified: input.verified,
      riskLevel: input.riskLevel,
      recommendation: input.recommendation,
    };

    if (input.policyDecision !== undefined) {
      unsignedReceipt.policyDecision = input.policyDecision;
    }

    return {
      ...unsignedReceipt,
      signature: this.signReceipt(unsignedReceipt),
    };
  }

  verifyReceipt(value: unknown): VerificationReceiptValidationResult {
    const receipt = this.parseReceipt(value);

    if (!receipt) {
      return this.invalidReceipt({ malformed: true });
    }

    const unsignedReceipt = {
      ...receipt,
    };
    delete (unsignedReceipt as Partial<VerificationReceipt>).signature;
    const signatureValid = this.signaturesMatch(
      receipt.signature,
      this.signReceipt(unsignedReceipt),
    );
    const expiresAtMs = Date.parse(receipt.expiresAt);
    const expired = Number.isNaN(expiresAtMs) || expiresAtMs <= Date.now();

    return {
      valid: signatureValid && !expired,
      expired,
      signatureValid,
      malformed: false,
      receiptId: receipt.receiptId,
      issuedAt: receipt.issuedAt,
      expiresAt: receipt.expiresAt,
      verificationType: receipt.verificationType,
      intentType: receipt.intentType,
      paymentRail: receipt.paymentRail,
      destinationChain: receipt.destinationChain,
      asset: receipt.asset,
      verified: receipt.verified,
      riskLevel: receipt.riskLevel,
      recommendation: receipt.recommendation,
      policyDecision: receipt.policyDecision ?? null,
    };
  }

  private invalidReceipt(params: {
    malformed: boolean;
  }): VerificationReceiptValidationResult {
    return {
      valid: false,
      expired: false,
      signatureValid: false,
      malformed: params.malformed,
      receiptId: null,
      issuedAt: null,
      expiresAt: null,
      verificationType: null,
      intentType: null,
      paymentRail: null,
      destinationChain: null,
      asset: null,
      verified: null,
      riskLevel: null,
      recommendation: null,
      policyDecision: null,
    };
  }

  private parseReceipt(value: unknown): VerificationReceipt | null {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      return null;
    }

    const record = value as Record<string, unknown>;
    const hasPolicyDecision = Object.prototype.hasOwnProperty.call(
      record,
      'policyDecision',
    );
    const receipt: {
      receiptId: string | null;
      version: unknown;
      issuedAt: string | null;
      expiresAt: string | null;
      verificationType: string | null;
      intentType: string | null;
      paymentRail: string | null;
      partnerIdHash: string | null;
      recipientIdentifierHash: string | null;
      destinationAddressHash: string | null;
      sourceChain: string | null;
      destinationChain: string | null;
      asset: string | null;
      amount: string | null;
      clientReference: string | null;
      verified: boolean | null;
      riskLevel: string | null;
      recommendation: string | null;
      policyDecision?: VerificationReceiptPolicyDecision | null;
      signature: string | null;
    } = {
      receiptId: this.readString(record.receiptId),
      version: record.version,
      issuedAt: this.readString(record.issuedAt),
      expiresAt: this.readString(record.expiresAt),
      verificationType: this.readString(record.verificationType),
      intentType: this.readString(record.intentType),
      paymentRail: this.readString(record.paymentRail),
      partnerIdHash: this.readString(record.partnerIdHash),
      recipientIdentifierHash: this.readString(record.recipientIdentifierHash),
      destinationAddressHash: this.readString(record.destinationAddressHash),
      sourceChain:
        record.sourceChain === null
          ? null
          : this.readString(record.sourceChain),
      destinationChain: this.readString(record.destinationChain),
      asset: this.readString(record.asset),
      amount: record.amount === null ? null : this.readString(record.amount),
      clientReference:
        record.clientReference === null
          ? null
          : this.readString(record.clientReference),
      verified: typeof record.verified === 'boolean' ? record.verified : null,
      riskLevel: this.readString(record.riskLevel),
      recommendation: this.readString(record.recommendation),
      signature: this.readString(record.signature),
    };

    if (hasPolicyDecision) {
      receipt.policyDecision = this.readPolicyDecision(record.policyDecision);
    }

    if (
      !receipt.receiptId ||
      receipt.version !== 1 ||
      !receipt.issuedAt ||
      !receipt.expiresAt ||
      !receipt.verificationType ||
      !receipt.intentType ||
      !receipt.paymentRail ||
      !receipt.partnerIdHash ||
      !receipt.recipientIdentifierHash ||
      !receipt.destinationAddressHash ||
      !receipt.destinationChain ||
      !receipt.asset ||
      receipt.verified === null ||
      !receipt.riskLevel ||
      !receipt.recommendation ||
      !receipt.signature
    ) {
      return null;
    }

    return receipt as VerificationReceipt;
  }

  private readString(value: unknown) {
    if (typeof value !== 'string') {
      return null;
    }

    return value.length > 0 ? value : null;
  }

  private readPolicyDecision(
    value: unknown,
  ): VerificationReceiptPolicyDecision | null {
    if (value === undefined || value === null) {
      return null;
    }

    if (typeof value !== 'object' || Array.isArray(value)) {
      return null;
    }

    const record = value as Record<string, unknown>;
    const profile = this.readString(record.profile);
    const action = this.readString(record.action);
    const matchedRules = Array.isArray(record.matchedRules)
      ? record.matchedRules.filter(
          (rule): rule is string =>
            typeof rule === 'string' && rule.trim().length > 0,
        )
      : null;
    const requiresReview =
      typeof record.requiresReview === 'boolean' ? record.requiresReview : null;

    if (
      !profile ||
      !action ||
      !matchedRules ||
      matchedRules.length === 0 ||
      requiresReview === null
    ) {
      return null;
    }

    return {
      profile,
      action,
      matchedRules,
      requiresReview,
    };
  }

  private signaturesMatch(left: string, right: string) {
    const leftBuffer = Buffer.from(left, 'utf8');
    const rightBuffer = Buffer.from(right, 'utf8');

    return (
      leftBuffer.length === rightBuffer.length &&
      timingSafeEqual(leftBuffer, rightBuffer)
    );
  }

  private hashValue(value: string) {
    return createHmac('sha256', this.signingSecret())
      .update(value.trim().toLowerCase(), 'utf8')
      .digest('base64url');
  }

  private signReceipt(receipt: Omit<VerificationReceipt, 'signature'>) {
    return `v1=${createHmac('sha256', this.signingSecret())
      .update(this.stableStringify(receipt), 'utf8')
      .digest('hex')}`;
  }

  private signingSecret() {
    return this.configService.get('VERIFICATION_RECEIPT_SIGNING_SECRET', {
      infer: true,
    });
  }

  private stableStringify(value: unknown): string {
    if (value === null || typeof value !== 'object') {
      return JSON.stringify(value);
    }

    if (Array.isArray(value)) {
      return `[${value.map((entry) => this.stableStringify(entry)).join(',')}]`;
    }

    const record = value as Record<string, unknown>;

    return `{${Object.keys(record)
      .sort()
      .map(
        (key) => `${JSON.stringify(key)}:${this.stableStringify(record[key])}`,
      )
      .join(',')}}`;
  }
}
