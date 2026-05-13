import { createHash } from 'node:crypto';
import {
  ConflictException,
  BadRequestException,
  HttpException,
  HttpStatus,
  Injectable,
  InternalServerErrorException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  AuditActorType,
  DestinationStatus,
  PartnerEnvironment,
  PartnerStatus,
  Prisma,
  QueryType,
  RecipientStatus,
  ResolutionBatchInputFormat,
  ResolutionOutcome,
  RiskLevel,
  RiskSignalKind,
  VerificationStatus,
} from '@prisma/client';
import type { AuthenticatedPartner } from '../auth/authenticated-partner.interface';
import { AuditService } from '../audit/audit.service';
import { buildBlindIndex } from '../common/security/blind-index.util';
import type { EncryptedFieldDto } from '../common/security/encrypted-field.dto';
import {
  EncryptedSubmissionService,
  type PartnerEncryptedSubmissionPolicy,
} from '../common/security/encrypted-submission.service';
import {
  openSealedString,
  sealString,
} from '../common/security/sealed-data.util';
import { NormalizationService } from '../common/normalization/normalization.service';
import type { EnvironmentVariables } from '../config/environment';
import {
  CoverageService,
  type CoverageDecision,
} from '../coverage-discovery/coverage-discovery.service';
import { PrismaService } from '../prisma/prisma.service';
import { RecipientsService } from '../recipients/recipients.service';
import {
  RequestHardeningService,
  type ResolutionLookupDecision,
} from '../security/request-hardening.service';
import { BatchVerifyDto } from './dto/batch-verify.dto';
import { ConfirmRecipientDto } from './dto/confirm-recipient.dto';
import { ListResolutionLogsDto } from './dto/list-resolution-logs.dto';
import { ResolveRecipientDto } from './dto/resolve-recipient.dto';
import { VerifyDestinationDto } from './dto/verify-destination.dto';

type DisclosureMode = 'FULL_LABEL' | 'MASKED_LABEL' | 'VERIFICATION_ONLY';
type StoredDisclosureMode = Exclude<DisclosureMode, 'FULL_LABEL'>;
type LookupDirection =
  | 'FORWARD_LOOKUP'
  | 'REVERSE_LOOKUP'
  | 'TRANSFER_VERIFICATION';
type BatchLookupMode = 'BY_RECIPIENT' | 'BY_ADDRESS' | 'MIXED';
type BatchRowLookupMode = Exclude<BatchLookupMode, 'MIXED'>;
type RawVerificationRetentionMode =
  | 'NO_RETAIN'
  | 'SHORT_RETENTION'
  | 'STANDARD_RETENTION';

interface CandidatePlatform extends Prisma.JsonObject {
  id: string;
  slug: string;
  displayName: string;
}

interface LookupResult {
  outcome: ResolutionOutcome;
  riskLevel: RiskLevel;
  recommendation: string;
  flags: RiskSignalKind[];
  recipientDisplayName?: string | null;
  platform?: string | null;
  address?: string;
  chain?: string;
  asset?: string;
  verified: boolean;
  expiresAt?: string | null;
  recipientId?: string;
  identifierId?: string;
  destinationId?: string;
  attestationId?: string;
  disclosureMode?: DisclosureMode;
  candidatePlatforms?: CandidatePlatform[];
  requiresPlatformSelection?: boolean;
}

interface NormalizedLookupInput {
  recipientIdentifierInput: string;
  recipientIdentifierNormalized: string;
  chainInput: string;
  chainNormalized: string;
  assetInput: string;
  assetCodeNormalized: string;
  assetSymbolNormalized: string;
}

interface NormalizedConfirmInput {
  platformInput: string | null;
  platformNormalized: string | null;
  chainInput: string;
  chainNormalized: string;
  assetInput: string;
  assetCodeNormalized: string;
  assetSymbolNormalized: string;
  addressInput: string;
  addressNormalized: string;
}

interface ResolutionRequestContext {
  authenticatedPartner: AuthenticatedPartner;
  idempotencyKey: string | null;
  usageSource?: ResolutionUsageSource;
}

interface ResolutionUsageSource {
  productArea: 'CORE_API' | 'PAYMENT_INTENT' | 'INTEGRATION';
  paymentRail?: 'GENERIC' | 'X402' | 'CIRCLE';
  integration?: 'X402' | 'CIRCLE';
  intentType?: string;
}

interface PartnerPrivacySettings {
  defaultDisclosureMode: StoredDisclosureMode;
  allowFullLabelDisclosure: boolean;
  rawVerificationRetentionMode: RawVerificationRetentionMode;
  rawVerificationRetentionHours: number;
}

export interface ResolveResponse extends Record<string, Prisma.JsonValue> {
  lookupDirection: LookupDirection;
  disclosureMode: DisclosureMode;
  recipientDisplayName: string | null;
  platform: string | null;
  address: string | null;
  chain: string | null;
  asset: string | null;
  verified: boolean;
  expiresAt: string | null;
  riskLevel: RiskLevel;
  flags: RiskSignalKind[];
  recommendation: string;
}

export interface ConfirmResponse extends Record<string, Prisma.JsonValue> {
  lookupDirection: LookupDirection;
  disclosureMode: DisclosureMode;
  confirmed: boolean;
  verified: boolean;
  recipientDisplayName: string | null;
  platform: string | null;
  chain: string | null;
  asset: string | null;
  expiresAt: string | null;
  riskLevel: RiskLevel;
  flags: RiskSignalKind[];
  recommendation: string;
  candidatePlatforms: CandidatePlatform[];
  requiresPlatformSelection: boolean;
}

export interface VerifyResponse extends Record<string, Prisma.JsonValue> {
  lookupDirection: LookupDirection;
  disclosureMode: DisclosureMode;
  match: boolean;
  verified: boolean;
  recipientDisplayName: string | null;
  platform: string | null;
  riskLevel: RiskLevel;
  flags: RiskSignalKind[];
  recommendation: string;
  coverageDecision: CoverageDecision | null;
}

export interface BatchVerifyRowResponse extends Record<
  string,
  Prisma.JsonValue
> {
  clientReference: string | null;
  lookupMode: BatchRowLookupMode;
  platform: string | null;
  recipientIdentifier: string | null;
  submittedAddress: string;
  match: boolean;
  verified: boolean;
  recipientDisplayName: string | null;
  disclosureMode: DisclosureMode | null;
  riskLevel: RiskLevel;
  flags: RiskSignalKind[];
  recommendation: string;
}

export interface BatchVerifyResponse extends Record<string, Prisma.JsonValue> {
  batchRunId: string;
  inputFormat: ResolutionBatchInputFormat;
  lookupMode: BatchLookupMode;
  chain: string;
  asset: string;
  totalRows: number;
  verifiedRows: number;
  warningRows: number;
  blockedRows: number;
  unsupportedRows: number;
  rows: BatchVerifyRowResponse[];
}

const riskLevelValues = new Set<string>(Object.values(RiskLevel));
const riskSignalKindValues = new Set<string>(Object.values(RiskSignalKind));
const resolutionLookupThrottledMessage =
  'Resolution lookup temporarily throttled.';

@Injectable()
export class ResolutionService {
  constructor(
    private readonly prismaService: PrismaService,
    private readonly recipientsService: RecipientsService,
    private readonly normalizationService: NormalizationService,
    private readonly auditService: AuditService,
    private readonly requestHardeningService: RequestHardeningService,
    private readonly encryptedSubmissionService: EncryptedSubmissionService,
    private readonly configService: ConfigService<EnvironmentVariables, true>,
    private readonly coverageService: CoverageService,
  ) {}

  async resolve(
    resolveRecipientDto: ResolveRecipientDto,
    requestContext: ResolutionRequestContext,
  ): Promise<ResolveResponse> {
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        requestContext.authenticatedPartner.partnerId,
      );
    const requesterPrivacySettings = await this.getPartnerPrivacySettings(
      requestContext.authenticatedPartner.partnerId,
    );
    const recipientIdentifier = await this.readSensitiveInput({
      plainValue: resolveRecipientDto.recipientIdentifier,
      encryptedValue: resolveRecipientDto.recipientIdentifierEncrypted,
      loadEncryptedSubmissionPolicy,
      fieldLabel: 'Recipient identifier',
      maxLength: 128,
    });
    const lookupInput = this.normalizeLookupInput(
      recipientIdentifier,
      resolveRecipientDto.chain,
      resolveRecipientDto.asset,
    );
    const requestFingerprint = this.buildRequestFingerprint({
      queryType: QueryType.RESOLVE,
      platformNormalized: null,
      recipientIdentifierNormalized: lookupInput.recipientIdentifierNormalized,
      chainNormalized: lookupInput.chainNormalized,
      assetCodeNormalized: lookupInput.assetCodeNormalized,
      assetSymbolNormalized: lookupInput.assetSymbolNormalized,
      providedAddressNormalized: null,
    });
    const idempotentResponse = await this.getStoredResolveResponse({
      partnerId: requestContext.authenticatedPartner.partnerId,
      environment: requestContext.authenticatedPartner.environment,
      idempotencyKey: requestContext.idempotencyKey,
      requestFingerprint,
    });

    if (idempotentResponse) {
      return idempotentResponse;
    }

    const retentionExpiresAt = this.buildRetentionExpiresAt(
      requesterPrivacySettings,
    );

    const lookupDecision =
      await this.requestHardeningService.evaluateResolutionLookup({
        partnerId: requestContext.authenticatedPartner.partnerId,
        queryType: QueryType.RESOLVE,
        recipientIdentifierNormalized:
          lookupInput.recipientIdentifierNormalized,
      });

    if (!lookupDecision.allowed) {
      await this.blockResolutionLookup({
        authenticatedPartner: requestContext.authenticatedPartner,
        queryType: QueryType.RESOLVE,
        recipientIdentifier: lookupInput.recipientIdentifierInput,
        recipientIdentifierNormalized:
          lookupInput.recipientIdentifierNormalized,
        platformInput: null,
        chainInput: lookupInput.chainInput,
        assetInput: lookupInput.assetInput,
        providedAddressRaw: null,
        providedAddressNormalized: null,
        lookupDecision,
        usageSource: requestContext.usageSource,
      });
    }

    const lookup = await this.lookupVerifiedDestination(
      lookupInput,
      requestContext.authenticatedPartner.environment,
    );
    const response: ResolveResponse = {
      lookupDirection: 'FORWARD_LOOKUP',
      disclosureMode: lookup.disclosureMode ?? 'VERIFICATION_ONLY',
      recipientDisplayName: lookup.recipientDisplayName ?? null,
      platform: lookup.platform ?? null,
      address: lookup.address ?? null,
      chain: lookup.chain ?? null,
      asset: lookup.asset ?? null,
      verified: lookup.verified,
      expiresAt: lookup.expiresAt ?? null,
      riskLevel: lookup.riskLevel,
      flags: lookup.flags,
      recommendation: lookup.recommendation,
    };

    try {
      await this.recordResolutionRequest({
        queryType: QueryType.RESOLVE,
        requesterPartnerId: requestContext.authenticatedPartner.partnerId,
        environment: requestContext.authenticatedPartner.environment,
        recipientIdentifier: lookupInput.recipientIdentifierInput,
        recipientIdentifierNormalized:
          lookupInput.recipientIdentifierNormalized,
        platformInput: null,
        chainInput: lookupInput.chainInput,
        assetInput: lookupInput.assetInput,
        address: null,
        normalizedAddress: null,
        idempotencyKey: requestContext.idempotencyKey,
        requestFingerprint,
        retentionExpiresAt,
        responseData: response,
        metadata: {
          lookupDirection: response.lookupDirection,
          disclosureMode: response.disclosureMode,
          platform: response.platform,
        },
        usageSource: requestContext.usageSource,
        lookup,
      });
    } catch (error: unknown) {
      const concurrentIdempotentResponse = await this.getStoredResolveResponse({
        partnerId: requestContext.authenticatedPartner.partnerId,
        environment: requestContext.authenticatedPartner.environment,
        idempotencyKey: requestContext.idempotencyKey,
        requestFingerprint,
      });

      if (concurrentIdempotentResponse && this.isUniqueConstraintError(error)) {
        return concurrentIdempotentResponse;
      }

      throw error;
    }

    return response;
  }

  async confirmAddress(
    confirmRecipientDto: ConfirmRecipientDto,
    requestContext: ResolutionRequestContext,
  ): Promise<ConfirmResponse> {
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        requestContext.authenticatedPartner.partnerId,
      );
    const requesterPrivacySettings = await this.getPartnerPrivacySettings(
      requestContext.authenticatedPartner.partnerId,
    );
    const address = await this.readSensitiveInput({
      plainValue: confirmRecipientDto.address,
      encryptedValue: confirmRecipientDto.addressEncrypted,
      loadEncryptedSubmissionPolicy,
      fieldLabel: 'Address',
      maxLength: 200,
    });
    const lookupInput = this.normalizeConfirmInput({
      ...confirmRecipientDto,
      address,
    });
    const requestFingerprint = this.buildRequestFingerprint({
      queryType: QueryType.CONFIRM_ADDRESS,
      platformNormalized: lookupInput.platformNormalized,
      recipientIdentifierNormalized: '',
      chainNormalized: lookupInput.chainNormalized,
      assetCodeNormalized: lookupInput.assetCodeNormalized,
      assetSymbolNormalized: lookupInput.assetSymbolNormalized,
      providedAddressNormalized: lookupInput.addressNormalized,
    });
    const idempotentResponse = await this.getStoredConfirmResponse({
      partnerId: requestContext.authenticatedPartner.partnerId,
      environment: requestContext.authenticatedPartner.environment,
      idempotencyKey: requestContext.idempotencyKey,
      requestFingerprint,
    });

    if (idempotentResponse) {
      return idempotentResponse;
    }

    const retentionExpiresAt = this.buildRetentionExpiresAt(
      requesterPrivacySettings,
    );

    const lookupDecision =
      await this.requestHardeningService.evaluateResolutionLookup({
        partnerId: requestContext.authenticatedPartner.partnerId,
        queryType: QueryType.CONFIRM_ADDRESS,
        providedAddressNormalized: lookupInput.addressNormalized,
      });

    if (!lookupDecision.allowed) {
      await this.blockResolutionLookup({
        authenticatedPartner: requestContext.authenticatedPartner,
        queryType: QueryType.CONFIRM_ADDRESS,
        recipientIdentifier:
          lookupInput.platformInput ?? 'Address-first lookup',
        recipientIdentifierNormalized: '',
        platformInput: lookupInput.platformInput,
        chainInput: lookupInput.chainInput,
        assetInput: lookupInput.assetInput,
        providedAddressRaw: lookupInput.addressInput,
        providedAddressNormalized: lookupInput.addressNormalized,
        lookupDecision,
        usageSource: requestContext.usageSource,
      });
    }

    const lookup = await this.lookupRecipientConfirmation(
      lookupInput,
      requestContext.authenticatedPartner.environment,
    );
    const response: ConfirmResponse = {
      lookupDirection: 'REVERSE_LOOKUP',
      disclosureMode: lookup.disclosureMode ?? 'VERIFICATION_ONLY',
      confirmed: lookup.verified,
      verified: lookup.verified,
      recipientDisplayName: lookup.recipientDisplayName ?? null,
      platform: lookup.platform ?? null,
      chain: lookup.chain ?? null,
      asset: lookup.asset ?? null,
      expiresAt: lookup.expiresAt ?? null,
      riskLevel: lookup.riskLevel,
      flags: lookup.flags,
      recommendation: lookup.recommendation,
      candidatePlatforms: lookup.candidatePlatforms ?? [],
      requiresPlatformSelection: lookup.requiresPlatformSelection ?? false,
    };

    try {
      await this.recordResolutionRequest({
        queryType: QueryType.CONFIRM_ADDRESS,
        requesterPartnerId: requestContext.authenticatedPartner.partnerId,
        environment: requestContext.authenticatedPartner.environment,
        recipientIdentifier:
          lookup.recipientDisplayName ??
          lookupInput.platformInput ??
          'Address-first lookup',
        recipientIdentifierNormalized: '',
        platformInput: lookupInput.platformInput,
        chainInput: lookupInput.chainInput,
        assetInput: lookupInput.assetInput,
        address: lookupInput.addressInput,
        normalizedAddress: lookupInput.addressNormalized,
        idempotencyKey: requestContext.idempotencyKey,
        requestFingerprint,
        retentionExpiresAt,
        responseData: response,
        metadata: {
          lookupDirection: response.lookupDirection,
          disclosureMode: response.disclosureMode,
          platform: response.platform ?? lookupInput.platformNormalized,
        },
        usageSource: requestContext.usageSource,
        lookup,
      });
    } catch (error: unknown) {
      const concurrentIdempotentResponse = await this.getStoredConfirmResponse({
        partnerId: requestContext.authenticatedPartner.partnerId,
        environment: requestContext.authenticatedPartner.environment,
        idempotencyKey: requestContext.idempotencyKey,
        requestFingerprint,
      });

      if (concurrentIdempotentResponse && this.isUniqueConstraintError(error)) {
        return concurrentIdempotentResponse;
      }

      throw error;
    }

    return response;
  }

  async verify(
    verifyDestinationDto: VerifyDestinationDto,
    requestContext: ResolutionRequestContext,
  ): Promise<VerifyResponse> {
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        requestContext.authenticatedPartner.partnerId,
      );
    const requesterPrivacySettings = await this.getPartnerPrivacySettings(
      requestContext.authenticatedPartner.partnerId,
    );
    const recipientIdentifier = await this.readSensitiveInput({
      plainValue: verifyDestinationDto.recipientIdentifier,
      encryptedValue: verifyDestinationDto.recipientIdentifierEncrypted,
      loadEncryptedSubmissionPolicy,
      fieldLabel: 'Recipient identifier',
      maxLength: 128,
    });
    const address = await this.readSensitiveInput({
      plainValue: verifyDestinationDto.address,
      encryptedValue: verifyDestinationDto.addressEncrypted,
      loadEncryptedSubmissionPolicy,
      fieldLabel: 'Address',
      maxLength: 200,
    });
    const lookupInput = this.normalizeLookupInput(
      recipientIdentifier,
      verifyDestinationDto.chain,
      verifyDestinationDto.asset,
    );
    const normalizedAddress = this.normalizationService.normalizeAddress(
      lookupInput.chainNormalized,
      address,
    );
    const requestFingerprint = this.buildRequestFingerprint({
      queryType: QueryType.VERIFY_ADDRESS,
      platformNormalized: null,
      recipientIdentifierNormalized: lookupInput.recipientIdentifierNormalized,
      chainNormalized: lookupInput.chainNormalized,
      assetCodeNormalized: lookupInput.assetCodeNormalized,
      assetSymbolNormalized: lookupInput.assetSymbolNormalized,
      providedAddressNormalized: normalizedAddress,
    });
    const idempotentResponse = await this.getStoredVerifyResponse({
      partnerId: requestContext.authenticatedPartner.partnerId,
      environment: requestContext.authenticatedPartner.environment,
      idempotencyKey: requestContext.idempotencyKey,
      requestFingerprint,
    });

    if (idempotentResponse) {
      return idempotentResponse;
    }

    const coverageDecision = await this.coverageService.evaluatePaymentCoverage(
      {
        chain: lookupInput.chainNormalized,
        asset: lookupInput.assetSymbolNormalized,
        rail: 'GENERIC',
      },
    );
    const retentionExpiresAt = this.buildRetentionExpiresAt(
      requesterPrivacySettings,
    );

    if (coverageDecision.blocking) {
      const response =
        this.buildCoverageBlockedVerifyResponse(coverageDecision);

      try {
        await this.recordResolutionRequest({
          queryType: QueryType.VERIFY_ADDRESS,
          requesterPartnerId: requestContext.authenticatedPartner.partnerId,
          environment: requestContext.authenticatedPartner.environment,
          recipientIdentifier: lookupInput.recipientIdentifierInput,
          recipientIdentifierNormalized:
            lookupInput.recipientIdentifierNormalized,
          platformInput: null,
          chainInput: lookupInput.chainInput,
          assetInput: lookupInput.assetInput,
          address,
          normalizedAddress,
          idempotencyKey: requestContext.idempotencyKey,
          requestFingerprint,
          retentionExpiresAt,
          responseData: response,
          metadata: {
            lookupDirection: response.lookupDirection,
            disclosureMode: response.disclosureMode,
            platform: response.platform,
            resolutionContext: 'RECIPIENT_CONTEXT',
            coverageDecision,
          },
          usageSource: requestContext.usageSource,
          lookup: {
            outcome: ResolutionOutcome.UNVERIFIED,
            riskLevel: response.riskLevel,
            recommendation: response.recommendation,
            flags: response.flags,
            verified: false,
            disclosureMode: response.disclosureMode,
          },
        });
      } catch (error: unknown) {
        const concurrentIdempotentResponse = await this.getStoredVerifyResponse(
          {
            partnerId: requestContext.authenticatedPartner.partnerId,
            environment: requestContext.authenticatedPartner.environment,
            idempotencyKey: requestContext.idempotencyKey,
            requestFingerprint,
          },
        );

        if (
          concurrentIdempotentResponse &&
          this.isUniqueConstraintError(error)
        ) {
          return concurrentIdempotentResponse;
        }

        throw error;
      }

      return response;
    }

    const lookupDecision =
      await this.requestHardeningService.evaluateResolutionLookup({
        partnerId: requestContext.authenticatedPartner.partnerId,
        queryType: QueryType.VERIFY_ADDRESS,
        recipientIdentifierNormalized:
          lookupInput.recipientIdentifierNormalized,
      });

    if (!lookupDecision.allowed) {
      await this.blockResolutionLookup({
        authenticatedPartner: requestContext.authenticatedPartner,
        queryType: QueryType.VERIFY_ADDRESS,
        recipientIdentifier: lookupInput.recipientIdentifierInput,
        recipientIdentifierNormalized:
          lookupInput.recipientIdentifierNormalized,
        platformInput: null,
        chainInput: lookupInput.chainInput,
        assetInput: lookupInput.assetInput,
        providedAddressRaw: address,
        providedAddressNormalized: normalizedAddress,
        lookupDecision,
        usageSource: requestContext.usageSource,
      });
    }

    const lookup = await this.lookupVerifiedDestination(
      lookupInput,
      requestContext.authenticatedPartner.environment,
    );
    const flags = [...lookup.flags];
    let riskLevel = lookup.riskLevel;
    let recommendation = lookup.recommendation;
    let match = false;

    if (lookup.address) {
      const normalizedResolvedAddress =
        this.normalizationService.normalizeAddress(
          lookupInput.chainNormalized,
          lookup.address,
        );

      match = normalizedAddress === normalizedResolvedAddress;

      if (!match) {
        flags.push(RiskSignalKind.ADDRESS_MISMATCH);
        riskLevel = RiskLevel.HIGH;
        recommendation = 'do_not_send';

        if (
          this.normalizationService.addressLooksLikeReference(
            normalizedAddress,
            normalizedResolvedAddress,
          )
        ) {
          flags.push(RiskSignalKind.ADDRESS_LOOKALIKE);
        }
      }
    }

    const response: VerifyResponse = {
      lookupDirection: 'TRANSFER_VERIFICATION',
      disclosureMode: lookup.disclosureMode ?? 'VERIFICATION_ONLY',
      match,
      verified: lookup.verified && match,
      recipientDisplayName: lookup.recipientDisplayName ?? null,
      platform: lookup.platform ?? null,
      riskLevel,
      flags,
      recommendation,
      coverageDecision,
    };

    try {
      await this.recordResolutionRequest({
        queryType: QueryType.VERIFY_ADDRESS,
        requesterPartnerId: requestContext.authenticatedPartner.partnerId,
        environment: requestContext.authenticatedPartner.environment,
        recipientIdentifier: lookupInput.recipientIdentifierInput,
        recipientIdentifierNormalized:
          lookupInput.recipientIdentifierNormalized,
        platformInput: null,
        chainInput: lookupInput.chainInput,
        assetInput: lookupInput.assetInput,
        address,
        normalizedAddress,
        idempotencyKey: requestContext.idempotencyKey,
        requestFingerprint,
        retentionExpiresAt,
        responseData: response,
        metadata: {
          lookupDirection: response.lookupDirection,
          disclosureMode: response.disclosureMode,
          platform: response.platform,
          resolutionContext: 'RECIPIENT_CONTEXT',
          coverageDecision,
        },
        usageSource: requestContext.usageSource,
        lookup: {
          ...lookup,
          outcome: match ? lookup.outcome : ResolutionOutcome.MISMATCH,
          riskLevel,
          recommendation,
          flags,
        },
      });
    } catch (error: unknown) {
      const concurrentIdempotentResponse = await this.getStoredVerifyResponse({
        partnerId: requestContext.authenticatedPartner.partnerId,
        environment: requestContext.authenticatedPartner.environment,
        idempotencyKey: requestContext.idempotencyKey,
        requestFingerprint,
      });

      if (concurrentIdempotentResponse && this.isUniqueConstraintError(error)) {
        return concurrentIdempotentResponse;
      }

      throw error;
    }

    return response;
  }

  private buildCoverageBlockedVerifyResponse(
    coverageDecision: CoverageDecision,
  ): VerifyResponse {
    return {
      lookupDirection: 'TRANSFER_VERIFICATION',
      disclosureMode: 'VERIFICATION_ONLY',
      match: false,
      verified: false,
      recipientDisplayName: null,
      platform: null,
      riskLevel: RiskLevel.HIGH,
      flags: [RiskSignalKind.UNSUPPORTED_ASSET_NETWORK],
      recommendation: coverageDecision.status,
      coverageDecision,
    };
  }

  async batchVerify(
    batchVerifyDto: BatchVerifyDto,
    requestContext: ResolutionRequestContext,
  ): Promise<BatchVerifyResponse> {
    const loadEncryptedSubmissionPolicy =
      this.createEncryptedSubmissionPolicyLoader(
        requestContext.authenticatedPartner.partnerId,
      );
    const configuredMaxRows = this.configService.get(
      'RESOLUTION_BATCH_MAX_ROWS',
      {
        infer: true,
      },
    );

    if (batchVerifyDto.rows.length === 0) {
      throw new BadRequestException(
        'At least one batch verification row is required.',
      );
    }

    if (batchVerifyDto.rows.length > configuredMaxRows) {
      throw new BadRequestException(
        `Batch verification supports at most ${configuredMaxRows} rows.`,
      );
    }

    const lookupMode = this.readBatchLookupMode(batchVerifyDto.lookupMode);
    this.assertBatchLookupRequirements(batchVerifyDto, lookupMode);
    const requesterPrivacySettings = await this.getPartnerPrivacySettings(
      requestContext.authenticatedPartner.partnerId,
    );
    const normalizedChain = this.normalizationService.normalizeChain(
      batchVerifyDto.chain,
    );
    const normalizedAssetSymbol =
      this.normalizationService.normalizeAssetSymbol(batchVerifyDto.asset);
    const startedAt = Date.now();
    const batchRun = await this.prismaService.resolutionBatchRun.create({
      data: {
        partnerId: requestContext.authenticatedPartner.partnerId,
        environment: requestContext.authenticatedPartner.environment,
        requestedByUserId: requestContext.authenticatedPartner.partnerUserId,
        inputFormat: batchVerifyDto.inputFormat,
        chainInput: normalizedChain,
        assetInput: normalizedAssetSymbol,
        stopOnFirstHighRisk: batchVerifyDto.stopOnFirstHighRisk ?? false,
        requireExactAttestedMatch:
          batchVerifyDto.requireExactAttestedMatch ?? true,
        rowCount: batchVerifyDto.rows.length,
      },
      select: {
        id: true,
      },
    });
    const retentionExpiresAt = this.buildRetentionExpiresAt(
      requesterPrivacySettings,
    );

    const rows: BatchVerifyRowResponse[] = [];
    let verifiedRows = 0;
    let warningRows = 0;
    let blockedRows = 0;
    let unsupportedRows = 0;

    for (const [index, row] of batchVerifyDto.rows.entries()) {
      let rowResponse: BatchVerifyRowResponse;
      let recordedOutcome: ResolutionOutcome = ResolutionOutcome.ERROR;
      let recordedRiskLevel: RiskLevel = RiskLevel.HIGH;
      let recordedFlags: RiskSignalKind[] = [RiskSignalKind.ADDRESS_MISMATCH];
      let recordedRecommendation = 'invalid_request';
      let requestId = '' as string;
      let rowAddressInput =
        row.address?.trim() ||
        (row.addressEncrypted ? '[encrypted address]' : '');
      let rowRecipientIdentifierInput =
        row.recipientIdentifier?.trim() ||
        (row.recipientIdentifierEncrypted
          ? '[encrypted recipient identifier]'
          : null);

      try {
        const rowLookupMode = this.resolveBatchRowLookupMode(
          lookupMode,
          row.lookupMode,
        );
        rowAddressInput = await this.readSensitiveInput({
          plainValue: row.address,
          encryptedValue: row.addressEncrypted,
          loadEncryptedSubmissionPolicy,
          fieldLabel: `Batch row ${index + 1} address`,
          maxLength: 200,
        });

        if (rowLookupMode === 'BY_RECIPIENT') {
          rowRecipientIdentifierInput = await this.readSensitiveInput({
            plainValue: row.recipientIdentifier,
            encryptedValue: row.recipientIdentifierEncrypted,
            loadEncryptedSubmissionPolicy,
            fieldLabel: `Batch row ${index + 1} recipient identifier`,
            maxLength: 160,
          });

          const evaluation = await this.evaluateVerifyLookup(
            rowRecipientIdentifierInput,
            batchVerifyDto.chain,
            batchVerifyDto.asset,
            rowAddressInput,
            requestContext.authenticatedPartner.environment,
          );
          const requestFingerprint = this.buildRequestFingerprint({
            queryType: QueryType.BATCH_VERIFY,
            platformNormalized: null,
            recipientIdentifierNormalized:
              evaluation.lookupInput.recipientIdentifierNormalized,
            chainNormalized: evaluation.lookupInput.chainNormalized,
            assetCodeNormalized: evaluation.lookupInput.assetCodeNormalized,
            assetSymbolNormalized: evaluation.lookupInput.assetSymbolNormalized,
            providedAddressNormalized: evaluation.normalizedAddress,
          });

          const request = await this.recordResolutionRequest({
            queryType: QueryType.BATCH_VERIFY,
            requesterPartnerId: requestContext.authenticatedPartner.partnerId,
            environment: requestContext.authenticatedPartner.environment,
            resolutionBatchRunId: batchRun.id,
            recipientIdentifier: rowRecipientIdentifierInput,
            recipientIdentifierNormalized:
              evaluation.lookupInput.recipientIdentifierNormalized,
            platformInput: null,
            chainInput: batchVerifyDto.chain.trim(),
            assetInput: batchVerifyDto.asset.trim(),
            address: rowAddressInput,
            normalizedAddress: evaluation.normalizedAddress,
            idempotencyKey: null,
            requestFingerprint,
            retentionExpiresAt,
            responseData: evaluation.response,
            metadata: {
              lookupMode: rowLookupMode,
              lookupDirection: evaluation.response.lookupDirection,
              disclosureMode: evaluation.response.disclosureMode,
              platform: evaluation.response.platform,
            },
            lookup: evaluation.lookup,
          });

          const batchRowResponseData = {
            ...evaluation.response,
            lookupMode: rowLookupMode,
          } as Prisma.InputJsonObject;

          await this.prismaService.resolutionBatchRow.create({
            data: {
              batchRunId: batchRun.id,
              rowIndex: index,
              clientReference: row.clientReference?.trim() || null,
              recipientIdentifierInput: '',
              recipientIdentifierInputCiphertext: this.sealOptionalString(
                rowRecipientIdentifierInput,
              ),
              submittedAddressRaw: '',
              submittedAddressRawCiphertext:
                this.sealOptionalString(rowAddressInput),
              outcome: evaluation.lookup.outcome,
              riskLevel: evaluation.lookup.riskLevel,
              recommendation: evaluation.lookup.recommendation,
              flags: evaluation.lookup.flags,
              retentionExpiresAt,
              responseData: undefined,
              responseDataCiphertext: this.sealJsonValue(batchRowResponseData),
            },
          });

          rowResponse = {
            clientReference: row.clientReference?.trim() || null,
            lookupMode: rowLookupMode,
            platform: evaluation.response.platform,
            recipientIdentifier: rowRecipientIdentifierInput,
            submittedAddress: rowAddressInput,
            match: evaluation.response.match,
            verified: evaluation.response.verified,
            recipientDisplayName: evaluation.response.recipientDisplayName,
            disclosureMode: evaluation.response.disclosureMode,
            riskLevel: evaluation.response.riskLevel,
            flags: evaluation.response.flags,
            recommendation: evaluation.response.recommendation,
          };
          recordedOutcome = evaluation.lookup.outcome;
          recordedRiskLevel = evaluation.lookup.riskLevel;
          recordedFlags = evaluation.lookup.flags;
          recordedRecommendation = evaluation.lookup.recommendation;
          requestId = request.id;
        } else {
          const rowPlatformInput = row.platform?.trim();

          if (!rowPlatformInput) {
            throw new BadRequestException(
              'Address-based batch rows require a platform.',
            );
          }

          const evaluation = await this.evaluateConfirmLookup(
            rowPlatformInput,
            batchVerifyDto.chain,
            batchVerifyDto.asset,
            rowAddressInput,
            requestContext.authenticatedPartner.environment,
          );
          const requestFingerprint = this.buildRequestFingerprint({
            queryType: QueryType.BATCH_VERIFY,
            platformNormalized: evaluation.lookupInput.platformNormalized,
            recipientIdentifierNormalized: '',
            chainNormalized: evaluation.lookupInput.chainNormalized,
            assetCodeNormalized: evaluation.lookupInput.assetCodeNormalized,
            assetSymbolNormalized: evaluation.lookupInput.assetSymbolNormalized,
            providedAddressNormalized: evaluation.lookupInput.addressNormalized,
          });

          const request = await this.recordResolutionRequest({
            queryType: QueryType.BATCH_VERIFY,
            requesterPartnerId: requestContext.authenticatedPartner.partnerId,
            environment: requestContext.authenticatedPartner.environment,
            resolutionBatchRunId: batchRun.id,
            recipientIdentifier:
              evaluation.response.recipientDisplayName ?? rowPlatformInput,
            recipientIdentifierNormalized: '',
            platformInput: rowPlatformInput,
            chainInput: batchVerifyDto.chain.trim(),
            assetInput: batchVerifyDto.asset.trim(),
            address: rowAddressInput,
            normalizedAddress: evaluation.lookupInput.addressNormalized,
            idempotencyKey: null,
            requestFingerprint,
            retentionExpiresAt,
            responseData: evaluation.response,
            metadata: {
              lookupMode: rowLookupMode,
              lookupDirection: evaluation.response.lookupDirection,
              disclosureMode: evaluation.response.disclosureMode,
              platform: evaluation.response.platform,
            },
            lookup: evaluation.lookup,
          });

          const batchRowResponseData = {
            ...evaluation.response,
            lookupMode: rowLookupMode,
          } as Prisma.InputJsonObject;

          await this.prismaService.resolutionBatchRow.create({
            data: {
              batchRunId: batchRun.id,
              rowIndex: index,
              clientReference: row.clientReference?.trim() || null,
              recipientIdentifierInput: '',
              recipientIdentifierInputCiphertext:
                this.sealOptionalString(rowPlatformInput),
              submittedAddressRaw: '',
              submittedAddressRawCiphertext:
                this.sealOptionalString(rowAddressInput),
              outcome: evaluation.lookup.outcome,
              riskLevel: evaluation.lookup.riskLevel,
              recommendation: evaluation.lookup.recommendation,
              flags: evaluation.lookup.flags,
              retentionExpiresAt,
              responseData: undefined,
              responseDataCiphertext: this.sealJsonValue(batchRowResponseData),
            },
          });

          rowResponse = {
            clientReference: row.clientReference?.trim() || null,
            lookupMode: rowLookupMode,
            platform: evaluation.response.platform,
            recipientIdentifier: null,
            submittedAddress: rowAddressInput,
            match: evaluation.response.confirmed,
            verified: evaluation.response.verified,
            recipientDisplayName: evaluation.response.recipientDisplayName,
            disclosureMode: evaluation.response.disclosureMode,
            riskLevel: evaluation.response.riskLevel,
            flags: evaluation.response.flags,
            recommendation: evaluation.response.recommendation,
          };
          recordedOutcome = evaluation.lookup.outcome;
          recordedRiskLevel = evaluation.lookup.riskLevel;
          recordedFlags = evaluation.lookup.flags;
          recordedRecommendation = evaluation.lookup.recommendation;
          requestId = request.id;
        }
      } catch (error: unknown) {
        rowResponse = {
          clientReference: row.clientReference?.trim() || null,
          lookupMode: this.resolveBatchRowLookupMode(
            lookupMode,
            row.lookupMode,
          ),
          platform: row.platform?.trim() ?? null,
          recipientIdentifier: rowRecipientIdentifierInput,
          submittedAddress: rowAddressInput,
          match: false,
          verified: false,
          recipientDisplayName: null,
          disclosureMode: null,
          riskLevel: RiskLevel.HIGH,
          flags: [RiskSignalKind.ADDRESS_MISMATCH],
          recommendation:
            error instanceof Error ? error.message : 'invalid_request',
        };

        await this.prismaService.resolutionBatchRow.create({
          data: {
            batchRunId: batchRun.id,
            rowIndex: index,
            clientReference: row.clientReference?.trim() || null,
            recipientIdentifierInput: '',
            recipientIdentifierInputCiphertext: this.sealOptionalString(
              rowRecipientIdentifierInput || row.platform?.trim() || '',
            ),
            submittedAddressRaw: '',
            submittedAddressRawCiphertext:
              this.sealOptionalString(rowAddressInput),
            outcome: ResolutionOutcome.ERROR,
            riskLevel: RiskLevel.HIGH,
            recommendation:
              error instanceof Error ? error.message : 'invalid_request',
            flags: [RiskSignalKind.ADDRESS_MISMATCH],
            retentionExpiresAt,
            responseData: undefined,
            responseDataCiphertext: this.sealJsonValue(rowResponse),
          },
        });
      }

      rows.push(rowResponse);

      if (rowResponse.verified) {
        verifiedRows += 1;
      } else if (recordedRecommendation === 'unsupported_asset_network') {
        unsupportedRows += 1;
      } else if (
        recordedRiskLevel === RiskLevel.HIGH ||
        recordedRiskLevel === RiskLevel.CRITICAL
      ) {
        blockedRows += 1;
      } else {
        warningRows += 1;
      }

      await this.auditService.recordEvent({
        actorType: AuditActorType.PARTNER,
        actorPartnerId: requestContext.authenticatedPartner.partnerId,
        subjectPartnerId: requestContext.authenticatedPartner.partnerId,
        actorIdentifier: requestContext.authenticatedPartner.actorIdentifier,
        action: 'resolution.batch.row_processed',
        entityType: requestId ? 'ResolutionRequest' : 'ResolutionBatchRow',
        entityId: requestId || `${batchRun.id}:${index}`,
        summary: `Processed batch verification row ${index + 1}.`,
        metadata: {
          batchRunId: batchRun.id,
          rowIndex: index,
          recipientIdentifierBlindIndex: rowRecipientIdentifierInput
            ? this.buildIdentifierBlindIndex(
                this.normalizationService.normalizeIdentifier(
                  rowRecipientIdentifierInput,
                ),
              )
            : null,
          outcome: recordedOutcome,
          riskLevel: recordedRiskLevel,
          flags: recordedFlags,
        },
      });

      if (
        batchVerifyDto.stopOnFirstHighRisk &&
        (recordedRiskLevel === RiskLevel.HIGH ||
          recordedRiskLevel === RiskLevel.CRITICAL)
      ) {
        break;
      }
    }

    await this.prismaService.resolutionBatchRun.update({
      where: {
        id: batchRun.id,
      },
      data: {
        verifiedCount: verifiedRows,
        warningCount: warningRows,
        blockedCount: blockedRows,
        unsupportedCount: unsupportedRows,
        durationMs: Date.now() - startedAt,
        completedAt: new Date(),
      },
    });

    return {
      batchRunId: batchRun.id,
      inputFormat: batchVerifyDto.inputFormat,
      lookupMode,
      chain: batchVerifyDto.chain.trim(),
      asset: batchVerifyDto.asset.trim(),
      totalRows: rows.length,
      verifiedRows,
      warningRows,
      blockedRows,
      unsupportedRows,
      rows,
    };
  }

  async listResolutionLogs(
    partnerId: string,
    environment: PartnerEnvironment,
    params: Omit<ListResolutionLogsDto, 'limit'> & { limit: number },
  ) {
    const logs = await this.prismaService.resolutionRequest.findMany({
      where: {
        requesterPartnerId: partnerId,
        environment,
        queryType: params.queryType,
        outcome: params.outcome,
        riskLevel: params.riskLevel,
        ...(params.chain
          ? {
              chainInput: this.normalizationService.normalizeChain(
                params.chain,
              ),
            }
          : {}),
        ...(params.asset
          ? {
              assetInput: {
                in: [
                  this.normalizationService.normalizeAssetCode(params.asset),
                  this.normalizationService.normalizeAssetSymbol(params.asset),
                  params.asset.trim(),
                ],
              },
            }
          : {}),
        ...(params.recipientIdentifier
          ? {
              OR: [
                {
                  recipientIdentifierNormalizedBlindIndex:
                    this.buildIdentifierBlindIndex(
                      this.normalizationService.normalizeIdentifier(
                        params.recipientIdentifier,
                      ),
                    ),
                },
                {
                  recipientIdentifierNormalized:
                    this.normalizationService.normalizeIdentifier(
                      params.recipientIdentifier,
                    ),
                },
              ],
            }
          : {}),
        ...(params.platform
          ? {
              platformInput: this.normalizationService.normalizePartnerSlug(
                params.platform,
              ),
            }
          : {}),
      },
      orderBy: {
        requestedAt: 'desc',
      },
      take: params.limit,
      select: {
        id: true,
        queryType: true,
        recipientIdentifierInput: true,
        recipientIdentifierInputCiphertext: true,
        platformInput: true,
        chainInput: true,
        assetInput: true,
        providedAddressRaw: true,
        providedAddressRawCiphertext: true,
        outcome: true,
        riskLevel: true,
        recommendation: true,
        flags: true,
        requestedAt: true,
        respondedAt: true,
        metadata: true,
        metadataCiphertext: true,
        responseData: true,
        responseDataCiphertext: true,
      },
    });

    return logs.map((log) => {
      const metadata = this.readProtectedJsonValue(
        log.metadata,
        log.metadataCiphertext,
      );
      const responseData = this.readProtectedJsonValue(
        log.responseData,
        log.responseDataCiphertext,
      );

      return {
        id: log.id,
        queryType: log.queryType,
        recipientIdentifier: this.readProtectedString(
          log.recipientIdentifierInput,
          log.recipientIdentifierInputCiphertext,
        ),
        platform: log.platformInput,
        chain: log.chainInput,
        asset: log.assetInput,
        providedAddress: this.readProtectedString(
          log.providedAddressRaw,
          log.providedAddressRawCiphertext,
        ),
        outcome: log.outcome,
        riskLevel: log.riskLevel,
        recommendation: log.recommendation,
        flags: log.flags,
        lookupDirection: this.resolveLookupDirection(log.queryType, metadata),
        disclosureMode: this.readDisclosureMode(responseData, metadata),
        requestedAt: log.requestedAt.toISOString(),
        respondedAt: log.respondedAt?.toISOString() ?? null,
      };
    });
  }

  async getResolutionLog(
    partnerId: string,
    environment: PartnerEnvironment,
    requestId: string,
  ) {
    const log = await this.prismaService.resolutionRequest.findFirst({
      where: {
        id: requestId,
        requesterPartnerId: partnerId,
        environment,
      },
      include: {
        resolvedRecipient: {
          select: {
            id: true,
            externalRecipientId: true,
            displayName: true,
            displayNameCiphertext: true,
          },
        },
        resolvedIdentifier: {
          select: {
            id: true,
            rawValue: true,
            rawValueCiphertext: true,
            normalizedValue: true,
            kind: true,
          },
        },
        resolvedDestination: {
          select: {
            id: true,
            addressRaw: true,
            addressRawCiphertext: true,
            addressNormalized: true,
            memoValue: true,
            status: true,
          },
        },
        resolvedAttestation: {
          select: {
            id: true,
            attestationType: true,
            verificationStatus: true,
            issuedAt: true,
            expiresAt: true,
          },
        },
        riskSignals: {
          select: {
            kind: true,
            severity: true,
            details: true,
            createdAt: true,
          },
        },
      },
    });

    if (!log) {
      return null;
    }

    const metadata = this.readProtectedJsonValue(
      log.metadata,
      log.metadataCiphertext,
    );
    const responseData = this.readProtectedJsonValue(
      log.responseData,
      log.responseDataCiphertext,
    );

    return {
      id: log.id,
      queryType: log.queryType,
      recipientIdentifierInput: this.readProtectedString(
        log.recipientIdentifierInput,
        log.recipientIdentifierInputCiphertext,
      ),
      recipientIdentifierNormalized: log.recipientIdentifierNormalized,
      platformInput: log.platformInput,
      chainInput: log.chainInput,
      assetInput: log.assetInput,
      providedAddressRaw: this.readProtectedString(
        log.providedAddressRaw,
        log.providedAddressRawCiphertext,
      ),
      providedAddressNormalized: log.providedAddressNormalized,
      outcome: log.outcome,
      riskLevel: log.riskLevel,
      recommendation: log.recommendation,
      flags: log.flags,
      requestedAt: log.requestedAt.toISOString(),
      respondedAt: log.respondedAt?.toISOString() ?? null,
      lookupDirection: this.resolveLookupDirection(log.queryType, metadata),
      disclosureMode: this.readDisclosureMode(responseData, metadata),
      responseData,
      metadata,
      resolvedRecipient: log.resolvedRecipient
        ? {
            id: log.resolvedRecipient.id,
            externalRecipientId: log.resolvedRecipient.externalRecipientId,
            displayName: this.readProtectedString(
              log.resolvedRecipient.displayName,
              log.resolvedRecipient.displayNameCiphertext,
            ),
          }
        : null,
      resolvedIdentifier: log.resolvedIdentifier
        ? {
            id: log.resolvedIdentifier.id,
            rawValue: this.readProtectedString(
              log.resolvedIdentifier.rawValue,
              log.resolvedIdentifier.rawValueCiphertext,
            ),
            normalizedValue: log.resolvedIdentifier.normalizedValue,
            kind: log.resolvedIdentifier.kind,
          }
        : null,
      resolvedDestination: log.resolvedDestination
        ? {
            id: log.resolvedDestination.id,
            addressRaw: this.readProtectedString(
              log.resolvedDestination.addressRaw,
              log.resolvedDestination.addressRawCiphertext,
            ),
            addressNormalized: log.resolvedDestination.addressNormalized,
            memoValue: log.resolvedDestination.memoValue,
            status: log.resolvedDestination.status,
          }
        : null,
      resolvedAttestation: log.resolvedAttestation
        ? {
            ...log.resolvedAttestation,
            issuedAt: log.resolvedAttestation.issuedAt.toISOString(),
            expiresAt: log.resolvedAttestation.expiresAt?.toISOString() ?? null,
          }
        : null,
      riskSignals: log.riskSignals.map((signal) => ({
        kind: signal.kind,
        severity: signal.severity,
        details: signal.details,
        createdAt: signal.createdAt.toISOString(),
      })),
    };
  }

  async cleanupHistoricalResolutionRequests(
    retentionMs: number,
  ): Promise<number> {
    const cutoff = new Date(Date.now() - retentionMs);
    const now = new Date();
    const deletedBatchRows =
      await this.prismaService.resolutionBatchRow.deleteMany({
        where: {
          OR: [
            {
              retentionExpiresAt: {
                lte: now,
              },
            },
            {
              retentionExpiresAt: null,
              createdAt: {
                lt: cutoff,
              },
            },
          ],
        },
      });
    const deletedRequests =
      await this.prismaService.resolutionRequest.deleteMany({
        where: {
          OR: [
            {
              retentionExpiresAt: {
                lte: now,
              },
            },
            {
              retentionExpiresAt: null,
              requestedAt: {
                lt: cutoff,
              },
            },
          ],
        },
      });

    return deletedBatchRows.count + deletedRequests.count;
  }

  private async readSensitiveInput(params: {
    plainValue: string | null | undefined;
    encryptedValue: EncryptedFieldDto | null | undefined;
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>;
    fieldLabel: string;
    maxLength: number;
  }): Promise<string> {
    const plainValue = params.plainValue?.trim() || null;

    if (plainValue && params.encryptedValue) {
      throw new BadRequestException(
        `${params.fieldLabel} must be submitted either as plaintext or encrypted, not both.`,
      );
    }

    if (!plainValue && !params.encryptedValue) {
      throw new BadRequestException(`${params.fieldLabel} is required.`);
    }

    const value = params.encryptedValue
      ? await this.openEncryptedSensitiveInput(
          params.encryptedValue,
          await params.loadEncryptedSubmissionPolicy(),
          params.fieldLabel,
        )
      : plainValue;

    if (!value || value.trim().length === 0) {
      throw new BadRequestException(`${params.fieldLabel} is required.`);
    }

    const trimmedValue = value.trim();

    if (trimmedValue.length > params.maxLength) {
      throw new BadRequestException(
        `${params.fieldLabel} must be at most ${params.maxLength} characters.`,
      );
    }

    return trimmedValue;
  }

  private openEncryptedSensitiveInput(
    encryptedValue: EncryptedFieldDto,
    encryptedSubmissionPolicy: PartnerEncryptedSubmissionPolicy,
    fieldLabel: string,
  ): Promise<string> {
    return this.encryptedSubmissionService.openField(
      encryptedValue,
      encryptedSubmissionPolicy,
      fieldLabel,
    );
  }

  private normalizeLookupInput(
    recipientIdentifier: string,
    chain: string,
    asset: string,
  ): NormalizedLookupInput {
    const recipientIdentifierInput = recipientIdentifier.trim();
    const chainInput = chain.trim();
    const assetInput = asset.trim();

    return {
      recipientIdentifierInput,
      recipientIdentifierNormalized:
        this.normalizationService.normalizeIdentifier(recipientIdentifierInput),
      chainInput,
      chainNormalized: this.normalizationService.normalizeChain(chainInput),
      assetInput,
      assetCodeNormalized:
        this.normalizationService.normalizeAssetCode(assetInput),
      assetSymbolNormalized:
        this.normalizationService.normalizeAssetSymbol(assetInput),
    };
  }

  private normalizeConfirmInput(
    confirmRecipientDto: Pick<
      ConfirmRecipientDto,
      'platform' | 'chain' | 'asset'
    > & {
      address: string;
    },
  ): NormalizedConfirmInput {
    const platformInput = confirmRecipientDto.platform?.trim() || null;
    const chainInput = confirmRecipientDto.chain.trim();
    const assetInput = confirmRecipientDto.asset.trim();
    const addressInput = confirmRecipientDto.address.trim();

    const platformNormalized = platformInput
      ? this.normalizationService.normalizePartnerSlug(platformInput)
      : null;
    const chainNormalized =
      this.normalizationService.normalizeChain(chainInput);

    return {
      platformInput,
      platformNormalized,
      chainInput,
      chainNormalized,
      assetInput,
      assetCodeNormalized:
        this.normalizationService.normalizeAssetCode(assetInput),
      assetSymbolNormalized:
        this.normalizationService.normalizeAssetSymbol(assetInput),
      addressInput,
      addressNormalized: this.normalizationService.normalizeAddress(
        chainNormalized,
        addressInput,
      ),
    };
  }

  private async findAssetNetworkForLookup(params: {
    chainNormalized: string;
    assetCodeNormalized: string;
    assetSymbolNormalized: string;
  }) {
    return this.prismaService.assetNetwork.findFirst({
      where: {
        chain: {
          slug: params.chainNormalized,
          isActive: true,
        },
        isActive: true,
        asset: {
          OR: [
            { code: params.assetCodeNormalized },
            { symbol: params.assetSymbolNormalized },
          ],
        },
      },
      include: {
        asset: true,
        chain: true,
      },
    });
  }

  private async lookupVerifiedDestination(
    lookupInput: NormalizedLookupInput,
    environment: PartnerEnvironment,
  ): Promise<LookupResult> {
    const identifier = await this.recipientsService.findResolvableIdentifier(
      lookupInput.recipientIdentifierNormalized,
      environment,
    );

    if (!identifier) {
      return {
        outcome: ResolutionOutcome.NO_MATCH,
        riskLevel: RiskLevel.HIGH,
        recommendation: 'recipient_not_found',
        flags: [RiskSignalKind.IDENTIFIER_MISMATCH],
        verified: false,
        disclosureMode: 'VERIFICATION_ONLY',
      };
    }

    const ownerPrivacySettings = await this.getPartnerPrivacySettings(
      identifier.recipient.partner.id,
    );
    const disclosure = this.applyDisclosurePolicy(
      ownerPrivacySettings,
      this.readProtectedString(
        identifier.recipient.displayName,
        identifier.recipient.displayNameCiphertext,
      ) ??
        this.readProtectedString(
          identifier.rawValue,
          identifier.rawValueCiphertext,
        ) ??
        identifier.recipient.externalRecipientId,
    );

    const assetNetwork = await this.findAssetNetworkForLookup({
      chainNormalized: lookupInput.chainNormalized,
      assetCodeNormalized: lookupInput.assetCodeNormalized,
      assetSymbolNormalized: lookupInput.assetSymbolNormalized,
    });

    if (!assetNetwork) {
      return {
        outcome: ResolutionOutcome.UNVERIFIED,
        riskLevel: RiskLevel.HIGH,
        recommendation: 'unsupported_asset_network',
        flags: [RiskSignalKind.UNSUPPORTED_ASSET_NETWORK],
        verified: false,
        recipientDisplayName: disclosure.recipientDisplayName,
        platform: identifier.recipient.partner.slug,
        disclosureMode: disclosure.disclosureMode,
      };
    }

    const destinations = await this.recipientsService.getActiveDestinations({
      recipientId: identifier.recipientId,
      environment,
      assetNetworkId: assetNetwork.id,
      now: new Date(),
    });

    if (destinations.length === 0) {
      return {
        outcome: ResolutionOutcome.UNVERIFIED,
        riskLevel: RiskLevel.HIGH,
        recommendation: 'no_verified_destination',
        flags: [RiskSignalKind.ADDRESS_NOT_ATTESTED],
        verified: false,
        recipientDisplayName: disclosure.recipientDisplayName,
        platform: identifier.recipient.partner.slug,
        disclosureMode: disclosure.disclosureMode,
      };
    }

    if (destinations.length > 1) {
      return {
        outcome: ResolutionOutcome.AMBIGUOUS,
        riskLevel: RiskLevel.CRITICAL,
        recommendation: 'manual_review_required',
        flags: [RiskSignalKind.MULTIPLE_ACTIVE_DESTINATIONS],
        verified: false,
        recipientDisplayName: disclosure.recipientDisplayName,
        platform: identifier.recipient.partner.slug,
        disclosureMode: disclosure.disclosureMode,
      };
    }

    const destination = destinations[0];
    const latestAttestation = await this.prismaService.attestation.findFirst({
      where: {
        destinationId: destination.id,
        environment,
        verificationStatus: VerificationStatus.VERIFIED,
      },
      orderBy: {
        issuedAt: 'desc',
      },
    });

    return {
      outcome: ResolutionOutcome.RESOLVED,
      riskLevel: RiskLevel.LOW,
      recommendation: 'safe_to_send',
      flags: [],
      verified: true,
      recipientDisplayName: disclosure.recipientDisplayName,
      platform: identifier.recipient.partner.slug,
      address:
        this.readProtectedString(
          destination.addressRaw,
          destination.addressRawCiphertext,
        ) ?? '',
      chain: assetNetwork.chain.slug,
      asset: assetNetwork.asset.symbol,
      expiresAt: destination.expiresAt?.toISOString() ?? null,
      recipientId: identifier.recipientId,
      identifierId: identifier.id,
      destinationId: destination.id,
      attestationId: latestAttestation?.id,
      disclosureMode: disclosure.disclosureMode,
    };
  }

  private async lookupRecipientConfirmation(
    lookupInput: NormalizedConfirmInput,
    environment: PartnerEnvironment,
  ): Promise<LookupResult> {
    const assetNetwork = await this.findAssetNetworkForLookup({
      chainNormalized: lookupInput.chainNormalized,
      assetCodeNormalized: lookupInput.assetCodeNormalized,
      assetSymbolNormalized: lookupInput.assetSymbolNormalized,
    });

    if (!assetNetwork) {
      return {
        outcome: ResolutionOutcome.UNVERIFIED,
        riskLevel: RiskLevel.HIGH,
        recommendation: 'unsupported_asset_network',
        flags: [RiskSignalKind.UNSUPPORTED_ASSET_NETWORK],
        verified: false,
        platform: lookupInput.platformNormalized,
        chain: lookupInput.chainNormalized,
        asset: lookupInput.assetSymbolNormalized,
        disclosureMode: 'VERIFICATION_ONLY',
        candidatePlatforms: [],
        requiresPlatformSelection: false,
      };
    }

    const now = new Date();
    const addressBlindIndex = buildBlindIndex(
      lookupInput.addressNormalized,
      this.configService.get('BLIND_INDEX_MASTER_SECRET', {
        infer: true,
      }),
    );
    const destinations = await this.prismaService.recipientDestination.findMany(
      {
        where: {
          AND: [
            {
              OR: [
                {
                  addressNormalizedBlindIndex: addressBlindIndex,
                },
                {
                  addressNormalized: lookupInput.addressNormalized,
                },
              ],
            },
            {
              OR: [
                {
                  expiresAt: null,
                },
                {
                  expiresAt: {
                    gt: now,
                  },
                },
              ],
            },
          ],
          assetNetworkId: assetNetwork.id,
          environment,
          status: DestinationStatus.ACTIVE,
          effectiveFrom: {
            lte: now,
          },
          recipient: {
            partner: {
              ...(lookupInput.platformNormalized
                ? {
                    slug: lookupInput.platformNormalized,
                  }
                : {
                    isDirectoryListed: true,
                  }),
            },
          },
        },
        include: {
          recipient: {
            include: {
              partner: true,
              identifiers: {
                orderBy: [{ isPrimary: 'desc' }, { updatedAt: 'desc' }],
                take: 1,
              },
            },
          },
        },
        orderBy: [{ isDefault: 'desc' }, { lastAttestedAt: 'desc' }],
      },
    );

    const activeDestinations = destinations.filter(
      (destination) =>
        destination.recipient.status === RecipientStatus.ACTIVE &&
        destination.recipient.partner.status === PartnerStatus.ACTIVE,
    );

    if (activeDestinations.length === 0) {
      return {
        outcome: ResolutionOutcome.NO_MATCH,
        riskLevel: RiskLevel.HIGH,
        recommendation: 'address_not_confirmed',
        flags: [RiskSignalKind.ADDRESS_NOT_ATTESTED],
        verified: false,
        platform: lookupInput.platformNormalized,
        chain: assetNetwork.chain.slug,
        asset: assetNetwork.asset.symbol,
        disclosureMode: 'VERIFICATION_ONLY',
        candidatePlatforms: [],
        requiresPlatformSelection: false,
      };
    }

    const candidatePlatforms = Array.from(
      new Map(
        activeDestinations.map((destination) => [
          destination.recipient.partner.id,
          {
            id: destination.recipient.partner.id,
            slug: destination.recipient.partner.slug,
            displayName: destination.recipient.partner.displayName,
          },
        ]),
      ).values(),
    ).sort((left, right) =>
      left.displayName.localeCompare(right.displayName, 'en'),
    );

    if (activeDestinations.length > 1) {
      if (!lookupInput.platformNormalized && candidatePlatforms.length > 1) {
        return {
          outcome: ResolutionOutcome.AMBIGUOUS,
          riskLevel: RiskLevel.HIGH,
          recommendation: 'select_platform',
          flags: [RiskSignalKind.MULTIPLE_ACTIVE_DESTINATIONS],
          verified: false,
          platform: null,
          chain: assetNetwork.chain.slug,
          asset: assetNetwork.asset.symbol,
          disclosureMode: 'VERIFICATION_ONLY',
          candidatePlatforms,
          requiresPlatformSelection: true,
        };
      }

      return {
        outcome: ResolutionOutcome.AMBIGUOUS,
        riskLevel: RiskLevel.CRITICAL,
        recommendation: 'manual_review_required',
        flags: [RiskSignalKind.MULTIPLE_ACTIVE_DESTINATIONS],
        verified: false,
        platform:
          lookupInput.platformNormalized ?? candidatePlatforms[0]?.slug ?? null,
        chain: assetNetwork.chain.slug,
        asset: assetNetwork.asset.symbol,
        disclosureMode: 'VERIFICATION_ONLY',
        candidatePlatforms,
        requiresPlatformSelection: false,
      };
    }

    const destination = activeDestinations[0];
    const primaryIdentifier = destination.recipient.identifiers[0] ?? null;
    const latestAttestation = await this.prismaService.attestation.findFirst({
      where: {
        destinationId: destination.id,
        environment,
        verificationStatus: VerificationStatus.VERIFIED,
      },
      orderBy: {
        issuedAt: 'desc',
      },
    });
    const recipientDisplayName =
      this.readProtectedString(
        destination.recipient.displayName,
        destination.recipient.displayNameCiphertext,
      ) ??
      this.readProtectedString(
        primaryIdentifier?.rawValue,
        primaryIdentifier?.rawValueCiphertext,
      ) ??
      destination.recipient.externalRecipientId;
    const ownerPrivacySettings = await this.getPartnerPrivacySettings(
      destination.recipient.partner.id,
    );
    const disclosure = this.applyDisclosurePolicy(
      ownerPrivacySettings,
      recipientDisplayName,
    );

    return {
      outcome: ResolutionOutcome.RESOLVED,
      riskLevel: RiskLevel.LOW,
      recommendation: 'safe_to_send',
      flags: [],
      verified: true,
      recipientDisplayName: disclosure.recipientDisplayName,
      platform: destination.recipient.partner.slug,
      chain: assetNetwork.chain.slug,
      asset: assetNetwork.asset.symbol,
      expiresAt: destination.expiresAt?.toISOString() ?? null,
      recipientId: destination.recipientId,
      identifierId: primaryIdentifier?.id,
      destinationId: destination.id,
      attestationId: latestAttestation?.id,
      disclosureMode: disclosure.disclosureMode,
      candidatePlatforms: [],
      requiresPlatformSelection: false,
    };
  }

  private async evaluateVerifyLookup(
    recipientIdentifier: string,
    chain: string,
    asset: string,
    address: string,
    environment: PartnerEnvironment,
  ): Promise<{
    lookup: LookupResult;
    lookupInput: NormalizedLookupInput;
    normalizedAddress: string;
    response: VerifyResponse;
  }> {
    const lookupInput = this.normalizeLookupInput(
      recipientIdentifier,
      chain,
      asset,
    );
    const normalizedAddress = this.normalizationService.normalizeAddress(
      lookupInput.chainNormalized,
      address,
    );
    const lookup = await this.lookupVerifiedDestination(
      lookupInput,
      environment,
    );
    const flags = [...lookup.flags];
    let riskLevel = lookup.riskLevel;
    let recommendation = lookup.recommendation;
    let match = false;
    let outcome = lookup.outcome;

    if (lookup.address) {
      const normalizedResolvedAddress =
        this.normalizationService.normalizeAddress(
          lookupInput.chainNormalized,
          lookup.address,
        );

      match = normalizedAddress === normalizedResolvedAddress;

      if (!match) {
        flags.push(RiskSignalKind.ADDRESS_MISMATCH);
        riskLevel = RiskLevel.HIGH;
        recommendation = 'do_not_send';
        outcome = ResolutionOutcome.MISMATCH;

        if (
          this.normalizationService.addressLooksLikeReference(
            normalizedAddress,
            normalizedResolvedAddress,
          )
        ) {
          flags.push(RiskSignalKind.ADDRESS_LOOKALIKE);
        }
      }
    }

    return {
      lookup: {
        ...lookup,
        outcome,
        riskLevel,
        recommendation,
        flags,
      },
      lookupInput,
      normalizedAddress,
      response: {
        lookupDirection: 'TRANSFER_VERIFICATION',
        disclosureMode: lookup.disclosureMode ?? 'VERIFICATION_ONLY',
        match,
        verified: lookup.verified && match,
        recipientDisplayName: lookup.recipientDisplayName ?? null,
        platform: lookup.platform ?? null,
        riskLevel,
        flags,
        recommendation,
        coverageDecision: null,
      },
    };
  }

  private async evaluateConfirmLookup(
    platform: string,
    chain: string,
    asset: string,
    address: string,
    environment: PartnerEnvironment,
  ): Promise<{
    lookup: LookupResult;
    lookupInput: NormalizedConfirmInput;
    response: ConfirmResponse;
  }> {
    const lookupInput = this.normalizeConfirmInput({
      platform,
      address,
      chain,
      asset,
    });
    const lookup = await this.lookupRecipientConfirmation(
      lookupInput,
      environment,
    );

    return {
      lookup,
      lookupInput,
      response: {
        lookupDirection: 'REVERSE_LOOKUP',
        disclosureMode: lookup.disclosureMode ?? 'VERIFICATION_ONLY',
        confirmed: lookup.verified,
        verified: lookup.verified,
        recipientDisplayName: lookup.recipientDisplayName ?? null,
        platform: lookup.platform ?? null,
        chain: lookup.chain ?? null,
        asset: lookup.asset ?? null,
        expiresAt: lookup.expiresAt ?? null,
        riskLevel: lookup.riskLevel,
        flags: lookup.flags,
        recommendation: lookup.recommendation,
        candidatePlatforms: lookup.candidatePlatforms ?? [],
        requiresPlatformSelection: lookup.requiresPlatformSelection ?? false,
      },
    };
  }

  private async getStoredResolveResponse(params: {
    partnerId: string;
    environment: PartnerEnvironment;
    idempotencyKey: string | null;
    requestFingerprint: string;
  }): Promise<ResolveResponse | null> {
    const storedRequest = await this.findStoredIdempotentRequest({
      partnerId: params.partnerId,
      environment: params.environment,
      queryType: QueryType.RESOLVE,
      idempotencyKey: params.idempotencyKey,
      requestFingerprint: params.requestFingerprint,
    });

    if (!storedRequest) {
      return null;
    }

    if (!isResolveResponse(storedRequest.responseData)) {
      throw new InternalServerErrorException(
        'Stored resolve idempotency response is invalid.',
      );
    }

    return storedRequest.responseData;
  }

  private async getStoredConfirmResponse(params: {
    partnerId: string;
    environment: PartnerEnvironment;
    idempotencyKey: string | null;
    requestFingerprint: string;
  }): Promise<ConfirmResponse | null> {
    const storedRequest = await this.findStoredIdempotentRequest({
      partnerId: params.partnerId,
      environment: params.environment,
      queryType: QueryType.CONFIRM_ADDRESS,
      idempotencyKey: params.idempotencyKey,
      requestFingerprint: params.requestFingerprint,
    });

    if (!storedRequest) {
      return null;
    }

    if (!isConfirmResponse(storedRequest.responseData)) {
      throw new InternalServerErrorException(
        'Stored confirm idempotency response is invalid.',
      );
    }

    return storedRequest.responseData;
  }

  private async getStoredVerifyResponse(params: {
    partnerId: string;
    environment: PartnerEnvironment;
    idempotencyKey: string | null;
    requestFingerprint: string;
  }): Promise<VerifyResponse | null> {
    const storedRequest = await this.findStoredIdempotentRequest({
      partnerId: params.partnerId,
      environment: params.environment,
      queryType: QueryType.VERIFY_ADDRESS,
      idempotencyKey: params.idempotencyKey,
      requestFingerprint: params.requestFingerprint,
    });

    if (!storedRequest) {
      return null;
    }

    if (!isVerifyResponse(storedRequest.responseData)) {
      throw new InternalServerErrorException(
        'Stored verify idempotency response is invalid.',
      );
    }

    return storedRequest.responseData;
  }

  private async findStoredIdempotentRequest(params: {
    partnerId: string;
    environment: PartnerEnvironment;
    queryType: QueryType;
    idempotencyKey: string | null;
    requestFingerprint: string;
  }) {
    if (!params.idempotencyKey) {
      return null;
    }

    const storedRequest = await this.prismaService.resolutionRequest.findFirst({
      where: {
        requesterPartnerId: params.partnerId,
        environment: params.environment,
        queryType: params.queryType,
        idempotencyKey: params.idempotencyKey,
      },
      select: {
        requestFingerprint: true,
        responseData: true,
        responseDataCiphertext: true,
      },
    });

    if (!storedRequest) {
      return null;
    }

    if (storedRequest.requestFingerprint !== params.requestFingerprint) {
      throw new ConflictException(
        'Idempotency-Key was already used for a different resolution request.',
      );
    }

    return {
      requestFingerprint: storedRequest.requestFingerprint,
      responseData: this.readProtectedJsonValue(
        storedRequest.responseData,
        storedRequest.responseDataCiphertext,
      ),
    };
  }

  private buildRequestFingerprint(params: {
    queryType: QueryType;
    platformNormalized: string | null;
    recipientIdentifierNormalized: string;
    chainNormalized: string;
    assetCodeNormalized: string;
    assetSymbolNormalized: string;
    providedAddressNormalized: string | null;
  }): string {
    return createHash('sha256')
      .update(
        [
          params.queryType,
          params.platformNormalized ?? '',
          params.recipientIdentifierNormalized,
          params.chainNormalized,
          params.assetCodeNormalized,
          params.assetSymbolNormalized,
          params.providedAddressNormalized ?? '',
        ].join('|'),
      )
      .digest('hex');
  }

  private async blockResolutionLookup(params: {
    authenticatedPartner: AuthenticatedPartner;
    queryType: QueryType;
    recipientIdentifier: string;
    recipientIdentifierNormalized: string;
    platformInput: string | null;
    chainInput: string;
    assetInput: string;
    providedAddressRaw: string | null;
    providedAddressNormalized: string | null;
    lookupDecision: Exclude<ResolutionLookupDecision, { allowed: true }>;
    usageSource?: ResolutionUsageSource;
  }): Promise<never> {
    const requesterPrivacySettings = await this.getPartnerPrivacySettings(
      params.authenticatedPartner.partnerId,
    );
    const retentionExpiresAt = this.buildRetentionExpiresAt(
      requesterPrivacySettings,
    );
    const request = await this.recordResolutionRequest({
      queryType: params.queryType,
      requesterPartnerId: params.authenticatedPartner.partnerId,
      environment: params.authenticatedPartner.environment,
      recipientIdentifier: params.recipientIdentifier,
      recipientIdentifierNormalized: params.recipientIdentifierNormalized,
      platformInput: params.platformInput,
      chainInput: params.chainInput,
      assetInput: params.assetInput,
      address: params.providedAddressRaw,
      normalizedAddress: params.providedAddressNormalized,
      idempotencyKey: null,
      requestFingerprint: null,
      retentionExpiresAt,
      responseData: null,
      metadata: params.lookupDecision.metadata,
      usageSource: params.usageSource,
      lookup: {
        outcome: ResolutionOutcome.BLOCKED,
        riskLevel: params.lookupDecision.riskLevel,
        recommendation: params.lookupDecision.recommendation,
        flags: params.lookupDecision.flags,
        verified: false,
      },
    });

    await this.auditService.recordEvent({
      actorType: AuditActorType.PARTNER,
      actorPartnerId: params.authenticatedPartner.partnerId,
      subjectPartnerId: params.authenticatedPartner.partnerId,
      actorIdentifier: params.authenticatedPartner.partnerSlug,
      action:
        params.lookupDecision.reason === 'enumeration'
          ? 'resolution.lookup.blocked.enumeration'
          : 'resolution.lookup.blocked.rate_limit',
      entityType: 'ResolutionRequest',
      entityId: request.id,
      summary:
        params.lookupDecision.reason === 'enumeration'
          ? 'Blocked resolution lookup due to anti-enumeration control.'
          : 'Blocked resolution lookup due to rate limiting.',
      metadata: params.lookupDecision.metadata,
    });

    throw new HttpException(
      resolutionLookupThrottledMessage,
      HttpStatus.TOO_MANY_REQUESTS,
    );
  }

  private async recordResolutionRequest(params: {
    queryType: QueryType;
    requesterPartnerId: string;
    environment: PartnerEnvironment;
    resolutionBatchRunId?: string | null;
    recipientIdentifier: string;
    recipientIdentifierNormalized: string;
    platformInput: string | null;
    chainInput: string;
    assetInput: string;
    address: string | null;
    normalizedAddress: string | null;
    idempotencyKey: string | null;
    requestFingerprint: string | null;
    retentionExpiresAt: Date | null;
    responseData: Prisma.InputJsonValue | null;
    metadata?: Prisma.InputJsonValue;
    usageSource?: ResolutionUsageSource;
    lookup: LookupResult;
  }) {
    const requestData: Prisma.ResolutionRequestUncheckedCreateInput = {
      queryType: params.queryType,
      environment: params.environment,
      requesterPartnerId: params.requesterPartnerId,
      resolutionBatchRunId: params.resolutionBatchRunId ?? null,
      recipientIdentifierInput: '',
      recipientIdentifierInputCiphertext: this.sealOptionalString(
        params.recipientIdentifier,
      ),
      recipientIdentifierNormalized: '',
      recipientIdentifierNormalizedBlindIndex:
        params.recipientIdentifierNormalized.length > 0
          ? this.buildIdentifierBlindIndex(params.recipientIdentifierNormalized)
          : null,
      platformInput: params.platformInput,
      chainInput: params.chainInput,
      assetInput: params.assetInput,
      providedAddressRaw: null,
      providedAddressRawCiphertext: this.sealOptionalString(params.address),
      providedAddressNormalized: null,
      providedAddressNormalizedBlindIndex: params.normalizedAddress
        ? this.buildAddressBlindIndex(params.normalizedAddress)
        : null,
      resolvedRecipientId: params.lookup.recipientId ?? null,
      resolvedIdentifierId: params.lookup.identifierId ?? null,
      resolvedDestinationId: params.lookup.destinationId ?? null,
      resolvedAttestationId: params.lookup.attestationId ?? null,
      outcome: params.lookup.outcome,
      riskLevel: params.lookup.riskLevel,
      recommendation: params.lookup.recommendation,
      flags: params.lookup.flags,
      sourceProductArea: params.usageSource?.productArea ?? 'CORE_API',
      sourcePaymentRail: params.usageSource?.paymentRail ?? null,
      sourceIntegration: params.usageSource?.integration ?? null,
      sourceIntentType: params.usageSource?.intentType ?? null,
      respondedAt: new Date(),
      retentionExpiresAt: params.retentionExpiresAt,
    };

    if (params.idempotencyKey) {
      requestData.idempotencyKey = params.idempotencyKey;
    }

    if (params.requestFingerprint) {
      requestData.requestFingerprint = params.requestFingerprint;
    }

    if (params.responseData !== null) {
      requestData.responseDataCiphertext = this.sealJsonValue(
        params.responseData,
      );
    }

    if (params.metadata !== undefined) {
      requestData.metadataCiphertext = this.sealJsonValue(params.metadata);
    }

    const request = await this.prismaService.resolutionRequest.create({
      data: requestData,
      select: {
        id: true,
      },
    });

    if (params.lookup.flags.length > 0) {
      await this.prismaService.riskSignal.createMany({
        data: params.lookup.flags.map((flag) => ({
          resolutionRequestId: request.id,
          kind: flag,
          severity: params.lookup.riskLevel,
        })),
      });
    }

    return request;
  }

  private sealOptionalString(value: string | null | undefined): string | null {
    if (!value) {
      return null;
    }

    return sealString(
      value,
      this.configService.get('DATA_ENCRYPTION_MASTER_SECRET', {
        infer: true,
      }),
    );
  }

  private sealJsonValue(
    value: Prisma.InputJsonValue | Prisma.JsonValue | null | undefined,
  ): string | null {
    if (value === null || value === undefined) {
      return null;
    }

    return sealString(
      JSON.stringify(value),
      this.configService.get('DATA_ENCRYPTION_MASTER_SECRET', {
        infer: true,
      }),
    );
  }

  private readProtectedString(
    plaintextValue: string | null | undefined,
    ciphertextValue: string | null | undefined,
  ): string | null {
    if (typeof plaintextValue === 'string' && plaintextValue.length > 0) {
      return plaintextValue;
    }

    if (!ciphertextValue) {
      return null;
    }

    return openSealedString(
      ciphertextValue,
      this.configService.get('DATA_ENCRYPTION_MASTER_SECRET', {
        infer: true,
      }),
    );
  }

  private readProtectedJsonValue(
    plaintextValue: Prisma.JsonValue | null | undefined,
    ciphertextValue: string | null | undefined,
  ): Prisma.JsonValue | null {
    if (plaintextValue !== null && plaintextValue !== undefined) {
      return plaintextValue;
    }

    if (!ciphertextValue) {
      return null;
    }

    return JSON.parse(
      openSealedString(
        ciphertextValue,
        this.configService.get('DATA_ENCRYPTION_MASTER_SECRET', {
          infer: true,
        }),
      ),
    ) as Prisma.JsonValue;
  }

  private buildIdentifierBlindIndex(normalizedIdentifier: string): string {
    return buildBlindIndex(
      normalizedIdentifier,
      this.configService.get('BLIND_INDEX_MASTER_SECRET', {
        infer: true,
      }),
    );
  }

  private buildAddressBlindIndex(normalizedAddress: string): string {
    return buildBlindIndex(
      normalizedAddress,
      this.configService.get('BLIND_INDEX_MASTER_SECRET', {
        infer: true,
      }),
    );
  }

  private isUniqueConstraintError(error: unknown): boolean {
    return (
      error instanceof Prisma.PrismaClientKnownRequestError &&
      error.code === 'P2002'
    );
  }

  private resolveLookupDirection(
    queryType: QueryType,
    metadata: Prisma.JsonValue | null | undefined,
  ): LookupDirection {
    const metadataDirection = readStringFromJsonObject(
      metadata,
      'lookupDirection',
    );

    if (isLookupDirection(metadataDirection)) {
      return metadataDirection;
    }

    switch (queryType) {
      case QueryType.CONFIRM_ADDRESS:
        return 'REVERSE_LOOKUP';
      case QueryType.VERIFY_ADDRESS:
        return 'TRANSFER_VERIFICATION';
      case QueryType.RESOLVE:
      case QueryType.BATCH_VERIFY:
      default:
        return 'FORWARD_LOOKUP';
    }
  }

  private readDisclosureMode(
    responseData: Prisma.JsonValue | null | undefined,
    metadata: Prisma.JsonValue | null | undefined,
  ): DisclosureMode {
    const responseDisclosureMode = readStringFromJsonObject(
      responseData,
      'disclosureMode',
    );

    if (isDisclosureMode(responseDisclosureMode)) {
      return responseDisclosureMode;
    }

    const metadataDisclosureMode = readStringFromJsonObject(
      metadata,
      'disclosureMode',
    );

    if (isDisclosureMode(metadataDisclosureMode)) {
      return metadataDisclosureMode;
    }

    return 'VERIFICATION_ONLY';
  }

  private async getPartnerPrivacySettings(
    partnerId: string,
  ): Promise<PartnerPrivacySettings> {
    const settings =
      await this.prismaService.partnerSecuritySettings.findUnique({
        where: {
          partnerId,
        },
        select: {
          defaultDisclosureMode: true,
          allowFullLabelDisclosure: true,
          rawVerificationRetentionMode: true,
          rawVerificationRetentionHours: true,
        },
      });

    const defaultDisclosureMode = this.readStoredDisclosureMode(
      settings?.defaultDisclosureMode,
      this.configService.get('PARTNER_SECURITY_DEFAULT_DISCLOSURE_MODE', {
        infer: true,
      }),
    );
    const allowFullLabelDisclosure =
      settings?.allowFullLabelDisclosure ?? false;
    const rawVerificationRetentionMode = this.readRawVerificationRetentionMode(
      settings?.rawVerificationRetentionMode,
      this.configService.get(
        'PARTNER_SECURITY_DEFAULT_RAW_VERIFICATION_RETENTION_MODE',
        {
          infer: true,
        },
      ),
    );
    const rawVerificationRetentionHours =
      settings?.rawVerificationRetentionHours ??
      this.configService.get(
        'PARTNER_SECURITY_DEFAULT_RAW_VERIFICATION_RETENTION_HOURS',
        {
          infer: true,
        },
      ) ??
      24;

    return {
      defaultDisclosureMode,
      allowFullLabelDisclosure,
      rawVerificationRetentionMode,
      rawVerificationRetentionHours,
    };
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

  private buildRetentionExpiresAt(
    settings: PartnerPrivacySettings,
  ): Date | null {
    switch (settings.rawVerificationRetentionMode) {
      case 'NO_RETAIN':
        return new Date();
      case 'SHORT_RETENTION':
        return new Date(
          Date.now() + settings.rawVerificationRetentionHours * 60 * 60 * 1000,
        );
      case 'STANDARD_RETENTION':
      default:
        return null;
    }
  }

  private applyDisclosurePolicy(
    settings: PartnerPrivacySettings,
    value: string | null | undefined,
  ): { disclosureMode: DisclosureMode; recipientDisplayName: string | null } {
    if (!value) {
      return {
        disclosureMode: 'VERIFICATION_ONLY',
        recipientDisplayName: null,
      };
    }

    if (settings.allowFullLabelDisclosure) {
      return {
        disclosureMode: 'FULL_LABEL',
        recipientDisplayName: value,
      };
    }

    if (settings.defaultDisclosureMode === 'MASKED_LABEL') {
      return {
        disclosureMode: 'MASKED_LABEL',
        recipientDisplayName: this.maskRecipientDisplayName(value),
      };
    }

    return {
      disclosureMode: 'VERIFICATION_ONLY',
      recipientDisplayName: null,
    };
  }

  private maskRecipientDisplayName(value: string): string {
    const trimmedValue = value.trim();

    if (trimmedValue.length <= 2) {
      return `${trimmedValue[0] ?? '*'}*`;
    }

    const segments = trimmedValue
      .split(/\s+/)
      .filter((segment) => segment.length > 0);

    if (segments.length > 1) {
      return segments
        .map((segment, index) => {
          if (segment.length <= 1) {
            return '*';
          }

          if (index === segments.length - 1) {
            return `${segment[0]}.`;
          }

          return `${segment.slice(0, 2)}***`;
        })
        .join(' ');
    }

    return `${trimmedValue.slice(0, 2)}***`;
  }

  private readStoredDisclosureMode(
    value: string | null | undefined,
    fallback: StoredDisclosureMode,
  ): StoredDisclosureMode {
    if (value === 'MASKED_LABEL' || value === 'VERIFICATION_ONLY') {
      return value;
    }

    return fallback;
  }

  private readRawVerificationRetentionMode(
    value: string | null | undefined,
    fallback: RawVerificationRetentionMode,
  ): RawVerificationRetentionMode {
    if (
      value === 'NO_RETAIN' ||
      value === 'SHORT_RETENTION' ||
      value === 'STANDARD_RETENTION'
    ) {
      return value;
    }

    return fallback;
  }

  private readBatchLookupMode(value: string | undefined): BatchLookupMode {
    if (value === 'BY_ADDRESS' || value === 'MIXED') {
      return value;
    }

    return 'BY_RECIPIENT';
  }

  private resolveBatchRowLookupMode(
    batchLookupMode: BatchLookupMode,
    rowLookupMode?: string,
  ): BatchRowLookupMode {
    if (batchLookupMode === 'MIXED') {
      return rowLookupMode === 'BY_ADDRESS' ? 'BY_ADDRESS' : 'BY_RECIPIENT';
    }

    return batchLookupMode === 'BY_ADDRESS' ? 'BY_ADDRESS' : 'BY_RECIPIENT';
  }

  private assertBatchLookupRequirements(
    batchVerifyDto: BatchVerifyDto,
    lookupMode: BatchLookupMode,
  ) {
    for (const row of batchVerifyDto.rows) {
      const rowLookupMode = this.resolveBatchRowLookupMode(
        lookupMode,
        row.lookupMode,
      );

      if (
        rowLookupMode === 'BY_RECIPIENT' &&
        !row.recipientIdentifier?.trim() &&
        !row.recipientIdentifierEncrypted
      ) {
        throw new BadRequestException(
          'Recipient-based batch rows require a recipient identifier.',
        );
      }

      if (!row.address?.trim() && !row.addressEncrypted) {
        throw new BadRequestException('Batch rows require an address.');
      }

      if (rowLookupMode === 'BY_ADDRESS' && !row.platform?.trim()) {
        throw new BadRequestException(
          'Address-based batch rows require a platform.',
        );
      }
    }
  }
}

function isResolveResponse(value: unknown): value is ResolveResponse {
  if (!isJsonObject(value)) {
    return false;
  }

  return (
    isLookupDirection(value.lookupDirection) &&
    isDisclosureMode(value.disclosureMode) &&
    isNullableString(value.recipientDisplayName) &&
    isNullableString(value.platform) &&
    isNullableString(value.address) &&
    isNullableString(value.chain) &&
    isNullableString(value.asset) &&
    typeof value.verified === 'boolean' &&
    isNullableString(value.expiresAt) &&
    isRiskLevel(value.riskLevel) &&
    isRiskSignalKindArray(value.flags) &&
    typeof value.recommendation === 'string'
  );
}

function isConfirmResponse(value: unknown): value is ConfirmResponse {
  if (!isJsonObject(value)) {
    return false;
  }

  return (
    isLookupDirection(value.lookupDirection) &&
    isDisclosureMode(value.disclosureMode) &&
    typeof value.confirmed === 'boolean' &&
    typeof value.verified === 'boolean' &&
    isNullableString(value.recipientDisplayName) &&
    isNullableString(value.platform) &&
    isNullableString(value.chain) &&
    isNullableString(value.asset) &&
    isNullableString(value.expiresAt) &&
    isRiskLevel(value.riskLevel) &&
    isRiskSignalKindArray(value.flags) &&
    typeof value.recommendation === 'string' &&
    (value.requiresPlatformSelection === undefined ||
      typeof value.requiresPlatformSelection === 'boolean') &&
    (value.candidatePlatforms === undefined ||
      isCandidatePlatformArray(value.candidatePlatforms))
  );
}

function isVerifyResponse(value: unknown): value is VerifyResponse {
  if (!isJsonObject(value)) {
    return false;
  }

  return (
    isLookupDirection(value.lookupDirection) &&
    isDisclosureMode(value.disclosureMode) &&
    typeof value.match === 'boolean' &&
    typeof value.verified === 'boolean' &&
    isNullableString(value.recipientDisplayName) &&
    isNullableString(value.platform) &&
    isRiskLevel(value.riskLevel) &&
    isRiskSignalKindArray(value.flags) &&
    typeof value.recommendation === 'string'
  );
}

function isJsonObject(
  value: unknown,
): value is Prisma.JsonObject & Record<string, Prisma.JsonValue> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNullableString(value: Prisma.JsonValue | undefined): boolean {
  return value === null || typeof value === 'string';
}

function isDisclosureMode(value: unknown): value is DisclosureMode {
  return (
    value === 'FULL_LABEL' ||
    value === 'MASKED_LABEL' ||
    value === 'VERIFICATION_ONLY'
  );
}

function isLookupDirection(value: unknown): value is LookupDirection {
  return (
    value === 'FORWARD_LOOKUP' ||
    value === 'REVERSE_LOOKUP' ||
    value === 'TRANSFER_VERIFICATION'
  );
}

function isRiskLevel(value: Prisma.JsonValue | undefined): value is RiskLevel {
  return typeof value === 'string' && riskLevelValues.has(value);
}

function isRiskSignalKindArray(
  value: Prisma.JsonValue | undefined,
): value is RiskSignalKind[] {
  return (
    Array.isArray(value) &&
    value.every(
      (item): item is RiskSignalKind =>
        typeof item === 'string' && riskSignalKindValues.has(item),
    )
  );
}

function isCandidatePlatformArray(
  value: Prisma.JsonValue | undefined,
): value is CandidatePlatform[] {
  return (
    Array.isArray(value) &&
    value.every(
      (item) =>
        isJsonObject(item) &&
        typeof item.id === 'string' &&
        typeof item.slug === 'string' &&
        typeof item.displayName === 'string',
    )
  );
}

function readStringFromJsonObject(
  value: Prisma.JsonValue | null | undefined,
  key: string,
): string | null {
  if (!isJsonObject(value)) {
    return null;
  }

  const propertyValue = value[key];

  return typeof propertyValue === 'string' ? propertyValue : null;
}
