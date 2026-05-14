import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  HttpException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  AttestationType,
  AuditActorType,
  DestinationStatus,
  Prisma,
  VerificationStatus as AttestationVerificationStatus,
  VerificationStatus,
  WebhookEventType,
} from '@prisma/client';
import { createHash } from 'node:crypto';
import { NormalizationService } from '../common/normalization/normalization.service';
import {
  EncryptedSubmissionService,
  type PartnerEncryptedSubmissionPolicy,
} from '../common/security/encrypted-submission.service';
import type { EncryptedFieldDto } from '../common/security/encrypted-field.dto';
import { AuditService } from '../audit/audit.service';
import { buildBlindIndex } from '../common/security/blind-index.util';
import {
  openSealedString,
  sealString,
} from '../common/security/sealed-data.util';
import type { EnvironmentVariables } from '../config/environment';
import { PartnersService } from '../partners/partners.service';
import { PrismaService } from '../prisma/prisma.service';
import { RecipientsService } from '../recipients/recipients.service';
import { RequestHardeningService } from '../security/request-hardening.service';
import { WebhooksService } from '../webhooks/webhooks.service';
import {
  buildCanonicalAttestationInput,
  hashAttestationPayload,
  serializeAttestationPayload,
  verifyAttestationSignature,
} from './attestation-payload';
import type { AuthenticatedPartner } from '../auth/authenticated-partner.interface';
import { CreateAttestationBatchDto } from './dto/create-attestation-batch.dto';
import { CreateAttestationDto } from './dto/create-attestation.dto';

interface NormalizedAttestationFields {
  address: string;
  assetCode: string;
  assetSymbol: string;
  canonicalPayload: string;
  chain: string;
  contractAddress: string;
  memo: string;
  partnerSlug: string;
  payloadHash: string;
  recipientIdentifier: string;
}

interface AttestationTiming {
  effectiveFrom: Date;
  expiresAt: Date | null;
  issuedAt: Date;
}

type ResolvedCreateAttestationDto = Omit<
  CreateAttestationDto,
  'recipientIdentifier' | 'address'
> & {
  recipientIdentifier: string;
  address: string;
};

interface AttestationReplayHeaders {
  requestNonce: string | undefined;
  requestTimestamp: string | undefined;
}

interface CreateAttestationRecordOptions {
  enforceReplayProtection: boolean;
  processWebhookDeliveries: boolean;
  requestReplayHeaders?: AttestationReplayHeaders;
}

export interface AttestationRecordResponse {
  id: string;
  sequenceNumber: string;
  status?: VerificationStatus;
  verificationStatus?: VerificationStatus;
  partner?: string;
  recipientIdentifier?: string;
  chain?: string;
  asset?: string;
  address?: string;
}

interface CreateAttestationRecordResult {
  duplicate: boolean;
  response: AttestationRecordResponse;
}

export type BatchAttestationResult =
  | {
      index: number;
      status: 'ACCEPTED' | 'DUPLICATE';
      attestationId: string;
      sequenceNumber: string;
      verificationStatus: VerificationStatus | null;
    }
  | {
      index: number;
      status: 'FAILED';
      sequenceNumber: string;
      error: {
        statusCode: number;
        message: string;
      };
    };

export type AttestationPreviewResult =
  | {
      status: 'VALID';
      sequenceNumber: string;
      payloadHash: string;
    }
  | {
      status: 'FAILED';
      sequenceNumber: string;
      payloadHash: string | null;
      error: {
        statusCode: number;
        message: string;
      };
    };

@Injectable()
export class AttestationsService {
  constructor(
    private readonly prismaService: PrismaService,
    private readonly partnersService: PartnersService,
    private readonly recipientsService: RecipientsService,
    private readonly normalizationService: NormalizationService,
    private readonly encryptedSubmissionService: EncryptedSubmissionService,
    private readonly requestHardeningService: RequestHardeningService,
    private readonly webhooksService: WebhooksService,
    private readonly auditService: AuditService,
    private readonly configService: ConfigService<EnvironmentVariables, true>,
  ) {}

  async createAttestation(
    createAttestationDto: CreateAttestationDto,
    authenticatedPartner: AuthenticatedPartner,
    requestReplayHeaders: AttestationReplayHeaders,
  ) {
    const result = await this.createAttestationRecord(
      createAttestationDto,
      authenticatedPartner,
      {
        enforceReplayProtection: true,
        processWebhookDeliveries: true,
        requestReplayHeaders,
      },
    );

    return result.response;
  }

  async createAttestationBatch(
    createAttestationBatchDto: CreateAttestationBatchDto,
    authenticatedPartner: AuthenticatedPartner,
    requestReplayHeaders: AttestationReplayHeaders,
  ) {
    if (
      !Array.isArray(createAttestationBatchDto.attestations) ||
      createAttestationBatchDto.attestations.length === 0
    ) {
      throw new BadRequestException(
        'Batch attestation ingestion requires at least one attestation.',
      );
    }

    if (createAttestationBatchDto.attestations.length > 100) {
      throw new BadRequestException(
        'Batch attestation ingestion accepts up to 100 attestations per request.',
      );
    }

    await this.requestHardeningService.assertAttestationReplayProtection({
      authenticatedPartner,
      requestNonce: requestReplayHeaders.requestNonce,
      requestTimestamp: requestReplayHeaders.requestTimestamp,
      requestHash: this.hashBatchReplayPayload(
        createAttestationBatchDto.attestations,
      ),
    });

    const results: BatchAttestationResult[] = [];
    let accepted = 0;
    let duplicate = 0;
    let failed = 0;

    for (const [
      index,
      attestation,
    ] of createAttestationBatchDto.attestations.entries()) {
      try {
        const result = await this.createAttestationRecord(
          attestation,
          authenticatedPartner,
          {
            enforceReplayProtection: false,
            processWebhookDeliveries: false,
          },
        );

        if (result.duplicate) {
          duplicate += 1;
        } else {
          accepted += 1;
        }

        results.push({
          index,
          status: result.duplicate ? 'DUPLICATE' : 'ACCEPTED',
          attestationId: result.response.id,
          sequenceNumber: result.response.sequenceNumber,
          verificationStatus:
            result.response.status ??
            result.response.verificationStatus ??
            null,
        });
      } catch (error: unknown) {
        failed += 1;
        results.push({
          index,
          status: 'FAILED',
          sequenceNumber: attestation.sequenceNumber.toString(),
          error: this.serializeBatchError(error),
        });
      }
    }

    if (accepted + duplicate > 0) {
      void this.webhooksService
        .processPendingDeliveries({
          limit: 100,
        })
        .catch(() => undefined);
    }

    return {
      total: createAttestationBatchDto.attestations.length,
      accepted,
      duplicates: duplicate,
      failed,
      results,
    };
  }

  async previewAttestation(
    createAttestationDto: CreateAttestationDto,
    authenticatedPartner: AuthenticatedPartner,
  ): Promise<AttestationPreviewResult> {
    try {
      const loadEncryptedSubmissionPolicy =
        this.createEncryptedSubmissionPolicyLoader(
          authenticatedPartner.partnerId,
        );
      const resolvedCreateAttestationDto =
        await this.resolveSensitiveAttestationFields(
          createAttestationDto,
          loadEncryptedSubmissionPolicy,
        );
      const normalizedFields = this.normalizeAttestationFields(
        resolvedCreateAttestationDto,
      );

      if (normalizedFields.partnerSlug !== authenticatedPartner.partnerSlug) {
        throw new ForbiddenException(
          'Authenticated partner does not match the attestation partner slug.',
        );
      }

      const signingKey = await this.partnersService.getActiveSigningKey(
        authenticatedPartner.partnerId,
        createAttestationDto.keyId,
      );

      if (signingKey.algorithm !== createAttestationDto.algorithm) {
        throw new BadRequestException(
          `Signing key '${createAttestationDto.keyId}' does not match algorithm '${createAttestationDto.algorithm}'.`,
        );
      }

      const signatureIsValid = verifyAttestationSignature(
        resolvedCreateAttestationDto.algorithm,
        signingKey.publicKeyPem,
        normalizedFields.canonicalPayload,
        resolvedCreateAttestationDto.signature,
      );

      if (!signatureIsValid) {
        throw new UnauthorizedException(
          'Attestation signature verification failed.',
        );
      }

      this.parseAttestationTiming(resolvedCreateAttestationDto);
      await this.prismaService.$transaction((transaction) =>
        this.resolveAttestationCorridor(
          transaction,
          resolvedCreateAttestationDto,
          normalizedFields,
        ),
      );

      return {
        status: 'VALID',
        sequenceNumber: resolvedCreateAttestationDto.sequenceNumber.toString(),
        payloadHash: normalizedFields.payloadHash,
      };
    } catch (error: unknown) {
      return {
        status: 'FAILED',
        sequenceNumber: this.extractPreviewSequenceNumber(createAttestationDto),
        payloadHash: null,
        error: this.serializeBatchError(error),
      };
    }
  }

  private async createAttestationRecord(
    createAttestationDto: CreateAttestationDto,
    authenticatedPartner: AuthenticatedPartner,
    options: CreateAttestationRecordOptions,
  ): Promise<CreateAttestationRecordResult> {
    let normalizedFields: NormalizedAttestationFields | null = null;
    let materializedSensitiveFields: Pick<
      ResolvedCreateAttestationDto,
      'recipientIdentifier' | 'address'
    > | null = null;

    try {
      const loadEncryptedSubmissionPolicy =
        this.createEncryptedSubmissionPolicyLoader(
          authenticatedPartner.partnerId,
        );
      const resolvedCreateAttestationDto =
        await this.resolveSensitiveAttestationFields(
          createAttestationDto,
          loadEncryptedSubmissionPolicy,
        );
      materializedSensitiveFields = {
        recipientIdentifier: resolvedCreateAttestationDto.recipientIdentifier,
        address: resolvedCreateAttestationDto.address,
      };
      normalizedFields = this.normalizeAttestationFields(
        resolvedCreateAttestationDto,
      );
      const normalizedAttestationFields = normalizedFields;

      if (
        normalizedAttestationFields.partnerSlug !==
        authenticatedPartner.partnerSlug
      ) {
        throw new ForbiddenException(
          'Authenticated partner does not match the attestation partner slug.',
        );
      }

      const signingKey = await this.partnersService.getActiveSigningKey(
        authenticatedPartner.partnerId,
        createAttestationDto.keyId,
      );

      if (signingKey.algorithm !== createAttestationDto.algorithm) {
        throw new BadRequestException(
          `Signing key '${createAttestationDto.keyId}' does not match algorithm '${createAttestationDto.algorithm}'.`,
        );
      }

      const signatureIsValid = verifyAttestationSignature(
        resolvedCreateAttestationDto.algorithm,
        signingKey.publicKeyPem,
        normalizedAttestationFields.canonicalPayload,
        resolvedCreateAttestationDto.signature,
      );

      if (!signatureIsValid) {
        throw new UnauthorizedException(
          'Attestation signature verification failed.',
        );
      }

      if (options.enforceReplayProtection) {
        await this.requestHardeningService.assertAttestationReplayProtection({
          authenticatedPartner,
          requestNonce: options.requestReplayHeaders?.requestNonce,
          requestTimestamp: options.requestReplayHeaders?.requestTimestamp,
          requestHash: normalizedAttestationFields.payloadHash,
        });
      }

      const existingAttestation =
        await this.prismaService.attestation.findUnique({
          where: {
            partnerId_environment_sequenceNumber: {
              partnerId: authenticatedPartner.partnerId,
              environment: authenticatedPartner.environment,
              sequenceNumber: BigInt(createAttestationDto.sequenceNumber),
            },
          },
        });

      if (existingAttestation) {
        if (
          existingAttestation.payloadHash !==
          normalizedAttestationFields.payloadHash
        ) {
          throw new ConflictException(
            `Sequence number '${createAttestationDto.sequenceNumber}' was already used for a different attestation.`,
          );
        }

        return {
          duplicate: true,
          response: {
            id: existingAttestation.id,
            verificationStatus: existingAttestation.verificationStatus,
            sequenceNumber: existingAttestation.sequenceNumber.toString(),
          },
        };
      }

      const timing = this.parseAttestationTiming(resolvedCreateAttestationDto);

      const result = await this.prismaService.$transaction(
        async (transaction) => {
          const corridor = await this.resolveAttestationCorridor(
            transaction,
            resolvedCreateAttestationDto,
            normalizedAttestationFields,
          );

          const recipient = await this.recipientsService.upsertRecipient(
            {
              partnerId: authenticatedPartner.partnerId,
              environment: authenticatedPartner.environment,
              externalRecipientId:
                resolvedCreateAttestationDto.recipientExternalId,
              displayName: resolvedCreateAttestationDto.recipientDisplayName,
            },
            transaction,
          );
          const identifier = await this.recipientsService.upsertIdentifier(
            {
              partnerId: authenticatedPartner.partnerId,
              environment: authenticatedPartner.environment,
              recipientId: recipient.id,
              kind: resolvedCreateAttestationDto.identifierKind,
              value: resolvedCreateAttestationDto.recipientIdentifier,
            },
            transaction,
          );

          const destination = await this.applyDestinationAttestation(
            transaction,
            resolvedCreateAttestationDto,
            corridor.assetNetwork.id,
            recipient.id,
            authenticatedPartner.environment,
            normalizedAttestationFields,
            timing,
          );
          const payload = JSON.parse(
            normalizedAttestationFields.canonicalPayload,
          ) as Prisma.InputJsonValue;

          const attestation = await transaction.attestation.create({
            data: {
              partnerId: authenticatedPartner.partnerId,
              environment: authenticatedPartner.environment,
              signingKeyId: signingKey.id,
              attestationType: resolvedCreateAttestationDto.attestationType,
              recipientId: recipient.id,
              identifierId: identifier.id,
              assetNetworkId: corridor.assetNetwork.id,
              destinationId: destination.id,
              recipientIdentifierSnapshot: '',
              recipientIdentifierSnapshotBlindIndex:
                this.buildIdentifierBlindIndex(
                  normalizedAttestationFields.recipientIdentifier,
                ),
              recipientIdentifierSnapshotCiphertext: this.sealOptionalString(
                normalizedAttestationFields.recipientIdentifier,
              ),
              displayNameSnapshot: null,
              displayNameSnapshotCiphertext: this.sealOptionalString(
                recipient.displayName,
              ),
              addressRaw: null,
              addressRawCiphertext: this.sealOptionalString(
                resolvedCreateAttestationDto.address,
              ),
              addressNormalized: null,
              addressNormalizedBlindIndex: this.buildAddressBlindIndex(
                normalizedAttestationFields.address,
              ),
              memoValue: normalizedAttestationFields.memo,
              canonicalPayload: '',
              canonicalPayloadCiphertext: this.sealOptionalString(
                normalizedAttestationFields.canonicalPayload,
              ),
              payload: {},
              payloadCiphertext: this.sealJsonValue(payload),
              payloadHash: normalizedAttestationFields.payloadHash,
              signature: resolvedCreateAttestationDto.signature.trim(),
              sequenceNumber: BigInt(
                resolvedCreateAttestationDto.sequenceNumber,
              ),
              issuedAt: timing.issuedAt,
              effectiveFrom: timing.effectiveFrom,
              expiresAt: timing.expiresAt,
              verificationStatus: VerificationStatus.VERIFIED,
              verifiedAt: new Date(),
            },
          });

          await this.auditService.recordEvent(
            {
              actorType: AuditActorType.PARTNER,
              actorPartnerId: authenticatedPartner.partnerId,
              subjectPartnerId: authenticatedPartner.partnerId,
              actorIdentifier: authenticatedPartner.actorIdentifier,
              action: 'attestation.ingested',
              entityType: 'Attestation',
              entityId: attestation.id,
              summary: `Ingested ${resolvedCreateAttestationDto.attestationType.toLowerCase()} attestation.`,
              metadata: {
                attestationType: resolvedCreateAttestationDto.attestationType,
                environment: authenticatedPartner.environment,
                recipientIdentifierBlindIndex: this.buildIdentifierBlindIndex(
                  normalizedAttestationFields.recipientIdentifier,
                ),
                chain: corridor.chain.slug,
                asset: corridor.asset.symbol,
                destinationId: destination.id,
                sequenceNumber: resolvedCreateAttestationDto.sequenceNumber,
              },
            },
            transaction,
          );

          const webhookEventType =
            resolvedCreateAttestationDto.attestationType ===
            AttestationType.DESTINATION_REVOCATION
              ? WebhookEventType.DESTINATION_REVOKED
              : WebhookEventType.DESTINATION_UPDATED;
          const destinationAddress =
            this.readProtectedString(
              destination.addressRaw,
              destination.addressRawCiphertext,
            ) ?? resolvedCreateAttestationDto.address;

          await this.webhooksService.enqueuePartnerWebhookEvent(
            {
              partnerId: authenticatedPartner.partnerId,
              environment: authenticatedPartner.environment,
              eventType: webhookEventType,
              payload: this.buildAttestationWebhookPayload(
                webhookEventType,
                authenticatedPartner.partnerSlug,
                attestation.id,
                resolvedCreateAttestationDto.attestationType,
                normalizedAttestationFields.recipientIdentifier,
                recipient.displayName,
                corridor.chain.slug,
                corridor.asset.symbol,
                destinationAddress,
                destination.memoValue,
                destination.expiresAt?.toISOString() ?? null,
                attestation.verificationStatus,
                attestation.sequenceNumber.toString(),
              ),
            },
            transaction,
          );

          return {
            id: attestation.id,
            partner: authenticatedPartner.partnerSlug,
            partnerId: authenticatedPartner.partnerId,
            recipientIdentifier:
              normalizedAttestationFields.recipientIdentifier,
            recipientDisplayName: recipient.displayName,
            attestationType: resolvedCreateAttestationDto.attestationType,
            chain: corridor.chain.slug,
            asset: corridor.asset.symbol,
            address: destinationAddress,
            memo: destination.memoValue,
            expiresAt: destination.expiresAt?.toISOString() ?? null,
            status: attestation.verificationStatus,
            sequenceNumber: attestation.sequenceNumber.toString(),
          };
        },
      );
      if (options.processWebhookDeliveries) {
        void this.webhooksService
          .processPendingDeliveries({
            limit: 25,
          })
          .catch(() => undefined);
      }

      return {
        duplicate: false,
        response: {
          id: result.id,
          partner: result.partner,
          recipientIdentifier: result.recipientIdentifier,
          chain: result.chain,
          asset: result.asset,
          address: result.address,
          status: result.status,
          sequenceNumber: result.sequenceNumber,
        },
      };
    } catch (error: unknown) {
      await this.recordFailedAttestationIngestion(
        createAttestationDto,
        authenticatedPartner,
        error,
        normalizedFields,
        materializedSensitiveFields,
      );
      throw error;
    }
  }

  private hashBatchReplayPayload(attestations: CreateAttestationDto[]): string {
    return createHash('sha256')
      .update(
        JSON.stringify({
          type: 'vervet.attestation.batch.v1',
          attestations,
        }),
      )
      .digest('hex');
  }

  private serializeBatchError(error: unknown) {
    if (error instanceof HttpException) {
      const response = error.getResponse();
      let message = this.stringifyError(error);

      if (
        typeof response === 'object' &&
        response !== null &&
        'message' in response
      ) {
        const responseMessage = (response as { message: unknown }).message;
        message = Array.isArray(responseMessage)
          ? responseMessage.join('; ')
          : String(responseMessage);
      }

      return {
        statusCode: error.getStatus(),
        message,
      };
    }

    return {
      statusCode: 500,
      message: this.stringifyError(error),
    };
  }

  private extractPreviewSequenceNumber(
    createAttestationDto: CreateAttestationDto,
  ): string {
    if (
      typeof createAttestationDto.sequenceNumber === 'number' &&
      Number.isFinite(createAttestationDto.sequenceNumber)
    ) {
      return createAttestationDto.sequenceNumber.toString();
    }

    return '';
  }

  private normalizeAttestationFields(
    createAttestationDto: ResolvedCreateAttestationDto,
  ): NormalizedAttestationFields {
    const partnerSlug = this.normalizationService.normalizePartnerSlug(
      createAttestationDto.partnerSlug,
    );
    const chain = this.normalizationService.normalizeChain(
      createAttestationDto.chain,
    );
    const recipientIdentifier = this.normalizationService.normalizeIdentifier(
      createAttestationDto.recipientIdentifier,
    );
    const assetCode = this.normalizationService.normalizeAssetCode(
      createAttestationDto.assetCode,
    );
    const assetSymbol = this.normalizationService.normalizeAssetSymbol(
      createAttestationDto.assetSymbol,
    );
    const contractAddress = this.normalizationService.normalizeContractAddress(
      chain,
      createAttestationDto.contractAddress,
    );
    const address = this.normalizationService.normalizeAddress(
      chain,
      createAttestationDto.address,
    );
    const memo = this.normalizationService.normalizeMemo(
      createAttestationDto.memo,
    );
    const canonicalPayload = serializeAttestationPayload(
      buildCanonicalAttestationInput(createAttestationDto, {
        partnerSlug,
        recipientIdentifier,
        chain,
        assetCode,
        assetSymbol,
        contractAddress,
        address,
        memo,
      }),
    );

    return {
      address,
      assetCode,
      assetSymbol,
      canonicalPayload,
      chain,
      contractAddress,
      memo,
      partnerSlug,
      payloadHash: hashAttestationPayload(canonicalPayload),
      recipientIdentifier,
    };
  }

  private parseAttestationTiming(
    createAttestationDto: CreateAttestationDto,
  ): AttestationTiming {
    const issuedAt = new Date(createAttestationDto.issuedAt);
    const effectiveFrom = new Date(createAttestationDto.effectiveFrom);
    const expiresAt = createAttestationDto.expiresAt
      ? new Date(createAttestationDto.expiresAt)
      : null;

    if (issuedAt > effectiveFrom) {
      throw new BadRequestException(
        'effectiveFrom must be the same as or later than issuedAt.',
      );
    }

    return {
      effectiveFrom,
      expiresAt,
      issuedAt,
    };
  }

  private async resolveAttestationCorridor(
    transaction: Prisma.TransactionClient,
    createAttestationDto: CreateAttestationDto,
    normalizedFields: NormalizedAttestationFields,
  ) {
    const chain = await transaction.chain.findFirst({
      where: {
        slug: normalizedFields.chain,
        isActive: true,
      },
    });

    if (!chain) {
      throw new BadRequestException(
        `Chain '${createAttestationDto.chain.trim()}' is not enabled for attestation ingestion.`,
      );
    }

    const asset = await transaction.asset.findFirst({
      where: {
        code: normalizedFields.assetCode,
        symbol: normalizedFields.assetSymbol,
        isActive: true,
      },
    });

    if (!asset) {
      throw new BadRequestException(
        `Asset '${createAttestationDto.assetCode.trim()}' is not enabled for attestation ingestion.`,
      );
    }

    const assetNetwork = await transaction.assetNetwork.findFirst({
      where: {
        assetId: asset.id,
        chainId: chain.id,
        contractAddressNormalized: normalizedFields.contractAddress,
        standard: createAttestationDto.tokenStandard,
        isActive: true,
      },
    });

    if (!assetNetwork) {
      throw new BadRequestException(
        'The asset-network corridor is not enabled for attestation ingestion.',
      );
    }

    if (
      createAttestationDto.decimals !== undefined &&
      assetNetwork.decimals !== createAttestationDto.decimals
    ) {
      throw new BadRequestException(
        'Attestation decimals do not match the registered asset-network corridor.',
      );
    }

    return {
      asset,
      assetNetwork,
      chain,
    };
  }

  private async applyDestinationAttestation(
    transaction: Prisma.TransactionClient,
    createAttestationDto: ResolvedCreateAttestationDto,
    assetNetworkId: string,
    recipientId: string,
    environment: AuthenticatedPartner['environment'],
    normalizedFields: NormalizedAttestationFields,
    timing: AttestationTiming,
  ) {
    const addressNormalizedBlindIndex = this.buildAddressBlindIndex(
      normalizedFields.address,
    );
    let destination = await transaction.recipientDestination.findFirst({
      where: {
        recipientId,
        environment,
        assetNetworkId,
        memoValue: normalizedFields.memo,
        OR: [
          {
            addressNormalizedBlindIndex,
          },
          {
            addressNormalized: normalizedFields.address,
          },
        ],
      },
    });

    if (
      createAttestationDto.attestationType ===
      AttestationType.DESTINATION_REVOCATION
    ) {
      if (!destination) {
        throw new BadRequestException(
          'Cannot revoke a destination that is not registered for the recipient.',
        );
      }

      return transaction.recipientDestination.update({
        where: { id: destination.id },
        data: {
          status: DestinationStatus.REVOKED,
          isDefault: false,
          revokedAt: timing.effectiveFrom,
          expiresAt: timing.expiresAt,
          lastAttestedAt: timing.issuedAt,
        },
      });
    }

    await transaction.recipientDestination.updateMany({
      where: {
        recipientId,
        environment,
        assetNetworkId,
        status: DestinationStatus.ACTIVE,
        NOT: {
          addressNormalizedBlindIndex,
          memoValue: normalizedFields.memo,
        },
      },
      data: {
        status: DestinationStatus.REVOKED,
        isDefault: false,
        revokedAt: timing.effectiveFrom,
      },
    });

    const destinationData = {
      addressRaw: null,
      addressRawCiphertext: this.sealOptionalString(
        createAttestationDto.address,
      ),
      addressNormalized: null,
      addressNormalizedBlindIndex,
      status: DestinationStatus.ACTIVE,
      isDefault: true,
      effectiveFrom: timing.effectiveFrom,
      lastAttestedAt: timing.issuedAt,
      expiresAt: timing.expiresAt,
      revokedAt: null,
    };

    destination = destination
      ? await transaction.recipientDestination.update({
          where: {
            id: destination.id,
          },
          data: destinationData,
        })
      : await transaction.recipientDestination.create({
          data: {
            recipientId,
            environment,
            assetNetworkId,
            memoValue: normalizedFields.memo,
            ...destinationData,
          },
        });

    return destination;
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
    value: Prisma.InputJsonValue | null | undefined,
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

  private buildAddressBlindIndex(normalizedAddress: string): string {
    return buildBlindIndex(
      normalizedAddress,
      this.configService.get('BLIND_INDEX_MASTER_SECRET', {
        infer: true,
      }),
    );
  }

  private buildIdentifierBlindIndex(normalizedIdentifier: string): string {
    return buildBlindIndex(
      normalizedIdentifier,
      this.configService.get('BLIND_INDEX_MASTER_SECRET', {
        infer: true,
      }),
    );
  }

  private buildAttestationWebhookPayload(
    webhookEventType: WebhookEventType,
    partner: string,
    attestationId: string,
    attestationType: AttestationType,
    recipientIdentifier: string,
    recipientDisplayName: string | null,
    chain: string,
    asset: string,
    address: string,
    memo: string,
    expiresAt: string | null,
    status: VerificationStatus,
    sequenceNumber: string,
  ): Prisma.InputJsonValue {
    return {
      eventType: webhookEventType,
      occurredAt: new Date().toISOString(),
      partner,
      recipientIdentifier,
      recipientDisplayName,
      attestationType,
      chain,
      asset,
      address,
      memo,
      expiresAt,
      attestationId,
      status,
      sequenceNumber,
    };
  }

  async listPartnerAttestations(
    partnerId: string,
    environment: AuthenticatedPartner['environment'],
    params: {
      asset?: string;
      attestationType?: AttestationType;
      chain?: string;
      limit: number;
      recipientId?: string;
      recipientIdentifier?: string;
      verificationStatus?: AttestationVerificationStatus;
    },
  ) {
    const attestations = await this.prismaService.attestation.findMany({
      where: {
        partnerId,
        environment,
        ...(params.attestationType
          ? {
              attestationType: params.attestationType,
            }
          : {}),
        ...(params.recipientId
          ? {
              recipientId: params.recipientId,
            }
          : {}),
        ...(params.recipientIdentifier
          ? {
              OR: [
                {
                  recipientIdentifierSnapshotBlindIndex:
                    this.buildIdentifierBlindIndex(
                      this.normalizationService.normalizeIdentifier(
                        params.recipientIdentifier,
                      ),
                    ),
                },
                {
                  recipientIdentifierSnapshot:
                    this.normalizationService.normalizeIdentifier(
                      params.recipientIdentifier,
                    ),
                },
              ],
            }
          : {}),
        ...(params.verificationStatus
          ? {
              verificationStatus: params.verificationStatus,
            }
          : {}),
        ...(params.chain || params.asset
          ? {
              assetNetwork: {
                ...(params.chain
                  ? {
                      chain: {
                        slug: this.normalizationService.normalizeChain(
                          params.chain,
                        ),
                      },
                    }
                  : {}),
                ...(params.asset
                  ? {
                      asset: {
                        code: this.normalizationService.normalizeAssetCode(
                          params.asset,
                        ),
                      },
                    }
                  : {}),
              },
            }
          : {}),
      },
      include: {
        recipient: true,
        destination: true,
        assetNetwork: {
          include: {
            asset: true,
            chain: true,
          },
        },
        signingKey: true,
      },
      orderBy: [{ issuedAt: 'desc' }, { sequenceNumber: 'desc' }],
      take: params.limit,
    });

    return attestations.map((attestation) => ({
      id: attestation.id,
      attestationType: attestation.attestationType,
      verificationStatus: attestation.verificationStatus,
      recipientId: attestation.recipientId,
      recipientExternalId: attestation.recipient.externalRecipientId,
      recipientDisplayName: this.readProtectedString(
        attestation.displayNameSnapshot,
        attestation.displayNameSnapshotCiphertext,
      ),
      recipientIdentifier: this.readProtectedString(
        attestation.recipientIdentifierSnapshot,
        attestation.recipientIdentifierSnapshotCiphertext,
      ),
      chain: attestation.assetNetwork?.chain.slug ?? null,
      assetCode: attestation.assetNetwork?.asset.code ?? null,
      assetSymbol: attestation.assetNetwork?.asset.symbol ?? null,
      address: this.readProtectedString(
        attestation.addressRaw,
        attestation.addressRawCiphertext,
      ),
      memo: attestation.memoValue || null,
      destinationId: attestation.destinationId,
      destinationStatus: attestation.destination?.status ?? null,
      keyId: attestation.signingKey.keyId,
      sequenceNumber: attestation.sequenceNumber.toString(),
      issuedAt: attestation.issuedAt.toISOString(),
      effectiveFrom: attestation.effectiveFrom.toISOString(),
      expiresAt: attestation.expiresAt?.toISOString() ?? null,
      verifiedAt: attestation.verifiedAt?.toISOString() ?? null,
      ingestedAt: attestation.ingestedAt.toISOString(),
    }));
  }

  async getPartnerAttestation(
    partnerId: string,
    environment: AuthenticatedPartner['environment'],
    attestationId: string,
  ) {
    const attestation = await this.prismaService.attestation.findFirst({
      where: {
        id: attestationId,
        partnerId,
        environment,
      },
      include: {
        recipient: true,
        identifier: true,
        destination: true,
        assetNetwork: {
          include: {
            asset: true,
            chain: true,
          },
        },
        signingKey: true,
        supersedes: {
          select: {
            id: true,
          },
        },
        supersededBy: {
          select: {
            id: true,
          },
          orderBy: {
            issuedAt: 'desc',
          },
        },
      },
    });

    if (!attestation) {
      return null;
    }

    const canonicalPayload =
      this.readProtectedString(
        attestation.canonicalPayload,
        attestation.canonicalPayloadCiphertext,
      ) ?? attestation.canonicalPayload;
    const payload =
      this.readProtectedJsonValue(
        attestation.payload,
        attestation.payloadCiphertext,
      ) ?? attestation.payload;

    return {
      id: attestation.id,
      attestationType: attestation.attestationType,
      verificationStatus: attestation.verificationStatus,
      canonicalPayload,
      payload,
      payloadHash: attestation.payloadHash,
      signature: attestation.signature,
      partnerId: attestation.partnerId,
      recipient: {
        id: attestation.recipient.id,
        externalRecipientId: attestation.recipient.externalRecipientId,
        displayName: this.readProtectedString(
          attestation.displayNameSnapshot,
          attestation.displayNameSnapshotCiphertext,
        ),
        identifier: this.readProtectedString(
          attestation.recipientIdentifierSnapshot,
          attestation.recipientIdentifierSnapshotCiphertext,
        ),
      },
      identifier: attestation.identifier
        ? {
            id: attestation.identifier.id,
            kind: attestation.identifier.kind,
            rawValue: this.readProtectedString(
              attestation.identifier.rawValue,
              attestation.identifier.rawValueCiphertext,
            ),
            normalizedValue: attestation.identifier.normalizedValue,
          }
        : null,
      destination: attestation.destination
        ? {
            id: attestation.destination.id,
            address: this.readProtectedString(
              attestation.destination.addressRaw,
              attestation.destination.addressRawCiphertext,
            ),
            normalizedAddress: attestation.destination.addressNormalized,
            memoValue: attestation.destination.memoValue || null,
            status: attestation.destination.status,
          }
        : null,
      assetNetwork: attestation.assetNetwork
        ? {
            id: attestation.assetNetwork.id,
            chain: attestation.assetNetwork.chain.slug,
            chainDisplayName: attestation.assetNetwork.chain.displayName,
            assetCode: attestation.assetNetwork.asset.code,
            assetSymbol: attestation.assetNetwork.asset.symbol,
            tokenStandard: attestation.assetNetwork.standard,
          }
        : null,
      signingKey: {
        id: attestation.signingKey.id,
        keyId: attestation.signingKey.keyId,
        algorithm: attestation.signingKey.algorithm,
        fingerprint: attestation.signingKey.fingerprint,
      },
      sequenceNumber: attestation.sequenceNumber.toString(),
      issuedAt: attestation.issuedAt.toISOString(),
      effectiveFrom: attestation.effectiveFrom.toISOString(),
      expiresAt: attestation.expiresAt?.toISOString() ?? null,
      verifiedAt: attestation.verifiedAt?.toISOString() ?? null,
      revokedAt: attestation.revokedAt?.toISOString() ?? null,
      ingestedAt: attestation.ingestedAt.toISOString(),
      supersedesAttestationId: attestation.supersedes?.id ?? null,
      supersededByAttestationIds: attestation.supersededBy.map(
        (nextAttestation) => nextAttestation.id,
      ),
    };
  }

  private async recordFailedAttestationIngestion(
    createAttestationDto: CreateAttestationDto,
    authenticatedPartner: AuthenticatedPartner,
    error: unknown,
    normalizedFields: NormalizedAttestationFields | null,
    materializedSensitiveFields: Pick<
      ResolvedCreateAttestationDto,
      'recipientIdentifier' | 'address'
    > | null,
  ) {
    try {
      const auditContext = this.buildAuditActorContext(authenticatedPartner);
      const recipientIdentifierBlindIndex =
        normalizedFields?.recipientIdentifier
          ? this.buildIdentifierBlindIndex(normalizedFields.recipientIdentifier)
          : null;

      await this.auditService.recordEvent({
        actorType: auditContext.actorType,
        actorPartnerId: auditContext.actorPartnerId,
        subjectPartnerId: authenticatedPartner.partnerId,
        actorIdentifier: auditContext.actorIdentifier,
        action: 'attestation.ingest_failed',
        entityType: 'AttestationIngestion',
        entityId:
          normalizedFields?.payloadHash ??
          `${authenticatedPartner.partnerId}:${createAttestationDto.sequenceNumber}`,
        summary: `Rejected ${createAttestationDto.attestationType.toLowerCase()} attestation.`,
        metadata: {
          algorithm: createAttestationDto.algorithm,
          asset:
            normalizedFields?.assetSymbol ??
            createAttestationDto.assetSymbol.trim(),
          assetCode:
            normalizedFields?.assetCode ??
            createAttestationDto.assetCode.trim(),
          attestationType: createAttestationDto.attestationType,
          environment: authenticatedPartner.environment,
          chain: normalizedFields?.chain ?? createAttestationDto.chain.trim(),
          error: this.stringifyError(error),
          keyId: createAttestationDto.keyId.trim(),
          partnerSlug:
            normalizedFields?.partnerSlug ?? createAttestationDto.partnerSlug,
          recipientExternalId: createAttestationDto.recipientExternalId.trim(),
          recipientIdentifierBlindIndex,
          recipientIdentifierSubmitted: Boolean(
            materializedSensitiveFields?.recipientIdentifier ||
            createAttestationDto.recipientIdentifier ||
            createAttestationDto.recipientIdentifierEncrypted,
          ),
          sequenceNumber: createAttestationDto.sequenceNumber,
        },
      });
    } catch {
      return;
    }
  }

  private buildAuditActorContext(authenticatedPartner: AuthenticatedPartner): {
    actorIdentifier: string;
    actorPartnerId: string;
    actorType: AuditActorType;
  } {
    return {
      actorType:
        authenticatedPartner.actorType === 'PARTNER_USER'
          ? AuditActorType.USER
          : AuditActorType.PARTNER,
      actorPartnerId: authenticatedPartner.partnerId,
      actorIdentifier: authenticatedPartner.actorIdentifier,
    };
  }

  private stringifyError(error: unknown) {
    if (error instanceof Error) {
      return error.message;
    }

    if (typeof error === 'string') {
      return error;
    }

    return 'Unknown attestation ingestion error.';
  }

  private async resolveSensitiveAttestationFields(
    createAttestationDto: CreateAttestationDto,
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>,
  ): Promise<ResolvedCreateAttestationDto> {
    const recipientIdentifier = await this.readSensitiveInput({
      plainValue: createAttestationDto.recipientIdentifier,
      encryptedValue: createAttestationDto.recipientIdentifierEncrypted,
      loadEncryptedSubmissionPolicy,
      fieldLabel: 'Recipient identifier',
      maxLength: 128,
    });
    const address = await this.readSensitiveInput({
      plainValue: createAttestationDto.address,
      encryptedValue: createAttestationDto.addressEncrypted,
      loadEncryptedSubmissionPolicy,
      fieldLabel: 'Address',
    });

    return {
      ...createAttestationDto,
      recipientIdentifier,
      address,
    };
  }

  private async readSensitiveInput(params: {
    plainValue: string | null | undefined;
    encryptedValue: EncryptedFieldDto | null | undefined;
    loadEncryptedSubmissionPolicy: () => Promise<PartnerEncryptedSubmissionPolicy>;
    fieldLabel: string;
    maxLength?: number;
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
      ? await this.encryptedSubmissionService.openField(
          params.encryptedValue,
          await params.loadEncryptedSubmissionPolicy(),
          params.fieldLabel,
        )
      : plainValue;

    if (!value || value.trim().length === 0) {
      throw new BadRequestException(`${params.fieldLabel} is required.`);
    }

    const trimmedValue = value.trim();

    if (
      params.maxLength !== undefined &&
      trimmedValue.length > params.maxLength
    ) {
      throw new BadRequestException(
        `${params.fieldLabel} must be at most ${params.maxLength} characters.`,
      );
    }

    return trimmedValue;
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
