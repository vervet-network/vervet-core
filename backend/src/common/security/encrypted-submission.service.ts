import {
  BadRequestException,
  ForbiddenException,
  HttpException,
  Injectable,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { EnvironmentVariables } from '../../config/environment';
import { PrismaService } from '../../prisma/prisma.service';
import type { EncryptedFieldDto } from './encrypted-field.dto';
import { openEncryptedField } from './encrypted-field.util';
import { EncryptedSubmissionKmsService } from './encrypted-submission-kms.service';
import {
  deriveServerPqcEncryptionKeySet,
  isPostQuantumEncryptedFieldAlgorithm,
  openPostQuantumEncryptedField,
  serializePublicKeysBundle,
  type PostQuantumPublicKeysBundle,
  type ServerPostQuantumKeySet,
} from './post-quantum.util';

export type EncryptedSubmissionKeyProvider =
  | {
      kind: 'PLATFORM_MANAGED';
    }
  | {
      kind: 'EXTERNAL_KMS';
      customerKeyArn: string;
      customerKeyStatus: string | null;
    };

export interface PartnerEncryptedSubmissionPolicy {
  enabled: boolean;
  keyProvider: EncryptedSubmissionKeyProvider;
}

@Injectable()
export class EncryptedSubmissionService {
  private cachedPqcKeySet: ServerPostQuantumKeySet | null = null;

  constructor(
    private readonly prismaService: PrismaService,
    private readonly configService: ConfigService<EnvironmentVariables, true>,
    private readonly encryptedSubmissionKmsService: EncryptedSubmissionKmsService,
  ) {}

  getPublicEncryptionKeys(): PostQuantumPublicKeysBundle {
    return serializePublicKeysBundle(this.getServerPqcKeySet());
  }

  async getPartnerPolicy(
    partnerId: string,
  ): Promise<PartnerEncryptedSubmissionPolicy> {
    const settings =
      await this.prismaService.partnerSecuritySettings.findUnique({
        where: {
          partnerId,
        },
        select: {
          enableEncryptedSubmission: true,
          enterpriseByokEnabled: true,
          customerKeyArn: true,
          customerKeyStatus: true,
        },
      });

    return {
      enabled: settings?.enableEncryptedSubmission ?? false,
      keyProvider: this.resolveKeyProvider({
        enterpriseByokEnabled: settings?.enterpriseByokEnabled ?? false,
        customerKeyArn: settings?.customerKeyArn ?? null,
        customerKeyStatus: settings?.customerKeyStatus ?? null,
      }),
    };
  }

  async openField(
    encryptedValue: EncryptedFieldDto,
    policy: PartnerEncryptedSubmissionPolicy,
    fieldLabel: string,
  ): Promise<string> {
    if (!policy.enabled) {
      throw new ForbiddenException(
        'Encrypted submission is not enabled for this partner.',
      );
    }

    if (isPostQuantumEncryptedFieldAlgorithm(encryptedValue.alg)) {
      const serverKeySet = this.getServerPqcKeySet();

      if (encryptedValue.keyId.trim() !== serverKeySet.keyId) {
        throw new BadRequestException(
          `${fieldLabel} encrypted payload references unknown post-quantum keyId '${encryptedValue.keyId}'.`,
        );
      }

      const keyPair = serverKeySet.keys[encryptedValue.alg];

      try {
        return openPostQuantumEncryptedField(encryptedValue, keyPair.secretKey);
      } catch (error: unknown) {
        throw new BadRequestException(
          `${fieldLabel} post-quantum encrypted payload could not be decrypted.`,
          {
            cause: error,
          },
        );
      }
    }

    const decryptionSecret = await this.resolveDecryptionSecret(
      policy.keyProvider,
      encryptedValue,
      fieldLabel,
    );

    try {
      return openEncryptedField(encryptedValue, decryptionSecret);
    } catch (error: unknown) {
      throw new BadRequestException(
        `${fieldLabel} encrypted payload could not be decrypted.`,
        {
          cause: error,
        },
      );
    }
  }

  private resolveKeyProvider(params: {
    enterpriseByokEnabled: boolean;
    customerKeyArn: string | null;
    customerKeyStatus: string | null;
  }): EncryptedSubmissionKeyProvider {
    const customerKeyArn = params.customerKeyArn?.trim() ?? null;
    const customerKeyStatus = params.customerKeyStatus?.trim() ?? null;

    if (params.enterpriseByokEnabled && customerKeyArn) {
      return {
        kind: 'EXTERNAL_KMS',
        customerKeyArn,
        customerKeyStatus,
      };
    }

    return {
      kind: 'PLATFORM_MANAGED',
    };
  }

  private async resolveDecryptionSecret(
    keyProvider: EncryptedSubmissionKeyProvider,
    encryptedValue: EncryptedFieldDto,
    fieldLabel: string,
  ): Promise<string | Buffer> {
    switch (keyProvider.kind) {
      case 'EXTERNAL_KMS':
        return this.resolveExternalKmsSecret(
          keyProvider,
          encryptedValue,
          fieldLabel,
        );
      case 'PLATFORM_MANAGED':
      default:
        return this.getPlatformManagedSecret();
    }
  }

  private async resolveExternalKmsSecret(
    keyProvider: Extract<
      EncryptedSubmissionKeyProvider,
      {
        kind: 'EXTERNAL_KMS';
      }
    >,
    encryptedValue: EncryptedFieldDto,
    fieldLabel: string,
  ): Promise<Buffer> {
    const customerKeyStatus = keyProvider.customerKeyStatus?.trim() ?? null;

    if (customerKeyStatus && customerKeyStatus !== 'ACTIVE') {
      throw new ForbiddenException(
        'Encrypted submission customer key is not active.',
      );
    }

    const encryptedDataKey = encryptedValue.encryptedDataKey?.trim();

    if (!encryptedDataKey) {
      throw new BadRequestException(
        `${fieldLabel} encrypted payload must include encryptedDataKey for external KMS.`,
      );
    }

    try {
      return await this.encryptedSubmissionKmsService.decryptDataKey({
        customerKeyArn: keyProvider.customerKeyArn,
        encryptedDataKey,
        encryptionContext: encryptedValue.kmsEncryptionContext,
      });
    } catch (error: unknown) {
      if (error instanceof HttpException) {
        throw error;
      }

      throw new BadRequestException(
        `${fieldLabel} encrypted data key could not be decrypted.`,
        {
          cause: error,
        },
      );
    }
  }

  private getPlatformManagedSecret(): string {
    return this.configService.get('ENCRYPTED_SUBMISSION_MASTER_SECRET', {
      infer: true,
    });
  }

  private getServerPqcKeySet(): ServerPostQuantumKeySet {
    if (this.cachedPqcKeySet) {
      return this.cachedPqcKeySet;
    }

    const keyId =
      this.configService.get('PQC_ENCRYPTION_KEY_ID', {
        infer: true,
      }) || 'vervet-pqc-kem-v1';
    const masterSeed =
      this.configService.get('PQC_ENCRYPTION_MASTER_SEED', {
        infer: true,
      }) || this.getPlatformManagedSecret();

    this.cachedPqcKeySet = deriveServerPqcEncryptionKeySet(masterSeed, keyId);

    return this.cachedPqcKeySet;
  }
}
