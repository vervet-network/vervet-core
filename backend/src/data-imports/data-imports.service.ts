import {
  BadRequestException,
  HttpException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  AttestationType,
  DataPartnerImportFormat,
  DataPartnerImportRowStatus,
  DataPartnerImportStatus,
  IdentifierKind,
  Prisma,
  SigningKeyAlgorithm,
  TokenStandard,
} from '@prisma/client';
import type { AuthenticatedPartner } from '../auth/authenticated-partner.interface';
import { AttestationsService } from '../attestations/attestations.service';
import { CreateAttestationDto } from '../attestations/dto/create-attestation.dto';
import {
  SUPPORTED_ENCRYPTED_FIELD_ALGORITHMS,
  type EncryptedFieldAlgorithm,
} from '../common/security/encrypted-field.util';
import type { EncryptedFieldDto } from '../common/security/encrypted-field.dto';
import {
  openSealedString,
  sealString,
} from '../common/security/sealed-data.util';
import type { EnvironmentVariables } from '../config/environment';
import { PrismaService } from '../prisma/prisma.service';
import { CreateDataImportPreviewDto } from './dto/create-data-import-preview.dto';

const maxImportRows = 1000;
const attestationBatchSize = 100;

interface ParsedImportRow {
  rowIndex: number;
  raw: unknown;
}

interface PreparedImportRow {
  errorMessage?: string;
  errorStatusCode?: number;
  payload?: CreateAttestationDto;
  payloadHash?: string;
  rowIndex: number;
  sequenceNumber?: string;
  status: DataPartnerImportRowStatus;
}

type DataImportJobWithRows = Prisma.DataPartnerImportJobGetPayload<{
  include: {
    createdByUser: {
      select: {
        email: true;
        fullName: true;
        id: true;
      };
    };
    rows: true;
  };
}>;

type DataImportJobListItem = Prisma.DataPartnerImportJobGetPayload<{
  include: {
    _count: {
      select: {
        rows: true;
      };
    };
    createdByUser: {
      select: {
        email: true;
        fullName: true;
        id: true;
      };
    };
  };
}>;

@Injectable()
export class DataImportsService {
  constructor(
    private readonly prismaService: PrismaService,
    private readonly attestationsService: AttestationsService,
    private readonly configService: ConfigService<EnvironmentVariables, true>,
  ) {}

  async createPreview(
    authenticatedPartner: AuthenticatedPartner,
    createDataImportPreviewDto: CreateDataImportPreviewDto,
  ) {
    const parsedRows = this.parseImportContent(createDataImportPreviewDto);
    const preparedRows: PreparedImportRow[] = [];

    for (const parsedRow of parsedRows) {
      let payload: CreateAttestationDto | undefined;

      try {
        payload = this.coerceAttestationPayload(parsedRow.raw);
        const preview = await this.attestationsService.previewAttestation(
          payload,
          authenticatedPartner,
        );

        if (preview.status === 'VALID') {
          preparedRows.push({
            rowIndex: parsedRow.rowIndex,
            status: DataPartnerImportRowStatus.VALID,
            sequenceNumber: preview.sequenceNumber,
            payloadHash: preview.payloadHash,
            payload,
          });
        } else {
          preparedRows.push({
            rowIndex: parsedRow.rowIndex,
            status: DataPartnerImportRowStatus.FAILED,
            sequenceNumber: preview.sequenceNumber,
            payload,
            errorStatusCode: preview.error.statusCode,
            errorMessage: preview.error.message,
          });
        }
      } catch (error: unknown) {
        preparedRows.push({
          rowIndex: parsedRow.rowIndex,
          status: DataPartnerImportRowStatus.FAILED,
          sequenceNumber: payload?.sequenceNumber.toString(),
          payload,
          ...this.serializeRowError(error),
        });
      }
    }

    const summary = this.buildSummary(preparedRows);
    const createdJob = await this.prismaService.dataPartnerImportJob.create({
      data: {
        partnerId: authenticatedPartner.partnerId,
        environment: authenticatedPartner.environment,
        createdByUserId: authenticatedPartner.partnerUserId,
        format: createDataImportPreviewDto.format,
        originalFilename:
          createDataImportPreviewDto.originalFilename?.trim() || null,
        status: DataPartnerImportStatus.PREVIEWED,
        summary: summary,
        rows: {
          create: preparedRows.map((row) => ({
            rowIndex: row.rowIndex,
            status: row.status,
            sequenceNumber: row.sequenceNumber,
            payloadHash: row.payloadHash,
            errorStatusCode: row.errorStatusCode,
            errorMessage: row.errorMessage,
            payload: row.payload ? {} : undefined,
            payloadCiphertext: row.payload
              ? this.sealPayload(row.payload)
              : undefined,
          })),
        },
      },
      include: this.jobWithRowsInclude(),
    });

    return this.serializeJob(createdJob);
  }

  async listImports(
    authenticatedPartner: AuthenticatedPartner,
    params: { limit?: number },
  ) {
    const jobs = await this.prismaService.dataPartnerImportJob.findMany({
      where: {
        partnerId: authenticatedPartner.partnerId,
        environment: authenticatedPartner.environment,
      },
      include: {
        _count: {
          select: {
            rows: true,
          },
        },
        createdByUser: {
          select: {
            id: true,
            email: true,
            fullName: true,
          },
        },
      },
      orderBy: {
        createdAt: 'desc',
      },
      take: this.normalizeLimit(params.limit),
    });

    return jobs.map((job) => this.serializeJobListItem(job));
  }

  async getImport(
    authenticatedPartner: AuthenticatedPartner,
    importJobId: string,
  ) {
    const job = await this.findPartnerImportJobOrThrow(
      authenticatedPartner,
      importJobId,
    );

    return this.serializeJob(job);
  }

  async submitImport(
    authenticatedPartner: AuthenticatedPartner,
    importJobId: string,
  ) {
    const job = await this.findPartnerImportJobOrThrow(
      authenticatedPartner,
      importJobId,
    );

    if (job.status !== DataPartnerImportStatus.PREVIEWED) {
      throw new BadRequestException(
        'Only previewed import jobs can be submitted.',
      );
    }

    const validRows = job.rows.filter(
      (row) => row.status === DataPartnerImportRowStatus.VALID,
    );

    if (validRows.length === 0) {
      throw new BadRequestException(
        'Import job does not contain any valid attestation rows to submit.',
      );
    }

    await this.prismaService.dataPartnerImportJob.update({
      where: {
        id: job.id,
      },
      data: {
        status: DataPartnerImportStatus.PROCESSING,
        submittedAt: new Date(),
      },
    });

    for (
      let index = 0;
      index < validRows.length;
      index += attestationBatchSize
    ) {
      const chunkRows = validRows.slice(index, index + attestationBatchSize);

      try {
        const chunkAttestations = chunkRows.map((row) =>
          this.coerceAttestationPayload(this.readStoredPayload(row)),
        );
        const batchResult =
          await this.attestationsService.createAttestationBatch(
            {
              attestations: chunkAttestations,
            },
            authenticatedPartner,
            {
              requestNonce: `import-${job.id}-${index}-${Date.now()}`,
              requestTimestamp: new Date().toISOString(),
            },
          );

        await Promise.all(
          batchResult.results.map((result) => {
            const row = chunkRows[result.index];

            if (!row) {
              return Promise.resolve();
            }

            if (result.status === 'FAILED') {
              return this.prismaService.dataPartnerImportRow.update({
                where: {
                  id: row.id,
                },
                data: {
                  status: DataPartnerImportRowStatus.FAILED,
                  sequenceNumber: result.sequenceNumber,
                  errorStatusCode: result.error.statusCode,
                  errorMessage: result.error.message,
                },
              });
            }

            return this.prismaService.dataPartnerImportRow.update({
              where: {
                id: row.id,
              },
              data: {
                status:
                  result.status === 'DUPLICATE'
                    ? DataPartnerImportRowStatus.DUPLICATE
                    : DataPartnerImportRowStatus.ACCEPTED,
                attestationId: result.attestationId,
                sequenceNumber: result.sequenceNumber,
                verificationStatus: result.verificationStatus,
                errorStatusCode: null,
                errorMessage: null,
              },
            });
          }),
        );
      } catch (error: unknown) {
        const serializedError = this.serializeRowError(error);

        await Promise.all(
          chunkRows.map((row) =>
            this.prismaService.dataPartnerImportRow.update({
              where: {
                id: row.id,
              },
              data: {
                status: DataPartnerImportRowStatus.FAILED,
                errorStatusCode: serializedError.errorStatusCode,
                errorMessage: serializedError.errorMessage,
              },
            }),
          ),
        );
      }
    }

    const reloadedJob = await this.findPartnerImportJobOrThrow(
      authenticatedPartner,
      importJobId,
    );
    const summary = this.buildSummary(reloadedJob.rows);
    const finalStatus = this.resolveFinalStatus(summary);
    const completedJob = await this.prismaService.dataPartnerImportJob.update({
      where: {
        id: reloadedJob.id,
      },
      data: {
        status: finalStatus,
        summary: summary,
        completedAt: new Date(),
      },
      include: this.jobWithRowsInclude(),
    });

    return this.serializeJob(completedJob);
  }

  private parseImportContent(
    createDataImportPreviewDto: CreateDataImportPreviewDto,
  ): ParsedImportRow[] {
    if (createDataImportPreviewDto.format === DataPartnerImportFormat.JSON) {
      return this.parseJsonImportContent(createDataImportPreviewDto.content);
    }

    return this.parseCsvImportContent(createDataImportPreviewDto.content);
  }

  private parseJsonImportContent(content: string): ParsedImportRow[] {
    let parsed: unknown;

    try {
      parsed = JSON.parse(content);
    } catch {
      throw new BadRequestException('Import content is not valid JSON.');
    }

    const candidateRows: unknown =
      this.isRecord(parsed) && Array.isArray(parsed.attestations)
        ? parsed.attestations
        : parsed;

    if (!Array.isArray(candidateRows)) {
      throw new BadRequestException(
        'JSON imports must be an array or an object with an attestations array.',
      );
    }

    const rows: unknown[] = candidateRows;

    return this.limitRows(
      rows.map((row, index) => ({
        rowIndex: index + 1,
        raw: row,
      })),
    );
  }

  private parseCsvImportContent(content: string): ParsedImportRow[] {
    const rows = this.parseCsvRows(content);

    if (rows.length < 2) {
      throw new BadRequestException(
        'CSV imports require a header row and at least one attestation row.',
      );
    }

    const headers = rows[0].map((header) => header.trim());
    const parsedRows = rows
      .slice(1)
      .map((row, index) => ({
        rowIndex: index + 2,
        raw: this.mapCsvRow(headers, row),
      }))
      .filter((row) =>
        this.isRecord(row.raw) ? Object.keys(row.raw).length > 0 : false,
      );

    return this.limitRows(parsedRows);
  }

  private parseCsvRows(content: string): string[][] {
    const rows: string[][] = [];
    let row: string[] = [];
    let cell = '';
    let inQuotes = false;

    for (let index = 0; index < content.length; index += 1) {
      const character = content[index];
      const nextCharacter = content[index + 1];

      if (character === '"' && inQuotes && nextCharacter === '"') {
        cell += '"';
        index += 1;
        continue;
      }

      if (character === '"') {
        inQuotes = !inQuotes;
        continue;
      }

      if (character === ',' && !inQuotes) {
        row.push(cell);
        cell = '';
        continue;
      }

      if ((character === '\n' || character === '\r') && !inQuotes) {
        if (character === '\r' && nextCharacter === '\n') {
          index += 1;
        }

        row.push(cell);
        rows.push(row);
        row = [];
        cell = '';
        continue;
      }

      cell += character;
    }

    if (inQuotes) {
      throw new BadRequestException('CSV import has an unterminated quote.');
    }

    if (cell.length > 0 || row.length > 0) {
      row.push(cell);
      rows.push(row);
    }

    return rows.filter((candidateRow) =>
      candidateRow.some((value) => value.trim().length > 0),
    );
  }

  private mapCsvRow(
    headers: string[],
    values: string[],
  ): Record<string, unknown> {
    const record: Record<string, unknown> = {};

    headers.forEach((header, index) => {
      if (!header) {
        return;
      }

      const value = values[index]?.trim() ?? '';

      if (!value) {
        return;
      }

      record[header] = ['sequenceNumber', 'decimals'].includes(header)
        ? Number(value)
        : value;
    });

    return record;
  }

  private limitRows(rows: ParsedImportRow[]): ParsedImportRow[] {
    if (rows.length === 0) {
      throw new BadRequestException(
        'Import content must include at least one attestation row.',
      );
    }

    if (rows.length > maxImportRows) {
      throw new BadRequestException(
        `Import jobs accept up to ${maxImportRows} rows per preview.`,
      );
    }

    return rows;
  }

  private coerceAttestationPayload(raw: unknown): CreateAttestationDto {
    if (!this.isRecord(raw)) {
      throw new BadRequestException('Attestation row must be an object.');
    }

    return {
      partnerSlug: this.readRequiredString(raw, 'partnerSlug'),
      keyId: this.readRequiredString(raw, 'keyId'),
      algorithm: this.readRequiredEnum(
        raw,
        'algorithm',
        Object.values(SigningKeyAlgorithm),
      ),
      attestationType: this.readRequiredEnum(
        raw,
        'attestationType',
        Object.values(AttestationType),
      ),
      sequenceNumber: this.readRequiredInteger(raw, 'sequenceNumber'),
      recipientExternalId: this.readRequiredString(raw, 'recipientExternalId'),
      recipientDisplayName: this.readOptionalString(
        raw,
        'recipientDisplayName',
      ),
      recipientIdentifier: this.readOptionalString(raw, 'recipientIdentifier'),
      recipientIdentifierEncrypted: this.readOptionalEncryptedField(
        raw,
        'recipientIdentifierEncrypted',
      ),
      identifierKind: this.readRequiredEnum(
        raw,
        'identifierKind',
        Object.values(IdentifierKind),
      ),
      chain: this.readRequiredString(raw, 'chain'),
      assetCode: this.readRequiredString(raw, 'assetCode'),
      assetSymbol: this.readRequiredString(raw, 'assetSymbol'),
      tokenStandard: this.readRequiredEnum(
        raw,
        'tokenStandard',
        Object.values(TokenStandard),
      ),
      contractAddress: this.readOptionalString(raw, 'contractAddress'),
      decimals: this.readOptionalInteger(raw, 'decimals'),
      address: this.readOptionalString(raw, 'address'),
      addressEncrypted: this.readOptionalEncryptedField(
        raw,
        'addressEncrypted',
      ),
      memo: this.readOptionalString(raw, 'memo'),
      issuedAt: this.readRequiredString(raw, 'issuedAt'),
      effectiveFrom: this.readRequiredString(raw, 'effectiveFrom'),
      expiresAt: this.readOptionalString(raw, 'expiresAt'),
      signature: this.readRequiredString(raw, 'signature'),
    };
  }

  private readRequiredString(
    raw: Record<string, unknown>,
    fieldName: string,
  ): string {
    const value = raw[fieldName];

    if (typeof value !== 'string' || !value.trim()) {
      throw new BadRequestException(`${fieldName} is required.`);
    }

    return value.trim();
  }

  private readOptionalString(
    raw: Record<string, unknown>,
    fieldName: string,
  ): string | undefined {
    const value = raw[fieldName];

    if (value === undefined || value === null || value === '') {
      return undefined;
    }

    if (typeof value !== 'string') {
      throw new BadRequestException(`${fieldName} must be a string.`);
    }

    return value.trim();
  }

  private readRequiredInteger(
    raw: Record<string, unknown>,
    fieldName: string,
  ): number {
    const value = raw[fieldName];
    const numberValue =
      typeof value === 'number'
        ? value
        : typeof value === 'string'
          ? Number(value)
          : Number.NaN;

    if (!Number.isInteger(numberValue) || numberValue < 1) {
      throw new BadRequestException(`${fieldName} must be a positive integer.`);
    }

    return numberValue;
  }

  private readOptionalInteger(
    raw: Record<string, unknown>,
    fieldName: string,
  ): number | undefined {
    const value = raw[fieldName];

    if (value === undefined || value === null || value === '') {
      return undefined;
    }

    const numberValue =
      typeof value === 'number'
        ? value
        : typeof value === 'string'
          ? Number(value)
          : Number.NaN;

    if (!Number.isInteger(numberValue) || numberValue < 0) {
      throw new BadRequestException(
        `${fieldName} must be a non-negative integer.`,
      );
    }

    return numberValue;
  }

  private readRequiredEnum<T extends string>(
    raw: Record<string, unknown>,
    fieldName: string,
    allowedValues: readonly T[],
  ): T {
    const value = this.readRequiredString(raw, fieldName);

    if (!allowedValues.includes(value as T)) {
      throw new BadRequestException(`${fieldName} is not supported.`);
    }

    return value as T;
  }

  private readOptionalRecord(raw: Record<string, unknown>, fieldName: string) {
    const value = raw[fieldName];

    if (value === undefined || value === null) {
      return undefined;
    }

    if (!this.isRecord(value)) {
      throw new BadRequestException(`${fieldName} must be an object.`);
    }

    return value;
  }

  private readOptionalEncryptedField(
    raw: Record<string, unknown>,
    fieldName: string,
  ): EncryptedFieldDto | undefined {
    const value = this.readOptionalRecord(raw, fieldName);

    if (!value) {
      return undefined;
    }
    const alg = this.readRequiredString(value, 'alg');

    if (
      !SUPPORTED_ENCRYPTED_FIELD_ALGORITHMS.includes(
        alg as EncryptedFieldAlgorithm,
      )
    ) {
      throw new BadRequestException(`${fieldName}.alg is not supported.`);
    }

    return {
      alg: alg as EncryptedFieldAlgorithm,
      keyId: this.readRequiredString(value, 'keyId'),
      iv: this.readRequiredString(value, 'iv'),
      ciphertext: this.readRequiredString(value, 'ciphertext'),
      authTag: this.readOptionalString(value, 'authTag'),
      aad: this.readOptionalString(value, 'aad'),
      blindIndex: this.readOptionalString(value, 'blindIndex'),
      encapsulatedKey: this.readOptionalString(value, 'encapsulatedKey'),
      encryptedDataKey: this.readOptionalString(value, 'encryptedDataKey'),
      kmsEncryptionContext: this.readOptionalStringRecord(
        value,
        'kmsEncryptionContext',
      ),
    };
  }

  private readOptionalStringRecord(
    raw: Record<string, unknown>,
    fieldName: string,
  ): Record<string, string> | undefined {
    const value = raw[fieldName];

    if (value === undefined || value === null) {
      return undefined;
    }

    if (!this.isRecord(value)) {
      throw new BadRequestException(`${fieldName} must be an object.`);
    }

    return Object.fromEntries(
      Object.entries(value).map(([key, entry]) => {
        if (typeof entry !== 'string') {
          throw new BadRequestException(
            `${fieldName}.${key} must be a string.`,
          );
        }

        return [key, entry];
      }),
    );
  }

  private async findPartnerImportJobOrThrow(
    authenticatedPartner: AuthenticatedPartner,
    importJobId: string,
  ) {
    const job = await this.prismaService.dataPartnerImportJob.findFirst({
      where: {
        id: importJobId.trim(),
        partnerId: authenticatedPartner.partnerId,
        environment: authenticatedPartner.environment,
      },
      include: this.jobWithRowsInclude(),
    });

    if (!job) {
      throw new NotFoundException('Data import job was not found.');
    }

    return job;
  }

  private buildSummary(
    rows: Array<{
      status: DataPartnerImportRowStatus;
    }>,
  ) {
    const accepted = rows.filter(
      (row) => row.status === DataPartnerImportRowStatus.ACCEPTED,
    ).length;
    const duplicates = rows.filter(
      (row) => row.status === DataPartnerImportRowStatus.DUPLICATE,
    ).length;
    const failed = rows.filter(
      (row) => row.status === DataPartnerImportRowStatus.FAILED,
    ).length;
    const valid = rows.filter(
      (row) => row.status === DataPartnerImportRowStatus.VALID,
    ).length;

    return {
      total: rows.length,
      valid,
      accepted,
      duplicates,
      failed,
    };
  }

  private resolveFinalStatus(summary: ReturnType<typeof this.buildSummary>) {
    if (summary.failed > 0 && summary.accepted + summary.duplicates === 0) {
      return DataPartnerImportStatus.FAILED;
    }

    if (summary.failed > 0) {
      return DataPartnerImportStatus.COMPLETED_WITH_ERRORS;
    }

    return DataPartnerImportStatus.COMPLETED;
  }

  private serializeJob(job: DataImportJobWithRows) {
    return {
      ...this.serializeJobBase(job),
      rows: job.rows
        .slice()
        .sort((left, right) => left.rowIndex - right.rowIndex)
        .map((row) => ({
          id: row.id,
          rowIndex: row.rowIndex,
          status: row.status,
          sequenceNumber: row.sequenceNumber,
          payloadHash: row.payloadHash,
          attestationId: row.attestationId,
          verificationStatus: row.verificationStatus,
          errorStatusCode: row.errorStatusCode,
          errorMessage: row.errorMessage,
          createdAt: row.createdAt.toISOString(),
          updatedAt: row.updatedAt.toISOString(),
        })),
    };
  }

  private serializeJobListItem(job: DataImportJobListItem) {
    return {
      ...this.serializeJobBase(job),
      rowCount: job._count.rows,
    };
  }

  private serializeJobBase(
    job: Pick<
      DataImportJobWithRows,
      | 'completedAt'
      | 'createdAt'
      | 'createdByUser'
      | 'environment'
      | 'format'
      | 'id'
      | 'originalFilename'
      | 'partnerId'
      | 'status'
      | 'submittedAt'
      | 'summary'
      | 'updatedAt'
    >,
  ) {
    return {
      id: job.id,
      partnerId: job.partnerId,
      environment: job.environment,
      format: job.format,
      status: job.status,
      originalFilename: job.originalFilename,
      summary: job.summary,
      submittedAt: job.submittedAt?.toISOString() ?? null,
      completedAt: job.completedAt?.toISOString() ?? null,
      createdAt: job.createdAt.toISOString(),
      updatedAt: job.updatedAt.toISOString(),
      createdByUser: job.createdByUser
        ? {
            id: job.createdByUser.id,
            email: job.createdByUser.email,
            fullName: job.createdByUser.fullName,
          }
        : null,
    };
  }

  private sealPayload(payload: CreateAttestationDto): string {
    return sealString(
      JSON.stringify(payload),
      this.configService.get('DATA_ENCRYPTION_MASTER_SECRET', {
        infer: true,
      }),
    );
  }

  private readStoredPayload(row: {
    payload: Prisma.JsonValue | null;
    payloadCiphertext: string | null;
  }): unknown {
    if (row.payloadCiphertext) {
      return JSON.parse(
        openSealedString(
          row.payloadCiphertext,
          this.configService.get('DATA_ENCRYPTION_MASTER_SECRET', {
            infer: true,
          }),
        ),
      );
    }

    return row.payload;
  }

  private jobWithRowsInclude() {
    return {
      createdByUser: {
        select: {
          id: true,
          email: true,
          fullName: true,
        },
      },
      rows: {
        orderBy: {
          rowIndex: 'asc' as const,
        },
      },
    };
  }

  private normalizeLimit(limit: number | undefined): number {
    if (!limit) {
      return 20;
    }

    return Math.min(Math.max(limit, 1), 100);
  }

  private serializeRowError(error: unknown) {
    if (error instanceof HttpException) {
      const response = error.getResponse();
      let message = error.message;

      if (
        typeof response === 'object' &&
        response !== null &&
        'message' in response
      ) {
        const responseMessage = response.message;
        message = Array.isArray(responseMessage)
          ? responseMessage.join('; ')
          : String(responseMessage);
      }

      return {
        errorStatusCode: error.getStatus(),
        errorMessage: message,
      };
    }

    return {
      errorStatusCode: 500,
      errorMessage: error instanceof Error ? error.message : String(error),
    };
  }

  private isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
  }
}
