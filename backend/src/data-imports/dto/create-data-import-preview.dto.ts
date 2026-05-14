import { DataPartnerImportFormat } from '@prisma/client';
import { IsEnum, IsOptional, IsString, MaxLength } from 'class-validator';

export class CreateDataImportPreviewDto {
  @IsEnum(DataPartnerImportFormat)
  format!: DataPartnerImportFormat;

  @IsString()
  @MaxLength(1_000_000)
  content!: string;

  @IsOptional()
  @IsString()
  @MaxLength(160)
  originalFilename?: string;
}
