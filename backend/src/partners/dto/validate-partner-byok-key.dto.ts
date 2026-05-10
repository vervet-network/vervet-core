import {
  IsObject,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
} from 'class-validator';

export class ValidatePartnerByokKeyDto {
  @IsString()
  @MaxLength(8192)
  encryptedDataKey!: string;

  @IsOptional()
  @IsObject()
  kmsEncryptionContext?: Record<string, string>;

  @IsOptional()
  @IsString()
  @Matches(/^[a-fA-F0-9]{64}$/u)
  expectedPlaintextSha256?: string;
}
