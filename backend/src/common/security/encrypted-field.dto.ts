import {
  IsIn,
  IsObject,
  IsOptional,
  IsString,
  MaxLength,
} from 'class-validator';

export class EncryptedFieldDto {
  @IsIn(['AES-256-GCM'])
  alg!: 'AES-256-GCM';

  @IsString()
  @MaxLength(128)
  keyId!: string;

  @IsString()
  @MaxLength(512)
  iv!: string;

  @IsString()
  ciphertext!: string;

  @IsOptional()
  @IsString()
  @MaxLength(512)
  authTag?: string;

  @IsOptional()
  @IsString()
  @MaxLength(256)
  aad?: string;

  @IsOptional()
  @IsString()
  @MaxLength(128)
  blindIndex?: string;

  @IsOptional()
  @IsString()
  @MaxLength(8192)
  encryptedDataKey?: string;

  @IsOptional()
  @IsObject()
  kmsEncryptionContext?: Record<string, string>;
}
