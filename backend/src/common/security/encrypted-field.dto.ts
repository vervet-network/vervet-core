import {
  IsIn,
  IsObject,
  IsOptional,
  IsString,
  MaxLength,
} from 'class-validator';
import {
  SUPPORTED_ENCRYPTED_FIELD_ALGORITHMS,
  type EncryptedFieldAlgorithm,
} from './encrypted-field.util';

export class EncryptedFieldDto {
  @IsIn(SUPPORTED_ENCRYPTED_FIELD_ALGORITHMS)
  alg!: EncryptedFieldAlgorithm;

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
  @MaxLength(4096)
  encapsulatedKey?: string;

  @IsOptional()
  @IsString()
  @MaxLength(8192)
  encryptedDataKey?: string;

  @IsOptional()
  @IsObject()
  kmsEncryptionContext?: Record<string, string>;
}
