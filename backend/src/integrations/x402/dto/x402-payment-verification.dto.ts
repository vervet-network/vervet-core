import { Type } from 'class-transformer';
import {
  IsObject,
  IsOptional,
  IsString,
  MaxLength,
  ValidateNested,
} from 'class-validator';
import { EncryptedFieldDto } from '../../../common/security/encrypted-field.dto';

export class X402PaymentVerificationDto {
  @IsOptional()
  @IsString()
  @MaxLength(128)
  recipientIdentifier?: string;

  @IsOptional()
  @ValidateNested()
  @Type(() => EncryptedFieldDto)
  recipientIdentifierEncrypted?: EncryptedFieldDto;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  asset?: string;

  @IsOptional()
  @IsString()
  @MaxLength(128)
  network?: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  chain?: string;

  @IsOptional()
  @IsString()
  @MaxLength(40)
  scheme?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  payTo?: string;

  @IsOptional()
  @ValidateNested()
  @Type(() => EncryptedFieldDto)
  payToEncrypted?: EncryptedFieldDto;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  amount?: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  resource?: string;

  @IsOptional()
  @IsString()
  @MaxLength(120)
  clientReference?: string;

  @IsOptional()
  @IsObject()
  paymentRequirements?: Record<string, unknown>;

  @IsOptional()
  @ValidateNested()
  @Type(() => EncryptedFieldDto)
  paymentRequirementsEncrypted?: EncryptedFieldDto;

  @IsOptional()
  @IsObject()
  paymentPayload?: Record<string, unknown>;

  @IsOptional()
  @ValidateNested()
  @Type(() => EncryptedFieldDto)
  paymentPayloadEncrypted?: EncryptedFieldDto;
}
