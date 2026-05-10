import {
  IsIn,
  IsObject,
  IsOptional,
  IsString,
  MaxLength,
  ValidateNested,
} from 'class-validator';
import { Type } from 'class-transformer';
import { EncryptedFieldDto } from '../../common/security/encrypted-field.dto';
import { circleTransferProducts } from '../../integrations/circle/dto/pre-send-verification.dto';
import { paymentPolicyProfiles } from '../payment-intent-policy.types';

export const paymentIntentTypes = [
  'GENERIC_TRANSFER',
  'X402_PAYMENT',
  'CIRCLE_TRANSFER',
] as const;

export type PaymentIntentType = (typeof paymentIntentTypes)[number];

export class VerifyPaymentIntentDto {
  @IsIn(paymentIntentTypes)
  intentType!: PaymentIntentType;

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
  @MaxLength(64)
  chain?: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  sourceChain?: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  destinationChain?: string;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  asset?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  destinationAddress?: string;

  @IsOptional()
  @ValidateNested()
  @Type(() => EncryptedFieldDto)
  destinationAddressEncrypted?: EncryptedFieldDto;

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
  @MaxLength(120)
  clientReference?: string;

  @IsOptional()
  @IsIn(paymentPolicyProfiles)
  policyProfile?: (typeof paymentPolicyProfiles)[number];

  @IsOptional()
  @IsIn(circleTransferProducts)
  circleProduct?: (typeof circleTransferProducts)[number];

  @IsOptional()
  @IsString()
  @MaxLength(40)
  x402Scheme?: string;

  @IsOptional()
  @IsString()
  @MaxLength(128)
  x402Network?: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  resource?: string;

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

  @IsOptional()
  @IsObject()
  intent?: Record<string, unknown>;

  @IsOptional()
  @ValidateNested()
  @Type(() => EncryptedFieldDto)
  intentEncrypted?: EncryptedFieldDto;
}
