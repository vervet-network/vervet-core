import { IsObject, IsOptional, IsString, MaxLength } from 'class-validator';

export class X402PaymentVerificationDto {
  @IsString()
  @MaxLength(128)
  recipientIdentifier!: string;

  @IsString()
  @MaxLength(32)
  asset!: string;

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
  @IsObject()
  paymentPayload?: Record<string, unknown>;
}
