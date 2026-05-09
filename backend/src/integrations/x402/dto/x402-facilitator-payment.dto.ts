import { Type } from 'class-transformer';
import {
  IsInt,
  IsObject,
  IsOptional,
  IsString,
  Max,
  MaxLength,
  Min,
} from 'class-validator';

export class X402FacilitatorPaymentDto {
  @IsString()
  @MaxLength(128)
  recipientIdentifier!: string;

  @IsObject()
  paymentPayload!: Record<string, unknown>;

  @IsObject()
  paymentRequirements!: Record<string, unknown>;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(2)
  x402Version?: number;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  chain?: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  resource?: string;

  @IsOptional()
  @IsString()
  @MaxLength(120)
  clientReference?: string;
}
