import { IsIn, IsOptional, IsString, MaxLength } from 'class-validator';
import type { CirclePaymasterEntryPointVersion } from '../circle-paymaster-chains';

export const circlePaymasterEntryPointVersions = ['V0_7', 'V0_8'] as const;

export class CirclePaymasterUserOperationDto {
  @IsString()
  @MaxLength(128)
  recipientIdentifier!: string;

  @IsString()
  @MaxLength(64)
  chain!: string;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  asset?: string;

  @IsString()
  @MaxLength(200)
  destinationAddress!: string;

  @IsString()
  @MaxLength(80)
  amount!: string;

  @IsOptional()
  @IsIn(circlePaymasterEntryPointVersions)
  entryPointVersion?: CirclePaymasterEntryPointVersion;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  senderAddress?: string;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  permitAmount?: string;

  @IsOptional()
  @IsString()
  @MaxLength(120)
  clientReference?: string;
}
