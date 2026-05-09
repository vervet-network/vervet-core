import { IsIn, IsOptional, IsString, MaxLength } from 'class-validator';
import { CirclePreSendVerificationDto } from './pre-send-verification.dto';

export const circleCctpFinalityThresholds = ['FAST', 'STANDARD'] as const;

export type CircleCctpFinalityThreshold =
  (typeof circleCctpFinalityThresholds)[number];

export class CircleCctpTransferDto extends CirclePreSendVerificationDto {
  @IsString()
  @MaxLength(80)
  declare amount: string;

  @IsOptional()
  @IsIn(circleCctpFinalityThresholds)
  finality?: CircleCctpFinalityThreshold;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  maxFee?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  destinationCaller?: string;
}
