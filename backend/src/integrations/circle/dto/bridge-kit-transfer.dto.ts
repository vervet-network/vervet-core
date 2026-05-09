import { Type } from 'class-transformer';
import {
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
  ValidateNested,
} from 'class-validator';
import { CirclePreSendVerificationDto } from './pre-send-verification.dto';

export const circleBridgeKitExecutionModes = [
  'PREPARE',
  'ESTIMATE',
  'EXECUTE',
] as const;

export type CircleBridgeKitExecutionMode =
  (typeof circleBridgeKitExecutionModes)[number];

export const circleBridgeKitTransferSpeeds = ['FAST', 'SLOW'] as const;

export type CircleBridgeKitTransferSpeed =
  (typeof circleBridgeKitTransferSpeeds)[number];

export class CircleWalletsBridgeKitCredentialsDto {
  @IsString()
  @MaxLength(512)
  apiKey!: string;

  @IsString()
  @MaxLength(512)
  entitySecret!: string;

  @IsString()
  @MaxLength(200)
  sourceWalletAddress!: string;
}

export class CircleBridgeKitConfigDto {
  @IsOptional()
  @IsIn(circleBridgeKitTransferSpeeds)
  transferSpeed?: CircleBridgeKitTransferSpeed;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  maxFee?: string;
}

export class CircleBridgeKitTransferDto extends CirclePreSendVerificationDto {
  @IsString()
  @MaxLength(80)
  declare amount: string;

  @IsOptional()
  @IsIn(circleBridgeKitExecutionModes)
  mode?: CircleBridgeKitExecutionMode;

  @IsOptional()
  @ValidateNested()
  @Type(() => CircleBridgeKitConfigDto)
  bridgeConfig?: CircleBridgeKitConfigDto;

  @IsOptional()
  @ValidateNested()
  @Type(() => CircleWalletsBridgeKitCredentialsDto)
  circleWallets?: CircleWalletsBridgeKitCredentialsDto;
}
