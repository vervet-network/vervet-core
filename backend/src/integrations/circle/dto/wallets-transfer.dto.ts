import { IsIn, IsOptional, IsString, MaxLength } from 'class-validator';

export const circleWalletFeeLevels = ['LOW', 'MEDIUM', 'HIGH'] as const;

export type CircleWalletFeeLevel = (typeof circleWalletFeeLevels)[number];

export class CircleWalletsTransferDto {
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
  @IsString()
  @MaxLength(120)
  walletId?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  walletAddress?: string;

  @IsOptional()
  @IsIn(circleWalletFeeLevels)
  feeLevel?: CircleWalletFeeLevel;

  @IsOptional()
  @IsString()
  @MaxLength(4096)
  entitySecretCiphertext?: string;

  @IsOptional()
  @IsString()
  @MaxLength(120)
  clientReference?: string;
}
