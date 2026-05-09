import {
  IsArray,
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
} from 'class-validator';
import {
  circleWalletFeeLevels,
  type CircleWalletFeeLevel,
} from './wallets-transfer.dto';

export class CircleContractsExecutionDto {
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
  @MaxLength(200)
  contractAddress!: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  abiFunctionSignature?: string;

  @IsOptional()
  @IsArray()
  abiParameters?: unknown[];

  @IsOptional()
  @IsString()
  @MaxLength(4096)
  callData?: string;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  amount?: string;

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
