import { Type } from 'class-transformer';
import {
  IsArray,
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
  ValidateNested,
} from 'class-validator';
import { EncryptedFieldDto } from '../../../common/security/encrypted-field.dto';
import {
  circleWalletFeeLevels,
  type CircleWalletFeeLevel,
} from './wallets-transfer.dto';

export class CircleContractsExecutionDto {
  @IsOptional()
  @IsString()
  @MaxLength(128)
  recipientIdentifier?: string;

  @IsOptional()
  @ValidateNested()
  @Type(() => EncryptedFieldDto)
  recipientIdentifierEncrypted?: EncryptedFieldDto;

  @IsString()
  @MaxLength(64)
  chain!: string;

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
