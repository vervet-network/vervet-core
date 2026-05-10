import { Type } from 'class-transformer';
import {
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
  ValidateNested,
} from 'class-validator';
import { EncryptedFieldDto } from '../../../common/security/encrypted-field.dto';

export const circleWalletFeeLevels = ['LOW', 'MEDIUM', 'HIGH'] as const;

export type CircleWalletFeeLevel = (typeof circleWalletFeeLevels)[number];

export class CircleWalletsTransferDto {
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
