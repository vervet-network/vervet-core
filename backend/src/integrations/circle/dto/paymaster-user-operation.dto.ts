import { Type } from 'class-transformer';
import {
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
  ValidateNested,
} from 'class-validator';
import { EncryptedFieldDto } from '../../../common/security/encrypted-field.dto';
import type { CirclePaymasterEntryPointVersion } from '../circle-paymaster-chains';

export const circlePaymasterEntryPointVersions = ['V0_7', 'V0_8'] as const;

export class CirclePaymasterUserOperationDto {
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
