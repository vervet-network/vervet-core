import { Type } from 'class-transformer';
import {
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
  ValidateNested,
} from 'class-validator';
import { EncryptedFieldDto } from '../../../common/security/encrypted-field.dto';

export const circleTransferProducts = [
  'CCTP',
  'BRIDGE_KIT',
  'GATEWAY',
] as const;

export type CircleTransferProduct = (typeof circleTransferProducts)[number];

export class CirclePreSendVerificationDto {
  @IsOptional()
  @IsIn(circleTransferProducts)
  product?: CircleTransferProduct;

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
  sourceChain!: string;

  @IsString()
  @MaxLength(64)
  destinationChain!: string;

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

  @IsOptional()
  @IsString()
  @MaxLength(80)
  amount?: string;

  @IsOptional()
  @IsString()
  @MaxLength(120)
  clientReference?: string;
}
