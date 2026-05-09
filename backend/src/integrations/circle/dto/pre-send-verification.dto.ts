import { IsIn, IsOptional, IsString, MaxLength } from 'class-validator';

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

  @IsString()
  @MaxLength(128)
  recipientIdentifier!: string;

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

  @IsString()
  @MaxLength(200)
  destinationAddress!: string;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  amount?: string;

  @IsOptional()
  @IsString()
  @MaxLength(120)
  clientReference?: string;
}
