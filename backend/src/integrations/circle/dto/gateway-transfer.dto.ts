import { IsBoolean, IsOptional, IsString, MaxLength } from 'class-validator';
import { CirclePreSendVerificationDto } from './pre-send-verification.dto';

export class CircleGatewayTransferDto extends CirclePreSendVerificationDto {
  @IsString()
  @MaxLength(80)
  declare amount: string;

  @IsString()
  @MaxLength(200)
  depositorAddress!: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  sourceSigner?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  destinationCaller?: string;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  maxBlockHeight?: string;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  maxFee?: string;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  salt?: string;

  @IsOptional()
  @IsString()
  @MaxLength(1000)
  hookData?: string;

  @IsOptional()
  @IsBoolean()
  enableForwarder?: boolean;
}
