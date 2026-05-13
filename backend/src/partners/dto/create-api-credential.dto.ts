import {
  ArrayNotEmpty,
  IsArray,
  IsEnum,
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
} from 'class-validator';
import { PartnerEnvironment } from '@prisma/client';
import { credentialScopes } from '../api-credential.util';

export class CreateApiCredentialDto {
  @IsString()
  @MaxLength(64)
  partnerSlug!: string;

  @IsString()
  @MaxLength(120)
  label!: string;

  @IsOptional()
  @IsEnum(PartnerEnvironment)
  environment?: PartnerEnvironment;

  @IsOptional()
  @IsArray()
  @ArrayNotEmpty()
  @IsString({ each: true })
  @IsIn(credentialScopes, { each: true })
  scopes?: string[];
}
