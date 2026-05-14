import { IsEnum } from 'class-validator';
import { PartnerEnvironment } from '@prisma/client';

export class SelectDashboardEnvironmentDto {
  @IsEnum(PartnerEnvironment)
  environment!: PartnerEnvironment;
}
