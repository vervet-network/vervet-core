import { IsBoolean, IsOptional } from 'class-validator';

export class PromoteSandboxDto {
  @IsOptional()
  @IsBoolean()
  confirmProductionWrite?: boolean;
}
