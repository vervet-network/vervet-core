import { IsOptional, IsString, MaxLength } from 'class-validator';

export class ListCoverageCorridorsDto {
  @IsOptional()
  @IsString()
  @MaxLength(64)
  chain?: string;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  asset?: string;
}
