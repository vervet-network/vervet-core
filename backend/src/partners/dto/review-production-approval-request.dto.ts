import {
  ArrayMaxSize,
  ArrayUnique,
  IsArray,
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
} from 'class-validator';

export class ReviewProductionApprovalRequestDto {
  @IsIn(['APPROVED', 'REJECTED', 'REQUEST_CHANGES'])
  decision!: 'APPROVED' | 'REJECTED' | 'REQUEST_CHANGES';

  @IsOptional()
  @IsString()
  @MaxLength(2000)
  reviewNote?: string;

  @IsOptional()
  @IsArray()
  @ArrayUnique()
  @ArrayMaxSize(25)
  @IsString({ each: true })
  approvedAssetNetworkIds?: string[];
}
