import {
  Body,
  Controller,
  Get,
  Param,
  ParseIntPipe,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import { PartnerOnboardingStage } from '@prisma/client';
import { AuthenticatedPartnerContext } from '../auth/authenticated-partner.decorator';
import type { AuthenticatedPartner } from '../auth/authenticated-partner.interface';
import { RequireCredentialScopes } from '../auth/credential-scopes.decorator';
import { PartnerApiKeyAuthGuard } from '../auth/partner-api-key-auth.guard';
import { RequirePartnerAccessPolicy } from '../auth/partner-access-policy.decorator';
import { apiResponse } from '../common/http/api-response';
import { DataImportsService } from './data-imports.service';
import { CreateDataImportPreviewDto } from './dto/create-data-import-preview.dto';

@Controller('data-imports')
@UseGuards(PartnerApiKeyAuthGuard)
@RequirePartnerAccessPolicy({
  allCapabilities: ['fullAttestationPartnerEnabled'],
  minOnboardingStage: PartnerOnboardingStage.DATA_MAPPING_IN_PROGRESS,
})
export class DataImportsController {
  constructor(private readonly dataImportsService: DataImportsService) {}

  @Get()
  @RequireCredentialScopes('attestations:read')
  async listImports(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Query('limit', new ParseIntPipe({ optional: true }))
    limit?: number,
  ) {
    const imports = await this.dataImportsService.listImports(
      authenticatedPartner,
      {
        limit,
      },
    );

    return apiResponse(imports);
  }

  @Get(':importJobId')
  @RequireCredentialScopes('attestations:read')
  async getImport(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Param('importJobId') importJobId: string,
  ) {
    const importJob = await this.dataImportsService.getImport(
      authenticatedPartner,
      importJobId,
    );

    return apiResponse(importJob);
  }

  @Post('preview')
  @RequireCredentialScopes('attestations:write')
  async createPreview(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Body() createDataImportPreviewDto: CreateDataImportPreviewDto,
  ) {
    const importJob = await this.dataImportsService.createPreview(
      authenticatedPartner,
      createDataImportPreviewDto,
    );

    return apiResponse(importJob);
  }

  @Post(':importJobId/submit')
  @RequireCredentialScopes('attestations:write')
  async submitImport(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Param('importJobId') importJobId: string,
  ) {
    const importJob = await this.dataImportsService.submitImport(
      authenticatedPartner,
      importJobId,
    );

    return apiResponse(importJob);
  }
}
