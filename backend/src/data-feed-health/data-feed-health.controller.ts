import { Controller, Get, Query, UseGuards } from '@nestjs/common';
import { AuthenticatedPartnerContext } from '../auth/authenticated-partner.decorator';
import type { AuthenticatedPartner } from '../auth/authenticated-partner.interface';
import { RequirePartnerAccessPolicy } from '../auth/partner-access-policy.decorator';
import { RequireCredentialScopes } from '../auth/credential-scopes.decorator';
import { PartnerApiKeyAuthGuard } from '../auth/partner-api-key-auth.guard';
import { apiResponse } from '../common/http/api-response';
import { DataFeedHealthService } from './data-feed-health.service';
import { ListCoverageDemandSignalsDto } from './dto/list-coverage-demand-signals.dto';

@Controller('data-feed-health')
@UseGuards(PartnerApiKeyAuthGuard)
@RequirePartnerAccessPolicy({
  anyCapabilities: ['dataPartnerEnabled', 'fullAttestationPartnerEnabled'],
})
export class DataFeedHealthController {
  constructor(private readonly dataFeedHealthService: DataFeedHealthService) {}

  @Get()
  @RequireCredentialScopes('partners:read')
  async getDataFeedHealth(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
  ) {
    const dataFeedHealth =
      await this.dataFeedHealthService.getPartnerDataFeedHealth(
        authenticatedPartner.partnerId,
        authenticatedPartner.environment,
      );

    return apiResponse(dataFeedHealth);
  }

  @Get('demand-signals')
  @RequireCredentialScopes('partners:read')
  async getCoverageDemandSignals(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Query() listCoverageDemandSignalsDto: ListCoverageDemandSignalsDto,
  ) {
    const demandSignals =
      await this.dataFeedHealthService.getPartnerCoverageDemandSignals(
        authenticatedPartner.partnerId,
        authenticatedPartner.environment,
        {
          limit: listCoverageDemandSignalsDto.limit ?? 20,
          windowDays: listCoverageDemandSignalsDto.windowDays ?? 30,
        },
      );

    return apiResponse(demandSignals);
  }
}
