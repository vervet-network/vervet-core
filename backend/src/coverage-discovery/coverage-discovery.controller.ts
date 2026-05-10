import { Controller, Get, Param, Query, UseGuards } from '@nestjs/common';
import { RequirePartnerAccessPolicy } from '../auth/partner-access-policy.decorator';
import { RequireCredentialScopes } from '../auth/credential-scopes.decorator';
import { PartnerApiKeyAuthGuard } from '../auth/partner-api-key-auth.guard';
import { apiResponse } from '../common/http/api-response';
import { CoverageService } from './coverage-discovery.service';
import { ListCoverageCorridorsDto } from './dto/list-coverage-corridors.dto';

@Controller('coverage')
@UseGuards(PartnerApiKeyAuthGuard)
@RequireCredentialScopes('resolution:read')
@RequirePartnerAccessPolicy({
  anyCapabilities: [
    'apiConsumerEnabled',
    'dataPartnerEnabled',
    'fullAttestationPartnerEnabled',
  ],
  requireOperationalEnvironment: true,
})
export class CoverageController {
  constructor(private readonly coverageService: CoverageService) {}

  @Get('chains')
  async listChains() {
    const chains = await this.coverageService.listChains();

    return apiResponse(chains);
  }

  @Get('assets')
  async listAssets() {
    const assets = await this.coverageService.listAssets();

    return apiResponse(assets);
  }

  @Get('corridors')
  async listCorridors(
    @Query() listCoverageCorridorsDto: ListCoverageCorridorsDto,
  ) {
    const corridors = await this.coverageService.listCorridors({
      chain: listCoverageCorridorsDto.chain,
      asset: listCoverageCorridorsDto.asset,
    });

    return apiResponse(corridors);
  }

  @Get('corridors/:chain/:asset')
  async getCorridor(
    @Param('chain') chain: string,
    @Param('asset') asset: string,
  ) {
    const corridor = await this.coverageService.getCorridor(chain, asset);

    return apiResponse(corridor);
  }
}
