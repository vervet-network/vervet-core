import {
  BadRequestException,
  Body,
  Controller,
  Headers,
  Post,
  UseGuards,
} from '@nestjs/common';
import { AuthenticatedPartnerContext } from '../../auth/authenticated-partner.decorator';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { RequireCredentialScopes } from '../../auth/credential-scopes.decorator';
import { RequirePartnerAccessPolicy } from '../../auth/partner-access-policy.decorator';
import { PartnerApiKeyAuthGuard } from '../../auth/partner-api-key-auth.guard';
import { apiResponse } from '../../common/http/api-response';
import { CircleBridgeKitService } from './circle-bridge-kit.service';
import { CircleCctpService } from './circle-cctp.service';
import { CircleIntegrationService } from './circle-integration.service';
import { CircleBridgeKitTransferDto } from './dto/bridge-kit-transfer.dto';
import { CircleCctpTransferDto } from './dto/cctp-transfer.dto';
import { CirclePreSendVerificationDto } from './dto/pre-send-verification.dto';

@Controller('integrations/circle')
@UseGuards(PartnerApiKeyAuthGuard)
@RequirePartnerAccessPolicy({
  anyCapabilities: [
    'apiConsumerEnabled',
    'dataPartnerEnabled',
    'fullAttestationPartnerEnabled',
  ],
})
export class CircleIntegrationController {
  constructor(
    private readonly circleIntegrationService: CircleIntegrationService,
    private readonly circleBridgeKitService: CircleBridgeKitService,
    private readonly circleCctpService: CircleCctpService,
  ) {}

  @Post('pre-send-verification')
  @RequireCredentialScopes('resolution:read')
  @RequirePartnerAccessPolicy({
    requireOperationalEnvironment: true,
  })
  async verifyPreSendTransfer(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() dto: CirclePreSendVerificationDto,
  ) {
    const result = await this.circleIntegrationService.verifyPreSendTransfer(
      dto,
      {
        authenticatedPartner,
        idempotencyKey: this.normalizeIdempotencyKey(idempotencyKey),
      },
    );

    return apiResponse(result);
  }

  @Post('bridge-kit/transfers')
  @RequireCredentialScopes('resolution:read')
  @RequirePartnerAccessPolicy({
    requireOperationalEnvironment: true,
  })
  async prepareBridgeKitTransfer(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() dto: CircleBridgeKitTransferDto,
  ) {
    const result = await this.circleBridgeKitService.prepareBridgeKitTransfer(
      dto,
      {
        authenticatedPartner,
        idempotencyKey: this.normalizeIdempotencyKey(idempotencyKey),
      },
    );

    return apiResponse(result);
  }

  @Post('cctp/transfers')
  @RequireCredentialScopes('resolution:read')
  @RequirePartnerAccessPolicy({
    requireOperationalEnvironment: true,
  })
  async prepareCctpTransfer(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() dto: CircleCctpTransferDto,
  ) {
    const result = await this.circleCctpService.prepareCctpTransfer(dto, {
      authenticatedPartner,
      idempotencyKey: this.normalizeIdempotencyKey(idempotencyKey),
    });

    return apiResponse(result);
  }

  private normalizeIdempotencyKey(value: string | undefined): string | null {
    if (value === undefined) {
      return null;
    }

    const normalizedValue = value.trim();

    if (normalizedValue.length === 0) {
      return null;
    }

    if (normalizedValue.length > 200) {
      throw new BadRequestException('Idempotency-Key header is too long.');
    }

    return normalizedValue;
  }
}
