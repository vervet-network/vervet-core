import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import { AuthenticatedPartnerContext } from '../../auth/authenticated-partner.decorator';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { RequireCredentialScopes } from '../../auth/credential-scopes.decorator';
import { RequirePartnerAccessPolicy } from '../../auth/partner-access-policy.decorator';
import { PartnerApiKeyAuthGuard } from '../../auth/partner-api-key-auth.guard';
import { apiResponse } from '../../common/http/api-response';
import { CircleAnalyticsService } from './circle-analytics.service';
import { CircleBridgeKitService } from './circle-bridge-kit.service';
import { CircleCctpService } from './circle-cctp.service';
import { CircleContractsService } from './circle-contracts.service';
import { CircleGatewayService } from './circle-gateway.service';
import { CircleIntegrationService } from './circle-integration.service';
import { CirclePaymasterService } from './circle-paymaster.service';
import { CircleWalletsService } from './circle-wallets.service';
import { CircleBridgeKitTransferDto } from './dto/bridge-kit-transfer.dto';
import { CircleAnalyticsQueryDto } from './dto/circle-analytics-query.dto';
import { CircleCctpTransferDto } from './dto/cctp-transfer.dto';
import { CircleContractsExecutionDto } from './dto/contracts-execution.dto';
import { CircleGatewayTransferDto } from './dto/gateway-transfer.dto';
import { CirclePaymasterUserOperationDto } from './dto/paymaster-user-operation.dto';
import { CirclePreSendVerificationDto } from './dto/pre-send-verification.dto';
import { CircleWalletsTransferDto } from './dto/wallets-transfer.dto';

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
    private readonly circleGatewayService: CircleGatewayService,
    private readonly circlePaymasterService: CirclePaymasterService,
    private readonly circleWalletsService: CircleWalletsService,
    private readonly circleContractsService: CircleContractsService,
    private readonly circleAnalyticsService: CircleAnalyticsService,
  ) {}

  @Get('analytics')
  @RequireCredentialScopes('resolution:read')
  async getAnalytics(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Query() query: CircleAnalyticsQueryDto,
  ) {
    const result = await this.circleAnalyticsService.getAnalytics(
      authenticatedPartner.partnerId,
      {
        days: query.days,
      },
    );

    return apiResponse(result);
  }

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

  @Post('gateway/transfers')
  @RequireCredentialScopes('resolution:read')
  @RequirePartnerAccessPolicy({
    requireOperationalEnvironment: true,
  })
  async prepareGatewayTransfer(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() dto: CircleGatewayTransferDto,
  ) {
    const result = await this.circleGatewayService.prepareGatewayTransfer(dto, {
      authenticatedPartner,
      idempotencyKey: this.normalizeIdempotencyKey(idempotencyKey),
    });

    return apiResponse(result);
  }

  @Post('paymaster/user-operations')
  @RequireCredentialScopes('resolution:read')
  @RequirePartnerAccessPolicy({
    requireOperationalEnvironment: true,
  })
  async preparePaymasterUserOperation(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() dto: CirclePaymasterUserOperationDto,
  ) {
    const result = await this.circlePaymasterService.prepareUserOperation(dto, {
      authenticatedPartner,
      idempotencyKey: this.normalizeIdempotencyKey(idempotencyKey),
    });

    return apiResponse(result);
  }

  @Post('wallets/transfers')
  @RequireCredentialScopes('resolution:read')
  @RequirePartnerAccessPolicy({
    requireOperationalEnvironment: true,
  })
  async prepareWalletTransfer(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() dto: CircleWalletsTransferDto,
  ) {
    const result = await this.circleWalletsService.prepareWalletTransfer(dto, {
      authenticatedPartner,
      idempotencyKey: this.normalizeIdempotencyKey(idempotencyKey),
    });

    return apiResponse(result);
  }

  @Post('contracts/executions')
  @RequireCredentialScopes('resolution:read')
  @RequirePartnerAccessPolicy({
    requireOperationalEnvironment: true,
  })
  async prepareContractExecution(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() dto: CircleContractsExecutionDto,
  ) {
    const result = await this.circleContractsService.prepareContractExecution(
      dto,
      {
        authenticatedPartner,
        idempotencyKey: this.normalizeIdempotencyKey(idempotencyKey),
      },
    );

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
