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
import { X402PaymentVerificationDto } from './dto/x402-payment-verification.dto';
import { X402PaymentVerificationService } from './x402-payment-verification.service';

@Controller('integrations/x402')
@UseGuards(PartnerApiKeyAuthGuard)
@RequirePartnerAccessPolicy({
  anyCapabilities: [
    'apiConsumerEnabled',
    'dataPartnerEnabled',
    'fullAttestationPartnerEnabled',
  ],
})
export class X402IntegrationController {
  constructor(
    private readonly x402PaymentVerificationService: X402PaymentVerificationService,
  ) {}

  @Post('payments/verify')
  @RequireCredentialScopes('resolution:read')
  @RequirePartnerAccessPolicy({
    requireOperationalEnvironment: true,
  })
  async verifyPaymentRecipient(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() dto: X402PaymentVerificationDto,
  ) {
    const result =
      await this.x402PaymentVerificationService.verifyPaymentRecipient(dto, {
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
