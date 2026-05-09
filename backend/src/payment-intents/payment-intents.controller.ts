import {
  BadRequestException,
  Body,
  Controller,
  Headers,
  Post,
  UseGuards,
} from '@nestjs/common';
import { AuthenticatedPartnerContext } from '../auth/authenticated-partner.decorator';
import type { AuthenticatedPartner } from '../auth/authenticated-partner.interface';
import { RequireCredentialScopes } from '../auth/credential-scopes.decorator';
import { RequirePartnerAccessPolicy } from '../auth/partner-access-policy.decorator';
import { PartnerApiKeyAuthGuard } from '../auth/partner-api-key-auth.guard';
import { apiResponse } from '../common/http/api-response';
import { VerifyPaymentIntentDto } from './dto/verify-payment-intent.dto';
import { PaymentIntentsService } from './payment-intents.service';

@Controller('payment-intents')
@UseGuards(PartnerApiKeyAuthGuard)
@RequirePartnerAccessPolicy({
  anyCapabilities: [
    'apiConsumerEnabled',
    'dataPartnerEnabled',
    'fullAttestationPartnerEnabled',
  ],
})
export class PaymentIntentsController {
  constructor(private readonly paymentIntentsService: PaymentIntentsService) {}

  @Post('verify')
  @RequireCredentialScopes('resolution:read')
  @RequirePartnerAccessPolicy({
    requireOperationalEnvironment: true,
  })
  async verifyPaymentIntent(
    @AuthenticatedPartnerContext() authenticatedPartner: AuthenticatedPartner,
    @Headers('idempotency-key') idempotencyKey: string | undefined,
    @Body() dto: VerifyPaymentIntentDto,
  ) {
    const result = await this.paymentIntentsService.verifyPaymentIntent(dto, {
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
