import { Body, Controller, Post, UseGuards } from '@nestjs/common';
import { RequireCredentialScopes } from '../../auth/credential-scopes.decorator';
import { RequirePartnerAccessPolicy } from '../../auth/partner-access-policy.decorator';
import { PartnerApiKeyAuthGuard } from '../../auth/partner-api-key-auth.guard';
import { apiResponse } from '../http/api-response';
import { VerifyReceiptDto } from './dto/verify-receipt.dto';
import { VerificationReceiptsService } from './verification-receipts.service';

@Controller('verification-receipts')
@UseGuards(PartnerApiKeyAuthGuard)
@RequirePartnerAccessPolicy({
  anyCapabilities: [
    'apiConsumerEnabled',
    'dataPartnerEnabled',
    'fullAttestationPartnerEnabled',
  ],
})
export class VerificationReceiptsController {
  constructor(
    private readonly verificationReceiptsService: VerificationReceiptsService,
  ) {}

  @Post('verify')
  @RequireCredentialScopes('resolution:read')
  verifyReceipt(@Body() dto: VerifyReceiptDto) {
    return apiResponse(
      this.verificationReceiptsService.verifyReceipt(dto.receipt),
    );
  }
}
