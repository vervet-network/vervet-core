import { Module } from '@nestjs/common';
import { AuthModule } from '../../auth/auth.module';
import { NormalizationModule } from '../../common/normalization/normalization.module';
import { EncryptedSubmissionModule } from '../../common/security/encrypted-submission.module';
import { VerificationReceiptsModule } from '../../common/verification-receipts/verification-receipts.module';
import { CoverageModule } from '../../coverage-discovery/coverage-discovery.module';
import { PartnersModule } from '../../partners/partners.module';
import { ResolutionModule } from '../../resolution/resolution.module';
import { X402FacilitatorService } from './x402-facilitator.service';
import { X402IntegrationController } from './x402-integration.controller';
import { X402PaymentVerificationService } from './x402-payment-verification.service';

@Module({
  imports: [
    AuthModule,
    PartnersModule,
    CoverageModule,
    NormalizationModule,
    EncryptedSubmissionModule,
    VerificationReceiptsModule,
    ResolutionModule,
  ],
  controllers: [X402IntegrationController],
  providers: [X402PaymentVerificationService, X402FacilitatorService],
  exports: [X402PaymentVerificationService],
})
export class X402IntegrationModule {}
