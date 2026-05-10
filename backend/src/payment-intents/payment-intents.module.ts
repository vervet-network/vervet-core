import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { NormalizationModule } from '../common/normalization/normalization.module';
import { EncryptedSubmissionModule } from '../common/security/encrypted-submission.module';
import { VerificationReceiptsModule } from '../common/verification-receipts/verification-receipts.module';
import { CircleIntegrationModule } from '../integrations/circle/circle-integration.module';
import { X402IntegrationModule } from '../integrations/x402/x402-integration.module';
import { PartnersModule } from '../partners/partners.module';
import { ResolutionModule } from '../resolution/resolution.module';
import { PaymentIntentsController } from './payment-intents.controller';
import { PaymentIntentPolicyService } from './payment-intent-policy.service';
import { PaymentIntentsService } from './payment-intents.service';

@Module({
  imports: [
    AuthModule,
    PartnersModule,
    NormalizationModule,
    EncryptedSubmissionModule,
    VerificationReceiptsModule,
    ResolutionModule,
    CircleIntegrationModule,
    X402IntegrationModule,
  ],
  controllers: [PaymentIntentsController],
  providers: [PaymentIntentsService, PaymentIntentPolicyService],
})
export class PaymentIntentsModule {}
