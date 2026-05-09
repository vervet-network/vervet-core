import { Module } from '@nestjs/common';
import { AuthModule } from '../../auth/auth.module';
import { NormalizationModule } from '../../common/normalization/normalization.module';
import { PartnersModule } from '../../partners/partners.module';
import { ResolutionModule } from '../../resolution/resolution.module';
import { X402FacilitatorService } from './x402-facilitator.service';
import { X402IntegrationController } from './x402-integration.controller';
import { X402PaymentVerificationService } from './x402-payment-verification.service';

@Module({
  imports: [AuthModule, PartnersModule, NormalizationModule, ResolutionModule],
  controllers: [X402IntegrationController],
  providers: [X402PaymentVerificationService, X402FacilitatorService],
})
export class X402IntegrationModule {}
