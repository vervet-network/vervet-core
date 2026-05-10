import { Module } from '@nestjs/common';
import { AuthModule } from '../../auth/auth.module';
import { NormalizationModule } from '../../common/normalization/normalization.module';
import { EncryptedSubmissionModule } from '../../common/security/encrypted-submission.module';
import { CoverageModule } from '../../coverage-discovery/coverage-discovery.module';
import { PartnersModule } from '../../partners/partners.module';
import { PrismaModule } from '../../prisma/prisma.module';
import { ResolutionModule } from '../../resolution/resolution.module';
import { CircleAnalyticsService } from './circle-analytics.service';
import { CircleBridgeKitService } from './circle-bridge-kit.service';
import { CircleCctpService } from './circle-cctp.service';
import { CircleContractsService } from './circle-contracts.service';
import { CircleGatewayService } from './circle-gateway.service';
import { CircleIntegrationController } from './circle-integration.controller';
import { CircleIntegrationEventsService } from './circle-integration-events.service';
import { CircleIntegrationService } from './circle-integration.service';
import { CirclePaymasterService } from './circle-paymaster.service';
import { CircleWalletsService } from './circle-wallets.service';

@Module({
  imports: [
    AuthModule,
    PartnersModule,
    PrismaModule,
    CoverageModule,
    NormalizationModule,
    EncryptedSubmissionModule,
    ResolutionModule,
  ],
  controllers: [CircleIntegrationController],
  providers: [
    CircleIntegrationService,
    CircleBridgeKitService,
    CircleCctpService,
    CircleGatewayService,
    CirclePaymasterService,
    CircleWalletsService,
    CircleContractsService,
    CircleAnalyticsService,
    CircleIntegrationEventsService,
  ],
  exports: [CircleIntegrationService],
})
export class CircleIntegrationModule {}
