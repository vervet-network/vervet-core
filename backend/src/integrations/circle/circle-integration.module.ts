import { Module } from '@nestjs/common';
import { AuthModule } from '../../auth/auth.module';
import { NormalizationModule } from '../../common/normalization/normalization.module';
import { PartnersModule } from '../../partners/partners.module';
import { PrismaModule } from '../../prisma/prisma.module';
import { ResolutionModule } from '../../resolution/resolution.module';
import { CircleBridgeKitService } from './circle-bridge-kit.service';
import { CircleCctpService } from './circle-cctp.service';
import { CircleIntegrationController } from './circle-integration.controller';
import { CircleIntegrationService } from './circle-integration.service';

@Module({
  imports: [
    AuthModule,
    PartnersModule,
    PrismaModule,
    NormalizationModule,
    ResolutionModule,
  ],
  controllers: [CircleIntegrationController],
  providers: [
    CircleIntegrationService,
    CircleBridgeKitService,
    CircleCctpService,
  ],
})
export class CircleIntegrationModule {}
