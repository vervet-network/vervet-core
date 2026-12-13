import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { AuditApiModule } from './audit/audit-api.module';
import { AuditModule } from './audit/audit.module';
import { AuthModule } from './auth/auth.module';
import { AttestationsModule } from './attestations/attestations.module';
import { validateEnvironment } from './config/environment';
import { CoverageModule } from './coverage-discovery/coverage-discovery.module';
import { DataFeedHealthModule } from './data-feed-health/data-feed-health.module';
import { DataImportsModule } from './data-imports/data-imports.module';
import { HealthModule } from './health/health.module';
import { IntegrationsModule } from './integrations/integrations.module';
import { OverviewModule } from './overview/overview.module';
import { OperationsModule } from './operations/operations.module';
import { PaymentIntentsModule } from './payment-intents/payment-intents.module';
import { PartnersModule } from './partners/partners.module';
import { PlatformsModule } from './platforms/platforms.module';
import { PrismaModule } from './prisma/prisma.module';
import { RecipientsModule } from './recipients/recipients.module';
import { ResolutionModule } from './resolution/resolution.module';
import { VerificationReceiptsModule } from './common/verification-receipts/verification-receipts.module';
import { EncryptedSubmissionModule } from './common/security/encrypted-submission.module';
import { DestinationsModule } from './destinations/destinations.module';
import { WebhooksModule } from './webhooks/webhooks.module';

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      cache: true,
      validate: validateEnvironment,
    }),
    CoverageModule,
    AuditApiModule,
    AuditModule,
    AuthModule,
    PrismaModule,
    HealthModule,
    IntegrationsModule,
    DataFeedHealthModule,
    DataImportsModule,
    OverviewModule,
    OperationsModule,
    PaymentIntentsModule,
    PlatformsModule,
    PartnersModule,
    RecipientsModule,
    DestinationsModule,
    WebhooksModule,
    AttestationsModule,
    ResolutionModule,
    VerificationReceiptsModule,
    EncryptedSubmissionModule,
  ],
})
export class AppModule {}
