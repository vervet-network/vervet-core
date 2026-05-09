import { Module } from '@nestjs/common';
import { CircleIntegrationModule } from './circle/circle-integration.module';
import { X402IntegrationModule } from './x402/x402-integration.module';

@Module({
  imports: [CircleIntegrationModule, X402IntegrationModule],
})
export class IntegrationsModule {}
