import { Module } from '@nestjs/common';
import { CircleIntegrationModule } from './circle/circle-integration.module';

@Module({
  imports: [CircleIntegrationModule],
})
export class IntegrationsModule {}
