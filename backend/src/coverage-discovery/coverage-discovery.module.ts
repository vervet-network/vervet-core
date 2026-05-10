import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { NormalizationModule } from '../common/normalization/normalization.module';
import { PartnersModule } from '../partners/partners.module';
import { CoverageController } from './coverage-discovery.controller';
import { CoverageService } from './coverage-discovery.service';

@Module({
  imports: [AuthModule, PartnersModule, NormalizationModule],
  controllers: [CoverageController],
  providers: [CoverageService],
  exports: [CoverageService],
})
export class CoverageModule {}
