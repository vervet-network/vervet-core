import { Module } from '@nestjs/common';
import { AttestationsModule } from '../attestations/attestations.module';
import { AuthModule } from '../auth/auth.module';
import { PartnersModule } from '../partners/partners.module';
import { DataImportsController } from './data-imports.controller';
import { DataImportsService } from './data-imports.service';

@Module({
  imports: [AttestationsModule, AuthModule, PartnersModule],
  controllers: [DataImportsController],
  providers: [DataImportsService],
})
export class DataImportsModule {}
