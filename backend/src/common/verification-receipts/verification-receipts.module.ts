import { Module } from '@nestjs/common';
import { AuthModule } from '../../auth/auth.module';
import { PartnersModule } from '../../partners/partners.module';
import { VerificationReceiptsController } from './verification-receipts.controller';
import { VerificationReceiptsService } from './verification-receipts.service';

@Module({
  imports: [AuthModule, PartnersModule],
  controllers: [VerificationReceiptsController],
  providers: [VerificationReceiptsService],
  exports: [VerificationReceiptsService],
})
export class VerificationReceiptsModule {}
