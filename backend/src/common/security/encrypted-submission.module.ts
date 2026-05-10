import { Module } from '@nestjs/common';
import { EncryptedSubmissionKmsService } from './encrypted-submission-kms.service';
import { EncryptedSubmissionService } from './encrypted-submission.service';

@Module({
  providers: [EncryptedSubmissionKmsService, EncryptedSubmissionService],
  exports: [EncryptedSubmissionKmsService, EncryptedSubmissionService],
})
export class EncryptedSubmissionModule {}
