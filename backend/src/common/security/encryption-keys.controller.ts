import { Controller, Get } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { apiResponse } from '../http/api-response';
import { EncryptedSubmissionService } from './encrypted-submission.service';

@ApiTags('Encryption')
@Controller('encryption')
export class EncryptionKeysController {
  constructor(
    private readonly encryptedSubmissionService: EncryptedSubmissionService,
  ) {}

  @Get('public-keys')
  @ApiOperation({
    summary:
      'Retrieve Vervet Network post-quantum public keys (X25519 + ML-KEM-768 hybrid and standalone ML-KEM-768) for encrypted field submission',
  })
  getPublicKeys() {
    return apiResponse(
      this.encryptedSubmissionService.getPublicEncryptionKeys(),
    );
  }
}
