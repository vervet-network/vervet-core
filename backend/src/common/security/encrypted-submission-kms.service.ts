import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import { DecryptCommand, KMSClient } from '@aws-sdk/client-kms';

export interface ExternalKmsDecryptParams {
  customerKeyArn: string;
  encryptedDataKey: string;
  encryptionContext?: Record<string, string>;
}

@Injectable()
export class EncryptedSubmissionKmsService {
  private readonly awsClientsByRegion = new Map<string, KMSClient>();

  async decryptDataKey(params: ExternalKmsDecryptParams): Promise<Buffer> {
    const client = this.getAwsClient(params.customerKeyArn);

    try {
      const response = await client.send(
        new DecryptCommand({
          KeyId: params.customerKeyArn,
          CiphertextBlob: this.decodeBase64(params.encryptedDataKey),
          ...(params.encryptionContext
            ? {
                EncryptionContext: params.encryptionContext,
              }
            : {}),
        }),
      );

      if (!response.Plaintext || response.Plaintext.length === 0) {
        throw new Error('KMS decrypt response did not include plaintext.');
      }

      return Buffer.from(response.Plaintext);
    } catch (error: unknown) {
      throw new ServiceUnavailableException(
        'External KMS data key decrypt failed.',
        {
          cause: error,
        },
      );
    }
  }

  private getAwsClient(customerKeyArn: string) {
    const region = this.resolveAwsRegion(customerKeyArn);
    const existingClient = this.awsClientsByRegion.get(region);

    if (existingClient) {
      return existingClient;
    }

    const client = new KMSClient({
      region,
    });
    this.awsClientsByRegion.set(region, client);

    return client;
  }

  private resolveAwsRegion(customerKeyArn: string) {
    const arnParts = customerKeyArn.split(':');
    const region = arnParts[3]?.trim();

    if (!region) {
      throw new ServiceUnavailableException(
        'External KMS customer key ARN is missing an AWS region.',
      );
    }

    return region;
  }

  private decodeBase64(value: string) {
    try {
      const normalizedValue = value.replace(/-/g, '+').replace(/_/g, '/');
      return Buffer.from(normalizedValue, 'base64');
    } catch (error: unknown) {
      throw new ServiceUnavailableException(
        'External KMS encrypted data key is not valid base64.',
        {
          cause: error,
        },
      );
    }
  }
}
