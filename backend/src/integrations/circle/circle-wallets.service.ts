import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { CircleIntegrationEventsService } from './circle-integration-events.service';
import { CircleIntegrationService } from './circle-integration.service';
import {
  type CircleWalletChain,
  resolveCircleWalletChain,
} from './circle-wallet-chains';
import { CircleWalletsTransferDto } from './dto/wallets-transfer.dto';

export interface CircleWalletsTransferResponse {
  integration: 'CIRCLE';
  product: 'WALLETS';
  transferType: 'WALLETS_USDC_SEND';
  chain: string;
  asset: 'USDC';
  readyToInitiate: boolean;
  recommendation: string;
  coverageDecision: unknown;
  verification: unknown;
  wallets: {
    endpoint: {
      method: 'POST';
      url: 'https://api.circle.com/v1/w3s/developer/transactions/transfer';
      requiresApiKey: true;
    };
    circleChain: CircleWalletChain;
    verifiedRecipientAddress: string;
    tokenAddress: string;
    amount: string;
    apiReadyPayload: {
      headers: {
        Authorization: 'Bearer <circle-api-key>';
        'X-Request-Id': string;
      };
      body: Record<string, unknown>;
    };
  };
}

@Injectable()
export class CircleWalletsService {
  constructor(
    private readonly circleIntegrationService: CircleIntegrationService,
    private readonly circleIntegrationEventsService: CircleIntegrationEventsService,
  ) {}

  async prepareWalletTransfer(
    dto: CircleWalletsTransferDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<CircleWalletsTransferResponse> {
    const amount = this.normalizeAmount(dto.amount);
    const verification =
      await this.circleIntegrationService.verifyUsdcDestinationOnChain(
        {
          chain: dto.chain,
          asset: dto.asset,
          recipientIdentifier: dto.recipientIdentifier,
          recipientIdentifierEncrypted: dto.recipientIdentifierEncrypted,
          destinationAddress: dto.destinationAddress,
          destinationAddressEncrypted: dto.destinationAddressEncrypted,
          circleProduct: 'WALLETS',
        },
        context,
      );
    const circleChain = this.requireWalletChain(verification.chain);

    if (!circleChain.supportsWalletTransfers) {
      throw new BadRequestException(
        `The chain '${verification.chain}' is not supported for Circle Wallets transfer planning.`,
      );
    }

    const tokenAddress =
      await this.circleIntegrationService.getStablecoinContractAddress(
        verification.chain,
        'USDC',
      );
    const body: Record<string, unknown> = {
      idempotencyKey: context.idempotencyKey ?? '<uuid-v4>',
      entitySecretCiphertext:
        dto.entitySecretCiphertext?.trim() ?? '<entity-secret-ciphertext>',
      destinationAddress: verification.destinationAddress,
      amounts: [amount],
      tokenAddress,
      blockchain: circleChain.circleChainCode,
      feeLevel: dto.feeLevel ?? 'MEDIUM',
      refId: dto.clientReference?.trim() || context.idempotencyKey || undefined,
    };

    if (dto.walletId?.trim()) {
      body.walletId = dto.walletId.trim();
    } else {
      body.walletAddress =
        dto.walletAddress?.trim() || '<source-wallet-address>';
    }

    const response: CircleWalletsTransferResponse = {
      integration: 'CIRCLE',
      product: 'WALLETS',
      transferType: 'WALLETS_USDC_SEND',
      chain: verification.chain,
      asset: 'USDC',
      readyToInitiate: verification.verification.verified,
      recommendation: verification.verification.verified
        ? 'create_circle_wallet_transfer'
        : verification.verification.recommendation,
      coverageDecision: verification.coverageDecision,
      verification: verification.verification,
      wallets: {
        endpoint: {
          method: 'POST',
          url: 'https://api.circle.com/v1/w3s/developer/transactions/transfer',
          requiresApiKey: true,
        },
        circleChain,
        verifiedRecipientAddress: verification.destinationAddress,
        tokenAddress,
        amount,
        apiReadyPayload: {
          headers: {
            Authorization: 'Bearer <circle-api-key>',
            'X-Request-Id': context.idempotencyKey ?? '<uuid-v4>',
          },
          body,
        },
      },
    };

    await this.circleIntegrationEventsService.recordEvent({
      partnerId: context.authenticatedPartner.partnerId,
      environment: context.authenticatedPartner.environment,
      product: 'WALLETS',
      eventType: 'WALLETS_TRANSFER',
      mode: 'PREPARE',
      sourceChain: verification.chain,
      destinationChain: verification.chain,
      assetSymbol: response.asset,
      amount,
      clientReference: dto.clientReference?.trim() || null,
      idempotencyKey: context.idempotencyKey,
      readyToInitiate: response.readyToInitiate,
      verified: verification.verification.verified,
      match: verification.verification.match,
      riskLevel: verification.verification.riskLevel,
      recommendation: response.recommendation,
      metadata: {
        circleChainCode: circleChain.circleChainCode,
      },
    });

    return response;
  }

  private requireWalletChain(chain: string) {
    const circleChain = resolveCircleWalletChain(chain);

    if (!circleChain) {
      throw new BadRequestException(
        `The chain '${chain}' is not supported by the Circle Wallets wrapper.`,
      );
    }

    return circleChain;
  }

  private normalizeAmount(value: string) {
    const amount = value.trim();

    if (!/^\d+(\.\d+)?$/u.test(amount) || Number(amount) <= 0) {
      throw new BadRequestException(
        'amount must be a positive decimal string.',
      );
    }

    return amount;
  }
}
