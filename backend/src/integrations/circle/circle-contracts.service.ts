import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { CircleIntegrationEventsService } from './circle-integration-events.service';
import { CircleIntegrationService } from './circle-integration.service';
import {
  type CircleWalletChain,
  resolveCircleWalletChain,
} from './circle-wallet-chains';
import { CircleContractsExecutionDto } from './dto/contracts-execution.dto';

export interface CircleContractsExecutionResponse {
  integration: 'CIRCLE';
  product: 'CONTRACTS';
  transferType: 'CONTRACT_EXECUTION_WITH_VERIFIED_RECIPIENT';
  chain: string;
  asset: 'USDC';
  readyToInitiate: boolean;
  recommendation: string;
  coverageDecision: unknown;
  verification: unknown;
  contracts: {
    endpoint: {
      method: 'POST';
      url: 'https://api.circle.com/v1/w3s/developer/transactions/contractExecution';
      requiresApiKey: true;
    };
    circleChain: CircleWalletChain;
    contractAddress: string;
    verifiedRecipientAddress: string;
    amount: string | null;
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
export class CircleContractsService {
  constructor(
    private readonly circleIntegrationService: CircleIntegrationService,
    private readonly circleIntegrationEventsService: CircleIntegrationEventsService,
  ) {}

  async prepareContractExecution(
    dto: CircleContractsExecutionDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<CircleContractsExecutionResponse> {
    if (!dto.abiFunctionSignature?.trim() && !dto.callData?.trim()) {
      throw new BadRequestException(
        'abiFunctionSignature or callData is required for Circle Contracts execution planning.',
      );
    }

    const amount = dto.amount?.trim() || null;
    if (amount) {
      this.normalizeAmount(amount);
    }

    const verification =
      await this.circleIntegrationService.verifyUsdcDestinationOnChain(
        {
          chain: dto.chain,
          asset: dto.asset,
          recipientIdentifier: dto.recipientIdentifier,
          recipientIdentifierEncrypted: dto.recipientIdentifierEncrypted,
          destinationAddress: dto.destinationAddress,
          destinationAddressEncrypted: dto.destinationAddressEncrypted,
          circleProduct: 'CONTRACTS',
        },
        context,
      );
    const circleChain = this.requireContractExecutionChain(verification.chain);
    const body: Record<string, unknown> = {
      idempotencyKey: context.idempotencyKey ?? '<uuid-v4>',
      entitySecretCiphertext:
        dto.entitySecretCiphertext?.trim() ?? '<entity-secret-ciphertext>',
      contractAddress: dto.contractAddress.trim(),
      blockchain: circleChain.circleChainCode,
      feeLevel: dto.feeLevel ?? 'MEDIUM',
      refId: dto.clientReference?.trim() || context.idempotencyKey || undefined,
    };

    if (dto.abiFunctionSignature?.trim()) {
      body.abiFunctionSignature = dto.abiFunctionSignature.trim();
      body.abiParameters = dto.abiParameters ?? [
        verification.destinationAddress,
        amount ?? '<amount>',
      ];
    }

    if (dto.callData?.trim()) {
      body.callData = dto.callData.trim();
    }

    if (amount) {
      body.amount = amount;
    }

    if (dto.walletId?.trim()) {
      body.walletId = dto.walletId.trim();
    } else {
      body.walletAddress =
        dto.walletAddress?.trim() || '<source-wallet-address>';
    }

    const response: CircleContractsExecutionResponse = {
      integration: 'CIRCLE',
      product: 'CONTRACTS',
      transferType: 'CONTRACT_EXECUTION_WITH_VERIFIED_RECIPIENT',
      chain: verification.chain,
      asset: 'USDC',
      readyToInitiate: verification.verification.verified,
      recommendation: verification.verification.verified
        ? 'create_circle_contract_execution'
        : verification.verification.recommendation,
      coverageDecision: verification.coverageDecision,
      verification: verification.verification,
      contracts: {
        endpoint: {
          method: 'POST',
          url: 'https://api.circle.com/v1/w3s/developer/transactions/contractExecution',
          requiresApiKey: true,
        },
        circleChain,
        contractAddress: dto.contractAddress.trim(),
        verifiedRecipientAddress: verification.destinationAddress,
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
      product: 'CONTRACTS',
      eventType: 'CONTRACT_EXECUTION',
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
        contractAddress: response.contracts.contractAddress,
      },
    });

    return response;
  }

  private requireContractExecutionChain(chain: string) {
    const circleChain = resolveCircleWalletChain(chain);

    if (!circleChain?.supportsContractExecution) {
      throw new BadRequestException(
        `The chain '${chain}' is not supported for Circle Contracts execution planning.`,
      );
    }

    return circleChain;
  }

  private normalizeAmount(value: string) {
    if (!/^\d+(\.\d+)?$/u.test(value) || Number(value) < 0) {
      throw new BadRequestException(
        'amount must be a non-negative decimal string.',
      );
    }
  }
}
