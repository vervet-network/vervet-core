import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { CircleIntegrationEventsService } from './circle-integration-events.service';
import { CircleIntegrationService } from './circle-integration.service';
import {
  type CirclePaymasterChain,
  type CirclePaymasterEntryPointVersion,
  resolveCirclePaymasterChain,
} from './circle-paymaster-chains';
import { CirclePaymasterUserOperationDto } from './dto/paymaster-user-operation.dto';

export interface CirclePaymasterUserOperationResponse {
  integration: 'CIRCLE';
  product: 'PAYMASTER';
  transferType: 'USDC_GAS_PAYMENT';
  chain: string;
  asset: 'USDC';
  readyToInitiate: boolean;
  recommendation: string;
  coverageDecision: unknown;
  verification: unknown;
  paymaster: {
    protocol: 'ERC_4337_TOKEN_PAYMASTER';
    entryPointVersion: CirclePaymasterEntryPointVersion;
    environment: 'MAINNET' | 'TESTNET';
    circleSymbol: string;
    paymasterContractAddress: string;
    usdcTokenAddress: string;
    verifiedRecipientAddress: string;
    senderAddress: string;
    amount: string;
    valueBaseUnits: string;
    surchargeApplies: boolean;
    permit: {
      standard: 'EIP_2612';
      spender: string;
      token: string;
      owner: string;
      value: string;
      deadline: 'MAX_UINT256';
      signature: '<permit-signature>';
    };
    userOperationPatch: {
      paymaster: string;
      paymasterData: '<encoded-paymaster-data>';
      paymasterVerificationGasLimit: '200000';
      paymasterPostOpGasLimit: '15000';
      isFinal: true;
    };
    paymasterDataEncoding: {
      abiPackedTypes: ['uint8', 'address', 'uint256', 'bytes'];
      values: [0, string, string, '<permit-signature>'];
    };
    calls: Array<{
      to: string;
      functionName: 'transfer';
      args: [string, string];
    }>;
  };
}

@Injectable()
export class CirclePaymasterService {
  constructor(
    private readonly circleIntegrationService: CircleIntegrationService,
    private readonly circleIntegrationEventsService: CircleIntegrationEventsService,
  ) {}

  async prepareUserOperation(
    dto: CirclePaymasterUserOperationDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<CirclePaymasterUserOperationResponse> {
    const amount = this.normalizeAmount(dto.amount);
    const valueBaseUnits = this.toBaseUnits(amount, 6);
    const verification =
      await this.circleIntegrationService.verifyUsdcDestinationOnChain(
        {
          chain: dto.chain,
          asset: dto.asset,
          recipientIdentifier: dto.recipientIdentifier,
          recipientIdentifierEncrypted: dto.recipientIdentifierEncrypted,
          destinationAddress: dto.destinationAddress,
          destinationAddressEncrypted: dto.destinationAddressEncrypted,
          circleProduct: 'PAYMASTER',
        },
        context,
      );
    const paymasterChain = this.requirePaymasterChain(verification.chain);
    const entryPointVersion = dto.entryPointVersion ?? 'V0_8';
    const paymasterContractAddress =
      paymasterChain.entryPointVersions[entryPointVersion];

    if (!paymasterContractAddress) {
      throw new BadRequestException(
        `Circle Paymaster ${entryPointVersion} is not supported on '${verification.chain}'.`,
      );
    }

    const usdcTokenAddress =
      await this.circleIntegrationService.getStablecoinContractAddress(
        verification.chain,
        'USDC',
      );
    const senderAddress =
      dto.senderAddress?.trim() || '<smart-account-address>';
    const permitAmount =
      dto.permitAmount?.trim() || '<permit-amount-base-units>';
    const response: CirclePaymasterUserOperationResponse = {
      integration: 'CIRCLE',
      product: 'PAYMASTER',
      transferType: 'USDC_GAS_PAYMENT',
      chain: verification.chain,
      asset: 'USDC',
      readyToInitiate: verification.verification.verified,
      recommendation: verification.verification.verified
        ? 'prepare_user_operation'
        : verification.verification.recommendation,
      coverageDecision: verification.coverageDecision,
      verification: verification.verification,
      paymaster: {
        protocol: 'ERC_4337_TOKEN_PAYMASTER',
        entryPointVersion,
        environment: paymasterChain.environment,
        circleSymbol: paymasterChain.circleSymbol,
        paymasterContractAddress,
        usdcTokenAddress,
        verifiedRecipientAddress: verification.destinationAddress,
        senderAddress,
        amount,
        valueBaseUnits,
        surchargeApplies: paymasterChain.surchargeApplies,
        permit: {
          standard: 'EIP_2612',
          spender: paymasterContractAddress,
          token: usdcTokenAddress,
          owner: senderAddress,
          value: permitAmount,
          deadline: 'MAX_UINT256',
          signature: '<permit-signature>',
        },
        userOperationPatch: {
          paymaster: paymasterContractAddress,
          paymasterData: '<encoded-paymaster-data>',
          paymasterVerificationGasLimit: '200000',
          paymasterPostOpGasLimit: '15000',
          isFinal: true,
        },
        paymasterDataEncoding: {
          abiPackedTypes: ['uint8', 'address', 'uint256', 'bytes'],
          values: [0, usdcTokenAddress, permitAmount, '<permit-signature>'],
        },
        calls: [
          {
            to: usdcTokenAddress,
            functionName: 'transfer',
            args: [verification.destinationAddress, valueBaseUnits],
          },
        ],
      },
    };

    await this.circleIntegrationEventsService.recordEvent({
      partnerId: context.authenticatedPartner.partnerId,
      environment: context.authenticatedPartner.environment,
      product: 'PAYMASTER',
      eventType: 'PAYMASTER_USER_OPERATION',
      mode: entryPointVersion,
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
        paymasterContractAddress,
        surchargeApplies: paymasterChain.surchargeApplies,
      },
    });

    return response;
  }

  private requirePaymasterChain(chain: string): CirclePaymasterChain {
    const paymasterChain = resolveCirclePaymasterChain(chain);

    if (!paymasterChain) {
      throw new BadRequestException(
        `The chain '${chain}' is not supported by the Circle Paymaster wrapper.`,
      );
    }

    return paymasterChain;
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

  private toBaseUnits(value: string, decimals: number) {
    const [whole, fraction = ''] = value.split('.');

    if (fraction.length > decimals) {
      throw new BadRequestException(
        `amount supports at most ${decimals} decimal places.`,
      );
    }

    return `${whole}${fraction.padEnd(decimals, '0')}`.replace(
      /^0+(?=\d)/u,
      '',
    );
  }
}
