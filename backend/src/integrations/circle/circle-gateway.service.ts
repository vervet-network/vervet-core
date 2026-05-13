import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { CircleIntegrationEventsService } from './circle-integration-events.service';
import { CircleIntegrationService } from './circle-integration.service';
import {
  type CircleGatewayDomain,
  resolveCircleGatewayDomain,
} from './circle-gateway-domains';
import { CircleGatewayTransferDto } from './dto/gateway-transfer.dto';

interface CircleGatewayTransferSpec {
  version: 1;
  sourceDomain: number;
  destinationDomain: number;
  sourceContract: string;
  destinationContract: string;
  sourceToken: string;
  destinationToken: string;
  sourceDepositor: string;
  destinationRecipient: string;
  sourceSigner: string;
  destinationCaller: string;
  value: string;
  salt: string;
  hookData: string;
}

export interface CircleGatewayTransferResponse {
  integration: 'CIRCLE';
  product: 'GATEWAY';
  transferType: 'UNIFIED_BALANCE_USDC';
  sourceChain: string;
  destinationChain: string;
  asset: 'USDC';
  readyToInitiate: boolean;
  recommendation: string;
  coverageDecision: unknown;
  verification: unknown;
  gateway: {
    protocol: 'GATEWAY';
    environment: 'MAINNET' | 'TESTNET';
    sourceDomain: CircleGatewayDomain;
    destinationDomain: CircleGatewayDomain;
    verifiedRecipientAddress: string;
    depositorAddress: string;
    amount: string;
    valueBaseUnits: string;
    token: 'USDC';
    api: {
      host: string;
      infoPath: '/v1/info';
      balancesPath: '/v1/balances';
      estimatePath: '/v1/estimate';
      transferPath: '/v1/transfer';
    };
    contracts: {
      sourceGatewayWallet: string;
      destinationGatewayMinter: string;
      sourceUsdc: string;
      destinationUsdc: string;
    };
    apiReadyPayload: {
      balances: {
        method: 'POST';
        path: '/v1/balances';
        body: {
          token: 'USDC';
          sources: Array<{
            depositor: string;
            domain: number;
          }>;
        };
      };
      estimate: {
        method: 'POST';
        path: '/v1/estimate';
        query: {
          enableForwarder: boolean;
        };
        body: Array<{
          spec: CircleGatewayTransferSpec;
          maxBlockHeight: string;
          maxFee: string;
        }>;
      };
      transfer: {
        method: 'POST';
        path: '/v1/transfer';
        query: {
          enableForwarder: boolean;
        };
        body: Array<{
          burnIntent: {
            spec: CircleGatewayTransferSpec;
            maxBlockHeight: string;
            maxFee: string;
          };
          signature: '<burn-intent-signature>';
        }>;
      };
    };
  };
}

@Injectable()
export class CircleGatewayService {
  constructor(
    private readonly circleIntegrationService: CircleIntegrationService,
    private readonly circleIntegrationEventsService: CircleIntegrationEventsService,
  ) {}

  async prepareGatewayTransfer(
    dto: CircleGatewayTransferDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<CircleGatewayTransferResponse> {
    const amount = this.normalizeAmount(dto.amount);
    const valueBaseUnits = this.toBaseUnits(amount, 6);
    const preSendVerification =
      await this.circleIntegrationService.verifyPreSendTransfer(
        {
          ...dto,
          product: 'GATEWAY',
          asset: 'USDC',
          amount,
        },
        context,
        {
          recordEvent: false,
        },
      );
    const sourceDomain = this.requireGatewayDomain(
      preSendVerification.sourceChain,
      'source',
    );
    const destinationDomain = this.requireGatewayDomain(
      preSendVerification.destinationChain,
      'destination',
    );

    if (sourceDomain.environment !== destinationDomain.environment) {
      throw new BadRequestException(
        'Gateway transfer plans must stay within the same environment.',
      );
    }

    const [sourceUsdc, destinationUsdc] = await Promise.all([
      this.circleIntegrationService.getStablecoinContractAddress(
        preSendVerification.sourceChain,
        'USDC',
      ),
      this.circleIntegrationService.getStablecoinContractAddress(
        preSendVerification.destinationChain,
        'USDC',
      ),
    ]);
    const depositorAddress = dto.depositorAddress.trim();
    const verifiedRecipientAddress =
      preSendVerification.verifiedRecipientAddress;
    const sourceSigner = dto.sourceSigner?.trim() || depositorAddress;
    const destinationCaller =
      dto.destinationCaller?.trim() ?? this.zeroBytes32();
    const maxBlockHeight = dto.maxBlockHeight?.trim() || '<max-block-height>';
    const maxFee = dto.maxFee?.trim() || '<max-fee-base-units>';
    const transferSpec: CircleGatewayTransferSpec = {
      version: 1,
      sourceDomain: sourceDomain.domain,
      destinationDomain: destinationDomain.domain,
      sourceContract: sourceDomain.walletContractAddress,
      destinationContract: destinationDomain.minterContractAddress,
      sourceToken: sourceUsdc,
      destinationToken: destinationUsdc,
      sourceDepositor: depositorAddress,
      destinationRecipient: verifiedRecipientAddress,
      sourceSigner,
      destinationCaller,
      value: valueBaseUnits,
      salt: dto.salt?.trim() || '<unique-salt-bytes32>',
      hookData: dto.hookData?.trim() || '0x',
    };
    const enableForwarder = dto.enableForwarder ?? true;

    const response: CircleGatewayTransferResponse = {
      integration: 'CIRCLE',
      product: 'GATEWAY',
      transferType: 'UNIFIED_BALANCE_USDC',
      sourceChain: preSendVerification.sourceChain,
      destinationChain: preSendVerification.destinationChain,
      asset: 'USDC',
      readyToInitiate: preSendVerification.readyToInitiate,
      recommendation: preSendVerification.recommendation,
      coverageDecision: preSendVerification.coverageDecision,
      verification: preSendVerification.verification,
      gateway: {
        protocol: 'GATEWAY',
        environment: sourceDomain.environment,
        sourceDomain,
        destinationDomain,
        verifiedRecipientAddress,
        depositorAddress,
        amount,
        valueBaseUnits,
        token: 'USDC',
        api: {
          host: this.getGatewayHost(sourceDomain.environment),
          infoPath: '/v1/info',
          balancesPath: '/v1/balances',
          estimatePath: '/v1/estimate',
          transferPath: '/v1/transfer',
        },
        contracts: {
          sourceGatewayWallet: sourceDomain.walletContractAddress,
          destinationGatewayMinter: destinationDomain.minterContractAddress,
          sourceUsdc,
          destinationUsdc,
        },
        apiReadyPayload: {
          balances: {
            method: 'POST',
            path: '/v1/balances',
            body: {
              token: 'USDC',
              sources: [
                {
                  depositor: depositorAddress,
                  domain: sourceDomain.domain,
                },
              ],
            },
          },
          estimate: {
            method: 'POST',
            path: '/v1/estimate',
            query: {
              enableForwarder,
            },
            body: [
              {
                spec: transferSpec,
                maxBlockHeight,
                maxFee,
              },
            ],
          },
          transfer: {
            method: 'POST',
            path: '/v1/transfer',
            query: {
              enableForwarder,
            },
            body: [
              {
                burnIntent: {
                  spec: transferSpec,
                  maxBlockHeight,
                  maxFee,
                },
                signature: '<burn-intent-signature>',
              },
            ],
          },
        },
      },
    };

    await this.circleIntegrationEventsService.recordEvent({
      partnerId: context.authenticatedPartner.partnerId,
      environment: context.authenticatedPartner.environment,
      product: 'GATEWAY',
      eventType: 'GATEWAY_TRANSFER',
      mode: enableForwarder ? 'FORWARDER' : 'MANUAL_MINT',
      sourceChain: response.sourceChain,
      destinationChain: response.destinationChain,
      assetSymbol: response.asset,
      amount,
      clientReference: dto.clientReference?.trim() || null,
      idempotencyKey: context.idempotencyKey,
      readyToInitiate: response.readyToInitiate,
      verified: preSendVerification.verification.verified,
      match: preSendVerification.verification.match,
      riskLevel: preSendVerification.verification.riskLevel,
      recommendation: response.recommendation,
      metadata: {
        sourceDomain: sourceDomain.domain,
        destinationDomain: destinationDomain.domain,
        environment: sourceDomain.environment,
      },
    });

    return response;
  }

  private requireGatewayDomain(chain: string, role: 'source' | 'destination') {
    const domain = resolveCircleGatewayDomain(chain);

    if (!domain) {
      throw new BadRequestException(
        `The ${role} chain '${chain}' is not supported by the Circle Gateway wrapper.`,
      );
    }

    return domain;
  }

  private getGatewayHost(environment: 'MAINNET' | 'TESTNET') {
    return environment === 'TESTNET'
      ? 'https://gateway-api-testnet.circle.com'
      : 'https://gateway-api.circle.com';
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

  private zeroBytes32() {
    return `0x${'0'.repeat(64)}`;
  }
}
