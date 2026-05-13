import { BadRequestException, Injectable } from '@nestjs/common';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { PrismaService } from '../../prisma/prisma.service';
import { CircleIntegrationService } from './circle-integration.service';
import { CircleIntegrationEventsService } from './circle-integration-events.service';
import {
  type CircleCctpDomain,
  resolveCircleCctpDomain,
} from './circle-cctp-domains';
import {
  CircleCctpTransferDto,
  type CircleCctpFinalityThreshold,
} from './dto/cctp-transfer.dto';

interface CircleCctpEndpointDescriptor {
  host: 'https://iris-api.circle.com';
  feePath: string;
  messagesPath: string;
}

interface CircleCctpPlan {
  protocol: 'CCTP_V2';
  sourceDomain: CircleCctpDomain;
  destinationDomain: CircleCctpDomain;
  verifiedRecipientAddress: string;
  encodedMintRecipient: string | null;
  amount: string;
  token: 'USDC';
  sourceBurnToken: string;
  finality: CircleCctpFinalityThreshold;
  minFinalityThreshold: 1000 | 2000;
  maxFee: string | null;
  destinationCaller: string;
  contracts: {
    tokenMessengerV2: string | null;
    messageTransmitterV2: string | null;
  };
  sdkReadyPayload: {
    tokenMessengerV2: {
      method: 'depositForBurn';
      contractAddress: string | null;
      params: {
        amount: string;
        destinationDomain: number;
        mintRecipient: string | null;
        burnToken: string;
        destinationCaller: string;
        maxFee: string | null;
        minFinalityThreshold: 1000 | 2000;
      };
    };
    irisApi: CircleCctpEndpointDescriptor;
    messageTransmitterV2: {
      method: 'receiveMessage';
      contractAddress: string | null;
      params: {
        message: '<message>';
        attestation: '<attestation>';
      };
    };
  };
}

export interface CircleCctpTransferResponse {
  integration: 'CIRCLE';
  product: 'CCTP';
  transferType: 'CROSS_CHAIN_USDC';
  sourceChain: string;
  destinationChain: string;
  asset: 'USDC';
  readyToInitiate: boolean;
  recommendation: string;
  coverageDecision: unknown;
  verification: unknown;
  cctp: CircleCctpPlan;
}

@Injectable()
export class CircleCctpService {
  constructor(
    private readonly prismaService: PrismaService,
    private readonly circleIntegrationService: CircleIntegrationService,
    private readonly circleIntegrationEventsService: CircleIntegrationEventsService,
  ) {}

  async prepareCctpTransfer(
    dto: CircleCctpTransferDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<CircleCctpTransferResponse> {
    const amount = this.normalizeAmount(dto.amount);
    const preSendVerification =
      await this.circleIntegrationService.verifyPreSendTransfer(
        {
          ...dto,
          product: 'CCTP',
          asset: 'USDC',
          amount,
        },
        context,
        {
          recordEvent: false,
        },
      );
    const sourceDomain = this.requireCctpDomain(
      preSendVerification.sourceChain,
      'source',
    );
    const destinationDomain = this.requireCctpDomain(
      preSendVerification.destinationChain,
      'destination',
    );
    const sourceBurnToken = await this.getUsdcContractAddress(
      preSendVerification.sourceChain,
    );
    const verifiedRecipientAddress =
      preSendVerification.verifiedRecipientAddress;
    const finality = dto.finality ?? 'FAST';
    const minFinalityThreshold = finality === 'FAST' ? 1000 : 2000;
    const encodedMintRecipient = this.encodeEvmAddressToBytes32(
      verifiedRecipientAddress,
    );
    const maxFee = dto.maxFee?.trim() || null;
    const destinationCaller =
      dto.destinationCaller?.trim() ?? this.zeroBytes32();

    const response: CircleCctpTransferResponse = {
      integration: 'CIRCLE',
      product: 'CCTP',
      transferType: 'CROSS_CHAIN_USDC',
      sourceChain: preSendVerification.sourceChain,
      destinationChain: preSendVerification.destinationChain,
      asset: 'USDC',
      readyToInitiate: preSendVerification.readyToInitiate,
      recommendation: preSendVerification.recommendation,
      coverageDecision: preSendVerification.coverageDecision,
      verification: preSendVerification.verification,
      cctp: {
        protocol: 'CCTP_V2',
        sourceDomain,
        destinationDomain,
        verifiedRecipientAddress,
        encodedMintRecipient,
        amount,
        token: 'USDC',
        sourceBurnToken,
        finality,
        minFinalityThreshold,
        maxFee,
        destinationCaller,
        contracts: {
          tokenMessengerV2: sourceDomain.tokenMessengerV2Address,
          messageTransmitterV2: destinationDomain.messageTransmitterV2Address,
        },
        sdkReadyPayload: {
          tokenMessengerV2: {
            method: 'depositForBurn',
            contractAddress: sourceDomain.tokenMessengerV2Address,
            params: {
              amount,
              destinationDomain: destinationDomain.domain,
              mintRecipient: encodedMintRecipient,
              burnToken: sourceBurnToken,
              destinationCaller,
              maxFee,
              minFinalityThreshold,
            },
          },
          irisApi: {
            host: 'https://iris-api.circle.com',
            feePath: `/v2/burn/USDC/fees/${sourceDomain.domain}/${destinationDomain.domain}`,
            messagesPath: `/v2/messages/${sourceDomain.domain}?transactionHash=<burnTxHash>`,
          },
          messageTransmitterV2: {
            method: 'receiveMessage',
            contractAddress: destinationDomain.messageTransmitterV2Address,
            params: {
              message: '<message>',
              attestation: '<attestation>',
            },
          },
        },
      },
    };

    await this.circleIntegrationEventsService.recordEvent({
      partnerId: context.authenticatedPartner.partnerId,
      environment: context.authenticatedPartner.environment,
      product: 'CCTP',
      eventType: 'CCTP_TRANSFER',
      mode: finality,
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
        protocol: response.cctp.protocol,
        sourceDomain: sourceDomain.domain,
        destinationDomain: destinationDomain.domain,
        minFinalityThreshold,
      },
    });

    return response;
  }

  private requireCctpDomain(
    chain: string,
    role: 'source' | 'destination',
  ): CircleCctpDomain {
    const domain = resolveCircleCctpDomain(chain);

    if (!domain || !domain.supportsUsdc) {
      throw new BadRequestException(
        `The ${role} chain '${chain}' is not supported for CCTP V2 USDC transfers.`,
      );
    }

    return domain;
  }

  private async getUsdcContractAddress(chain: string) {
    const corridor = await this.prismaService.assetNetwork.findFirst({
      where: {
        isActive: true,
        chain: {
          slug: chain,
          isActive: true,
        },
        asset: {
          symbol: 'USDC',
          isActive: true,
        },
      },
      select: {
        contractAddressRaw: true,
        contractAddressNormalized: true,
      },
    });

    const contractAddress =
      corridor?.contractAddressRaw || corridor?.contractAddressNormalized;

    if (!contractAddress) {
      throw new BadRequestException(
        `The source chain '${chain}' is missing a USDC burn token address.`,
      );
    }

    return contractAddress;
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

  private encodeEvmAddressToBytes32(address: string): string | null {
    if (!/^0x[a-fA-F0-9]{40}$/u.test(address)) {
      return null;
    }

    return `0x${address.slice(2).padStart(64, '0')}`.toLowerCase();
  }

  private zeroBytes32() {
    return `0x${'0'.repeat(64)}`;
  }
}
