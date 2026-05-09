import { Injectable } from '@nestjs/common';
import { Prisma, RiskLevel } from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';

export type CircleIntegrationEventProduct =
  | 'CCTP'
  | 'BRIDGE_KIT'
  | 'GATEWAY'
  | 'PAYMASTER'
  | 'WALLETS'
  | 'CONTRACTS';

export type CircleIntegrationEventType =
  | 'PRE_SEND_VERIFICATION'
  | 'BRIDGE_KIT_TRANSFER'
  | 'CCTP_TRANSFER'
  | 'GATEWAY_TRANSFER'
  | 'PAYMASTER_USER_OPERATION'
  | 'WALLETS_TRANSFER'
  | 'CONTRACT_EXECUTION';

export interface RecordCircleIntegrationEventInput {
  partnerId: string;
  product: CircleIntegrationEventProduct;
  eventType: CircleIntegrationEventType;
  mode?: string | null;
  sourceChain: string;
  destinationChain: string;
  assetSymbol: 'USDC' | 'EURC';
  amount?: string | null;
  clientReference?: string | null;
  idempotencyKey?: string | null;
  readyToInitiate: boolean;
  verified: boolean;
  match?: boolean | null;
  riskLevel?: RiskLevel | null;
  recommendation?: string | null;
  metadata?: Prisma.InputJsonValue;
}

@Injectable()
export class CircleIntegrationEventsService {
  constructor(private readonly prismaService: PrismaService) {}

  async recordEvent(input: RecordCircleIntegrationEventInput) {
    await this.prismaService.circleIntegrationEvent.create({
      data: {
        partnerId: input.partnerId,
        product: input.product,
        eventType: input.eventType,
        mode: input.mode ?? null,
        sourceChain: input.sourceChain,
        destinationChain: input.destinationChain,
        assetSymbol: input.assetSymbol,
        amount: input.amount ?? null,
        clientReference: input.clientReference ?? null,
        idempotencyKey: input.idempotencyKey ?? null,
        readyToInitiate: input.readyToInitiate,
        verified: input.verified,
        match: input.match ?? null,
        riskLevel: input.riskLevel ?? null,
        recommendation: input.recommendation ?? null,
        metadata: input.metadata ?? Prisma.JsonNull,
      },
    });
  }
}
