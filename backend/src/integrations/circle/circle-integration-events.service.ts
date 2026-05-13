import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PartnerEnvironment, Prisma, RiskLevel } from '@prisma/client';
import type { EnvironmentVariables } from '../../config/environment';
import { PrismaService } from '../../prisma/prisma.service';
import { sealString } from '../../common/security/sealed-data.util';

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
  environment: PartnerEnvironment;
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
  constructor(
    private readonly prismaService: PrismaService,
    private readonly configService: ConfigService<EnvironmentVariables, true>,
  ) {}

  async recordEvent(input: RecordCircleIntegrationEventInput) {
    await this.prismaService.circleIntegrationEvent.create({
      data: {
        partnerId: input.partnerId,
        environment: input.environment,
        product: input.product,
        eventType: input.eventType,
        mode: input.mode ?? null,
        sourceChain: input.sourceChain,
        destinationChain: input.destinationChain,
        assetSymbol: input.assetSymbol,
        amount: null,
        amountCiphertext: this.sealOptionalString(input.amount),
        clientReference: null,
        clientReferenceCiphertext: this.sealOptionalString(
          input.clientReference,
        ),
        idempotencyKey: null,
        idempotencyKeyCiphertext: this.sealOptionalString(input.idempotencyKey),
        readyToInitiate: input.readyToInitiate,
        verified: input.verified,
        match: input.match ?? null,
        riskLevel: input.riskLevel ?? null,
        recommendation: input.recommendation ?? null,
        metadata: Prisma.JsonNull,
        metadataCiphertext: this.sealJsonValue(input.metadata),
      },
    });
  }

  private sealOptionalString(value: string | null | undefined) {
    if (!value) {
      return null;
    }

    return sealString(value, this.dataEncryptionSecret());
  }

  private sealJsonValue(value: Prisma.InputJsonValue | undefined) {
    if (value === undefined) {
      return null;
    }

    return sealString(JSON.stringify(value), this.dataEncryptionSecret());
  }

  private dataEncryptionSecret() {
    return this.configService.get('DATA_ENCRYPTION_MASTER_SECRET', {
      infer: true,
    });
  }
}
