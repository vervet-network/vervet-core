import {
  BadRequestException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import { CircleIntegrationService } from './circle-integration.service';
import { CircleIntegrationEventsService } from './circle-integration-events.service';
import { resolveCircleAppKitChain } from './circle-app-kit-chains';
import {
  CircleBridgeKitTransferDto,
  type CircleBridgeKitExecutionMode,
} from './dto/bridge-kit-transfer.dto';

interface CircleBridgeKitPlan {
  packageName: '@circle-fin/app-kit';
  adapterPackageName: '@circle-fin/adapter-circle-wallets';
  method: 'bridge' | 'estimateBridge';
  mode: CircleBridgeKitExecutionMode;
  params: {
    amount: string;
    token: 'USDC';
    from: {
      adapter: '<circle-wallets-adapter>';
      chain: string;
      address: string;
    };
    to: {
      adapter: '<circle-wallets-adapter>';
      chain: string;
      address: string;
      recipientAddress: string;
    };
    config?: {
      transferSpeed?: 'FAST' | 'SLOW';
      maxFee?: string;
    };
    invocationMeta?: {
      traceId: string;
    };
  };
}

interface CircleBridgeKitOperation {
  status: 'NOT_RUN' | 'SKIPPED_VERIFICATION_FAILED' | 'SUCCEEDED';
  result: unknown;
}

export interface CircleBridgeKitTransferResponse {
  integration: 'CIRCLE';
  product: 'BRIDGE_KIT';
  transferType: 'CROSS_CHAIN_USDC';
  sourceChain: string;
  destinationChain: string;
  asset: 'USDC';
  readyToInitiate: boolean;
  recommendation: string;
  coverageDecision: unknown;
  verification: unknown;
  bridgeKit: {
    plan: CircleBridgeKitPlan;
    operation: CircleBridgeKitOperation;
  };
}

@Injectable()
export class CircleBridgeKitService {
  constructor(
    private readonly circleIntegrationService: CircleIntegrationService,
    private readonly circleIntegrationEventsService: CircleIntegrationEventsService,
  ) {}

  async prepareBridgeKitTransfer(
    dto: CircleBridgeKitTransferDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<CircleBridgeKitTransferResponse> {
    const amount = this.normalizeAmount(dto.amount);
    const mode = dto.mode ?? 'PREPARE';
    const preSendVerification =
      await this.circleIntegrationService.verifyPreSendTransfer(
        {
          ...dto,
          product: 'BRIDGE_KIT',
          amount,
        },
        context,
        {
          recordEvent: false,
        },
      );
    const sourceCircleChain = this.requireCircleAppKitChain(
      preSendVerification.sourceChain,
      'source',
    );
    const destinationCircleChain = this.requireCircleAppKitChain(
      preSendVerification.destinationChain,
      'destination',
    );
    const plan = this.buildBridgeKitPlan({
      dto,
      amount,
      mode,
      sourceCircleChain,
      destinationCircleChain,
      verifiedRecipientAddress: preSendVerification.verifiedRecipientAddress,
      idempotencyKey: context.idempotencyKey,
    });
    const operation = await this.runBridgeKitOperationIfRequested({
      dto,
      mode,
      plan,
      readyToInitiate: preSendVerification.readyToInitiate,
    });
    const response: CircleBridgeKitTransferResponse = {
      integration: 'CIRCLE',
      product: 'BRIDGE_KIT',
      transferType: 'CROSS_CHAIN_USDC',
      sourceChain: preSendVerification.sourceChain,
      destinationChain: preSendVerification.destinationChain,
      asset: 'USDC',
      readyToInitiate: preSendVerification.readyToInitiate,
      recommendation: preSendVerification.recommendation,
      coverageDecision: preSendVerification.coverageDecision,
      verification: preSendVerification.verification,
      bridgeKit: {
        plan,
        operation,
      },
    };

    await this.circleIntegrationEventsService.recordEvent({
      partnerId: context.authenticatedPartner.partnerId,
      environment: context.authenticatedPartner.environment,
      product: 'BRIDGE_KIT',
      eventType: 'BRIDGE_KIT_TRANSFER',
      mode,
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
        operationStatus: operation.status,
        method: plan.method,
      },
    });

    return response;
  }

  private buildBridgeKitPlan(params: {
    dto: CircleBridgeKitTransferDto;
    amount: string;
    mode: CircleBridgeKitExecutionMode;
    sourceCircleChain: string;
    destinationCircleChain: string;
    verifiedRecipientAddress: string;
    idempotencyKey: string | null;
  }): CircleBridgeKitPlan {
    const sourceWalletAddress =
      params.dto.circleWallets?.sourceWalletAddress.trim() ||
      '<source-wallet-address>';
    const destinationAddress = params.verifiedRecipientAddress;
    const traceId =
      params.dto.clientReference?.trim() || params.idempotencyKey || undefined;
    const config = this.buildBridgeConfig(params.dto);

    return {
      packageName: '@circle-fin/app-kit',
      adapterPackageName: '@circle-fin/adapter-circle-wallets',
      method: params.mode === 'ESTIMATE' ? 'estimateBridge' : 'bridge',
      mode: params.mode,
      params: {
        amount: params.amount,
        token: 'USDC',
        from: {
          adapter: '<circle-wallets-adapter>',
          chain: params.sourceCircleChain,
          address: sourceWalletAddress,
        },
        to: {
          adapter: '<circle-wallets-adapter>',
          chain: params.destinationCircleChain,
          address: destinationAddress,
          recipientAddress: destinationAddress,
        },
        ...(config ? { config } : {}),
        ...(traceId
          ? {
              invocationMeta: {
                traceId,
              },
            }
          : {}),
      },
    };
  }

  private async runBridgeKitOperationIfRequested(params: {
    dto: CircleBridgeKitTransferDto;
    mode: CircleBridgeKitExecutionMode;
    plan: CircleBridgeKitPlan;
    readyToInitiate: boolean;
  }): Promise<CircleBridgeKitOperation> {
    if (params.mode === 'PREPARE') {
      return {
        status: 'NOT_RUN',
        result: null,
      };
    }

    if (!params.readyToInitiate) {
      return {
        status: 'SKIPPED_VERIFICATION_FAILED',
        result: null,
      };
    }

    if (!params.dto.circleWallets) {
      throw new BadRequestException(
        'circleWallets credentials are required for Circle Bridge Kit estimate or execute mode.',
      );
    }

    const sdk = await this.loadCircleSdk();
    const adapter = sdk.createCircleWalletsAdapter({
      apiKey: params.dto.circleWallets.apiKey,
      entitySecret: params.dto.circleWallets.entitySecret,
    });
    const executableParams = {
      ...params.plan.params,
      from: {
        ...params.plan.params.from,
        adapter,
      },
      to: {
        ...params.plan.params.to,
        adapter,
      },
    };

    try {
      const kit = new sdk.AppKit() as {
        estimateBridge(params: unknown): Promise<unknown>;
        bridge(params: unknown): Promise<unknown>;
      };
      const result =
        params.mode === 'ESTIMATE'
          ? await kit.estimateBridge(executableParams)
          : await kit.bridge(executableParams);

      return {
        status: 'SUCCEEDED',
        result: this.sanitizeSdkValue(result),
      };
    } catch (error) {
      const message = sdk.getErrorMessage(error);

      throw new BadRequestException(
        `Circle Bridge Kit ${params.mode.toLowerCase()} failed: ${message}`,
      );
    }
  }

  private async loadCircleSdk() {
    try {
      const [appKit, circleWalletsAdapter] = await Promise.all([
        import('@circle-fin/app-kit'),
        import('@circle-fin/adapter-circle-wallets'),
      ]);

      return {
        AppKit: appKit.AppKit,
        getErrorMessage: appKit.getErrorMessage,
        createCircleWalletsAdapter:
          circleWalletsAdapter.createCircleWalletsAdapter,
      };
    } catch {
      throw new ServiceUnavailableException(
        'Circle App Kit packages are not available in this backend build.',
      );
    }
  }

  private requireCircleAppKitChain(
    chain: string,
    role: 'source' | 'destination',
  ) {
    const circleChain = resolveCircleAppKitChain(chain);

    if (!circleChain) {
      throw new BadRequestException(
        `The ${role} chain '${chain}' is not supported by Circle Bridge Kit.`,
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

  private buildBridgeConfig(dto: CircleBridgeKitTransferDto) {
    const transferSpeed = dto.bridgeConfig?.transferSpeed;
    const maxFee = dto.bridgeConfig?.maxFee?.trim();

    if (!transferSpeed && !maxFee) {
      return null;
    }

    return {
      ...(transferSpeed ? { transferSpeed } : {}),
      ...(maxFee ? { maxFee } : {}),
    };
  }

  private sanitizeSdkValue(value: unknown): unknown {
    if (typeof value === 'bigint') {
      return value.toString();
    }

    if (value instanceof Error) {
      return {
        name: value.name,
        message: value.message,
      };
    }

    if (Array.isArray(value)) {
      return value.map((entry) => this.sanitizeSdkValue(entry));
    }

    if (value && typeof value === 'object') {
      return Object.fromEntries(
        Object.entries(value).map(([key, entry]) => [
          key,
          this.sanitizeSdkValue(entry),
        ]),
      );
    }

    return value;
  }
}
