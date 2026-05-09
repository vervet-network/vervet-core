import {
  BadGatewayException,
  BadRequestException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { AuthenticatedPartner } from '../../auth/authenticated-partner.interface';
import type { EnvironmentVariables } from '../../config/environment';
import { X402FacilitatorPaymentDto } from './dto/x402-facilitator-payment.dto';
import {
  X402PaymentVerificationResponse,
  X402PaymentVerificationService,
} from './x402-payment-verification.service';

type X402FacilitatorAction = 'VERIFY' | 'SETTLE';

interface PaymentRequirementsSummary {
  scheme: string;
  network: string;
  payTo: string;
  asset: string;
  amount: string | null;
  resource: string | null;
}

export interface X402FacilitatorPaymentResponse {
  integration: 'X402';
  protocol: 'x402';
  action: 'FACILITATOR_VERIFY' | 'FACILITATOR_SETTLE';
  x402Version: number;
  readyToAcceptPayment: boolean;
  readyToFulfillResource: boolean;
  recommendation: string;
  recipientVerification: X402PaymentVerificationResponse;
  facilitator: {
    configuredUrl: string;
    endpoint: '/verify' | '/settle';
    called: boolean;
    statusCode: number | null;
    response: Record<string, unknown> | null;
    paymentResponseHeader: string | null;
  };
}

@Injectable()
export class X402FacilitatorService {
  constructor(
    private readonly configService: ConfigService<EnvironmentVariables, true>,
    private readonly paymentVerificationService: X402PaymentVerificationService,
  ) {}

  async verifyWithFacilitator(
    dto: X402FacilitatorPaymentDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ) {
    return this.processFacilitatorAction('VERIFY', dto, context);
  }

  async settleWithFacilitator(
    dto: X402FacilitatorPaymentDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ) {
    return this.processFacilitatorAction('SETTLE', dto, context);
  }

  private async processFacilitatorAction(
    action: X402FacilitatorAction,
    dto: X402FacilitatorPaymentDto,
    context: {
      authenticatedPartner: AuthenticatedPartner;
      idempotencyKey: string | null;
    },
  ): Promise<X402FacilitatorPaymentResponse> {
    const facilitatorUrl = this.requireFacilitatorUrl();
    const paymentRequirements = this.summarizePaymentRequirements(
      dto.paymentRequirements,
      dto.resource,
    );
    const x402Version = this.resolveX402Version(dto);

    this.assertPaymentPayloadMatchesRequirements(
      dto.paymentPayload,
      paymentRequirements,
      x402Version,
    );

    const recipientVerification =
      await this.paymentVerificationService.verifyPaymentRecipient(
        {
          recipientIdentifier: dto.recipientIdentifier,
          asset: paymentRequirements.asset,
          chain: dto.chain,
          network: paymentRequirements.network,
          scheme: paymentRequirements.scheme,
          payTo: paymentRequirements.payTo,
          amount: paymentRequirements.amount ?? undefined,
          resource: paymentRequirements.resource ?? undefined,
          clientReference: dto.clientReference,
          paymentRequirements: dto.paymentRequirements,
          paymentPayload: dto.paymentPayload,
        },
        context,
      );
    const endpoint = action === 'VERIFY' ? '/verify' : '/settle';

    if (!recipientVerification.readyToAcceptPayment) {
      return {
        integration: 'X402',
        protocol: 'x402',
        action:
          action === 'VERIFY' ? 'FACILITATOR_VERIFY' : 'FACILITATOR_SETTLE',
        x402Version,
        readyToAcceptPayment: false,
        readyToFulfillResource: false,
        recommendation: recipientVerification.recommendation,
        recipientVerification,
        facilitator: {
          configuredUrl: facilitatorUrl,
          endpoint,
          called: false,
          statusCode: null,
          response: null,
          paymentResponseHeader: null,
        },
      };
    }

    const facilitatorResponse = await this.callFacilitator(
      facilitatorUrl,
      endpoint,
      {
        x402Version,
        paymentPayload: dto.paymentPayload,
        paymentRequirements: dto.paymentRequirements,
      },
    );
    const isPaymentAccepted =
      action === 'VERIFY'
        ? facilitatorResponse.body.isValid === true
        : facilitatorResponse.body.success === true;
    const paymentResponseHeader =
      action === 'SETTLE' && facilitatorResponse.body.success === true
        ? this.encodePaymentResponseHeader(facilitatorResponse.body)
        : null;

    return {
      integration: 'X402',
      protocol: 'x402',
      action: action === 'VERIFY' ? 'FACILITATOR_VERIFY' : 'FACILITATOR_SETTLE',
      x402Version,
      readyToAcceptPayment: isPaymentAccepted,
      readyToFulfillResource: isPaymentAccepted,
      recommendation: this.buildRecommendation(action, isPaymentAccepted),
      recipientVerification,
      facilitator: {
        configuredUrl: facilitatorUrl,
        endpoint,
        called: true,
        statusCode: facilitatorResponse.statusCode,
        response: facilitatorResponse.body,
        paymentResponseHeader,
      },
    };
  }

  private summarizePaymentRequirements(
    paymentRequirements: Record<string, unknown>,
    resourceOverride: string | undefined,
  ): PaymentRequirementsSummary {
    const scheme = this.requireString(paymentRequirements.scheme, 'scheme');
    const network = this.requireString(paymentRequirements.network, 'network');
    const payTo = this.requireString(paymentRequirements.payTo, 'payTo');
    const asset = this.requireString(paymentRequirements.asset, 'asset');
    const amount =
      this.extractString(paymentRequirements.amount) ??
      this.extractString(paymentRequirements.maxAmountRequired);

    return {
      scheme,
      network,
      payTo,
      asset,
      amount,
      resource:
        resourceOverride?.trim() ||
        this.extractString(paymentRequirements.resource) ||
        null,
    };
  }

  private assertPaymentPayloadMatchesRequirements(
    paymentPayload: Record<string, unknown>,
    requirements: PaymentRequirementsSummary,
    x402Version: number,
  ) {
    const payloadVersion = this.extractNumber(paymentPayload.x402Version);

    if (payloadVersion !== null && payloadVersion !== x402Version) {
      throw new BadRequestException(
        'paymentPayload.x402Version does not match the facilitator request version.',
      );
    }

    if (x402Version === 1) {
      this.assertEqualString(
        'scheme',
        requirements.scheme,
        this.extractString(paymentPayload.scheme),
      );
      this.assertEqualString(
        'network',
        requirements.network,
        this.extractString(paymentPayload.network),
      );
      return;
    }

    const accepted = this.extractRecord(paymentPayload.accepted, 'accepted');

    this.assertEqualString(
      'scheme',
      requirements.scheme,
      this.extractString(accepted.scheme),
    );
    this.assertEqualString(
      'network',
      requirements.network,
      this.extractString(accepted.network),
    );
    this.assertEqualString(
      'payTo',
      requirements.payTo,
      this.extractString(accepted.payTo),
    );
    this.assertEqualString(
      'asset',
      requirements.asset,
      this.extractString(accepted.asset),
    );

    if (requirements.amount) {
      this.assertEqualString(
        'amount',
        requirements.amount,
        this.extractString(accepted.amount),
      );
    }
  }

  private async callFacilitator(
    facilitatorUrl: string,
    endpoint: '/verify' | '/settle',
    body: Record<string, unknown>,
  ) {
    const url = new URL(endpoint, facilitatorUrl);
    const timeoutMs = this.configService.get(
      'X402_FACILITATOR_REQUEST_TIMEOUT_MS',
      {
        infer: true,
      },
    );
    const abortController = new AbortController();
    const timeout = setTimeout(() => abortController.abort(), timeoutMs);

    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: this.buildFacilitatorHeaders(),
        body: JSON.stringify(body),
        signal: abortController.signal,
      });
      const responseBody = await this.readJsonResponse(response);

      if (!response.ok) {
        throw new BadGatewayException({
          message: `x402 facilitator ${endpoint} request failed.`,
          statusCode: response.status,
          response: responseBody,
        });
      }

      return {
        statusCode: response.status,
        body: responseBody,
      };
    } catch (error: unknown) {
      if (error instanceof BadGatewayException) {
        throw error;
      }

      if (error instanceof Error && error.name === 'AbortError') {
        throw new ServiceUnavailableException(
          `x402 facilitator ${endpoint} request timed out.`,
        );
      }

      throw new BadGatewayException(
        `x402 facilitator ${endpoint} request failed.`,
      );
    } finally {
      clearTimeout(timeout);
    }
  }

  private buildFacilitatorHeaders() {
    const apiKey =
      this.configService.get('X402_FACILITATOR_API_KEY', {
        infer: true,
      }) ??
      process.env.X402_FACILITATOR_API_KEY?.trim() ??
      null;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };

    if (apiKey) {
      headers.Authorization = `Bearer ${apiKey}`;
    }

    return headers;
  }

  private async readJsonResponse(response: Response) {
    const text = await response.text();

    if (text.trim().length === 0) {
      return {};
    }

    try {
      const parsedValue = JSON.parse(text) as unknown;

      if (!parsedValue || typeof parsedValue !== 'object') {
        throw new Error('Facilitator response must be a JSON object.');
      }

      return parsedValue as Record<string, unknown>;
    } catch {
      throw new BadGatewayException(
        'x402 facilitator returned a non-JSON response.',
      );
    }
  }

  private requireFacilitatorUrl() {
    const facilitatorUrl =
      this.configService.get('X402_FACILITATOR_URL', {
        infer: true,
      }) ??
      process.env.X402_FACILITATOR_URL?.trim() ??
      null;

    if (!facilitatorUrl) {
      throw new ServiceUnavailableException(
        'X402_FACILITATOR_URL is not configured.',
      );
    }

    try {
      const parsedUrl = new URL(facilitatorUrl);

      if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
        throw new Error('Invalid protocol.');
      }

      return parsedUrl.toString();
    } catch {
      throw new ServiceUnavailableException(
        'X402_FACILITATOR_URL must be a valid HTTP(S) URL.',
      );
    }
  }

  private resolveX402Version(dto: X402FacilitatorPaymentDto) {
    const version =
      dto.x402Version ??
      this.extractNumber(dto.paymentPayload.x402Version) ??
      (dto.paymentPayload.accepted ? 2 : 1);

    if (version !== 1 && version !== 2) {
      throw new BadRequestException('x402Version must be 1 or 2.');
    }

    return version;
  }

  private buildRecommendation(
    action: X402FacilitatorAction,
    accepted: boolean,
  ) {
    if (!accepted) {
      return 'return_402_payment_required';
    }

    return action === 'VERIFY'
      ? 'perform_paid_work_then_settle'
      : 'fulfill_resource';
  }

  private encodePaymentResponseHeader(value: Record<string, unknown>) {
    return Buffer.from(JSON.stringify(value), 'utf8').toString('base64');
  }

  private extractRecord(value: unknown, fieldName: string) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new BadRequestException(`${fieldName} must be an object.`);
    }

    return value as Record<string, unknown>;
  }

  private requireString(value: unknown, fieldName: string) {
    const extractedValue = this.extractString(value);

    if (!extractedValue) {
      throw new BadRequestException(
        `paymentRequirements.${fieldName} is required.`,
      );
    }

    return extractedValue;
  }

  private assertEqualString(
    fieldName: string,
    expected: string,
    actual: string | null,
  ) {
    if (!actual || actual.toLowerCase() !== expected.toLowerCase()) {
      throw new BadRequestException(
        `paymentPayload ${fieldName} does not match paymentRequirements.`,
      );
    }
  }

  private extractString(value: unknown) {
    if (typeof value !== 'string') {
      return null;
    }

    const trimmedValue = value.trim();

    return trimmedValue.length > 0 ? trimmedValue : null;
  }

  private extractNumber(value: unknown) {
    if (typeof value === 'number' && Number.isInteger(value)) {
      return value;
    }

    return null;
  }
}
