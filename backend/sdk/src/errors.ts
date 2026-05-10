import type {
  PaymentIntentVerificationResponse,
  PaymentPolicyAction,
} from './types.js';

export class VervetApiError extends Error {
  readonly statusCode: number;
  readonly path: string;
  readonly responseBody: unknown;

  constructor(params: {
    statusCode: number;
    path: string;
    responseBody: unknown;
    message?: string;
  }) {
    super(
      params.message ??
        `Vervet API request failed with HTTP ${params.statusCode}.`,
    );
    this.name = 'VervetApiError';
    this.statusCode = params.statusCode;
    this.path = params.path;
    this.responseBody = params.responseBody;
  }
}

export class VervetPolicyDecisionError extends Error {
  readonly response: PaymentIntentVerificationResponse;
  readonly allowedActions: PaymentPolicyAction[];

  constructor(params: {
    response: PaymentIntentVerificationResponse;
    allowedActions: PaymentPolicyAction[];
  }) {
    super(
      `Vervet policy decision was ${params.response.policyDecision.action}; expected one of ${params.allowedActions.join(
        ', ',
      )}.`,
    );
    this.name = 'VervetPolicyDecisionError';
    this.response = params.response;
    this.allowedActions = params.allowedActions;
  }
}
