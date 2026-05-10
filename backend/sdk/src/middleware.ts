import { VervetPolicyDecisionError } from './errors.js';
import type { VervetClient } from './client.js';
import type {
  EnforcementOptions,
  PaymentIntentVerificationRequest,
  PaymentIntentVerificationResponse,
} from './types.js';

export type MaybePromise<T> = T | Promise<T>;

export interface ExpressLikeRequest {
  [key: string]: unknown;
}

export interface ExpressLikeResponse {
  status(code: number): ExpressLikeResponse;
  json(body: unknown): unknown;
}

export type ExpressLikeNext = (error?: unknown) => void;

export interface PaymentIntentMiddlewareOptions<RequestLike> {
  client: VervetClient;
  buildIntent: (
    request: RequestLike,
  ) => MaybePromise<PaymentIntentVerificationRequest>;
  enforcement?: EnforcementOptions;
  attachTo?: string;
}

export function createPaymentIntentMiddleware<
  RequestLike extends ExpressLikeRequest = ExpressLikeRequest,
>(options: PaymentIntentMiddlewareOptions<RequestLike>) {
  const attachTo = options.attachTo ?? 'vervetPaymentIntent';

  return async (
    request: RequestLike,
    response: ExpressLikeResponse,
    next: ExpressLikeNext,
  ) => {
    try {
      const intent = await options.buildIntent(request);
      const verification = await options.client.enforcePaymentIntent(
        intent,
        options.enforcement,
      );
      (request as Record<string, unknown>)[attachTo] = verification;
      next();
    } catch (error) {
      if (error instanceof VervetPolicyDecisionError) {
        response.status(403).json(buildPolicyBlockBody(error.response));
        return;
      }

      next(error);
    }
  };
}

export interface FastifyLikeRequest {
  [key: string]: unknown;
}

export interface FastifyLikeReply {
  code(statusCode: number): FastifyLikeReply;
  send(body: unknown): unknown;
}

export function createFastifyPaymentIntentPreHandler<
  RequestLike extends FastifyLikeRequest = FastifyLikeRequest,
>(options: PaymentIntentMiddlewareOptions<RequestLike>) {
  const attachTo = options.attachTo ?? 'vervetPaymentIntent';

  return async (request: RequestLike, reply: FastifyLikeReply) => {
    try {
      const intent = await options.buildIntent(request);
      const verification = await options.client.enforcePaymentIntent(
        intent,
        options.enforcement,
      );
      (request as Record<string, unknown>)[attachTo] = verification;
    } catch (error) {
      if (error instanceof VervetPolicyDecisionError) {
        reply.code(403).send(buildPolicyBlockBody(error.response));
        return;
      }

      throw error;
    }
  };
}

function buildPolicyBlockBody(response: PaymentIntentVerificationResponse) {
  return {
    error: 'vervet_policy_block',
    message: response.policyDecision.reason,
    policyDecision: response.policyDecision,
    receipt: response.receipt,
  };
}
