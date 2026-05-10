export { VervetClient, assertAllowed } from './client.js';
export { VervetApiError, VervetPolicyDecisionError } from './errors.js';
export {
  createFastifyPaymentIntentPreHandler,
  createPaymentIntentMiddleware,
} from './middleware.js';
export type {
  EnforcementOptions,
  PaymentIntentPolicyDecision,
  PaymentIntentType,
  PaymentIntentVerificationRequest,
  PaymentIntentVerificationResponse,
  PaymentPolicyAction,
  PaymentPolicyProfile,
  PaymentRail,
  RequestOptions,
  VervetVerificationResult,
  VerificationReceipt,
  VerificationReceiptValidationResult,
  X402PaymentVerificationRequest,
} from './types.js';
