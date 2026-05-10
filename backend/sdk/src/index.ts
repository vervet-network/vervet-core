export { VervetClient, assertAllowed } from './client.js';
export {
  createByokEncryptedField,
  createByokEncryptedJsonField,
  createPlatformManagedEncryptedField,
  createPlatformManagedEncryptedJsonField,
} from './encryption.js';
export { VervetApiError, VervetPolicyDecisionError } from './errors.js';
export {
  createFastifyPaymentIntentPreHandler,
  createPaymentIntentMiddleware,
} from './middleware.js';
export type {
  CoverageAsset,
  CoverageChain,
  CoverageChainFamily,
  CoverageCircleProduct,
  CoverageCorridor,
  CoverageCorridorQuery,
  CoverageDecision,
  CoverageDecisionStatus,
  CoverageMemoPolicy,
  CoverageTokenStandard,
  EnforcementOptions,
  EncryptedFieldEnvelope,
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
