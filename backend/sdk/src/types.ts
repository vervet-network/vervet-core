export type PaymentIntentType =
  | 'GENERIC_TRANSFER'
  | 'X402_PAYMENT'
  | 'CIRCLE_TRANSFER';

export type PaymentRail = 'GENERIC' | 'X402' | 'CIRCLE';

export type PaymentPolicyProfile = 'STANDARD' | 'STRICT' | 'AGENT_SAFE';

export type PaymentPolicyAction = 'ALLOW' | 'REVIEW' | 'BLOCK';

export interface PaymentIntentPolicyDecision {
  profile: PaymentPolicyProfile;
  action: PaymentPolicyAction;
  matchedRules: string[];
  reason: string;
  requiresReview: boolean;
}

export interface EncryptedFieldEnvelope {
  alg: 'AES-256-GCM';
  keyId: string;
  iv: string;
  ciphertext: string;
  authTag?: string;
  aad?: string;
  blindIndex?: string;
  encryptedDataKey?: string;
  kmsEncryptionContext?: Record<string, string>;
}

export interface VerificationReceipt {
  receiptId: string;
  version: 1;
  issuedAt: string;
  expiresAt: string;
  verificationType: string;
  intentType: string;
  paymentRail: string;
  partnerIdHash: string;
  recipientIdentifierHash: string;
  destinationAddressHash: string;
  sourceChain: string | null;
  destinationChain: string;
  asset: string;
  amount: string | null;
  clientReference: string | null;
  verified: boolean;
  riskLevel: string;
  recommendation: string;
  policyDecision?: Omit<PaymentIntentPolicyDecision, 'reason'> | null;
  signature: string;
}

export interface VerificationReceiptValidationResult {
  valid: boolean;
  expired: boolean;
  signatureValid: boolean;
  malformed: boolean;
  receiptId: string | null;
  issuedAt: string | null;
  expiresAt: string | null;
  verificationType: string | null;
  intentType: string | null;
  paymentRail: string | null;
  destinationChain: string | null;
  asset: string | null;
  verified: boolean | null;
  riskLevel: string | null;
  recommendation: string | null;
  policyDecision: Omit<PaymentIntentPolicyDecision, 'reason'> | null;
}

export interface VervetVerificationResult {
  verified: boolean;
  match: boolean;
  outcome: string;
  riskLevel: string;
  recommendation: string;
  flags: string[];
  address?: string;
  chain?: string;
  asset?: string;
  [key: string]: unknown;
}

export interface PaymentIntentVerificationRequest {
  intentType: PaymentIntentType;
  recipientIdentifier?: string;
  recipientIdentifierEncrypted?: EncryptedFieldEnvelope;
  chain?: string;
  sourceChain?: string;
  destinationChain?: string;
  asset?: string;
  destinationAddress?: string;
  destinationAddressEncrypted?: EncryptedFieldEnvelope;
  payTo?: string;
  payToEncrypted?: EncryptedFieldEnvelope;
  amount?: string;
  clientReference?: string;
  policyProfile?: PaymentPolicyProfile;
  circleProduct?: 'CCTP' | 'BRIDGE_KIT' | 'GATEWAY';
  x402Scheme?: string;
  x402Network?: string;
  resource?: string;
  paymentRequirements?: Record<string, unknown>;
  paymentRequirementsEncrypted?: EncryptedFieldEnvelope;
  paymentPayload?: Record<string, unknown>;
  paymentPayloadEncrypted?: EncryptedFieldEnvelope;
  intent?: Record<string, unknown>;
  intentEncrypted?: EncryptedFieldEnvelope;
}

export interface PaymentIntentVerificationResponse {
  integration: 'VERVET';
  verificationType: 'PAYMENT_INTENT';
  intentType: PaymentIntentType;
  paymentRail: PaymentRail;
  recipientIdentifier: string;
  sourceChain: string | null;
  destinationChain: string;
  asset: string;
  destinationAddress: string;
  amount: string | null;
  clientReference: string | null;
  verified: boolean;
  readyToSend: boolean;
  recommendation: string;
  riskLevel: string;
  flags: string[];
  policyDecision: PaymentIntentPolicyDecision;
  verification: VervetVerificationResult;
  receipt: VerificationReceipt;
  source: {
    type: PaymentRail;
    response: unknown;
  };
}

export interface X402PaymentVerificationRequest {
  recipientIdentifier?: string;
  recipientIdentifierEncrypted?: EncryptedFieldEnvelope;
  asset?: string;
  chain?: string;
  x402Network?: string;
  x402Scheme?: string;
  payTo?: string;
  payToEncrypted?: EncryptedFieldEnvelope;
  amount?: string;
  resource?: string;
  clientReference?: string;
  policyProfile?: PaymentPolicyProfile;
  paymentRequirements?: Record<string, unknown>;
  paymentRequirementsEncrypted?: EncryptedFieldEnvelope;
  paymentPayload?: Record<string, unknown>;
  paymentPayloadEncrypted?: EncryptedFieldEnvelope;
}

export interface RequestOptions {
  idempotencyKey?: string;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

export interface EnforcementOptions extends RequestOptions {
  allowedActions?: PaymentPolicyAction[];
}

export interface VervetApiEnvelope<T> {
  status: true;
  data: T;
}
