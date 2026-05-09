export const paymentPolicyProfiles = [
  'STANDARD',
  'STRICT',
  'AGENT_SAFE',
] as const;

export type PaymentPolicyProfile = (typeof paymentPolicyProfiles)[number];

export type PaymentPolicyAction = 'ALLOW' | 'REVIEW' | 'BLOCK';

export interface PaymentIntentPolicyDecision {
  profile: PaymentPolicyProfile;
  action: PaymentPolicyAction;
  matchedRules: string[];
  reason: string;
  requiresReview: boolean;
}
