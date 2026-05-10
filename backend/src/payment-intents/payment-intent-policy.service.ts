import { Injectable } from '@nestjs/common';
import type { CoverageDecision } from '../coverage-discovery/coverage-discovery.service';
import {
  type PaymentIntentPolicyDecision,
  type PaymentPolicyAction,
  type PaymentPolicyProfile,
} from './payment-intent-policy.types';

interface PaymentIntentPolicyEvaluationInput {
  profile: PaymentPolicyProfile;
  paymentRail: string;
  verified: boolean;
  readyToSend: boolean;
  riskLevel: string;
  recommendation: string;
  flags: string[];
  coverageDecision?: CoverageDecision | null;
}

@Injectable()
export class PaymentIntentPolicyService {
  evaluate(
    input: PaymentIntentPolicyEvaluationInput,
  ): PaymentIntentPolicyDecision {
    if (input.profile === 'AGENT_SAFE') {
      return this.evaluateAgentSafePolicy(input);
    }

    if (input.profile === 'STRICT') {
      return this.evaluateStrictPolicy(input);
    }

    return this.evaluateStandardPolicy(input);
  }

  private evaluateStandardPolicy(
    input: PaymentIntentPolicyEvaluationInput,
  ): PaymentIntentPolicyDecision {
    const coverageBlock = this.evaluateCoverageBlock(input);

    if (coverageBlock) {
      return coverageBlock;
    }

    if (this.hasManualReviewSignal(input)) {
      return this.buildDecision({
        profile: input.profile,
        action: 'REVIEW',
        matchedRules: ['standard.manual_review_signal'],
        reason:
          'The destination verification returned a manual review signal before funds move.',
      });
    }

    if (!input.verified || !input.readyToSend || this.isHighRisk(input)) {
      return this.buildDecision({
        profile: input.profile,
        action: 'BLOCK',
        matchedRules: ['standard.block_unverified_or_high_risk'],
        reason:
          'The destination is not verified as safe for this recipient, asset, and network.',
      });
    }

    return this.buildDecision({
      profile: input.profile,
      action: 'ALLOW',
      matchedRules: ['standard.allow_verified_destination'],
      reason:
        'The destination is verified and ready for the selected payment rail.',
    });
  }

  private evaluateStrictPolicy(
    input: PaymentIntentPolicyEvaluationInput,
  ): PaymentIntentPolicyDecision {
    const coverageBlock = this.evaluateCoverageBlock(input);

    if (coverageBlock) {
      return coverageBlock;
    }

    if (this.hasManualReviewSignal(input) || input.riskLevel === 'MEDIUM') {
      return this.buildDecision({
        profile: input.profile,
        action: 'REVIEW',
        matchedRules: ['strict.review_non_low_risk_signal'],
        reason:
          'Strict policy requires review for manual-review, critical, or non-low-risk signals.',
      });
    }

    if (
      !input.verified ||
      !input.readyToSend ||
      input.riskLevel !== 'LOW' ||
      input.flags.length > 0
    ) {
      return this.buildDecision({
        profile: input.profile,
        action: 'BLOCK',
        matchedRules: ['strict.block_any_unverified_or_flagged_destination'],
        reason:
          'Strict policy only allows verified, ready, low-risk destinations with no risk flags.',
      });
    }

    return this.buildDecision({
      profile: input.profile,
      action: 'ALLOW',
      matchedRules: ['strict.allow_low_risk_verified_destination'],
      reason:
        'Strict policy allows this destination because it is verified, ready, low-risk, and unflagged.',
    });
  }

  private evaluateAgentSafePolicy(
    input: PaymentIntentPolicyEvaluationInput,
  ): PaymentIntentPolicyDecision {
    const coverageBlock = this.evaluateCoverageBlock(input);

    if (coverageBlock) {
      return coverageBlock;
    }

    if (
      input.paymentRail === 'X402' &&
      (!input.verified ||
        !input.readyToSend ||
        input.riskLevel !== 'LOW' ||
        input.flags.length > 0)
    ) {
      return this.buildDecision({
        profile: input.profile,
        action: 'BLOCK',
        matchedRules: ['agent_safe.block_x402_unverified_or_flagged'],
        reason:
          'Agent-safe policy blocks x402 payments unless the recipient wallet is verified, ready, low-risk, and unflagged.',
      });
    }

    if (this.hasManualReviewSignal(input) || input.riskLevel === 'MEDIUM') {
      return this.buildDecision({
        profile: input.profile,
        action: 'REVIEW',
        matchedRules: ['agent_safe.review_non_x402_manual_signal'],
        reason:
          'Agent-safe policy requires review for non-x402 payment intents with elevated verification signals.',
      });
    }

    if (!input.verified || !input.readyToSend || this.isHighRisk(input)) {
      return this.buildDecision({
        profile: input.profile,
        action: 'BLOCK',
        matchedRules: ['agent_safe.block_unverified_or_high_risk'],
        reason:
          'Agent-safe policy blocks payment intents that are not verified and ready to send.',
      });
    }

    return this.buildDecision({
      profile: input.profile,
      action: 'ALLOW',
      matchedRules: ['agent_safe.allow_verified_low_risk_destination'],
      reason:
        'Agent-safe policy allows this payment because the destination is verified, ready, low-risk, and unflagged.',
    });
  }

  private hasManualReviewSignal(input: PaymentIntentPolicyEvaluationInput) {
    return (
      input.recommendation === 'manual_review_required' ||
      input.riskLevel === 'CRITICAL' ||
      input.flags.includes('MULTIPLE_ACTIVE_DESTINATIONS')
    );
  }

  private evaluateCoverageBlock(input: PaymentIntentPolicyEvaluationInput) {
    if (!input.coverageDecision?.blocking) {
      return null;
    }

    return this.buildDecision({
      profile: input.profile,
      action: 'BLOCK',
      matchedRules: ['coverage.block_unavailable_corridor'],
      reason: input.coverageDecision.reason,
    });
  }

  private isHighRisk(input: PaymentIntentPolicyEvaluationInput) {
    return input.riskLevel === 'HIGH' || input.riskLevel === 'CRITICAL';
  }

  private buildDecision(params: {
    profile: PaymentPolicyProfile;
    action: PaymentPolicyAction;
    matchedRules: string[];
    reason: string;
  }): PaymentIntentPolicyDecision {
    return {
      profile: params.profile,
      action: params.action,
      matchedRules: params.matchedRules,
      reason: params.reason,
      requiresReview: params.action === 'REVIEW',
    };
  }
}
