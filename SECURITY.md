# Security Policy

Security is foundational to Vervet Network. We appreciate responsible disclosure of any potential vulnerabilities in the API, cryptography, or TypeScript SDK.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, please report them privately using GitHub Security Advisories:

- **GitHub Private Vulnerability Reporting**: https://github.com/vervet-network/vervet-core/security/advisories/new

Please include as much of the following as possible:

- A clear description of the vulnerability and affected component (`backend` or `backend/sdk`).
- Steps to reproduce or a minimal proof of concept.
- Potential security impact and any suggested remediation.

## Scope Highlights

We are especially interested in reports involving:

- Attestation signature verification, canonicalization, or replay-protection bypasses
- Authentication, API credential scoping, partner session tokens, or RBAC/environment isolation issues
- Ciphertext-at-rest, blind-index, encrypted-submission, or AWS KMS BYOK handling flaws
- Verification receipt forgery or payment policy enforcement bypasses
- Webhook SSRF protections or webhook HMAC signature verification flaws

## What to Expect

- **Acknowledgment**: We aim to acknowledge receipt of your report within 3 business days.
- **Triage & Updates**: We will investigate, assess severity, and keep you updated as we prepare a fix.
- **Disclosure**: Once a fix is released, we will coordinate disclosure and credit you in the advisory if desired.

## Supported Versions

Security fixes are applied to the latest state of the `main` branch.
