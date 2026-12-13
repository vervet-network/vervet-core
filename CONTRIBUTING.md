# Contributing to Vervet Network

Thank you for your interest in contributing to Vervet Network! This guide explains how to set up your local environment, run checks, and submit pull requests.

## Code of Conduct

Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code.

## Getting Started

### Prerequisites

- Node.js 22+ and npm
- Docker (for running PostgreSQL locally via `docker-compose.yml`)

### Local Setup

1. Fork and clone the repository.
2. Start PostgreSQL:
   ```bash
   docker compose up -d postgres
   ```
3. Set up the backend and SDK:
   ```bash
   cd backend
   npm install
   cp .env.example .env
   npm run prisma:generate
   npm run db:migrate:deploy
   npm run db:seed
   ```

## Development Workflow

1. Create a descriptive feature or fix branch from `main` (e.g., `feat/my-feature` or `fix/my-bug`).
2. Keep pull requests focused and include unit or E2E test coverage for behavioral changes.
3. Follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`).
4. Never commit real credentials, private keys, `.env` files, or production partner data.

## Required Checks Before Opening a PR

Run the checks relevant to the areas you modified:

### Backend & SDK

```bash
cd backend
npm run prisma:validate
npm run prisma:generate
npm run lint
npm run build
npm test -- --runInBand
npm run sdk:typecheck
npm run sdk:build
```

If you changed API routes, Prisma schema, auth, security controls, or business logic, also run the E2E suite against local PostgreSQL:

```bash
cd backend
npm run db:migrate:deploy
npm run db:seed
npm run test:e2e -- --runInBand
```

## Reporting Bugs & Requesting Features

- Use the [Bug Report](.github/ISSUE_TEMPLATE/bug_report.yml) or [Feature Request](.github/ISSUE_TEMPLATE/feature_request.yml) issue forms.
- For security vulnerabilities, **do not** open a public issue — see [SECURITY.md](SECURITY.md).

## Licensing

By submitting a contribution to this repository, you agree that your contribution is licensed under the [Apache License, Version 2.0](LICENSE).
