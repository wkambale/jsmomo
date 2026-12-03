## Summary

Describe the change, the root cause or motivation, and any user-facing behavior updates.

Closes #

## Type of change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature or enhancement (non-breaking change that adds functionality)
- [ ] Security hardening
- [ ] Documentation update
- [ ] Refactor or internal maintenance

## Affected providers or components

List the rails or modules touched (for example MTN MoMo, Airtel Money, Wave, M-Pesa, Paystack, Flutterwave, Orange Money, PaymentRouter, Webhooks, CLI, Mock server, Docs).

## Verification

Describe the tests added or updated and summarize local check results.

## Checklist

- [ ] Code follows project formatting and lint rules (`npm run lint`, `npm run format:check`)
- [ ] Strict TypeScript checking passes (`npm run typecheck`) and dual ESM, CommonJS, DTS, and CLI bundles build cleanly (`npm run build`)
- [ ] Cross-cutting invariants pass (`tests/unit/invariants.test.ts`), including secret canary redaction and strict TypeScript compilation of documentation snippets
- [ ] Security checks pass (`npm audit --audit-level=high` reports zero high or critical vulnerabilities) and no secrets leak in string, JSON, inspect, log, or error output
- [ ] Unit and integration tests mock `fetch` or use `startMockServer()` (no live network calls) and `npm run test:coverage` meets the 90% minimum threshold
- [ ] Documentation is updated where public APIs or exports changed and `mkdocs build --strict` passes
- [ ] No version bump was made unless this pull request is an explicit release preparation PR
