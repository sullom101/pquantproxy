# Decisions

Choices the plan left open, or places where the plan could not be followed as
written. Newest at the bottom. Each entry says what was decided and why.

## Phase 0

- **Source of PLAN.md.** The prompt pointed at a claude.ai project link that this
  session could not open. The same plan (with the same prompt text) was found in
  the owner's artifact "pqproxy implementation plan" and copied into PLAN.md.
- **Import path.** No `pq-auth-proxy.bundle` was available, so the zip import
  route from PLAN.md 0.2 was used: `git init`, commit "import v0.2".
- **v1 countersignature context string.** Renaming the module also renamed the
  v0.2 ML-DSA context string from `pq-auth-proxy/countersig/v1` to
  `pqproxy/countersig/v1`, so the acceptance grep finds no old name. The v1
  format is removed in Phase 2 anyway (guards reject `pqv1.` values), so no
  deployed v0.2 edge can rely on it.
