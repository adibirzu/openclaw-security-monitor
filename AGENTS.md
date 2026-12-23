# AGENTS.md: rules for agents working in openclaw-security-monitor

## Repository Verification

Run these native commands from the repository root before claiming done:

- Full test suite: `bash tests/run.sh`
- Lint and syntax check: `shellcheck -S error -e SC1090,SC1091 scripts/scan.sh scripts/remediate.sh scripts/clawhub-scan.sh scripts/update-ioc.sh scripts/network-check.sh scripts/dashboard.sh scripts/telegram-setup.sh scripts/daily-scan-cron.sh tests/*.sh && node --check dashboard/server.js`
- Advisory shellcheck warnings (non-blocking in CI): `shellcheck -S warning -e SC1090,SC1091 scripts/scan.sh scripts/remediate.sh scripts/clawhub-scan.sh scripts/update-ioc.sh scripts/network-check.sh scripts/dashboard.sh scripts/telegram-setup.sh scripts/daily-scan-cron.sh tests/*.sh`
- Repository secret scan: `bash .github/workflows/scripts/ci-secret-scan.sh`
- Version sync check: keep versions identical across `SKILL.md`, `scripts/scan.sh`, and `.codex-plugin/plugin.json`.

Preserve existing gate and CI files (`.github/workflows/*`). Report gate defects instead of editing them.

## Aerospace Rigor (Advisory Diff-Scoped)

This repository participates in harness-library canary enrollment at pin `ccb245a289bd34219ad12093c8f474cda0adee97` with advisory diff-scoped aerospace rigor:

- Apply `principle-aerospace-rigor` to all new and modified code, tests, and documentation.
- Keep technical prose short, active, and literal.
- Keep changed functions under 60 lines, bound loops, check return values, and keep changed lines warning-free.
- From this repository root, run `<harness-library>/tools/checks/aerospace-rigor-diff.py --base origin/main --mode advisory` using the pinned `harness-library` checkout before committing.
- Never rewrite unrelated legacy scripts during targeted changes.

## Harness (harness-library contract v1)

This project consumes harness-library contract v1; config in `.harness/project.toml`,
contract in harness-library `docs/CONSUMING.md`. These base rules cannot be overridden here:
- Work starts from a Firstmate FM task with a Linear CYB ticket, runs in an Orca worktree,
  and the author works in poteto-mode, test-first. The PR says `Closes #N` and links the CYB ticket.
- Gates run on the exact head SHA: no-mistakes (the one gate, with one cross-family review);
  a local gate with project tests and lint, gitleaks, and Semgrep with no error findings;
  plus the GitGuardian PR check where installed.
- Agents never edit, weaken or bypass gate files or forbidden paths; they stop and report.
- Reviewer model family differs from the author's.
- Merge commits only; never force-push or rewrite pushed history.
- Telemetry and ledger exports are metadata-only; no prompts, diffs, code or file contents.
- Code and prompts may go to local tiers L1–L4 and to sanctioned subscription harnesses
  (Claude Code, Codex Sol/Terra 6.1 or `gpt-5.6-*`, OpenCode, Cline; no Cursor) in their listed roles.
  Cloud LLM fallbacks (the LiteLLM Groq/OpenRouter chain and reflector cheap cloud CLI
  fallbacks) receive metadata only; a fallback-routed role is a cloud fallback.
- No secrets, `.env*`, keys, tokens or personal data in commits.
- Historical 30/40-wave recursive reviews: continue the repo's cumulative wave counter; check source-access eligibility, reviewer-family separation, and `usage-axi`/`llm-router-axi` headroom before dispatch so every 30 implemented waves run an advanced recursive review with Gemini Neon (and every 40 implemented waves, when needed, Gemini Carbon) where permitted, stepping automatically to the next allowed cross-family frontier model with tokens when AGY lacks headroom or is disallowed by custody rules; every review resolves confirmed findings via test-first PRs (no auto-merge) and authors the next PRDs, issues and tasks.
