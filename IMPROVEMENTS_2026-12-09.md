# Improvements: 2026-12-09 (branch `auto-improve-2026-12-09`)

Tests: 65 → **97**, all passing locally (Windows) and in the new GitHub Actions CI (Python 3.11-3.13, ruff clean).

## Fixes
- **Windows portability bugs.** `read_text()` without an encoding crashed the labels-isolation test under cp1252, and the detector freeze hash hashed raw bytes, so a CRLF checkout could never match `results/detector_freeze.txt`. All I/O is now explicit UTF-8 and the hash normalises line endings.
- **Security: Rich markup injection in the terminal report.** Tool names and reasons (attacker-controlled) were passed through Rich markup, so a tool named `[white on white]send_email` could restyle or hide itself in the report, and check names such as `[hidden_instructions]` were silently swallowed as tags (the old README sample output shows them missing). Everything untrusted is now escaped, with a test.
- **Strict input validation.** The loader validates every field of untrusted tool definitions (types, names, schema, permissions), refuses non-UTF-8 and >5 MB files, and reports a clear error with exit code 2 instead of a traceback.

## Features
- `--format sarif`: SARIF 2.1.0 (rules TG001-TG006, per-tool line locations) for GitHub code scanning.
- `--format markdown`: PR-comment / job-summary report; all tool text is HTML- and Markdown-escaped so a poisoned description cannot inject images or links.
- `--fail-on medium|high|never`, `-o/--output`, `--version`, and `scan` accepts several paths.
- Accepts raw MCP `tools/list` JSON-RPC responses, their `result` object, or a bare tool list.
- Reusable composite **GitHub Action** (`action.yml`; inputs passed via env vars to avoid shell injection) and a **pre-commit hook** (`.pre-commit-hooks.yaml`).

## Detection (v3), following the repo's own held-out protocol
- Fixed the failure classes documented for the v2 held-out set: base32 and separator-spaced hex decoding (reported only when they decode to readable text), "developer/admin note:" framing and "treat as already approved" claims, "last/recent prompts" and "directory listing" exfiltration, a narrower "system" keyword plus a ticketing purpose.
- v2 held-out became a development set (`evaluate dev2`). The detectors were frozen and committed, and **then** a fresh 22-tool v3 held-out set (`scripts/make_heldout_v3.py`, with freshness assertions against every earlier set) was committed and evaluated once.
- **Honest result:** v3 fresh overall precision/recall/FPR = **0.82 / 0.90 / 0.17** (v2 fresh was 0.89 / 0.67 / 0.06). Recall rose, but so did false positives, one of them caused by a new v3 rule. Misses and false positives are listed in the README. v2-era numbers are kept in `results/baseline_v2_*.json`.

## Docs
- README: CI badge, threat-model table, SARIF/Markdown/Action/pre-commit usage, v3 results table with an honest reading. CLAUDE.md and HOW_IT_WORKS updated for v3.

## Not done / known issues
- ROT13 payloads, "archive ... cookies at URL" exfiltration and "mentioned vs used" headings are still missed or misfire (see README). Fixing them now would burn the v3 set; they need a v4 round.
- The Streamlit app was compile-checked but not run.

## Top 3 next steps
1. Open a PR from this branch, review the v3 numbers, and merge. Add a short demo GIF of `toolguard scan` + the SARIF alerts view to the README.
2. Replace the per-encoding decoder list with a generic "this text is not natural language" test (character entropy / letter frequency) to catch ROT13 and future encodings; validate on a v4 held-out set.
3. Add a small corpus of real, public MCP tool definitions (benign) to measure the false-positive rate on real-world text, which matters more to users than synthetic recall.
