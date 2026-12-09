# Changelog

Format based on Keep a Changelog. Finding IDs (F-xx, N-xx) refer to the two security reviews, run by a separate AI agent at the author's request. No outside person has reviewed Dwarpal yet.

## 1.3.1: 2026-12-09

Security fix: upgrade from 1.3.0. SHA-256 of the three skill files:

- `dwarpal/scripts/dwarpal.py`: `3eb7556443ce2b730de629937e0b065211bd0041bcb1e03132fcbf72326a5150`
- `dwarpal/SKILL.md`: `a4f400cc04185956b7f6eeecda4f9909129f08dccb2ba25198a3deff66dfe305`
- `dwarpal/references/platforms.md`: `824da9bdffd022b36f186687f8e56e4dbe227c573f180a309ccc743ea18af21e`

### Fixed

- **Text disguised as binary was skipped.** A file with a NUL byte near its start was treated as binary and not read, so a `SKILL.md` with one NUL byte and a hidden instruction scanned as "no red flags found", and the Claude Code hook only asked about it as unapproved. Such files are now read with NUL bytes removed and flagged as IN-012 (HIGH for `SKILL.md`, MEDIUM otherwise). This covers UTF-16 text without a byte-order mark, NUL bytes later in a file, and plain text named like an image, PDF, font or media file. Found by an AI-agent review of a guide about Dwarpal, reproduced on inert samples.
- The docs said images, PDFs and Office files were "flagged for review". They were not. They are now listed as not read (IN-013, INFO), and the docs say so.

- **Base64 inside base64 was not decoded.** The docs promised up to three encoding layers, but a command wrapped in two or more layers of plain base64 scanned as "no red flags found", because the middle layer has no space or punctuation and was judged unreadable. Layers that are themselves one more encoded blob are now decoded again, up to five deep, and the command inside is judged as if it stood alone (OB-004, and for example PR-002). Nesting deeper than five layers, and any blob that inflates past 2 MB (or 16 MB of decoded text per scan), is flagged as OB-004 and not decoded further (HIGH in code, MEDIUM in docs), so it is never "no red flags found". Gzip and zlib blobs are now inflated with a size limit, so a decode bomb cannot exhaust memory. Found while writing the new test suite.
- **An unreadable file stopped the whole scan.** A file or folder the scanner could not read (for example mode 000) ended the scan with `error: PermissionError` and exit 3, and an unreadable subfolder was skipped without a word. Both are now reported as IN-001 (not reviewed, MEDIUM) and the other files are still scanned, so the verdict is at least REVIEW. Found while writing the new test suite.
- **Warn mode let a blocked skill's shell commands run in silence.** With `DWARPAL_MODE=warn`, the Claude Code `PreSkillShellCommand` hook printed nothing for a blocked skill, so its `!` commands ran with no notice. It now answers "ask" with the reason; Claude Code treats an "ask" from this event as a block, because a skill's shell command cannot ask you. Skills that are clean but not yet approved still pass quietly in warn mode, as documented. Found while writing the new test suite.

### Added

- IN-013, MEDIUM: a binary file Dwarpal cannot recognise, or whose contents do not match its name, asks for review.
- UTF-16 and UTF-32 text with a byte-order mark is read as text.
- `tests/test_disguised_files.py`: 10 tests for the cases above.
- `tests/run_tests.py`: a new test suite written for 1.3.1 (326 tests, 336 with the 10 above), replacing the v1.3.0 suite, which is not available. It covers every rule ID, the threat categories, clean samples, verdicts, the `scan`, `audit`, `decide`, `register` and `hook` commands, robustness and the self-scan. Run `python3 -I tests/run_tests.py`: 330 pass, 3 expected failures mark known gaps (a hand-written override of HIGH content, a subagent preload, a directly run script), 3 are skipped.
- Apache License 2.0 (`LICENSE`, `NOTICE`) and a security contact through GitHub private vulnerability reporting.

### Known issues

- Not re-measured on the two false-alarm corpora or the evasion set. Asking about unrecognised binaries may raise the REVIEW rate slightly.
- A newer scanner does not recognise an older copy of Dwarpal as itself, so scanning an installed 1.3.0 folder with 1.3.1 blocks it. Replace the folder instead.
- Not reviewed by anyone outside the project. Earlier known issues from 1.3.0 still apply.

## 1.3.0: 2026-12-06

Renamed from Skill Trust (`vet-skills`) to **Dwarpal**. Scanner SHA-256: `8071ebd0d100e5617a336794ce445a79d7963503a4c99143373826d97cdff2f5`.

### Changed

- Skill folder `dwarpal`, script `scripts/dwarpal.py`, register `~/.dwarpal/register.json`. A Skill Trust register at its old location is read until the first new decision, then migrated.
- Environment variables are now `DWARPAL_REGISTER`, `DWARPAL_MODE`, `DWARPAL_HOOK_BUDGET` and `DWARPAL_REQUIRE_TTY`. The old names are still read.
- OpenAI Codex, GitHub Copilot CLI and Gemini CLI adapters are labelled **advisory** in `SKILL.md`, `platforms.md` and the README.
- A skill whose content changes to HIGH after approval is now refused at load, not asked about (N-10).
- A scan that runs out of its time or size budget is now HIGH, so it blocks (N-13).

### Fixed: release blockers from review round 2

- Skill shell commands: the Claude Code adapter reads the skill name from the field Claude Code sends (N-01).
- Register forgery: hooks always rescan, and an entry claiming approval for content that now scans CRITICAL is ignored (N-02).
- Comment masking: only comment and docstring spans are masked, and risky patterns found only in comments are still reported (N-03).
- Hook time: one 20-second budget per hook call across all sources, refusal when it runs out, and Copilot `timeoutSec` raised to 90 (N-04).

### Fixed: other findings

- Subagent definitions and the skills they preload are audited; a subagent start with an unapproved preloaded skill gets a warning (N-05).
- Gemini CLI `activate_skill` is hooked; reading a blocked skill's `SKILL.md` through a shell command counts as a load (N-06, N-17).
- Hosts named only in prose count for less than declared hosts, and credential sends from documentation stay CRITICAL to undeclared hosts (N-07).
- Batch decisions list every item and its status in the confirmation prompt; `--name` is accepted only with `--status remove` (N-08).
- `cd` and `pushd` are followed when resolving relative paths in shell commands (N-09).
- Agents' own login files are treated as credential files (N-11).
- Added `.grok/skills`, `/etc/codex/skills` and `agents/openai.yaml` dependencies to discovery and scanning (N-14; not separately tested).
- Every skill sharing a name is checked within the budget, and the worst decides (N-18; not separately tested).
- Platform reference corrected against current vendor documentation (N-15).
- Claude Code `ConfigChange` hook blocks a settings reload that removes Dwarpal's hooks or sets `disableAllHooks` (F-06).
- Each decision records whether it was made at a terminal or recorded by an agent; `DWARPAL_REQUIRE_TTY=1`, implied under CI, refuses decisions without a terminal (F-17).
- Three typosquat parser bugs (trailing punctuation, PyPI name normalisation, matching across lines). The description-steering rule now requires its two trigger words within 40 characters.

### Added

- `scan` and `audit` print a start line, live progress on an interactive terminal, and an end line with totals, on stderr; `--quiet` turns them off.

### Known issues

- N-12, partly fixed: two published skills still block by design at HIGH (a security tool that sends keys it finds to Google endpoints, and a brainstorming skill whose browser code calls back to its local server).
- N-16, open: the Cursor adapter's `allow` output is unverified against Cursor's protocol.
- False-alarm targets (BLOCK at most 2%, REVIEW at most 10%) are not yet met on either measurement set.
- The changes in this release have not been re-reviewed.

## 1.2.0: 2026-12-05

Second review (AI agent, at the author's request): **ship after fixes**. Of 22 round-1 findings, 9 fixed, 12 partly fixed, 1 not fixed.

- Hooks fail closed: internal errors answer "ask", and the Claude Code configuration sets `onFailure: block` (F-03, partly).
- Discovery follows symbolic links and plugin install paths, keeps plugin namespaces, and normalises names; an unknown skill name asks instead of passing (F-02).
- Added `UserPromptExpansion` and `PreSkillShellCommand` hooks (F-11, partly).
- New chain for a secret read plus network egress (CH-008) and more network idioms across languages (F-01, partly).
- Files above 2 MB and git data are hashed, so changes to them void an approval (F-05, partly).
- A rug pull to CRITICAL content is denied at load (F-04, partly).
- Migration from the v1.0 lockfile records entries as unvetted; a malformed register exits with code 3 (F-13).
- A user's block is kept after the content changes (F-14).
- `decide --max-bytes` removed (F-15). `decide --batch` added (F-16, partly).
- Windows path normalisation, PowerShell and `py -3` support (F-18; not run on Windows).
- A crash exits with code 3, not the BLOCK code 1 (F-19).
- More key formats redacted: AWS, Stripe live and restricted keys, Slack, JWT, Google API keys (F-20).
- Session-start hook also runs on clear, compact and fork (F-21).
- Clearer wording when a different skill uses an approved name (F-22).
- Regular-expression worst cases fell from about 60 s to under 0.6 s, and pathological archives from 1,234 s to about 20 s (F-09, partly; review measurements).

## 1.1.1

First review (AI agent, at the author's request): **do not ship**. 3 critical, 9 high, 6 medium and 4 low findings.
