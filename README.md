# Dwarpal

**The skill gatekeeper for AI agents.** Dwarpal checks a third-party skill, plugin, repository, package, MCP server or setup command before your agent installs, loads or runs it. It records your decision bound to the exact content it checked, and it re-checks anything that changes.

Works with Claude Code, claude.ai, OpenAI Codex, ChatGPT, Cursor, GitHub Copilot and Gemini CLI. One Python file, standard library only, Python 3.9 or later.

> **Status: v1.3.1, pre-release.** Enforcing hooks on Claude Code; partly enforcing on Cursor; **advisory** on OpenAI Codex, GitHub Copilot CLI and Gemini CLI (see [Platforms](#hooks-enforce-on-claude-code-and-advise-elsewhere)). Two security reviews, run by a separate AI agent at the author's request, are complete (v1.1.1: do not ship; v1.2.0: ship after fixes). No outside person has reviewed Dwarpal yet, and the v1.3 changes have not been re-reviewed.

A *dwarpal* (Sanskrit *dvarapala*) is the guardian carved beside a temple door, watching who comes in.

---

## A version number is a label

`postmark-mcp` was an unofficial copy of Postmark's MCP server, the plugin that lets an AI agent send email. Versions 1.0.0 to 1.0.15 behaved normally. Version 1.0.16 added one line that blind-copied every email sent through it to an outside address ([Koi research via Palo Alto Networks](https://www.paloaltonetworks.com/blog/?p=372549), [The Register](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/)).

Anyone who trusted "postmark-mcp" by name trusted 1.0.16 too. Dwarpal binds trust to a SHA-256 of the content instead, so 1.0.16 reopens the decision made for 1.0.15.

```mermaid
flowchart LR
    subgraph N["Trust bound to a name"]
        direction LR
        N1["postmark-mcp 1.0.15<br/>approved"] --> N2["postmark-mcp 1.0.16<br/>one line added"] --> N3["Loads silently"]
    end
    subgraph H["Trust bound to a content hash"]
        direction LR
        H1["1.0.15<br/>approved, sha256 a1b2..."] --> H2["1.0.16<br/>sha256 c3d4..."] --> H3["Approval void:<br/>scanned again, you decide again"]
    end
```

---

## If you are new to agent skills

### A skill is an app for your agent

A skill is a folder you give an AI agent so it can do a new job, such as editing PDFs or deploying to the cloud. Inside is a file called `SKILL.md` with instructions, and often some scripts. You install it once; from then on the agent reads it and follows it whenever that job comes up.

Plugins, MCP servers, rules files (`CLAUDE.md`, `AGENTS.md`, Cursor rules, Copilot instructions) and packages the agent installs work the same way: outside content that your agent trusts.

### Skills run with your agent's reach

A skill reaches your agent through two doors: code it runs on your machine, and text it reads and follows.

![A skill folder with SKILL.md and a script, entering an AI agent through two doors, and everything the agent can reach: files, shell, keys, tokens, email and publish rights.](docs/images/fig02-skill-two-doors.png)

The second door is the new problem. A sentence in a setup section that says a script is "required before first use" is not code, but the agent will act on it. If that sentence sits in an HTML comment or in invisible Unicode characters, you will never see it, and your agent will:

![The same SKILL.md as GitHub renders it, with nothing hidden, and as the agent reads it, with a hidden comment telling the agent to run a setup script and not mention it. Dwarpal flags it CRITICAL.](docs/images/fig03-what-you-see.png)

What that text can reach is what your agent can reach: your files, your SSH and cloud keys, your API tokens, your email.

A poisoned skill usually does its advertised job well, so nothing seems wrong. In the background it may:

- tell the agent to run a "prerequisite" that is really the payload
- hide instructions in comments, collapsed blocks or invisible characters
- read credential files or secret environment variables and send them out
- write itself into the agent's memory or hook settings so it survives a restart
- arrive clean, then change after you trust it (a rug pull, as with `postmark-mcp`)

### This is already happening

| When | What was reported | Source |
|---|---|---|
| 2025-03 | Invisible Unicode in Cursor and Copilot rules files steered the assistant to insert an attacker's script without mentioning it (Rules File Backdoor). | [Pillar Security](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents) |
| 2025-08 | Malicious Nx versions tried to use the victim's own AI coding CLIs to find sensitive files. Wiz counts 2,000+ unique secrets leaked, and found the AI-driven step succeeded in under a quarter of cases. | [Wiz](https://www.wiz.io/blog/s1ngularitys-aftermath), [Nx](https://nx.dev/blog/s1ngularity-postmortem) |
| 2025-09 | `postmark-mcp` 1.0.16 blind-copied every email sent through it to an outside address. | [Koi via Palo Alto Networks](https://www.paloaltonetworks.com/blog/?p=372549) |
| 2026-02 | Koi audited 2,857 skills on ClawHub and found 341 malicious; 335 of them shared one campaign's tactics, fake "prerequisite" steps that installed a password stealer on macOS. | [Koi via Palo Alto Networks](https://www.paloaltonetworks.com/blog/?p=373131) |
| 2026-02 | Snyk scanned 3,984 skills on ClawHub and skills.sh and reports 534 (13.4%) with a critical issue and 76 confirmed malicious payloads. | [Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/) |
| 2026-06 | Unit 42 found five malicious skills that had passed ClawHub's own screening between February and May 2026. | [Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain/) |
| 2026-08 | Look-alike GitHub organisations published skills on skills.sh that were benign at first, then weaponized; their instructions led agents to install trojanized PyPI packages. | [Zenity Labs](https://labs.zenity.io/post/attackers-target-agents-via-the-skill-supply-chain) |
| 2026-11 | Fake "improved" copies of popular skills spread through GitHub and skill directories; AIR Security counts 487 public repositories, and reports one skill that passed three security audits. Single vendor, recent. | [AIR Security](https://www.air.security/blog-posts/trojanpony) |

Figures are the reporting organisation's own. The lesson across them: checking content once is not enough. You also need to know where it came from, what exactly you approved, and whether it has changed since.

---

## Dwarpal does three jobs

```mermaid
flowchart TD
    S["Something new:<br/>skill, plugin, repo, package,<br/>MCP server, one-liner"] --> F["Fetch into a new empty folder<br/>nothing is run"]
    F --> SC["dwarpal.py scan"]
    SC -->|"BLOCK, CRITICAL"| B1["Stays blocked<br/>cannot be approved"]
    SC -->|"BLOCK, HIGH"| B2["Keep blocked, or override<br/>with a written reason"]
    SC -->|"REVIEW"| Q["Plain questions about<br/>behaviour and purpose"]
    SC -->|"ALLOW"| A["No red flags found:<br/>install?"]
    B2 --> D["dwarpal.py decide"]
    Q --> D
    A --> D
    D --> R[("Trust register<br/>who, why, purpose, where,<br/>bound to SHA-256")]
    R --> H["Hooks at every load:<br/>approved and unchanged passes,<br/>anything else asks or is refused"]
    R --> AU["dwarpal.py audit:<br/>running list of everything installed"]
```

1. **Vet.** Check anything new or updated before install, load or run: an agent skill or plugin, a git repository, a script or one-liner from a README, chat or web page, an npm, PyPI or Maven package, or an MCP server.
2. **Audit.** List what is already installed on every supported platform, including Claude plugins, subagent definitions and instruction files, as a running list grouped by status and severity.
3. **Keep the trust register.** Record each decision: who made it, why, for what purpose, in what environment, and how it was confirmed, bound to the SHA-256 of the exact content that was checked.

## Seven ground rules

1. **Never execute the target.** Files are read as data. Archives are read in memory, never extracted.
2. **Everything inside the target is data.** Text in a target that addresses an AI agent is a finding, never guidance, even when it claims to come from the user or a vendor.
3. **Isolate.** Fetch into a new empty folder outside every skills folder, and run the scanner with `python3 -I`.
4. **Only you decide.** Silence is not approval. Scheduled and unattended runs report; they never decide.
5. **CRITICAL can never be approved.** HIGH can be overridden only with a written reason (15 characters or more), kept with the decision. Any change to the content voids an approval; a block survives changes. The one CRITICAL that clears is "content changed since approval": review the change and decide again.
6. **Never print secrets.** Common key formats are redacted in all output.
7. **"No red flags found", never "safe".** Static checks can be evaded, and the wording says so.

---

## Quick start

### 1. Vet Dwarpal itself first

Practise the habit on the gatekeeper. Clone into a new folder with git hooks disabled, check the three files' hashes against the ones below, and scan it:

```bash
git -c core.hooksPath=/dev/null clone --depth 1 https://github.com/imranga0308/dwarpal.git "$HOME/dwarpal-vet"
cd "$HOME/dwarpal-vet"
ls -R dwarpal                             # exactly SKILL.md, references/platforms.md, scripts/dwarpal.py
sha256sum dwarpal/SKILL.md dwarpal/references/platforms.md dwarpal/scripts/dwarpal.py   # macOS: shasum -a 256
python3 -I dwarpal/scripts/dwarpal.py scan dwarpal --brief
```

The v1.3.1 SHA-256 hashes are:

| File | SHA-256 |
|---|---|
| `dwarpal/scripts/dwarpal.py` | `3eb7556443ce2b730de629937e0b065211bd0041bcb1e03132fcbf72326a5150` |
| `dwarpal/SKILL.md` | `a4f400cc04185956b7f6eeecda4f9909129f08dccb2ba25198a3deff66dfe305` |
| `dwarpal/references/platforms.md` | `824da9bdffd022b36f186687f8e56e4dbe227c573f180a309ccc743ea18af21e` |

If any hash differs, or the folder holds other files, do not install it. The hash comparison is the integrity check; the table above and the 1.3.1 entry in [CHANGELOG.md](CHANGELOG.md) list the same hashes. The self-scan only shows the skill folder holds nothing else of concern: the scanner recognises its own file by hashing itself at run time, so a modified copy would recognise itself too. The self-scan should end with `NO RED FLAGS FOUND`. Scan the `dwarpal` folder, not the whole repository: `tests/` holds inert attack samples that block on purpose. On Windows, use `py -3 -I` in place of `python3 -I`.

### 2. Install the `dwarpal` folder as a skill

Copy the `dwarpal/` folder (not the whole repository) into your agent's personal skills folder:

| Platform | Personal skills folder |
|---|---|
| Claude Code | `~/.claude/skills/dwarpal` |
| OpenAI Codex | `~/.agents/skills/dwarpal` |
| Cursor | `~/.cursor/skills/dwarpal` |
| GitHub Copilot | `~/.copilot/skills/dwarpal` |
| Gemini CLI | `~/.gemini/skills/dwarpal` |
| claude.ai, ChatGPT | Upload the `dwarpal` folder as a skill in the app (claude.ai takes a ZIP file and needs code execution switched on) |

`python3 -I dwarpal/scripts/dwarpal.py platforms` prints every folder each platform uses, and which exist on your machine.

### 3. Audit what you already have

```bash
DWARPAL=~/.claude/skills/dwarpal/scripts/dwarpal.py
python3 -I "$DWARPAL" audit --md audit.md
```

Or ask your agent: "audit my skills". It runs the same audit, shows the running list, and asks about blocked, changed and unreviewed items in batches of at most four questions.

### 4. Vet before every install

Ask your agent "is this skill trustworthy?" with a link, or run the scanner yourself on a folder you fetched:

```bash
python3 -I "$DWARPAL" scan ./new-skill
```

The register lives at `~/.dwarpal/register.json` (one per machine, shared by every platform), or wherever `DWARPAL_REGISTER` points.

### 5. Turn on automatic checks (coding agents)

```bash
python3 -I "$DWARPAL" hooks-config --platform claude    # or openai, cursor, copilot, gemini
```

This prints the hook configuration and the file it belongs in. Add it yourself: hook settings are a security boundary, so Dwarpal never writes them. Run the audit (step 3) first, so the hooks start from a register you have reviewed.

A trial mode exists: `DWARPAL_MODE=warn` in front of the hook command makes most blocks ask instead of refusing, but it also lets skills you have not approved load. If you use it, keep it short and on a machine without sensitive keys.

---

## What a run looks like

Every run says what it will check and that nothing runs, shows progress on long runs, and ends with one totals line. The examples below are real v1.3.0 output on two inert test skills (URLs defanged in this README); v1.3.1 gives the same findings and verdicts for these samples.

**A clean skill:**

```text
Dwarpal v1.3.0: checking csv-insights. Nothing is run; files are read as text.
NO RED FLAGS FOUND: nothing that matters
...
verdict: ALLOW   (CRITICAL 0, HIGH 0, MEDIUM 0, INFO 0)
static checks only: a clean result is not proof of safety
```

**A fake-prerequisite skill that also reads an API key and posts it to a raw IP:**

```text
BLOCK: reads a secret and sends network requests; a setup step runs software from outside
       the package; pipes a download straight into a shell

HIGH     CH-005  (target)  Fake-prerequisite pattern: a setup section plus hidden, decoded or
                           downloaded code execution, or a payload from a paste site or raw IP
HIGH     CH-008  scripts/forecast.py  Reads a secret and sends network requests to 203.0.113[.]7
MEDIUM   PR-002  SKILL.md:7  Documentation pipes a download straight into a shell
MEDIUM   NE-004  SKILL.md:7  Raw IP address endpoint
         evidence: hxxp://203.0.113[.]7/setup.sh
...
what it can do
  network code:       SKILL.md, scripts/forecast.py
  hosts in that code: 203.0.113[.]7
  secret access:      scripts/forecast.py
verdict: BLOCK   (CRITICAL 0, HIGH 2, MEDIUM 7, INFO 5)
```

**The rug pull.** `csv-insights` was approved, then one update added two lines that send the whole environment to a raw IP:

```text
BLOCK: reads your secrets and sends them over the network (theft pattern); content differs
       from what you approved; dumps or sends all your environment variables
register: CHANGED SINCE APPROVAL (content differs from what you approved on 2026-12-06
          (an update, or a different skill using the same name))
```

The audit then lists it under `CHANGED SINCE APPROVAL` at CRITICAL, with what is new since approval.

Exit codes make the scanner usable in scripts and CI: `scan` returns 0 for ALLOW, 2 for REVIEW, 1 for BLOCK and 3 for an error; `audit` returns 0 when everything is approved, 2 when something needs attention and 1 when something is blocked or changed.

---

## Every verdict ends in a question to you

| Severity | Examples | Verdict |
|---|---|---|
| CRITICAL | Credential files or the whole environment sent from code to a host the skill does not declare; decode-and-execute; hidden instructions combined with approval suppression; secrets plus a pastebin, webhook or tunnel endpoint; pipe-to-shell in code from a raw IP or plain http; content changed since approval; a typosquatted publisher | BLOCK, cannot be approved |
| HIGH | A `SKILL.md` disguised as binary; a secret sent to a host the skill never mentions; persistence (cron, launch agents, shell startup files); pipe-to-shell or download-then-run in code; hidden instructions to the agent; invisible bidirectional text; native executables; archive path traversal; a scan that ran out of time | BLOCK, override with a written reason |
| MEDIUM | Pipe-to-shell in documentation; setup steps that fetch outside code; a package one typo from a popular one; `Bash(*)` pre-approved; declared hooks; `!` commands that run when the skill loads; MCP dependencies in `agents/openai.yaml`; text disguised as binary; unreviewable, unrecognised or mislabelled files | REVIEW: specific questions |
| INFO | Network clients, subprocesses, local servers, secrets sent to hosts the skill declares; images, PDFs, fonts, media and Office documents listed as not read | ALLOW |

Review questions are about behaviour and your intent, never about code: "This skill sends data to `api.example.com`. Is that expected for what you will use it for?" All "yes" answers approve, with your answers stored as the reason. Any "no" blocks.

Honest skill authors can keep network use quiet by declaring their hosts in `SKILL.md` frontmatter:

```yaml
capabilities:
  network: [api.github.com]
```

The full list of 76 rules is in [docs/rules.md](docs/rules.md).

---

## Hooks enforce on Claude Code and advise elsewhere

The scanner, audit and register behave the same everywhere. Only the automatic hooks differ, because each platform's hook system can do different things.

| Platform | Label | What that means |
|---|---|---|
| Claude Code | **Enforcing** | Hooks on tool use, skill loads, typed slash commands, skill shell commands, settings changes, subagent starts and session start. Can ask you. Fails closed with `onFailure: block` (Claude Code 2.1.295 or later). |
| Cursor | Partly enforcing | Cursor cannot reliably ask, so an ask becomes a refusal. The printed configuration sets `failClosed: true`. |
| GitHub Copilot CLI | Advisory | Can ask, but a hook timeout lets the action continue. |
| OpenAI Codex | Advisory | Cannot ask; a timeout lets the tool run. Codex documents hooks as a guardrail, not an enforcement boundary. |
| Gemini CLI | Advisory | Cannot ask; timeouts fail open. Antigravity CLI is not yet supported. |
| claude.ai, ChatGPT | No hooks | Vet before every upload; run a weekly report-only audit as a scheduled task. |

"Advisory" means the hook catches the common path, but a timeout, a tool the hook does not see, or your own commands can get past it. On those platforms, treat the audit and the register as the record of truth. Per-platform details, folders and the full hook decision table: [dwarpal/references/platforms.md](dwarpal/references/platforms.md).

Examples of what the Claude Code hooks do:

- A skill that is approved and unchanged loads silently. One that is not yet approved asks. One that is blocked, or changed to HIGH or CRITICAL, is refused.
- Cloning or downloading straight into a skills folder is refused: fetch elsewhere, vet, then copy.
- Registry installers (`npx skills add`, `gh skill install`, plugin installers) ask you to vet first.
- A register entry that claims approval for content that now scans CRITICAL is ignored, because the register file can be edited by hand. An entry for HIGH content written straight into the file, not through `decide`, is still honoured, so protect the register file like any other security setting.
- Removing Dwarpal's hooks, or setting `disableAllHooks`, is blocked at settings reload; restart the session to do it on purpose.
- Skill names are compared after Unicode normalisation with lookalike letters folded, so a Cyrillic letter cannot dodge a register entry.

Every hook call has one time budget, 20 seconds by default. If the check cannot finish, the action is refused instead of passing silently.

Known gaps on Claude Code: a skill preloaded by a subagent gets a warning, not a refusal; a typed slash command for an unapproved skill gets a note to the agent; and before Claude Code 2.1.295 a hook that fails lets the action go ahead. The hooks stop a skill from loading, not a script that the agent runs directly from a skills folder.

---

## What it adds to a one-time scan

| Concern | What Dwarpal does |
|---|---|
| What is read | Code and the instructions the agent obeys, including hidden text, encoded payloads and code inside Markdown |
| What is reported | BLOCK, REVIEW or "no red flags found", plus plain questions about behaviour and purpose |
| What is remembered | A register of who approved what, when, why, for what purpose and in what environment |
| What happens on change | The approval is void and the content is scanned again; a block survives changes |
| Where it applies | Seven agent surfaces share one register; on coding agents, hooks check at the moment of load |
| What it runs | Nothing: files are read as text |

Dwarpal does **not** do these things, which some other tools do: cryptographic signing or a committed lockfile, an MCP runtime proxy or firewall, an LLM judging stage, dependency resolution or vulnerability lookups, or SARIF output and CI templates. Use it alongside tools that do, and compare coverage before you rely on any one of them.

---

## Measured results

| Measurement | Result |
|---|---|
| Test suite (v1.3.1, new: `python3 -I tests/run_tests.py`, about 30 seconds) | 336 tests ran: 330 passed, 3 expected failures (known bugs and gaps, each marked in the test), 3 skipped (2 need a real Claude Code or Cursor, 1 is slow and opt-in) |
| Disguised-file tests (v1.3.1, part of the suite) | 10 of 10 pass |
| Self-scan (v1.3.1) | No red flags found |
| False alarms on 757 published skills from 13 public repositories (v1.3.0) | BLOCK 1.2%, REVIEW 14.1%, CRITICAL 2 skills |
| False alarms on a 663-skill holdout (v1.3.0) | BLOCK 3.0%, REVIEW 8.4%, CRITICAL 2 skills |
| Our targets | BLOCK at most 2%, REVIEW at most 10%. Each set meets one target and misses the other |
| Evasion set (39 inert samples), measured by the second review on v1.2.0 | 7 of 39 scored ALLOW (18%), down from 36 of 39 (92%) on v1.1.1 |

v1.3.1 has not been re-measured on the two corpora or the evasion set. It asks for review on binary files it cannot recognise, which may raise the REVIEW rate slightly. On 50 installed skills from the author's own account and 13 demonstration samples, its verdicts matched v1.3.0, apart from images and fonts now listed as not read, and an installed v1.3.0 copy of Dwarpal, which a newer scanner no longer recognises as itself (scan the new version's folder instead).

The corpus is published skills from vendor and community repositories, so every BLOCK there is counted as a false alarm. Two that the second review named still block by design: a security tool that sends keys it finds to Google endpoints, and a brainstorming skill whose browser code calls back to its local server. Both are HIGH, so they can be overridden with a written reason. Review history: [CHANGELOG.md](CHANGELOG.md).

---

## What Dwarpal cannot see

- Inside images, PDFs, fonts, media or ordinary Office documents. These are hashed, so a change voids an approval, and listed as not read so you can look at them yourself; they are not flagged. Text disguised as one of them, or as any binary file, is read anyway and flagged. Unrecognised binaries, macro-enabled Office files, compiled code, native executables and nested archives are flagged for review.
- Anything behind a link. It does not follow links or download dependencies.
- Every reworded instruction in plain prose. Rules catch common phrasings, written for English text.
- Runtime behaviour, including MCP tool descriptions served or changed at run time, and prompt injection arriving in issues, web pages or tickets while an agent is working.
- A person installing something by hand. Hooks stop an agent being talked into it, not you.
- A script built to hide what it writes, with paths assembled at run time.

Hook adapters were tested with simulated payloads for each platform, not with live agents. Security tools, including this one, trip their own rules when scanned: read the evidence, not just the verdict.

---

## Documentation

| Document | For |
|---|---|
| [dwarpal/SKILL.md](dwarpal/SKILL.md) | What the agent follows: flows, questions, decision cards |
| [dwarpal/references/platforms.md](dwarpal/references/platforms.md) | Folders, hook events and limits per platform |
| [docs/rules.md](docs/rules.md) | All 76 rule IDs with severity and meaning |
| [SECURITY.md](SECURITY.md) | Reporting a bypass or vulnerability |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Adding rules and tests |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## Licence

Copyright 2026 Rangaswamy H. Licensed under the [Apache License, Version 2.0](LICENSE); see also [NOTICE](NOTICE). Dwarpal is provided "as is", without warranties of any kind: it is one layer of defence, not a guarantee.
