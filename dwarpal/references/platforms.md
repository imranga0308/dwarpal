# Dwarpal: platform behaviour

All five platforms load the same SKILL.md format. The scanner, the audit and the register are identical everywhere; only the automatic hooks differ. Print a platform's hook configuration, and the file it belongs in, with:

```
python3 -I DWARPAL hooks-config --platform claude|openai|cursor|copilot|gemini
```

Show the output to the user. The user adds it to their agent configuration themselves, then (Codex only) reviews and trusts it with `/hooks`.

## Where skills are found

| Platform | Personal skills | Project skills | Also scanned |
|---|---|---|---|
| Claude Code | `~/.claude/skills` | `.claude/skills` | plugin folders under `~/.claude/plugins`, including each plugin's recorded install path; subagent definitions (see below); `CLAUDE.md` files |
| claude.ai | skills you uploaded (synced read-only into the session) | n/a | n/a |
| OpenAI Codex | `~/.agents/skills`, admin `/etc/codex/skills` | `.agents/skills` from the current folder up to the repository root | `~/.codex/skills` and `.codex/skills` (not documented by OpenAI, scanned in case); `agents/openai.yaml` dependencies; `AGENTS.md` files |
| ChatGPT | skills you uploaded | n/a | n/a |
| Cursor | `~/.cursor/skills` (also reads the Claude and `.agents` folders) | `.cursor/skills` | `.grok/skills`; `.cursorrules`, `.cursor/rules` |
| GitHub Copilot | `~/.copilot/skills`, `~/.agents/skills` | `.github/skills`, `.claude/skills`, `.agents/skills` | `copilot-instructions.md`, `.github/instructions` |
| Gemini CLI | `~/.gemini/skills`, `~/.gemini/extensions` | `.gemini/skills` | `GEMINI.md` files |

Claude Code subagent definitions are audited too: the personal and project `agents` folders next to the skills folders, each listed with the skills it preloads.

Project folders are searched from the current folder up to the repository root. Symbolic links are followed (each real folder once), to a depth of 8.

## What each platform's hooks can enforce

| Platform | Label | Hook events used | Can ask the user? | On timeout or hook failure |
|---|---|---|---|---|
| Claude Code | Enforcing | PreToolUse (Bash, PowerShell, Write, Edit, MultiEdit, NotebookEdit, Skill, Read), UserPromptExpansion, PreSkillShellCommand, ConfigChange, SubagentStart, SessionStart | Yes, except skill shell commands, which can only be refused | The configuration sets `onFailure: block` (Claude Code 2.1.295 or later; older versions ignore it and fail open). Dwarpal itself answers "ask" on any internal error and refuses when its 20 second budget runs out |
| Cursor | Partly enforcing | beforeShellExecution, beforeReadFile, sessionStart | No: Cursor's "ask" is unreliable, so in enforce mode an ask becomes a refusal | Fails open unless `failClosed: true` (the printed configuration sets it). Malformed output also fails open |
| GitHub Copilot CLI | Advisory | preToolUse (bash, powershell, create, edit), sessionStart | Yes | A timeout lets the action continue. The configuration sets `timeoutSec: 90`, above Dwarpal's 20 second budget |
| OpenAI Codex | Advisory | PreToolUse (Bash, apply_patch), SessionStart | No: in enforce mode an "ask" becomes a refusal; in warn mode a note to the agent | A timeout lets the tool run. Codex documents hooks as a guardrail, not an enforcement boundary |
| Gemini CLI | Advisory | BeforeTool (run_shell_command, write_file, replace, read_file, read_many_files, activate_skill), SessionStart | No: same as Codex | Timeouts are in milliseconds (default 60000) and fail open |
| claude.ai, ChatGPT | None | none | n/a | Vet before upload; audit on a schedule |

"Advisory" means the hook catches the common path, but a timeout, a tool the hook does not see, or the user's own commands can get past it. Treat the audit and the register as the record of truth on those platforms.

Version notes:
- Claude Code reads the skill name of a skill shell command from `command_name`. Versions before 2.1.332 may not send it (per the round-2 review); Dwarpal then asks, or refuses for skill shell commands, because it cannot tell which skill is running.
- Gemini CLI was retired for free, Pro and Ultra personal accounts on 2026-06-18 and replaced by Antigravity CLI. The adapter still works where Gemini CLI runs (for example paid and enterprise accounts). Antigravity CLI is not yet supported.

## What the hooks check

Every hook call has one time budget (20 seconds by default, `DWARPAL_HOOK_BUDGET` to change it). If the check cannot finish, the action is refused in enforce mode instead of passing silently.

| Moment | Situation | Result |
|---|---|---|
| Session start | Every start | One line of context: all approved, or which skills are blocked, changed, waiting for review or not yet approved. If the audit itself fails, the line says "audit FAILED" |
| Skill loads (Skill tool, Gemini `activate_skill`, slash command, skill shell command, or reading its SKILL.md with Read or a shell command such as `cat`, `sed` or `head`) | Approved and unchanged | Passes silently |
| Skill loads | Not yet approved, waiting for review, unknown name | Asks (refused where the platform cannot ask) |
| Skill loads | Blocked, changed and now HIGH or CRITICAL, or not fully checked in time | Refused |
| Reading another file of a blocked skill | Always | Refused |
| Every skill with the same name | Within the budget | All are checked; the worst decides |
| A register entry says "approved" but the content scans CRITICAL | Always | Refused: the entry is ignored, because the register file can be edited by hand |
| A register entry whose name, hash or severity do not match the content | Always | Asks |
| Copying, moving or unpacking into a skills folder | Every source approved and unchanged | Passes silently |
| Copying, moving or unpacking into a skills folder | Any source not approved, or a source that cannot be found | Asks |
| Copying, moving or unpacking into a skills folder | Any source blocked | Refused |
| Cloning or downloading straight into a skills folder | Always | Refused: fetch elsewhere, vet, then copy |
| Registry installers (`npx skills add`, `gh skill install`, plugin and extension installers) | Always | Asks: vet first |
| A download piped into a shell, or downloaded to a file and then run | Always | Asks |
| An inline or heredoc script working in a skills folder, or writing near agent settings or the register | Always | Asks, because what it writes cannot be seen from here |
| Writing a skill file | Content blocks / needs review | Refused / asks |
| `dwarpal.py decide` | Always | Asks the user to confirm; a batch lists each item and its status |
| Any other change to the register | Always | Refused |
| Changes to agent hook settings or to Dwarpal itself | Always | Asks |
| Claude Code settings reload (ConfigChange) | Dwarpal's hooks removed from every settings file, or `disableAllHooks` set | Reload blocked; restart the session to apply it on purpose |
| Claude Code skill files reload (ConfigChange) | The changed skill is blocked, or changed to HIGH or CRITICAL | Reload blocked |
| Claude Code subagent starts (SubagentStart) | It preloads a skill that is not approved | A warning in the subagent's context (this event cannot refuse) |
| Claude Code slash command you type | Blocked skill / anything else not approved | Refused / a note to the agent |

Shell commands are split into segments with shell quoting rules, so `cd` and `pushd` change the folder that relative paths resolve against, and quote tricks such as `~/.cl""aude/skills` resolve to the real path. Names are compared after Unicode normalisation and case folding, with lookalike letters folded, so a skill cannot dodge its register entry by changing case or swapping in a Cyrillic letter. Plugin namespaces (`plugin:skill`) are kept.

## Modes

- `enforce` (default, and the fallback for any unknown value): blocked means refused.
- `warn`: blocked means asked, and skills that are clean but not yet approved pass silently. It weakens the gate, so run the audit first and use `DWARPAL_MODE=warn` only briefly, on a machine without sensitive keys. `SKILL_TRUST_MODE` is still read.

## Decision confirmation

Each register entry records how the decision was made: `terminal` when `decide` ran in an interactive terminal, `agent-recorded` when an agent ran it on the user's answer. Set `DWARPAL_REQUIRE_TTY=1` (implied when `CI` is set) to refuse decisions without a terminal, so unattended runs can only report.

## Honest limits

- Hook adapters were tested with simulated payloads for each platform, not with live agents. Field names that are not fully documented are read defensively.
- Hooks protect against the agent being talked into loading or installing something. They do not stop a person installing things by hand.
- A script built to hide what it writes (paths assembled at run time) can get past the shell checks. Such scripts are asked about only when they touch recognisable names.
- Hooks stop a skill from loading. They do not stop the agent running a script from a skills folder directly.
- The register file can be edited by hand. An entry claiming approval for CRITICAL content is ignored, but one for HIGH content is honoured, so protect the file.
- In chat apps the agent records decisions on the user's answer; nothing outside the conversation can confirm that the user gave it. Those decisions are marked `agent-recorded`.
