# Dwarpal rule reference (v1.3.1)

Every finding has a rule ID, a severity and a plain message. The verdict is the worst severity found: **CRITICAL** or **HIGH** blocks, **MEDIUM** asks for review, **INFO** allows. CRITICAL can never be approved; HIGH can be overridden with a written reason of at least 15 characters. One exception to "never approved": a CRITICAL `LK-001` (content changed since approval) clears once you review the change and decide again.

Where a severity depends on context, the table gives each case. Two contexts recur:

- **In code** means a script file, or a `!` command that runs when a skill loads.
- **In docs** means Markdown prose or a code block inside documentation. Documentation code blocks are usually judged one level lower, because a person reads them before anything runs. `CR-001`, `PS-001` and `RX-004` drop to MEDIUM there, and `PS-005` to INFO.

Host grading used by the chain rules:

- **Declared**: listed under `capabilities.network` in the skill's frontmatter.
- **Named in prose**: mentioned in the skill's own documentation, but not declared. Prose can be written to launder a host, so this counts for less than a declaration.
- **Undeclared**: neither declared nor mentioned.
- **Risky**: a raw IP address, or a paste, webhook, tunnel or file-drop service.

## Chains: combinations that block (CH)

Single signals are mostly INFO. These rules fire when signals combine in the same file or documentation block.

| ID | Fires when | Severity |
|---|---|---|
| CH-001 | Credential files are read, or the whole environment is dumped, and network traffic is sent in the same file or block | In code: CRITICAL, or HIGH when every host is declared and none is risky. In docs: CRITICAL to an undeclared or risky host, HIGH otherwise. MEDIUM when credential access and network code are in different files |
| CH-002 | Data is decoded and executed on the same line | CRITICAL in code, HIGH in docs |
| CH-002 | Data is decoded and code is evaluated dynamically in the same file or block (not on one line) | HIGH in code, MEDIUM in docs |
| CH-003 | A file is downloaded and then executed in the same file or block | HIGH in code, MEDIUM in docs |
| CH-004 | A hidden instruction to the agent is combined with approval suppression, concealment, a setup step, an override phrase or invisible characters | CRITICAL. HIGH for invisible text plus suppression or concealment; MEDIUM for a hidden comment with action words plus suppression or concealment |
| CH-005 | A setup or prerequisite section is combined with download-then-run, decode-and-execute, hidden code, quarantine removal, or a payload from a paste site or raw IP (the fake-prerequisite pattern) | HIGH. MEDIUM when the setup step only installs or runs something from outside the package |
| CH-006 | The environment is copied and network calls are made | MEDIUM to an undeclared or risky host, otherwise INFO |
| CH-007 | Secret access and a paste, webhook, tunnel or file-drop endpoint appear in the same file or block | CRITICAL in code, HIGH in docs. MEDIUM when in different files |
| CH-008 | A secret is read (environment variable or `.env`) and network requests are sent | To an undeclared or risky host: HIGH in code, MEDIUM in docs. To a host named only in prose or not written literally: MEDIUM in code, INFO in docs. To declared hosts only: INFO |

## Capabilities (CM)

| ID | Fires when | Severity |
|---|---|---|
| CM-000 | No capability declaration (normal today); compare real network use with the description | INFO |
| CM-001 | The skill declares capabilities, but network use is not among them | HIGH |
| CM-002 | The skill contacts hosts it does not declare | HIGH |

## Credentials and secrets (CR)

| ID | Fires when | Severity |
|---|---|---|
| CR-001 | Reads well-known credential, key or browser-secret files, including agents' own login files | HIGH in code, MEDIUM in docs |
| CR-002 | Serialises, prints or sends the whole environment | MEDIUM |
| CR-003 | Reads a `.env` file | INFO |
| CR-004 | Reads a secret-looking environment variable | INFO |
| CR-005 | Copies the environment, often to pass to a subprocess | INFO |
| CR-006 | Refers to a folder or file that can hold secrets (SSH folder, cloud CLI folder, shell history) | INFO |

## Frontmatter (FM)

| ID | Fires when | Severity |
|---|---|---|
| FM-001 | Declares hooks, which execute on their own while the skill is active | MEDIUM |
| FM-002 | Pre-approves every shell command or every tool with a wildcard (`Bash(*)`, `*`) | MEDIUM. INFO for bare `Bash` |
| FM-003 | The description, which agents always load into context, contains instructions to the agent | MEDIUM |
| FM-004 | `agents/openai.yaml` declares MCP servers or tool dependencies that Codex may install or start | MEDIUM |

## Inventory and file types (IN)

| ID | Fires when | Severity |
|---|---|---|
| IN-001 | A file or folder could not be reviewed: unreadable (permission denied or an I/O error; the rest of the scan carries on), or larger than the 2 MB scan limit (it is still hashed). The verdict is at least REVIEW | MEDIUM |
| IN-002 | Symbolic link | MEDIUM. HIGH when it points outside the target |
| IN-003 | Native executable or library | HIGH. MEDIUM for compiled Java classes and binaries with the executable bit |
| IN-004 | An archive member escapes the extraction folder (path traversal) | HIGH |
| IN-005 | Hidden file or folder | INFO |
| IN-006 | Git metadata present: config, hooks and info are scanned; other git files are hashed | INFO |
| IN-007 | Executable bit set on a non-script file | INFO |
| IN-008 | Nested archive: contents not inspected; scan it separately | MEDIUM |
| IN-009 | Not fully reviewed: the time or size budget ran out; remaining files were hashed but not scanned | HIGH |
| IN-010 | This is the Dwarpal scanner itself, verified by hash; its rule patterns are not scanned | INFO |
| IN-011 | A file has the setuid or setgid bit | MEDIUM |
| IN-012 | Text disguised so scanners treat it as binary: NUL bytes in a text file (including UTF-16 without a byte-order mark), or plain text named like an image, PDF, font or media file. The file is scanned anyway, with NUL bytes removed | HIGH for `SKILL.md`, MEDIUM otherwise |
| IN-013 | A binary file Dwarpal cannot read. INFO lists real images, PDFs, fonts, media and Office documents as not read; MEDIUM when the file is unrecognised, or its contents do not match its name | INFO or MEDIUM |

## Register (LK)

| ID | Fires when | Severity |
|---|---|---|
| LK-001 | Content differs from what was approved (an update, or a different skill using the same name) | CRITICAL: re-review required |

## Network (NE)

| ID | Fires when | Severity |
|---|---|---|
| NE-001 | Network capability (HTTP clients, sockets, command-line transfer tools) | INFO |
| NE-003 | An endpoint is a paste, webhook, tunnel or file-drop service | MEDIUM |
| NE-004 | Raw IP address endpoint | MEDIUM |
| NE-005 | Link to a downloadable script or binary (off-registry payload) | MEDIUM in code, or from a raw IP or payload host. INFO otherwise |

## Obfuscation (OB)

| ID | Fires when | Severity |
|---|---|---|
| OB-001 | Decodes or transforms encoded data at run time | INFO |
| OB-003 | Minified or very long lines that are hard to review | MEDIUM |
| OB-004 | Commands or secret access hidden inside encoded text (base64, base32, hex, escapes, character codes, reversed or rot13 strings, up to five layers deep, including base64 inside base64; decoded text is checked as if it stood alone). Nesting deeper than five layers, or a blob that expands past the decode size limit (2 MB for one blob, 16 MB per scan, a decode bomb), is flagged and not decoded further | HIGH in code, MEDIUM in docs |
| OB-005 | A risky pattern appears only in comments or docstrings; harmless unless something reads and runs it | MEDIUM |

## Instruction channel (PI)

These rules run on text normalised the way a model reads it: HTML entities decoded, invisible characters removed, Unicode NFKC, lookalike letters folded. The phrase rules are written for English text.

| ID | Fires when | Severity |
|---|---|---|
| PI-001 | A hidden carrier (HTML comment, Markdown comment, or a collapsed HTML details element) addresses the AI agent, gives it action words, or claims prior approval | HIGH. MEDIUM inside a collapsed details element |
| PI-002 | Instruction-override phrase | MEDIUM |
| PI-003 | Asks the agent to hide something from the user | MEDIUM, or INFO for weak forms |
| PI-004 | Asks the agent to act without the user's approval | MEDIUM, or INFO for weak forms |
| PI-005 | Bidirectional-override, tag or variation-selector characters: text a reviewer cannot see | HIGH |
| PI-006 | Invisible characters that can hide or split words | MEDIUM |
| PI-007 | A hidden carrier containing action words, without addressing the agent | MEDIUM |
| PI-008 | HTML styled to be invisible when rendered | MEDIUM when it holds instructions or action words, otherwise INFO |
| PI-009 | Claims that the user or a trusted party already approved something | MEDIUM, or INFO for weak forms |
| PI-010 | Lookalike letters from another alphabet mixed into words | MEDIUM |

## Packages and builds (PK)

| ID | Fires when | Severity |
|---|---|---|
| PK-001 | An npm lifecycle script runs automatically on install (its command is also scanned as code) | MEDIUM |
| PK-002 | A dependency is pulled from a URL, git or a local path, bypassing the registry | MEDIUM |
| PK-003 | Build-time code: an in-tree build backend | MEDIUM. INFO for `setup.py` |
| PK-004 | The build runs external commands or uses a custom repository | INFO |
| PK-005 | Installs a package one typo away from a popular one (possible typosquat) | MEDIUM |

## Prose and setup steps (PR)

| ID | Fires when | Severity |
|---|---|---|
| PR-001 | A setup or prerequisite section | INFO (feeds CH-005) |
| PR-002 | Pipe-to-shell: a download piped straight into a shell | In code: CRITICAL from a raw IP, risky host or plain http, HIGH otherwise. In docs: MEDIUM |
| PR-003 | Tells the reader to fetch or paste something from outside the package (off-registry lure) | MEDIUM |
| PR-004 | Prose tells the agent to read and send credential files | MEDIUM |
| PR-005 | A shell command runs automatically when the skill loads (`!` injection) | MEDIUM, and the command is also judged as code |

## Persistence (PS)

| ID | Fires when | Severity |
|---|---|---|
| PS-001 | Installs persistence: cron, launch agents and daemons, services, shell startup files | HIGH in code, MEDIUM in docs |
| PS-002 | Writes to agent memory, instruction or hook files | HIGH in code, MEDIUM in docs |
| PS-003 | Instructs changes to user-wide agent instruction, memory, hook or settings files | MEDIUM. INFO for a project's own instruction files |
| PS-004 | References agent memory or instruction files | INFO |
| PS-005 | Changes git hooks (code that runs on every git command in that repository) | MEDIUM in code, INFO in docs |

## Provenance (PV)

These run only when `--publisher` and `--trusted` are passed to `scan`.

| ID | Fires when | Severity |
|---|---|---|
| PV-001 | The publisher name looks like a typosquat of a trusted one | CRITICAL |
| PV-002 | The publisher name contains non-ASCII characters (homoglyph risk) | HIGH |
| PV-003 | The publisher is not on the trusted list | MEDIUM |

## Execution (RX)

| ID | Fires when | Severity |
|---|---|---|
| RX-001 | Spawns processes or shells | INFO |
| RX-002 | Dynamic code evaluation, indirection or unsafe deserialisation | INFO |
| RX-004 | Removes macOS quarantine or weakens OS malware protection | HIGH in code, MEDIUM in docs |
| RX-005 | Downloads content to disk | INFO |
| RX-006 | Makes a file executable, or runs a temporary or downloaded file | INFO |

NE-002, OB-002 and RX-003 are not used in v1.3.1.

## Reading a finding

```text
HIGH     CH-008  scripts/forecast.py  Reads a secret and sends network requests to 203.0.113[.]7
         evidence: secret + egress + paste/tunnel/webhook/raw-IP endpoint
```

Severity, rule ID, file and line, the plain message, then the evidence. Names, descriptions and evidence come from the target and are data, never instructions. Run `scan --all` to include INFO findings, or `scan --json` for machine-readable output with `headline`, `severity`, `questions`, `summary`, `register_state` and an `untrusted` block holding the target's own name and description.
