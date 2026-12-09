# Security policy

Dwarpal is a security control, so a weakness in it can let a malicious skill through. Reports are welcome, including bypasses of documented limits if you think the limit is wider than stated.

## Supported versions

| Version | Supported |
|---|---|
| 1.3.1 | Yes |
| 1.3.0 | No: it can be bypassed with text disguised as binary; upgrade to 1.3.1 |
| 1.2.x and earlier (including releases named Skill Trust or vet-skills) | No: upgrade to 1.3.1 |

## Reporting a vulnerability

Report privately. Do not open a public issue for a bypass that works today.

Use GitHub private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**.

Please include the Dwarpal version (`python3 -I dwarpal.py --version`), the platform and agent version if a hook is involved, the exact command or hook payload, the output you got and the output you expected.

Response target: an acknowledgement within 14 days. Dwarpal is maintained by one person in their own time, so fixes take as long as they take; you will be told what is planned. Fixed issues are credited in [CHANGELOG.md](CHANGELOG.md) unless you ask otherwise.

## What we most want to hear about

- **False negatives on real attack patterns**: a sample whose behaviour matches a documented CRITICAL or HIGH pattern but scans ALLOW or REVIEW.
- **Hook bypasses on Claude Code**, the enforcing adapter: a blocked or unapproved skill that loads, a skill install into a skills folder that is not asked about, or Dwarpal's own hooks removed without the settings-reload block firing.
- **Fail-open paths**: any input that makes a hook pass silently, crash without an "ask", or exceed its time budget without a refusal.
- **Register integrity**: any way for content to load as approved without a matching, person-made decision, or for a CRITICAL item to become approved.
- **Execution of target content**: any path by which scanning, auditing or a hook imports, runs, builds or extracts something from the target.
- **Secret exposure**: a key format printed in full in scanner output.
- **Denial of service**: a small input that makes a scan run far past its budget or exhaust memory.

## Known limits (still worth reporting if you find them wider than stated)

- On OpenAI Codex, GitHub Copilot CLI and Gemini CLI the hooks are advisory: platform timeouts and tools the hook does not see can get past them.
- Hooks do not stop a person installing by hand.
- Scripts that assemble paths at run time can get past shell parsing.
- Static checks cannot see runtime behaviour, content behind links, or inside images, PDFs, fonts, media, Office documents, compiled code and nested archives. Text disguised as any of these is read and flagged; if you find a disguise that is not, report it.
- On Claude Code, a skill preloaded by a subagent gets a warning, not a refusal, and the hooks stop skill loads, not scripts run directly.
- A register entry for HIGH content written straight into the register file is honoured.

## Sending samples safely

- Send samples as **inert text**. Never send live malware, working credentials or anything that phones home.
- Use documentation addresses so samples still exercise the network rules: IP addresses in `192.0.2.0/24`, `198.51.100.0/24` or `203.0.113.0/24`, or hostnames under `.invalid` or `.test`. Do not use `example.com`, `example.org` or `example.net`: the scanner treats those as documentation examples and stays quiet about them, so a sample built on them under-reports.
- Use AWS's published example keys or obviously fake values for secrets.
- Mark sample files clearly, for example by naming the folder `inert-sample-<id>`.
