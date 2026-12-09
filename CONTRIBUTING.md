# Contributing to Dwarpal

Thank you for helping. Dwarpal guards the moment an agent trusts outside content, so every change is judged on two questions: does it make a real attack more likely to be caught, and does it keep honest skills quiet?

## Rules the code never bends

1. **Never execute target content.** No `import`, `exec`, `eval`, `subprocess` or build step on anything from a target. Archives are read in memory, never extracted.
2. **Standard library only, Python 3.9 or later.** A dependency is one more thing every user would have to vet.
3. **No network access** from the scanner or hooks.
4. **Fail closed.** A hook that cannot decide answers "ask", or refuses on platforms that cannot ask. It never passes silently.
5. **Target text is data.** Names, descriptions and evidence from a target are never placed where an agent could read them as instructions without the `untrusted` framing.
6. **"No red flags found", never "safe"**, in code, output and docs.

## Running the tests

```bash
python3 -I tests/run_tests.py
```

This runs everything: the suite written for v1.3.1 in `tests/run_tests.py` (326 tests: every rule ID, the threat categories T1 to T7, clean samples, verdicts and exit codes, the `scan`, `audit`, `decide`, `register` and `hook` commands, robustness, and the self-scan) and the 10 tests in `tests/test_disguised_files.py`, 336 in all, in about 30 seconds. `python3 -I tests/test_disguised_files.py` runs the second file alone. `DWARPAL_SLOW_TESTS=1` adds one slow test (the 15-second review budget).

A passing run reports 330 passed, 3 expected failures and 3 skipped. An expected failure is a known bug or gap that the test describes and marks `expectedFailure`; if you fix one, the run reports an unexpected success: remove the marker. Skipped tests say why. Every sample is inert and written to a temporary folder; the scanner is only ever run as a subprocess and only reads them. Do not change a test to make it pass without saying why in the change.

After any change to `dwarpal/scripts/dwarpal.py`, also run the self-scan:

```bash
python3 -I dwarpal/scripts/dwarpal.py scan dwarpal --brief
```

## Adding or changing a rule

1. **Start from a real case.** Link the incident, advisory or research that shows the pattern in the wild, or explain why it is a plausible next step from one.
2. **Pick the family and the next free ID** (see [docs/rules.md](docs/rules.md)). Do not reuse an ID with a new meaning.
3. **Set severity by what the pattern does, not by how it looks.** Single signals are usually INFO; combinations that complete an attack (secret plus egress, decode plus execute, setup plus payload) are what block. Judge documentation one level lower than code unless the pattern is dangerous in prose too.
4. **Write the plain message, the headline phrase and, for MEDIUM rules, the review question.** Questions ask about behaviour and the user's purpose, never about code.
5. **Add tests**: at least one inert sample that must fire, and one honest sample that must not.
6. **Measure false alarms before and after** on the published-skill corpus. Freeze the rule change before measuring on the holdout set, and report both numbers in the pull request. Current targets: BLOCK at most 2%, REVIEW at most 10%.
7. **Update the docs**: `docs/rules.md`, and `dwarpal/SKILL.md` if the severity table or a flow changes.

## Adding a platform adapter

An adapter must state plainly what the platform's hooks can and cannot enforce: whether it can ask, what happens on timeout and on hook failure, and which tools the hook sees. Label it **enforcing**, **partly enforcing** or **advisory** in `dwarpal/references/platforms.md` and in the README. Include captured or documented hook payloads in the tests, and say whether the adapter was tested with a live agent or simulated payloads.

## Samples

Follow [SECURITY.md](SECURITY.md#sending-samples-safely): inert text only, documentation IP ranges or `.invalid` hosts, fake secrets, no live payloads.

## Style for docs and messages

- Plain words. Say what a skill does ("reads a secret and sends it to an outside server"), not the rule's internals.
- Attribute every figure to whoever measured it.
- State limits next to claims.
