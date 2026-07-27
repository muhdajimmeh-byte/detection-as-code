# Detection-as-Code: A Unit-Tested Sigma Rule Library

[![detections](https://github.com/muhdajimmeh-byte/detection-as-code/actions/workflows/detections.yml/badge.svg)](https://github.com/muhdajimmeh-byte/detection-as-code/actions/workflows/detections.yml)

A Windows detection library where **every rule is executed against real event
data in CI**, compiled to Splunk SPL and Microsoft Sentinel KQL, and mapped to
MITRE ATT&CK.

Most detection repositories can only *lint* their rules: they check that the
YAML parses and that the required keys are present. That catches typos, not
logic errors. A rule can be flawless YAML, review cleanly, sit in production for
a year, and match nothing at all — and nobody finds out until an incident is
missed.

Here, every rule ships with a **true-positive fixture** it must fire on and a
**true-negative fixture** it must stay silent on. Both run on every push. A rule
that stops detecting, or starts over-detecting, fails the build.

---

## Why that matters (a real bug this caught)

While building the evaluator, the `contains` modifier appended its wildcard to
the raw string before escapes were parsed. So a value ending in a backslash —
`'\CurrentVersion\Run\'`, which is most of the registry rules here — became
`\CurrentVersion\Run\*`, and the parser read that trailing `\*` as an *escaped
literal asterisk*. The rule silently required a literal `*` in the registry path.

It parsed. It linted. It read correctly to a human. It could never fire.

The fixture caught it in seconds, and it is now pinned by a
[regression test](tests/test_sigma_eval.py). This is the entire argument for
detection-as-code in one bug: **you cannot review your way to confidence about
whether a rule matches. You have to run it.**

---

## What runs on every push

| Stage | What it proves |
| --- | --- |
| Schema validation | Stable UUID, ATT&CK tactic *and* technique, severity, documented false positives, a description an analyst can actually triage from |
| Condition analysis | The condition parses and references only search identifiers that exist; no orphaned selection blocks |
| **Behaviour tests** | Every rule fires on its true positives and stays silent on its true negatives |
| Correlation tests | Base-rule UUID references resolve; windowed logic fires on a burst and not on the same commands spread across a morning; `group-by` genuinely isolates accounts |
| Engine unit tests | The evaluator's own escaping, modifier and condition-parsing behaviour |
| Query compilation | Every rule compiles to both Splunk SPL and Sentinel KQL, or is explicitly opted out with a documented reason |
| Coverage matrix | [`docs/attack-coverage.md`](docs/attack-coverage.md) is generated, and CI fails if the committed copy has drifted |

---

## Quick start

```bash
git clone https://github.com/muhdajimmeh-byte/detection-as-code
cd detection-as-code
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

pytest tests -q                                  # run every rule against its fixtures
python tools/convert.py --check                  # verify all rules compile to SPL + KQL
python tools/convert.py --target kql --out build/
python tools/coverage.py                         # regenerate the ATT&CK matrix
```

No SIEM required. The fixtures are real Sysmon event shapes, so the library is
testable on a laptop and deployable to a SIEM without changing a rule.

---

## Coverage

See [`docs/attack-coverage.md`](docs/attack-coverage.md) — generated from the
rules themselves, including an explicit list of the tactics **not** yet covered.
A coverage matrix that only lists wins is a marketing document.

---

## Repository layout

```
rules/                     Sigma rules, one directory per ATT&CK tactic
  correlation/             Sigma v2 correlation rules (burst / threshold logic)
tests/
  fixtures/<tactic>/<rule>/
    positive_*.json        events the rule MUST match
    negative_*.json        events the rule MUST NOT match
  test_rules.py            schema + behaviour tests, parametrised per rule
  test_correlation.py      windowed correlation tests over event sequences
  test_sigma_eval.py       unit tests for the evaluator itself
tools/
  sigma_eval.py            Sigma evaluator (modifiers, conditions, correlations)
  convert.py               Sigma -> Splunk SPL and Sentinel KQL
  coverage.py              generates docs/attack-coverage.md
docs/
  attack-coverage.md       generated; CI fails if stale
  tier1-triage-playbook.md how to work an alert from this library
investigations/            full case write-ups
```

---

## Design decisions worth defending

**Tuning filters are part of the rule, not an afterthought.** Every rule carries
a `falsepositives` block naming what actually causes noise and how to filter it.
`test_rule_documents_false_positives` rejects "None" and "Unknown" — a rule with
no documented false positives has not been tuned, it has only been written.

**The access-mask rule refuses to be translated.** The LSASS rule matches on the
process-access mask rather than on `mimikatz.exe`, so it survives renamed
tooling. Defender XDR does not expose that mask, so the rule is explicitly
[opted out](rules/credential-access/lsass_memory_access.yml) of KQL conversion
rather than emitting a query that looks like coverage and catches nothing. CI
also fails if an opted-out rule later starts compiling, so the list stays honest.

**Noisy base rules stay informational.** `whoami` alone is not an alert — it is
telemetry. The [discovery burst correlation](rules/correlation/discovery_command_burst.yml)
fires only when one account runs five or more distinct discovery commands on one
host inside five minutes. A test enforces that base rules feeding a correlation
are `informational` or `low`, so a burst never produces duplicate tickets.

**`OriginalFileName` alongside `Image`.** Renaming `powershell.exe` to
`update.exe` defeats an image-name rule. The linker metadata inside the binary
does not change, so rules match on both — and a fixture proves it.

---

## Tech stack

Sigma · MITRE ATT&CK · Sysmon · Splunk SPL · Microsoft Sentinel KQL · Python ·
pytest · GitHub Actions

## Author

**Muhammad Azim** — [LinkedIn](https://linkedin.com/in/azim-muhammad-bb9791411/) ·
[GitHub](https://github.com/muhdajimmeh-byte)

## Disclaimer

All telemetry in `tests/fixtures/` is synthetic, written by hand to match real
Sysmon event shapes. No production data, no real hostnames, no real credentials.
Documented IPs use the `192.0.2.0/24` range reserved for documentation by
RFC 5737.

## License

MIT
