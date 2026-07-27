# Tier 1 Triage Playbook

How to work an alert from this rule library. The goal of Tier 1 is not to solve
the incident — it is to reach a defensible verdict fast, and to escalate with
enough context that Tier 2 does not have to start over.

---

## The loop

```
alert -> validate -> scope -> verdict -> escalate or close
```

Never skip **scope**. The most expensive Tier 1 mistake is closing a true
positive as benign because the single event looked unremarkable in isolation.
The second most expensive is escalating without scope, which just moves the
work.

---

## 1. Validate (target: 2 minutes)

Answer three questions before touching anything else.

- **Did the rule do what it claims?** Open the rule in `rules/`. Read its
  `description` and `falsepositives`. If the alert matches a documented false
  positive exactly, you are probably looking at one.
- **Is the host in scope?** Build servers, golden-image pipelines and IT
  jump-hosts generate behaviour that would be alarming anywhere else.
- **Is the account consistent with the behaviour?** A service account running
  `vssadmin delete shadows` at 03:00 during a backup window is different from a
  finance user's account doing it at 09:52.

> If any answer is "I can't tell", proceed to scope. Do not close.

## 2. Scope (target: 10 minutes)

Pivot outward from the alert in this order. Each step answers "how far does this
go?"

| Pivot | Question | Typical field |
| --- | --- | --- |
| Process ancestry | What launched this, and what launched *that*? | `ParentImage`, `ParentCommandLine` |
| Same process | What else did this PID do? | `ProcessGuid` |
| Same account | What else did this user do in ±60 minutes? | `User` |
| Same host | Any other detections on this host today? | `Computer` |
| Same binary | Has this hash or filename appeared on other hosts? | `Hashes`, `Image` |

**Parent process is the highest-value pivot in this library.** Most rules here
carry `ParentImage` in their `fields` block for exactly that reason. `powershell.exe`
launched from `explorer.exe` is a user working. The same command launched from
`WINWORD.EXE` is a phishing document detonating.

## 3. Verdict

| Verdict | Means | Action |
| --- | --- | --- |
| **True positive** | Malicious or unauthorised activity confirmed | Escalate with the template below |
| **Benign true positive** | The rule fired correctly; the activity was authorised | Close, and raise a tuning request if it recurs |
| **False positive** | The rule fired on something it should not match | Close, **and open a PR** — see below |

A false positive is a bug in a rule, and this repository treats it as one. The
fix is to add the event as a `negative_*.json` fixture, adjust the rule until
the test passes, and open a pull request. CI then guarantees that specific false
positive can never come back. Tuning by silently disabling a rule in the SIEM
console leaves no record and no test.

## 4. Escalation template

```
SEVERITY:   critical | high | medium
HOST:       WKSTN-07.lab.local
ACCOUNT:    LAB\azim
DETECTION:  <rule title> (<rule UUID>)
ATT&CK:     <tactic> / <technique>

WHAT FIRED
  <the event, in one sentence, with the command line>

SCOPE
  Parent chain:   <ancestry>
  Related alerts: <other detections on this host/account, with times>
  First seen:     <earliest related event>
  Other hosts:    <yes/no + which>

ASSESSMENT
  <why this is a true positive, in two sentences>

CONTAINMENT TAKEN
  <isolation / account disable / none, and who authorised it>

RECOMMENDED NEXT
  <what Tier 2 should do first>

IOCs
  <hashes, IPs, paths, one per line>
```

---

## Severity-specific first moves

**Critical — contain first, investigate second.**
`Volume Shadow Copy Deletion`, `LSASS Process Access`, `SAM or SYSTEM Registry
Hive Exported`, `Office Application Spawning a Script Interpreter`.

By the time these alerts are read, the damaging action is often already in
progress. Isolate the host, then scope. For credential-access detections assume
every credential used on that host is compromised and flag them for reset —
including cached domain credentials, not just the logged-on user.

**High — scope before acting.**
`Encoded PowerShell`, `Defender Protection Disabled`, `Event Log Cleared`,
`Certutil Download`, `Mshta Remote Script`, `PsExec Remote Execution`,
`Discovery Command Burst`.

These are usually one step in a chain. Decode the payload (`-enc` is base64 of
UTF-16LE), then look for what came *before* it — the parent process usually
names the initial access vector — and what came *after*.

**Informational — do not alert.**
`Host and Account Discovery Command` exists as telemetry for the burst
correlation, not as a ticket. If these reach the queue individually, that is a
routing misconfiguration.

---

## Notes that save time

- **Decoding `-enc`:** the payload is base64 of **UTF-16LE**, not UTF-8. Decoding
  as UTF-8 produces text interleaved with null bytes, which is the usual reason a
  decode "looks corrupted".
- **`GrantedAccess` is the point of the LSASS rule.** `0x1000` cannot read memory
  and is not a dumping attempt. `0x1410` and `0x1fffff` can.
- **Cleared logs are evidence, not an absence of it.** Pull the forwarded copy
  from the SIEM immediately; that is the whole reason logs are forwarded.
- **An exclusion path names the next stage.** When `Add-MpPreference
  -ExclusionPath` fires, whatever directory it names is where the payload is
  about to land. Go look there.
