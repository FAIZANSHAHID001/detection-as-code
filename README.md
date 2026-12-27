# Detection as Code

I built this to practise detection engineering the way a real SOC team
would: detections live in Git as Sigma-format rules, every rule ships
with test events, and CI runs the tests on every push so a broken rule
cannot be merged quietly.

## Rules

All five detections come from attacks my cloud SOC lab actually saw:

| Rule | What it catches | MITRE |
|---|---|---|
| SSH Failed Password Attempt | Failed SSH password logins | T1110.001 |
| SSH Invalid User Enumeration | SSH attempts for usernames that do not exist | T1087.001 |
| Suricata Network Scan Alert | ET SCAN signatures from Suricata | T1046 |
| Fail2ban IP Ban | fail2ban banning a source IP | T1110.001 |
| Apache Nmap User Agent Probe | HTTP requests with an Nmap user agent | T1046 |

## How the tests work

Each rule has a JSON test file with positive events that must fire and
negative events that must not. `tools/run_tests.py` loads every rule,
checks the required Sigma fields exist, and runs the events through a
small matcher supporting the `contains`, `endswith` and `startswith`
modifiers. It exits non-zero on any failure, which is what makes the
GitHub Actions workflow go red.

Test events use documentation IP ranges (203.0.113.0/24,
198.51.100.0/24), not real attacker addresses.

## Honest limits

- The matcher is a lightweight subset, not a full Sigma backend. Rules
  are not yet converted to Wazuh XML automatically; that is the next step.
- The SSH rule fires on a single failed attempt. A brute-force
  correlation rule with a count threshold is planned.
- Test events are representative samples based on real lab logs, not
  raw production data.
