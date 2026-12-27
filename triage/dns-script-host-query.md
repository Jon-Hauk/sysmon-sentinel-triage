# Triage stub: Script host DNS query

> Stub / draft only. **No alert firing is claimed.** Copy evidence from a real (private) hit into the TODOs after you validate the rule.

| Field | Value |
|-------|-------|
| Alert / rule name | Script host DNS query |
| Detection file | `detections/dns-script-host-query.kql` |
| Time generated (endpoint / Sentinel) | TODO |
| Host (placeholder if public) | TODO — e.g. `PC-01` |
| User (placeholder if public) | TODO — e.g. `CONTOSO\user01` |
| Severity (rule) | Medium |
| MITRE ATT&CK | T1059 / T1071.004 |

## What fired

- TODO: Record the exact Image / QueryName / QueryStatus / QueryResults / ProcessGuid that matched.
- TODO: Attach redacted EventData only (never commit raw exports).
- Synthetic example (from `samples/synthetic-dns-script-host-query.json`, not a live hit): `Image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `User=CONTOSO\user01`, `QueryName=payload.example.test`, `QueryStatus=0`, `QueryResults=::ffff:192.0.2.50;`, `ProcessGuid={00000000-0000-4000-8000-000000000022}` on `PC-01` at `2026-09-15T10:30:00Z`.

## How verified

- TODO: Process tree / parent Image (`ProcessGuid` correlation with Sysmon EventID 1)
- TODO: Expected software, module install, or change window?
- TODO: Correlated Sysmon events reviewed (EventID 1 process creation, EventID 3 outbound network connection)?
- TODO: Domain / destination IP reputation and passive DNS checked (private tools)?

## Decision

- [ ] **Close** — false positive / expected activity
- [ ] **Monitor** — weak signal; document and watch
- [ ] **Escalate** — likely malicious or needs Tier 2 / IR

Rationale: TODO — write only after reviewing real evidence.

## Ticket note (paste-ready)

```
TODO
```

## Follow-ups

- TODO: Tuning / allowlist?
- TODO: Escalation owner?

---
Analyst: TODO  
Date (UTC): TODO  
