# Triage stub: File created in user-writable path

> Stub only. **No alert firing is claimed.** Copy evidence from a real (private) hit into the TODOs after you validate the rule.

| Field | Value |
|-------|-------|
| Alert / rule name | Executable or script created in user-writable path (AppData / Temp) |
| Detection file | `detections/file-user-writable-create.kql` |
| Time generated (endpoint / Sentinel) | TODO |
| Host (placeholder if public) | TODO — e.g. `PC-01` |
| User (placeholder if public) | TODO — e.g. `CONTOSO\user01` |
| Severity (rule) | Medium |
| MITRE ATT&CK | T1105 / T1036 / T1204.002 |

## What fired

- TODO: Record the exact Image / TargetFilename / CreationUtcTime / ProcessGuid that matched.
- TODO: Attach redacted EventData only (never commit raw exports).
- Synthetic example (`samples/synthetic-file-user-writable-create.json` — **SYNTHETIC — not a real host event**): `EventID=11` on `PC-01` (`CONTOSO\user01`) where `Image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` created `TargetFilename=C:\Users\user01\AppData\Local\Temp\payload.exe` at `CreationUtcTime=2026-07-15 11:30:00.000` (`ProcessGuid={00000000-0000-4000-8000-000000000006}`).

## How verified

- TODO: Process tree / creating Image and parent chain checked?
- TODO: Expected software installer, updater, or change window?
- TODO: Correlated Sysmon events reviewed (e.g. EID 1 ProcessCreate, EID 3 NetworkConnect)?
- TODO: File hash / signer / reputation checked (private tools)?

## Decision

- [ ] **Close**
- [ ] **Monitor**
- [ ] **Escalate**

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
