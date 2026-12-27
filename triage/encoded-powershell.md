# Worked example: Encoded PowerShell

> **Synthetic exercise.** Worked from [`samples/synthetic-encoded-powershell.json`](../samples/synthetic-encoded-powershell.json), one hand-written event. **No alert firing is claimed.** There is no host behind it, so anything the event does not show is listed as an open check, not answered. For a real alert, start from [`TEMPLATE.md`](TEMPLATE.md).

| Field | Value |
|-------|-------|
| Alert / rule name | Encoded PowerShell |
| Detection file | `detections/encoded-powershell.kql` |
| Time generated (endpoint / Sentinel) | 2026-06-15T14:22:01Z in the sample / none, never ingested |
| Host | `PC-01` (placeholder) |
| User | `CONTOSO\user01` (placeholder) |
| Severity (rule) | Medium |
| MITRE ATT&CK | T1059.001 |

## What fired

Sysmon EID 1 (process create). The rule matches `-EncodedCommand` on a PowerShell image.

| Field | Value |
|-------|-------|
| Image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| ParentImage | `C:\Windows\explorer.exe` |
| CommandLine | `powershell.exe -NoProfile -EncodedCommand SQBuAHYA...` (shortened) |
| ProcessGuid | `{00000000-0000-4000-8000-000000000001}` |

Decoded as Base64, then UTF-16LE (the encoding `-EncodedCommand` expects):

```
Invoke-WebRequest https://192.0.2.10/
```

## What the event supports

- **The command makes a web request to a bare IP address.** `192.0.2.10` is a documentation address (TEST-NET-1), so there is no reputation to look up here.
- **As written, it does not run what it downloads.** There is no `Invoke-Expression`, no `-OutFile` and no second command. It could be a connectivity test, a beacon or a first stage. The event cannot say which.
- **The parent is `explorer.exe`.** That fits something started from the user's desktop session, such as a shortcut, a double-clicked file or the Run dialog. Management tools normally launch PowerShell from their own agent or service.
- **The path is the normal Windows PowerShell location.** That argues against a renamed or relocated copy. It says nothing about intent.
- **Encoding is not proof of malice.** Admin tools use it to avoid quoting problems. Here it hides a one-line command that needed no encoding, which raises suspicion.

## Checks still open

Suggested order on a real alert:

1. **Did it connect?** Sysmon EID 3 for the same `ProcessGuid`, then proxy or firewall logs for the destination. Use `ProcessGuid`, not the PID, because PIDs get reused.
2. **What happened next?** EID 1 where `ParentProcessGuid` is this process, and EID 11 for files it wrote.
3. **What did PowerShell run?** Script block logging (PowerShell Operational log, event 4104), if it is enabled.
4. **What started it?** Browser downloads, email attachments and the Run dialog history (`RunMRU`) just before 14:22:01Z. Fake CAPTCHA pages that tell people to paste a command leave this same parent.
5. **Does the user recognise it?** Ask by phone or in person, and check for a change ticket.
6. **Is it anywhere else?** Search other hosts for the destination and the same encoded string.

## Decision

- [ ] **Close**
- [ ] **Monitor**
- [x] **Escalate** (provisional, exercise only)

Rationale: a hidden web request to a bare IP, started from a user's desktop session, with no known business reason. The checks above decide whether it stays escalated.

- **Would close it:** the user or a ticket explains the exact command, and the destination is known.
- **Would raise it:** a completed connection followed by a child process, a new file or a matching hit on another host.

## Ticket note (paste-ready)

```
[EXERCISE - SYNTHETIC EVENT] Encoded PowerShell on PC-01 as CONTOSO\user01 at
2026-06-15 14:22:01 UTC, parent explorer.exe. Decodes to a web request to
https://192.0.2.10/. The command itself does not save or run the response.
Connection, child processes and user intent not yet confirmed. Escalating to
Tier 2 with those three checks open. No containment action taken.
```

## Follow-ups

- **Tuning:** allowlist on parent image plus the decoded command, not on `-EncodedCommand` alone. A broad allowlist would hide exactly this event.
- **Rule gap:** the rule returns the raw Base64, so the analyst decodes by hand. Adding a decoded column would save that step. Not built or tested yet.
- **Containment:** isolating the host is not supported by this one event. Revisit if checks 1 or 2 come back positive.

---
Analyst: none, worked exercise  
Date: 2026-12-27
