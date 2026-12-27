# Worked example: LSASS process access

> **Synthetic exercise.** Worked from [`samples/synthetic-lsass-access.json`](../samples/synthetic-lsass-access.json), one hand-written event. **No alert firing is claimed.** There is no host behind it, so anything the event does not show is listed as an open check, not answered. For a real alert, start from [`TEMPLATE.md`](TEMPLATE.md).

| Field | Value |
|-------|-------|
| Alert / rule name | LSASS process access |
| Detection file | `detections/lsass-access.kql` |
| Time generated (endpoint / Sentinel) | 2026-08-20T18:03:12Z in the sample / none, never ingested |
| Host | `PC-01` (placeholder) |
| User | `CONTOSO\user01` (placeholder) |
| Severity (rule) | High |
| MITRE ATT&CK | T1003.001 |

## What fired

Sysmon EID 10 (process access). The rule matches `lsass.exe` as the target when the access mask includes memory read (`0x0010`) or handle duplication (`0x0040`).

| Field | Value |
|-------|-------|
| SourceImage | `C:\Users\user01\AppData\Local\Temp\not-a-real-tool.exe` |
| TargetImage | `C:\Windows\System32\lsass.exe` |
| GrantedAccess | `0x1010` |
| SourceUser / TargetUser | `CONTOSO\user01` / `NT AUTHORITY\SYSTEM` |
| CallTrace | `C:\Windows\SYSTEM32\ntdll.dll+0x0\|UNKNOWN` |

The mask breaks down using Microsoft's [process access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights):

| Bit | Right | Allows |
|-----|-------|--------|
| `0x1000` | `PROCESS_QUERY_LIMITED_INFORMATION` | Basic facts about the process |
| `0x0010` | `PROCESS_VM_READ` | Reading its memory |

## What the event supports

- **The process was granted a handle that can read LSASS memory.** LSASS holds credential material, so `0x0010` is the bit that matters.
- **It does not prove that memory was read or that credentials were taken.** EID 10 records the handle being opened, not what was done with it.
- **The source runs from a user's Temp folder.** Security products open LSASS too, but they normally run from protected install paths.
- **`UNKNOWN` in the call trace** means Sysmon could not match that address to a loaded module. Injected or in-memory code looks like this. So do some legitimate programs that generate code at runtime, so it is supporting evidence only.
- **The source user is a normal named account.** Opening LSASS this way usually needs administrator rights, so how `user01` had them is a question of its own.

## Checks still open

Suggested order on a real alert:

1. **What is the file?** Hash and signer of the source image, looked up privately. Do not upload the file to a public service, because that can expose it or tip off its owner.
2. **Where did it come from?** EID 11 for the file being written and EID 1 for it starting, including the parent and command line.
3. **Was a dump written?** EID 11 for new files from the same process, especially `.dmp`, although the extension is easily changed.
4. **Was the account elevated?** Security events 4624 and 4672 for `user01` around 18:03Z.
5. **Were credentials used afterwards?** New logons from `PC-01` to other hosts, and unusual logons by any account that had a session on it.
6. **Was LSASS protected?** Whether LSA protection (`RunAsPPL`) and Credential Guard were on, and whether EDR blocked or logged the same access.
7. **Is it approved?** A penetration test or a support tool covered by a change ticket.

## Decision

- [ ] **Close**
- [ ] **Monitor**
- [x] **Escalate** (provisional, exercise only)

Rationale: an unknown program in a user's Temp folder got read access to LSASS memory. If it is real, stolen credentials can be used within minutes, so this goes to Tier 2 / IR before the checks are finished.

- **Would close it:** the file is identified, signed, expected on that host and covered by a ticket.
- **Would raise it:** a dump file, a bad or unknown hash, or new logons from `PC-01` afterwards.

## Ticket note (paste-ready)

```
[EXERCISE - SYNTHETIC EVENT] On PC-01 at 2026-08-20 18:03:12 UTC,
not-a-real-tool.exe in user01's Temp folder opened lsass.exe with access 0x1010,
which allows reading its memory. Call trace includes an address with no known
module. Credential theft is possible but not confirmed. Escalating to Tier 2 / IR
now with file identity, dump files and later logons still open. Recommend IR
decide on isolating the host. No containment action taken.
```

## Follow-ups

- **Tuning:** allowlist security products by full path and signer, never by file name alone.
- **Expected noise:** the rule matches any mask that includes `0x0010` or `0x0040`, so it catches unusual combinations such as `0x1418`. It will also hit more security products than a fixed list would. How many is unknown until it runs on live data.
- **Credential resets:** wait for evidence that memory was read or credentials were used. If confirmed, cover every account with a session on the host, not only `user01`.

---
Analyst: none, worked exercise  
Date: 2026-12-27
