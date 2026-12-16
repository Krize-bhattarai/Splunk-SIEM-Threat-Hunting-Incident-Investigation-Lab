# Splunk SIEM Threat Hunting & Log Analysis Lab

## Overview
## https://app.haxcamp.com/challenges/14-days-splunk-siem-challenge
Hands-on Splunk SIEM log analysis and threat-hunting via haxcamp, documentation covering 14 investigation scenarios across Windows, PowerShell, and authentication telemetry. The work focuses on writing Search Processing Language (SPL) queries, validating field extractions against `_raw`, tracing parent-child process execution, and reconstructing chronological timelines.

---

## Event IDs Analyzed

| Event ID | Log Source / Provider | Focus Area | What I Checked During Triage |
| :--- | :--- | :--- | :--- |
| **1** | Sysmon (`Microsoft-Windows-Sysmon/Operational`) | Process Create | Parent-child execution (`ParentImage`, `ParentCommandLine`, `ParentUser`) vs. spawned binary (`Image`, `CommandLine`) and hashes. |
| **3** | Sysmon (`Microsoft-Windows-Sysmon/Operational`) | Network Connection | Outbound/inbound network connections, destination IPs/ports, and initiating processes. |
| **11** | Sysmon (`Microsoft-Windows-Sysmon/Operational`) | File Create | Newly created files, staged archives, dropped scripts/binaries, and target file paths. |
| **13** | Sysmon (`Microsoft-Windows-Sysmon/Operational`) | Registry Value Set | Registry value modifications (`TargetObject`, `Details`) for persistence or configuration tampering. |
| **22** | Sysmon (`Microsoft-Windows-Sysmon/Operational`) | DNS Query | Queried domain names, query types, and processes generating DNS lookups. |
| **4657** | Windows Security | Registry Value Modified | Auditing changes to registry keys/values and the account/process making the change. |
| **4663** | Windows Security | An Attempt Was Made to Access an Object | File/object access attempts, access masks, and subject account context. |
| **4688** | Windows Security | Process Creation | Process creation events and command-line arguments alongside Sysmon telemetry. |
| **4104** | PowerShell (`Microsoft-Windows-PowerShell/Operational`) | Script Block Logging | Executed PowerShell code (`ScriptBlockText`), `CommandName`, and `HostApplication`. |

---

## Log Analysis & SPL Workflow

* **Scope & Time Filtering:** Narrowed searches by index and time range (`earliest` / `latest`) before transforming events.
* **Counting & Ranking:** Used `stats count by ...` and `sort -count` to spot high-volume activity or outliers.
* **Chronological Ordering:** Used `sort 0 _time` to order events from earliest to latest when tracing attack sequences.
* **Raw Log Verification (`_raw`):** Checked `_raw` text directly when fields were missing, inconsistent, or needed exact string confirmation.

### Sample SPL Queries

#### Sysmon Process Creation (`EventID=1`) & Parent-Child Chain
```spl
index=* EventID=1
| sort 0 _time
| table _time Computer ParentUser ParentImage ParentCommandLine Image CommandLine
```

 **Sysmon Network (EventID=3), File Create (EventID=11), Registry (EventID=13), and DNS (EventID=22)**
index=* EventID IN (3, 11, 13, 22)
| sort 0 _time
| table _time Computer EventID Image TargetFilename TargetObject QueryName DestinationIp DestinationPort

**Windows Security (EventID=4657, 4663, 4688) & PowerShell (EventID=4104)**
index=* EventID IN (4657, 4663, 4688, 4104)
| sort 0 _time
| table _time Computer EventID CommandName ObjectName NewProcessName ProcessCommandLine ScriptBlockText

**Authentication & Brute-Force vs. Follow-Up Login Timeline**
index=mumb_web01_auth "185.243.115.10"
| eval status=if(match(_raw, "(?i)failed"), "Failed", "Non-Failed")
| eval account=coalesce(user, Username)
| stats count earliest(_time) as first_seen latest(_time) as last_seen by status, account
| convert ctime(first_seen) ctime(last_seen)
| sort first_seen


14-Day Challenge Modules
Day 1: Introduction to Splunk SIEM

Day 2: Splunk SPL Queries

Day 3: PowerShell Download Activity

Day 4: Impair Defenses Investigation

Day 5: Web Protocols Investigation

Day 6: Lateral Movement Investigation

Day 7: Modify Registry Investigation

Day 8: System Service Discovery Investigation

Day 9: Archive via Utility Investigation

Day 10: Modify Registry Investigation

Day 11: Clear Windows Event Logs

Day 12: Log Enumeration Investigation

Day 13: System Information Discovery

Day 14: User Discovery Investigation

## Screenshots

<img width="1351" height="955" alt="splunk" src="https://github.com/user-attachments/assets/0fa3c865-3aab-49e4-92e3-c53a6d82d697" />

<img width="2530" height="699" alt="Screenshot 2026-12-17 075559" src="https://github.com/user-attachments/assets/e5a95b4a-f50c-42a7-be09-413c112682d9" />


