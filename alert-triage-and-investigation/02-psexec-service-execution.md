# Ticket 02: PsExec Service Execution on a Domain Controller (True Positive)

## 1. Initial Alert & Ticket

<img width="1920" height="1035" alt="Screenshot (80)" src="https://github.com/user-attachments/assets/4a812563-95d2-46d0-bbc3-17397dc628a4" />
<img width="1920" height="1035" alt="Screenshot (81)" src="https://github.com/user-attachments/assets/07835d7c-1662-4338-8831-d9d5e871799d" />

---

## 2. Detection Rule

The custom Sentinel analytics rule detecting PsExec service execution via Sysmon EID 1, enriched with the network logon (4624) behind it.

```kql
let psexec =
    Event
    | where ingestion_time() > ago(10m)
    | where Source == "Microsoft-Windows-Sysmon" and EventID == 1
    | parse EventData with * 'Name="Image">' Image '<' *
    | parse EventData with * 'Name="CommandLine">' CommandLine '<' *
    | parse EventData with * 'Name="ParentImage">' ParentImage '<' *
    | parse EventData with * 'Name="ParentCommandLine">' ParentCommandLine '<' *
    | parse EventData with * 'Name="ProcessGuid">' ProcessGuid '<' *
    | where Image endswith "PSEXESVC.exe"
    | extend HostName = tostring(split(Computer, ".")[0])
    | project PsexecTime = TimeGenerated, Computer, HostName, Image, CommandLine, ParentImage, ParentCommandLine, ProcessGuid;
let logons =
    SecurityEvent
    | where TimeGenerated > ago(1h)
    | where EventID == 4624 and LogonType == 3
    | project LogonTime = TimeGenerated, Computer,
              Account = strcat(TargetDomainName, "\\", TargetUserName),
              SourceIP = IpAddress, LogonType;
psexec
| join kind=inner logons on Computer
| where LogonTime between (PsexecTime - 2m .. PsexecTime + 30s)
| summarize arg_max(LogonTime, Account, SourceIP, LogonType)
    by PsexecTime, Computer, HostName, Image, CommandLine, ParentImage, ParentCommandLine, ProcessGuid
| project TimeGenerated = PsexecTime, HostName, Computer, Account, SourceIP, LogonType,
          Image, CommandLine, ParentImage, ParentCommandLine, ProcessGuid
| extend MitreTechniques = "T1021.002 (SMB/Windows Admin Shares), T1569.002 (Service Execution)"
```

---

## 3. Investigation

### 3.1a Find the triggering event
- **Looking for:** The Sysmon process creation event (EID 1) that fired the rule, to confirm PSEXESVC ran and get its process GUID.
- **Found:** `PSEXESVC.exe` created on DC-01 at `5:07:50` UTC, parent process `services.exe`. Process GUID `
{9b41a0fc-ffe6-6b2b-bd02-000000001600}`.

<details>
<summary>Show full KQL</summary>

```kql
Event
| where TimeGenerated between (datetime(2026-12-23 17:00) .. datetime(2026-12-23 18:00))
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| where Computer has "DC-01"
| parse EventData with * 'Name="Image">' Image '<' *
| parse EventData with * 'Name="ParentImage">' ParentImage '<' *
| parse EventData with * 'Name="ProcessGuid">' ProcessGuid '<' *
| where Image endswith "PSEXESVC.exe"
| project TimeGenerated, Computer, Image, ParentImage, ProcessGuid
```

</details>

<img width="1920" height="974" alt="Screenshot (82)" src="https://github.com/user-attachments/assets/78a8bb49-a721-4e38-961b-73f3d10d25e8" />

### 3.1b Confirm this is PsExec remote execution
- **Looking for:** Whether `PSEXESVC.exe` genuinely indicates PsExec lateral movement rather than something benign.
- **Found:** The binary is `C:\Windows\PSEXESVC.exe`, launched by `services.exe`. PsExec works by copying `PSEXESVC.exe` to the target and starting it as a Windows service, so a `services.exe` parent confirms this was remote service execution on the DC (T1569.002), not a local process. *(Read directly from the 3.1a result — no separate query needed.)*

---

### 3.2a Pivot off the GUID to find what was executed
- **Looking for:** The child processes spawned under PSEXESVC, because that is what was actually run on the domain controller.
- **Found:** `cmd.exe` spawned by PSEXESVC running `whoami & hostname & net group /domain & nltest /dclist:corp` — a chain of reconnaissance commands executed moments after landing.

<details>
<summary>Show full KQL</summary>

```kql
let PsexecGuid = "[PROCESS GUID]";
Event
| where TimeGenerated between (datetime(2026-12-23 17:00) .. datetime(2026-12-23 18:00))
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| where Computer has "DC-01"
| where EventData has PsexecGuid
| parse EventData with * 'Name="Image">' Image '<' *
| parse EventData with * 'Name="CommandLine">' CommandLine '<' *
| parse EventData with * 'Name="ParentImage">' ParentImage '<' *
| project TimeGenerated, Image, CommandLine, ParentImage
| sort by TimeGenerated asc
```

</details>

*[Screenshot: Sentinel result showing cmd.exe (parent PSEXESVC) with the recon command line]*

### 3.2b Trace the reconnaissance commands
- **Looking for:** The individual commands `cmd.exe` ran, to understand what the attacker was trying to learn.
- **Found:** Four discovery commands against the domain:
  - `whoami` — confirm the compromised identity (T1033)
  - `hostname` — confirm the host (T1082)
  - `net group /domain` — enumerate domain groups (T1069.002)
  - `nltest /dclist:corp` — enumerate domain controllers (T1018)

<details>
<summary>Show full KQL</summary>

```kql
Event
| where TimeGenerated between (datetime(2026-12-23 17:00) .. datetime(2026-12-23 18:00))
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| where Computer has "DC-01"
| parse EventData with * 'Name="Image">' Image '<' *
| parse EventData with * 'Name="CommandLine">' CommandLine '<' *
| parse EventData with * 'Name="ParentImage">' ParentImage '<' *
| where ParentImage endswith "cmd.exe"
| project TimeGenerated, Image, CommandLine, ParentImage
| sort by TimeGenerated asc
```

</details>

*[Screenshot: Sentinel result showing whoami / hostname / net / nltest spawned by cmd.exe]*

---

### 3.3 Checking follow-on activity
- **Looking for:** Any network connections (EID 3), file creations (EID 11) or DNS queries (EID 22) from the chain, because real intrusions usually download, drop or beacon out next.
- **Found:** No outbound network connections, file drops or DNS queries beyond the local domain lookups the recon commands make. The activity was confined to on-host reconnaissance. `[Confirm against your results.]`

<details>
<summary>Show full KQL</summary>

```kql
Event
| where TimeGenerated between (datetime(2026-12-23 17:00) .. datetime(2026-12-23 18:00))
| where Source == "Microsoft-Windows-Sysmon" and EventID in (1, 3, 11, 22)
| where Computer has "DC-01"
| extend Activity = case(
    EventID == 1,  "Process created",
    EventID == 3,  "Network connection",
    EventID == 11, "File created",
    EventID == 22, "DNS query",
    "Other")
| parse EventData with * 'Name="Image">' Image '<' *
| parse EventData with * 'Name="DestinationIp">' DestinationIp '<' *
| parse EventData with * 'Name="TargetFilename">' TargetFilename '<' *
| parse EventData with * 'Name="QueryName">' QueryName '<' *
| where Image has_any ("PSEXESVC", "cmd.exe", "whoami", "hostname", "net", "nltest")
| project TimeGenerated, Activity, Image, DestinationIp, TargetFilename, QueryName
| sort by TimeGenerated asc
```

</details>

*[Screenshot: Sentinel result for the follow-on activity query]*

---

### 3.4a Find the remote logon
- **Looking for:** The authentication event behind the PsExec connection, to see where it came from.
- **Found:** Security EID 4624 at `[TIME]` UTC: LogonType 3 (Network), account `CORP\Administrator`, source IP `192.168.252.20`.

<details>
<summary>Show full KQL</summary>

```kql
SecurityEvent
| where TimeGenerated between (datetime(2026-12-23 17:00) .. datetime(2026-12-23 18:00))
| where Computer has "DC-01"
| where EventID == 4624 and LogonType == 3
| project TimeGenerated, TargetAccount, IpAddress, LogonType, LogonProcessName
| sort by TimeGenerated asc
```

</details>

*[Screenshot: Sentinel result showing the 4624 Type 3 logon from 192.168.252.20]*

### 3.4b Assess the source
- **Looking for:** Whether that source is expected for administrative activity on a domain controller.
- **Found:** The logon came from `192.168.252.20` — CLIENT-01, a user workstation. Administrators manage DCs from a jump box or privileged access workstation, not from a user endpoint. A workstation authenticating to a domain controller over SMB and running PsExec is not legitimate administration; it is lateral movement. *(Read from the 3.4a result — no separate query needed.)*

---

## 4. Key Artifacts & IOCs

| Artifact | Value |
|---|---|
| Target host | `DC-01` (192.168.252.10) |
| Source host | `CLIENT-01` (192.168.252.20) |
| Account | `CORP\Administrator` |
| Technique | PsExec service execution (`C:\Windows\PSEXESVC.exe`) |
| Process GUID | `[PROCESS GUID]` |
| Parent process | `C:\Windows\System32\services.exe` |
| Commands executed | `whoami`, `hostname`, `net group /domain`, `nltest /dclist:corp` |
| Logon | Network logon (4624, type 3) from `192.168.252.20` |
| Follow-on activity | None beyond local recon `[confirm]` |
| Time of activity | `[TIME]` UTC |

Indicators are consistent with hands-on-keyboard lateral movement.

---

## 5. Conclusion

- **Verdict:** True Positive
- **Rule severity:** High
- **Framework mapping:** MITRE ATT&CK T1021.002 (SMB/Windows Admin Shares), T1569.002 (Service Execution); reconnaissance T1033, T1082, T1069.002, T1018
- **Summary:** A privileged account was used to remotely execute code on a domain controller from a user workstation via PsExec, immediately followed by domain group and domain controller enumeration. No change record or maintenance window accounts for the activity. The source, the target and the reconnaissance are all consistent with hands-on-keyboard lateral movement, not legitimate administration.
- **Recommended actions:**
  - Isolate CLIENT-01 and disable/reset the `CORP\Administrator` account.
  - Hunt for the same account and PSEXESVC on other hosts to scope the intrusion.
  - Restrict admin-share and PsExec use to tiered administrative hosts only.
  - Alert on PSEXESVC creation on domain controllers as a high-severity detection.

---

## 6. Ticket Documentation

*[Screenshot: the Jira ticket closed as True Positive with your closing comment]*

<details>
<summary>Closing comment (paste into Jira)</summary>

```
Verdict: True Positive — lateral movement to DC-01.

Timeline (UTC):
- [TIME] Network logon (4624 type 3) to DC-01 from 192.168.252.20 (CLIENT-01), CORP\Administrator
- [TIME] PSEXESVC.exe started on DC-01 (parent services.exe)
- [TIME] cmd.exe ran: whoami, hostname, net group /domain, nltest /dclist:corp

Findings:
- PsExec service execution on a domain controller, sourced from a user workstation.
- Privileged account used from an endpoint, not a jump box — no change record accounts for it.
- Immediate domain and DC enumeration (T1069.002, T1018).
- No outbound network, file drops or DNS observed beyond local recon.

Actions taken / recommended:
- Isolate CLIENT-01, disable and reset CORP\Administrator.
- Scope other hosts for the same account and PSEXESVC.
- Restrict admin-share/PsExec to tiered admin hosts; alert on PSEXESVC on DCs.

Escalated and closed in Sentinel as True Positive.
```

</details>
