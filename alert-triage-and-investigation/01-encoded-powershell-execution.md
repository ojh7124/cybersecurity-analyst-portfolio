# Investigation 01: Suspicious Encoded PowerShell Execution (Benign Positive)

## 1. Initial Alert & Ticket
<img width="1920" height="1034" alt="Ticket" src="https://github.com/user-attachments/assets/88bb084a-1cd1-4765-aaa6-ae95d49c0d3d" />

---

## 2. Detection Rule

The custom Sentinel analytics rule detecting encoded PowerShell via Sysmon EID 1.

```kql
Event
| where ingestion_time() > ago(5m)
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| extend d = parse_xml(EventData).DataItem.EventData.Data
| mv-apply x = d on (summarize kv = make_bag(pack(tostring(x["@Name"]), tostring(x["#text"]))))
| extend Image = tostring(kv.Image),
         CommandLine = tostring(kv.CommandLine),
         ParentImage = tostring(kv.ParentImage),
         ParentCommandLine = tostring(kv.ParentCommandLine),
         ProcessGuid = tostring(kv.ProcessGuid),
         ProcessId = tostring(kv.ProcessId),
         User = tostring(kv.User),
         LogonId = tolower(tostring(kv.LogonId)),
         IntegrityLevel = tostring(kv.IntegrityLevel),
         SHA256 = extract(@"SHA256=([A-Fa-f0-9]{64})", 1, tostring(kv.Hashes))
| where Image has_any ("powershell.exe", "pwsh.exe")
| where CommandLine matches regex @"(?i)\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"
| extend HostName = tostring(split(Computer, ".")[0]),
         AccountName = tostring(split(User, "\\")[1]),
         AccountDomain = tostring(split(User, "\\")[0])
| join kind=leftouter (
    SecurityEvent
    | where EventID == 4624
    | extend LogonId = tolower(TargetLogonId)
    | summarize arg_max(TimeGenerated, IpAddress, LogonType) by Computer, LogonId
  ) on Computer, LogonId
| extend SourceIP = iff(isempty(IpAddress) or IpAddress == "-", "None (local logon)", IpAddress),
         LogonType = iff(isempty(tostring(LogonType)), "Unknown", tostring(LogonType))
| extend MitreTechniques = "T1059.001 (PowerShell), T1027.010 (Command Obfuscation)"
| project TimeGenerated, Computer, HostName, User, AccountName, AccountDomain,
          SourceIP, LogonType, IntegrityLevel, Image, ProcessId,
          CommandLine, ParentImage, ParentCommandLine, SHA256, ProcessGuid, MitreTechniques
```

---

## 3. Investigation

### 3.1a Find the encoded command
- **Looking for:** The Sysmon process creation event (EID 1) for the alert, to get the full encoded command line.
- **Found:** One event at 17:46:47 UTC: `CORP\Administrator` ran `powershell.exe -NoProfile -EncodedCommand` on DC-01.
<img width="1810" height="824" alt="4 1a" src="https://github.com/user-attachments/assets/acfe3bec-dd54-475d-b8d9-e92d3ab916e8" />

### 3.1b Decode the command
- **Looking for:** What the Base64 string actually runs, because encoding hides the command's intent and attackers use it to evade detection.
- **Found:** `Get-CimInstance Win32_OperatingSystem | Select CSName,Caption,Version`, a read-only system information query (T1082).
<img width="1538" height="1034" alt="4 1b" src="https://github.com/user-attachments/assets/ddb291f5-ded6-46e1-a614-789de42823f8" />

---

### 3.2a Get the parent process GUID
- **Looking for:** The parent process GUID, because it's the unique ID needed to trace exactly which process launched the encoded command.
- **Found:** Parent GUID `{9b41a0fc-aab0-6b11-0201-000000001200}`.
<img width="1810" height="824" alt="4 2a" src="https://github.com/user-attachments/assets/457e04f9-8499-4ffd-9dae-8976240dabc1" />

### 3.2b Pivot off the GUID to find the process chain 
- **Looking for:** What launched the parent PowerShell, and anything else run from it, because a suspicious parent (e.g. Word, a script host or a web server) would point to compromise.
- **Found:** `explorer.exe → powershell.exe → powershell.exe -EncodedCommand`. PowerShell was opened manually by the user, and nothing else was spawned.

<details>
<summary>Show full KQL</summary>
         
```kql
let ParentGuid = "9b41a0fc-aab0-6b11-0201-000000001200";
Event
| where TimeGenerated between (datetime(2026-12-03 00:00) .. datetime(2026-12-03 18:00))
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| where Computer has "DC-01"
| where EventData has ParentGuid
| parse EventData with * 'Name="ProcessGuid">' ProcessGuid '<' *
| parse EventData with * 'Name="Image">' Image '<' *
| parse EventData with * 'Name="CommandLine">' CommandLine '<' *
| parse EventData with * 'Name="ParentImage">' ParentImage '<' *
| parse EventData with * 'Name="User">' User '<' *
| project TimeGenerated, User, ParentImage, Image, CommandLine, ProcessGuid
| sort by TimeGenerated asc
```

</details>

<img width="1810" height="824" alt="4 2b" src="https://github.com/user-attachments/assets/0996e426-1776-4613-a3b8-6039a2cee600" />

---

### 3.3 Checking follow-on activity
- **Looking for:** Any child processes (EID 1), network connections (EID 3), file creations (EID 11) or DNS queries (EID 22) from the encoded process, because malicious PowerShell usually downloads, drops or launches something next.
- **Found:** No child processes, network connections or DNS queries. The only file created was `__PSScriptPolicyTest_oe0seo2a.l2s.ps1`, which PowerShell creates on every startup.

<details>
<summary>Show full KQL</summary>

```kql
let EncodedGuid = "9b41a0fc-ab07-6b11-0c01-000000001200";
Event
| where TimeGenerated between (datetime(2026-12-03 17:46) .. datetime(2026-12-03 18:15))
| where Source == "Microsoft-Windows-Sysmon" and EventID in (1, 3, 11, 22)
| where Computer has "DC-01"
| where EventData has EncodedGuid
| extend Activity = case(
    EventID == 1,  "Process created",
    EventID == 3,  "Network connection",
    EventID == 11, "File created",
    EventID == 22, "DNS query",
    "Other")
| parse EventData with * 'Name="Image">' Image '<' *
| parse EventData with * 'Name="CommandLine">' CommandLine '<' *
| parse EventData with * 'Name="DestinationIp">' DestinationIp '<' *
| parse EventData with * 'Name="DestinationPort">' DestinationPort '<' *
| parse EventData with * 'Name="TargetFilename">' TargetFilename '<' *
| parse EventData with * 'Name="QueryName">' QueryName '<' *
| project TimeGenerated, Activity, Image, CommandLine, DestinationIp, DestinationPort, TargetFilename, QueryName
| sort by TimeGenerated asc
<img width="1810" height="824" alt="4 3" src="https://github.com/user-attachments/assets/f7bcda4f-a35b-48c5-a1ca-9ae5e0a30438" />
```

</details>

<img width="1810" height="824" alt="4 3" src="https://github.com/user-attachments/assets/96ae9ccd-549a-4050-8e42-30d1452f956c" />

---

### 3.4a Get the LogonId from the encoded process
- **Looking for:** The logon session ID the encoded process ran under, because it links the process to the logon that created it.
- **Found:** LogonId `0x9755c`.
<img width="1810" height="824" alt="4 4a" src="https://github.com/user-attachments/assets/cf41a745-0e05-440c-ba9a-7b4063cee7d5" />

### 3.4b Find the logon that created that session
- **Looking for:** How that session was created, because a remote logon (RDP or network) to a DC would be far more suspicious than someone at the console.
- **Found:** Security EID 4624 at 17:35:34 UTC: LogonType 2 (Interactive), User32, 127.0.0.1. This was an interactive console logon with no remote source.
<img width="1810" height="824" alt="Screenshot (72)" src="https://github.com/user-attachments/assets/d0c33b4b-2941-4597-a344-038b7f2d42b2" />

---

## 4. Key Artifacts & IOCs

| Artifact | Value |
|---|---|
| Host | `DC-01` (192.168.252.10) |
| Account | `CORP\Administrator` |
| Process | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Process GUID | `{9b41a0fc-ab07-6b11-0c01-000000001200}` |
| Parent process | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (launched by `explorer.exe`) |
| Decoded command | `Get-CimInstance Win32_OperatingSystem \| Select CSName,Caption,Version` |
| Logon session | `0x9755c`, interactive console logon (4624, type 2) at 17:35:34 UTC |
| Follow-on activity | None observed (only `__PSScriptPolicyTest_oe0seo2a.l2s.ps1`, expected PowerShell behaviour) |
| Time of activity | 2026-12-03 17:46:47 UTC |

No malicious indicators (IOCs) were identified.

---

## 5. Conclusion

- **Verdict:** Benign Positive
- **Rule severity:** Medium
- **Framework mapping:** MITRE ATT&CK T1059.001 (PowerShell), T1027.010 (Command Obfuscation)
- **Summary:** The rule correctly detected encoded PowerShell on a high-value asset, but the activity was an authorised, read-only system information query by an administrator, with no suspicious parent process and no follow-on activity.
- **Recommendations:** Use named admin accounts and enable Script Block Logging (4104).

---

## 6. Ticket Documentation

<img width="1920" height="1036" alt="Screenshot (70)" src="https://github.com/user-attachments/assets/c47f9d64-ff57-4a2c-bb0a-2a695e78270a" />

