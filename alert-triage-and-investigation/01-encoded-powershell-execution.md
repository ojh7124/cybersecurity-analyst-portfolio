# Investigation 01: Suspicious Encoded PowerShell Execution (Benign Positive)

## 1. Initial Alert & Ticket

<img width="1920" height="1034" alt="Ticket" src="https://github.com/user-attachments/assets/88bb084a-1cd1-4765-aaa6-ae95d49c0d3d" />

---

## 2. Detection Rule
         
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

<details>
<summary>Show full KQL</summary>
         
```kql
Event
| where TimeGenerated between (datetime(2026-12-03 17:40) .. datetime(2026-12-03 17:55))
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| where Computer has "DC-01"
| where EventData has "9b41a0fc-ab07-6b11-0c01-000000001200"
| parse EventData with * 'Name="User">' User '<' *
| parse EventData with * 'Name="CommandLine">' CommandLine '<' *
| parse EventData with * 'Name="ParentCommandLine">' ParentCommandLine '<' *
| project TimeGenerated, Computer, User, CommandLine, ParentCommandLine
```

</details>

<img width="1810" height="824" alt="4 1a" src="https://github.com/user-attachments/assets/acfe3bec-dd54-475d-b8d9-e92d3ab916e8" />

### 3.1b Decode the command

<img width="1538" height="1034" alt="4 1b" src="https://github.com/user-attachments/assets/ddb291f5-ded6-46e1-a614-789de42823f8" />

---

### 3.2a Get the parent's GUID

<details>
<summary>Show full KQL</summary>
         
```kql
Event
| where TimeGenerated between (datetime(2026-12-03 17:40) .. datetime(2026-12-03 17:55))
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| where Computer has "DC-01"
| where EventData has "9b41a0fc-ab07-6b11-0c01-000000001200"
| parse EventData with * 'Name="ParentProcessGuid">' ParentProcessGuid '<' *
| project TimeGenerated, ParentProcessGuid
```

</details>

<img width="1810" height="824" alt="4 2a" src="https://github.com/user-attachments/assets/457e04f9-8499-4ffd-9dae-8976240dabc1" />

### 3.2b Pivot off the GUID to find the process chain 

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

<details>
<summary>Show full KQL</summary>

```kql
Event
| where TimeGenerated between (datetime(2026-12-03 17:46) .. datetime(2026-12-03 17:47))
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| where Computer has "DC-01"
| where EventData has "9b41a0fc-ab07-6b11-0c01-000000001200"
| parse EventData with * 'Name="LogonId">' LogonId '<' *
| project TimeGenerated, LogonId
```

</details>

<img width="1810" height="824" alt="4 4a" src="https://github.com/user-attachments/assets/cf41a745-0e05-440c-ba9a-7b4063cee7d5" />

### 3.4b Find the logon that created that session

<details>
<summary>Show full KQL</summary>

```kql
let SessionLogonId = "0x9755c";   // e.g. 0x5a3f21
SecurityEvent
| where TimeGenerated between (datetime(2026-12-03 00:00) .. datetime(2026-12-03 17:47))
| where Computer has "DC-01"
| where EventID == 4624
| where TargetLogonId == SessionLogonId
| project TimeGenerated, TargetAccount, LogonType, LogonTypeName, IpAddress, WorkstationName, LogonProcessName, AuthenticationPackageName
```

</details>

<img width="1810" height="824" alt="4 4b" src="https://github.com/user-attachments/assets/9a8d04a3-d3b9-45d0-8df5-9e65a3a5c7ab" />

---

## 5. Key Artifacts & IOCs

| Artifact | Value |
|---|---|
| Host | `DC-01` (192.168.252.10) |
| Account | `<DOMAIN\account>` |
| Process | `<powershell.exe path>` |
| Parent process | `<ParentImage>` |
| Decoded command | `Get-ADComputer -Filter * \| Select Name,OperatingSystem` |
| Follow-on activity | `<none observed>` |
| Time of activity | `<timestamp>` |

No malicious indicators were identified.

---

## 6. Conclusion

- **Verdict:** False Positive (benign administrative activity)
- **Rule severity:** Medium
- **Framework mapping:** MITRE ATT&CK T1059.001 (PowerShell), T1027.010 (Command Obfuscation)
- **Summary:** The rule correctly detected encoded PowerShell on a high-value asset, but the activity was an authorised, read-only AD query by an administrator, with no suspicious parent process and no follow-on activity.
- **Tuning recommendations:**
  - Exclude the known administrator account and approved script path or hash for this host, rather than disabling the rule.
  - Keep the rule at full sensitivity for non-admin accounts and for non-DC hosts.
  - Consider enabling PowerShell script block logging (event 4104) so decoded commands are visible directly in the alert.

---

## 7. Ticket Documentation

The ticket was updated with the full investigation notes and closed with the final verdict.

![Final Jira ticket documentation](images/09-jira-ticket-
