# Investigation 01: Suspicious Encoded PowerShell Execution (False Positive)

## 1. Initial Alert & Ticket

<img width="1920" height="1038" alt="Screenshot (51)" src="https://github.com/user-attachments/assets/8b5a1a31-9660-4e14-a73d-9566cf09218b" />

- **Ticket:** `KAN-16`
- **Alert name:** Encoded PowerShell Executed on `DC-01` by `Administrator`
- **Severity:** Medium
- **Host:** `DC-01` (192.168.252.10)
- **Account:** `<CORP\Administrator>`
- **Time generated:** `2026-11-29 18:44`
  
---

## 2. Detection Rule

- **Rule Configuration:** Suspicious Encoded PowerShell Command Execution (Scheduled, every 5 minutes, 10-minute lookback)

```kql
Event
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| extend d = parse_xml(EventData).DataItem.EventData.Data
| mv-apply x = d on (summarize kv = make_bag(pack(tostring(x["@Name"]), tostring(x["#text"]))))
| extend Image = tostring(kv.Image),
         CommandLine = tostring(kv.CommandLine),
         ParentImage = tostring(kv.ParentImage),
         ProcessGuid = tostring(kv.ProcessGuid),
         User = tostring(kv.User)
| where Image has_any ("powershell.exe", "pwsh.exe")
| where CommandLine matches regex @"(?i)\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"
| extend HostName = tostring(split(Computer, ".")[0]),
         AccountName = tostring(split(User, "\\")[1]),
         AccountDomain = tostring(split(User, "\\")[0])
| project TimeGenerated, Computer, HostName, User, AccountName, AccountDomain, Image, ParentImage, CommandLine, ProcessGuid
```

---

## 3. Hypothesis

- If the encoded command was malicious, I expect to see a suspicious parent process (for example Office, a browser or WMI), outbound network connections or file drops from the same process, and a command that downloads, executes or hides something.
- If it was benign, I expect an interactive or known admin parent process, a read-only command, a logon from an expected source, and no follow-on activity.

---

## 4. Investigation

### 4.1 Find and decode the command

<img width="1582" height="886" alt="Screenshot (54)" src="https://github.com/user-attachments/assets/9df2fb10-7096-4b5a-b50e-c38bbf19a44e" />

The base64 string from the alert was decoded to see what actually ran.

<img width="1537" height="1034" alt="Screenshot (53)" src="https://github.com/user-attachments/assets/268644ed-9f71-4044-a65a-a05d77817c20" />

- **Decoded command:** `Get-ADComputer -Filter * | Select Name,OperatingSystem`

**Assessment:** Read-only query of AD computer objects. No download, execution, persistence or credential access.

### 4.2 Process chain

```kql
Event
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| where TimeGenerated between (datetime(2026-11-29 18:30:00) .. datetime(2026-11-29 19:00:00))
| where RenderedDescription contains "9b41a0fc-6f9e-6b0c-d201-000000001000"
| extend d = parse_xml(EventData).DataItem.EventData.Data
| mv-apply x = d on (summarize kv = make_bag(pack(tostring(x["@Name"]), tostring(x["#text"]))))
| project TimeGenerated, Computer,
          User = tostring(kv.User),
          Image = tostring(kv.Image),
          ParentImage = tostring(kv.ParentImage),
          IntegrityLevel = tostring(kv.IntegrityLevel),
          ProcessGuid = tostring(kv.ProcessGuid)
```

<img width="1852" height="826" alt="Screenshot (56)" src="https://github.com/user-attachments/assets/8f59e0a9-f61f-4cf2-a575-98bdca7fcdbe" />

- **Image:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- **Parent process:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

**Assessment:** The parent is another PowerShell process run by `CORP\Administrator` at High integrity, which fits an interactive admin console session. There's no Office, browser or WMI parent.

### 4.3 Follow-on activity

All Sysmon events tied to the alerted process (`ProcessGuid`) were reviewed.

```kql
Event
| where Source == "Microsoft-Windows-Sysmon"
| where TimeGenerated between (datetime(2026-11-29 18:30:00) .. datetime(2026-11-29 19:00:00))
| where RenderedDescription contains "9b41a0fc-6f9e-6b0c-d201-000000001000"
| extend d = parse_xml(EventData).DataItem.EventData.Data
| mv-apply x = d on (summarize kv = make_bag(pack(tostring(x["@Name"]), tostring(x["#text"]))))
| project TimeGenerated, EventID,
          TargetFilename = tostring(kv.TargetFilename),
          QueryName = tostring(kv.QueryName),
          QueryResults = tostring(kv.QueryResults),
          DestinationIp = tostring(kv.DestinationIp),
          DestinationPort = tostring(kv.DestinationPort)
| order by TimeGenerated asc
```

<img width="1856" height="824" alt="Screenshot (55)" src="https://github.com/user-attachments/assets/4a64e428-1b4b-4d76-af20-7b67203b7835" />

- **Network connections (Sysmon 3):** None logged for this process. The only Sysmon events tied to the `ProcessGuid` were process creation (1), file creation (11) and a DNS query (22).
- **File creation (Sysmon 11):** `C:\Users\Administrator\AppData\Local\Temp\__PSScriptPolicyTest_pnyy2ubc.b32.ps1`. This is a temporary file PowerShell creates at startup to test the script execution policy. It's routine and not a dropped payload.
- **DNS query (Sysmon 22):** `dc-01.corp.local`, resolving to `192.168.252.10` (DC-01 itself). This is expected, as the Active Directory cmdlet needs to locate a domain controller.
- **Child processes:** None. A child process would have appeared in this query with the alerted `ProcessGuid` as its parent.

**Assessment:** The process's activity was limited to startup behaviour and an internal lookup of the domain controller. No network connection events, payload drops or child processes were logged for this process, which supports the benign verdict.

### 4.4 Logon context

The administrator's logon session on `DC-01` was checked for logon type, source and timing.

```kql
SecurityEvent
| where EventID == 4624
| where Computer has "DC-01"
| where Account has "<account>"
| project TimeGenerated, Account, LogonType, IpAddress, WorkstationName
| order by TimeGenerated desc
```

![Logon event](images/08-logon-event.png)

- **Logon type:** `<type>`
- **Source:** `<IP / workstation>`
- **Assessment:** `<expected / unexpected>`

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
