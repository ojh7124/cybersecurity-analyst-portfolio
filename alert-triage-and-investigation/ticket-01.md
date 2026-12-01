# Investigation 01: Suspicious Encoded PowerShell Execution (False Positive)

## 1. Initial Alert & Ticket

<img width="1920" height="1038" alt="Screenshot (51)" src="https://github.com/user-attachments/assets/8b5a1a31-9660-4e14-a73d-9566cf09218b" />

- **Ticket:** `KAN-16`
- **Alert name:** Encoded PowerShell Executed on `DC-01` by `Administrator`
- **Severity:** Medium
- **Host:** `DC-01` (192.168.252.10)
- **Account:** `<CORP\Administrator>`
- **Time generated:** `2026-11-29 18:44`

<img width="1920" height="976" alt="Screenshot (52)" src="https://github.com/user-attachments/assets/27250731-5cd0-41aa-936b-84474c7b2941" />

---

## 2. Detection Rule & Test Scenario

**Rule:** Suspicious Encoded PowerShell Command Execution (Scheduled, every 5 minutes, 10-minute lookback)
**MITRE ATT&CK:** T1059.001 (Command and Scripting Interpreter: PowerShell), T1027.010 (Obfuscated Files or Information: Command Obfuscation)

![Analytics rule configuration](images/03-analytics-rule.png)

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

**Test scenario:** To simulate a realistic false positive, an administrator-style inventory script was run in encoded form on `DC-01`.

```powershell
$cmd = 'Get-ADComputer -Filter * | Select Name,OperatingSystem'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -EncodedCommand $enc
```

![Test command executed on DC-01](images/04-trigger-command.png)

---

## 3. Hypothesis

- If the encoded command was malicious, I expect to see a suspicious parent process (for example Office, a browser or WMI), outbound network connections or file drops from the same process, and a command that downloads, executes or hides something.
- If it was benign, I expect an interactive or known admin parent process, a read-only command, a logon from an expected source, and no follow-on activity.

---

## 4. Investigation

### 4.1 Decode the command

The base64 string from the alert was decoded to see what actually ran.

![Decoded command](images/05-decoded-command.png)

- **Decoded command:** `Get-ADComputer -Filter * | Select Name,OperatingSystem`
- **Assessment:** Read-only query of AD computer objects. No download, execution, persistence or credential access.

### 4.2 Process chain

- **Image:** `<powershell.exe path>`
- **Parent process:** `<ParentImage>`
- **Assessment:** `<expected for an interactive admin session / unexpected>`

![Sysmon process creation event](images/06-sysmon-process-creation.png)

### 4.3 Follow-on activity

All Sysmon events tied to the alerted process (`ProcessGuid`) were reviewed.

```kql
Event
| where Source == "Microsoft-Windows-Sysmon"
| where TimeGenerated > ago(1h)
| where RenderedDescription has "<ProcessGuid>"
| project TimeGenerated, EventID, RenderedDescription
| order by TimeGenerated asc
```

![Events for the alerted process](images/07-process-guid-events.png)

- **Network connections (Sysmon 3):** `<none / list>`
- **File creation (Sysmon 11):** `<none / list>`
- **Child processes:** `<none / list>`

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
