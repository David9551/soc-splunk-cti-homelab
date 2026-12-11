# SOC + OSINT + CTI Home Lab

This project documents my home built Security Operations Center (SOC) and Cyber Threat Intelligence (CTI) lab designed to simulate real-world attacks, collect endpoint telemetry in Splunk, map adversary behavior to MITRE ATT&CK and contextualize findings with open source threat intelligence.


## Lab Architecture

The environment runs on VMware Workstation inside an isolated host-only network (`VMnet3`, `192.168.10.0/24`) with NAT disabled on active machines to prevent unintended traffic or background OS updates. Windows Security, System, and Sysmon logs are forwarded from the target endpoints to the Splunk server for centralized detection and analysis.

| Hostname | Role | IP Address | Notes |
| :--- | :--- | :--- | :--- |
| **Win10-2** | Splunk Server | `192.168.10.101` | Log aggregation and SPL queries |
| **Win10-1** | Target Endpoint | `192.168.10.100` | Sysmon & Windows Event Logs forwarded |
| **Kali** | Attacker Machine | `192.168.10.50` | Static `eth1` interface |
| **dc-1** | Domain Controller | `192.168.10.10` | Active Directory (kernel.com) |

```mermaid
 flowchart LR
    Kali["Kali (192.168.10.50)<br/>Attacker"] -->|Attacks & Scans| Win10_1["Win10-1 (192.168.10.100)<br/>Target Endpoint"]
    Kali -->|Kerberoasting| DC1["dc-1 (192.168.10.10)<br/>Domain Controller (kernel.com)"]
    Win10_1 -->|Port Scan| DC1
    Win10_1 -->|Sysmon, Security & System Logs| Win10_2["Win10-2 (192.168.10.101)<br/>Splunk SIEM"]
    DC1 -->|Security Logs| Win10_2
```

## SIEM Detection Dashboard

Before you start reading the full scenarios, here's the Splunk dashboard showing the logs, Event IDs, and Sysmon events I captured using the rules I built in the `detections/` folder:

<img src="screenshots/splunk-dashboard.png" alt="Splunk Detection Dashboard" width="100%">

---

## Scenario 1: SMB Enumeration & Password Guessing

### Action & Detection

To simulate an attacker probing an internal workstation with weak endpoint hardening, the engagement began with service discovery from the Kali machine against `Win10-1` (`192.168.10.100`). Running an `nmap` version scan identified open RPC (`135/TCP`), NetBIOS (`139/TCP`), and SMB (`445/TCP`) services, confirming an exposed authentication surface.

```bash
nmap -sV 192.168.10.100
```

<img src="screenshots/s1-01-kali-nmap.jpg" alt="Nmap Port Scan on Win10-1" width="100%">

Next, targeting the exposed SMB service, a dictionary based password guessing attack was executed against a local privileged support account (`helpdesk`) that lacked account lockout enforcement and relied on a common leaked password. To simulate a realistic online SMB attack without overwhelming the service with offline-scale wordlists, the top 5,000 passwords from `rockyou.txt` were extracted and passed to `NetExec` (`nxc`) using local authentication. After generating a burst of failed logon attempts, the attack successfully compromised the account.

```bash
head -n 5000 /usr/share/wordlists/rockyou.txt > /tmp/rockyou_5k.txt
nxc smb 192.168.10.100 -u helpdesk -p /tmp/rockyou_5k.txt --local-auth --timeout 5 --ignore-pw-decoding
```

<img src="screenshots/s1-02-kali-nxc-start.jpg" alt="NetExec SMB Password Guessing Start" width="100%">

<img src="screenshots/s1-03-kali-nxc-success-hd.jpg" alt="NetExec SMB Account Compromised" width="100%">

On the defensive side, each failed SMB attempt triggers Windows Security **Event ID 4625** (`An account failed to log on`) with a Logon Type 3 - a Network logon, followed by **Event ID 4624** (`An account was successfully logged on`) once the valid password is guessed. Correlating both event IDs in Splunk filtered by the attacking IP (`192.168.10.50`) and target account (`helpdesk`) surfaces **3,504** failed attempts followed by **1** successful logon on `win10-1`, occurring just 41 milliseconds after the final failure (`8:23:21.739 PM` → `8:23:21.780 PM`).

```spl
index=* (EventCode=4625 OR EventCode=4624) "192.168.10.50" "helpdesk"
| stats count by EventCode, host
```
**Note:** `index=*` was used here for quick hunting. In production, use a dedicated index (like `index=windows` or `index=endpoint`, depending on the organization) instead of `index=main` to save time and resources.

<img src="screenshots/s1-04-splunk-stats.png" alt="Splunk 4625 and 4624 Stats" width="100%">

<img src="screenshots/s1-05-splunk-raw-event.png" alt="Splunk Raw Event 4625 Failure" width="100%">

<img src="screenshots/s1-06-splunk-4624-success.png" alt="Splunk Raw Event 4624 Success" width="100%">

### Detection Engineering (Generic Alert Rule)

The following SPL rule detects any remote source exceeding 20 failed logon attempts (4625) followed by at least one successful authentication (4624) within the same 5-minute window, avoiding false positives from unrelated failures spread across hours or days. 
This threshold is tunable: the 5 minute value reflects this lab's observed attack duration and should be adjusted against real baseline traffic in production.
- **Note:** The rule I created, with a 5 minute window catches fast brute force, but a slow password spray can slip under it. In a real SOC environment, I'd add another rule that counts failed logins over a full day (to catch slow attackers) and turn on automatic account lockout after a few wrong passwords.
```spl
index=main (EventCode=4625 OR EventCode=4624) Source_Network_Address!="-"
| bin _time span=5m
| stats count(eval(EventCode=4625)) as failed_logons, count(eval(EventCode=4624)) as successful_logons by Source_Network_Address, host, _time
| where failed_logons > 20 AND successful_logons >= 1
```
- **Detection Rule:** [detections/s1-smb-bruteforce.spl](detections/s1-smb-bruteforce.spl)

<img src="screenshots/s1-07-splunk-alert-rule.png" alt="Splunk Generic Brute Force Alert Rule" width="100%">

### MITRE ATT&CK Mapping

This scenario spans **Network Service Discovery** (`T1046`) during initial enumeration, followed by **Credential Access** (`TA0006`) via [Brute Force: Password Guessing (`T1110.001`)](https://attack.mitre.org/techniques/T1110/001/). Effective mitigations include enforcing account lockout thresholds (`M1036`), enabling multi-factor authentication (`M1032`), and applying strong password and breached-password policies (`M1027`) across local and domain accounts.

### OSINT & CTI Context

In real world operations, this technique was used by the [S0453 Pony](https://attack.mitre.org/software/S0453/) infostealer that collects a list of local accounts on the target's computer and uses a small dictionary of common passwords against them.
When checking the password with the popular [Have I Been Pwned](https://haveibeenpwned.com/Passwords) site, I found that the password was really insecure, it was seen in millions of data breaches.

<img src="screenshots/s1-08-osint-hibp.png" alt="Have I Been Pwned Password Check" width="100%">

### Incident Response & Containment

Once this alert triggers in a live SOC environment, the analyst executes three immediate containment and triage steps:
1. **Endpoint Isolation:** Network-isolate `Win10-1` to prevent lateral movement or post-exploitation activity over SMB.
2. **Credential Reset:** Disable or reset the compromised `helpdesk` account and audit other endpoints for shared local credentials.
3. **Post-Compromise Triage:** Review Sysmon process creation logs (`Event ID 1`) immediately following the `4624` timestamp (`8:23:21 PM`) to verify whether commands or payloads were executed after authentication.

---

## Scenario 2: Persistence & Privilege Escalation (Local Backdoor Account)

### Action & Detection


After successfully finding the password, I connected to `Win10-1` (`192.168.10.100`) from Kali (`192.168.10.50`) over SMB (port 445) using `impacket-smbexec` as the `helpdesk` account. To simulate a common enterprise misconfiguration where Remote UAC is disabled for remote IT management (`LocalAccountTokenFilterPolicy = 1`), `helpdesk` was able to execute commands remotely as `NT AUTHORITY\SYSTEM`. From there, I created a persistent local backdoor account (`svc_backup`) and added it to the local `Administrators` group.
```bash
impacket-smbexec WIN10-1/helpdesk:<PASSWORD>@192.168.10.100
net user svc_backup <PASSWORD> /add
net localgroup Administrators svc_backup /add
```

<img src="screenshots/s2-01-kali-backdoor-user.png" alt="Kali smbexec backdoor creation" width="100%">

In Splunk (`WinEventLog:Security`), I found that the adversary created a new local user named `svc_backup` (`EventCode=4720`) and added it to the local `Administrators` group (`EventCode=4732`) under the `WIN10-1$` (`SYSTEM`) account, indicating remote service execution. 
```spl
index=main host="win10-1" (EventCode=4720 OR EventCode=4732)
| table _time, EventCode, Account_Name, Group_Name, Account_Domain
```

<img src="screenshots/s2-02-splunk-account-events.png" alt="Splunk 4720 and 4732 events" width="100%">

While Windows Security logs (`4720`/`4732`) confirm **what** happened, **Sysmon (`Event ID 1`)** provides the execution context (**how** it happened). By extracting fields from the raw Sysmon XML logs using `rex`, I uncovered the exact commands executed along with the full `smbexec` process chain (`services.exe -> cmd.exe -> net.exe -> net1.exe`) and the temporary `.bat` scripts dropped in `C:\Windows\Temp` (which also generate **Sysmon Event ID 11** file-creation events):

```spl
index=main host="win10-1" sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "<EventID>1</EventID>" "svc_backup"
| rex "<Data Name='User'>(?<User>[^<]+)</Data>"
| rex "<Data Name='ParentImage'>(?<ParentImage>[^<]+)</Data>"
| rex "<Data Name='Image'>(?<Image>[^<]+)</Data>"
| rex "<Data Name='CommandLine'>(?<CommandLine>[^<]+)</Data>"
| table _time, User, ParentImage, Image, CommandLine
```

<img src="screenshots/s2-03-splunk-sysmon-process.png" alt="Splunk Sysmon EventID 1 process chain" width="100%">



### Detection Engineering

The following SPL rule detects local account creation (`EventCode=4720`) and privilege escalation into the local `Administrators` group (`EventCode=4732`) within a 5 minute window per host, alerting whenever at least one admin group addition occurs:
- **Detection Rule:** [detections/s2-local-admin-persistence.spl](detections/s2-local-admin-persistence.spl)
> **Note:** In a real-world attack, an adversary might wait hours or days between creating an account (`4720`) and escalating it (`4732`), or escalate an existing dormant account. Because this rule triggers on `admin_additions >= 1` regardless of `users_created`, it still catches delayed privilege escalation.
> 
<img src="screenshots/s2-04-splunk-alert-rule.png" alt="Splunk local admin persistence alert" width="100%">

### MITRE ATT&CK Mapping
This scenario covers three MITRE ATT&CK techniques:

- **Lateral Movement - [T1021.002 (Remote Services: SMB/Windows Admin Shares)](https://attack.mitre.org/techniques/T1021/002/):** Connected remotely to `Win10-1` over SMB using `impacket-smbexec` with `NT AUTHORITY\SYSTEM` execution.
    - **Mitigations:** `M1026` (Privileged Account Management - enforce Remote UAC by keeping `LocalAccountTokenFilterPolicy = 0`) and `M1037` (Filter Network Traffic - restrict SMB access via host firewall).

- **Persistence - [T1136.001 (Create Account: Local Account)](https://attack.mitre.org/techniques/T1136/001/):** Created a new local backdoor account (`svc_backup`) via `net user /add` to maintain persistent access.
    - **Mitigations:** `M1026` (Privileged Account Management - restrict which accounts can create users and avoid leaving standard support accounts like `helpdesk` in local `Administrators`).

- **Persistence / Privilege Escalation - [T1098 (Account Manipulation)](https://attack.mitre.org/techniques/T1098/):** Added `svc_backup` to the local `Administrators` group via `net localgroup Administrators /add` to elevate privileges.
    - **Mitigations:** `M1018` (User Account Management - enforce least privilege so standard accounts cannot modify group memberships) and `M1028` (Operating System Configuration - harden OS settings and restrict unnecessary SMB exposure).

### OSINT & CTI Context
While researching real-world TTPs, I found two CISA advisories documenting the exact same behavior simulated in this lab:

- **Medusa Ransomware ([CISA AA25-071A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a)):** Operators used the exact same built-in commands (`net user ... /add` and `net localgroup administrators ... /add`) to create a temporary local administrator account (`vmadmin`) for persistence during their operations, before deleting it afterward to cover their tracks, highlighting why real time SIEM logging is critical.
- **Account Masquerading ([CISA Alert TA18-074A](https://www.cisa.gov/news-events/alerts/2018/03/15/russian-government-cyber-activity-targeting-energy-and-other-critical-infrastructure-sectors)):** Threat actors created a local administrator account named `MS_BACKUP` to blend in with legitimate backup services, mirroring the `svc_backup` naming technique used in this scenario.

* **LOLBAS Analysis (`cmd.exe`):** Following the **Sysmon Event ID 1** chain where `services.exe` spawned `cmd.exe` to run the temporary `.bat` script, I checked `cmd.exe` in
**[LOLBAS](https://lolbas-project.github.io/lolbas/Binaries/Cmd/)** (a catalog of legitimate Windows binaries abused in Living-off-the-Land attacks). This confirmed its abuse as a
**[Windows Command Shell (`T1059.003`)](https://attack.mitre.org/techniques/T1059/003/)** to run scripts without dropping malware, which should be mitigated via
**[Execution Prevention (`M1038`)](https://attack.mitre.org/mitigations/M1038/)** (AppLocker/WDAC).

### Incident Response & Containment

Once this alert triggers in a live SOC environment, the analyst executes four immediate containment and remediation steps:

- **Backdoor Account Removal:** Disable and delete the unauthorized `svc_backup` account (`net user svc_backup /delete`) on `Win10-1`, and audit other endpoints for any newly created local admin accounts.
- **Registry Hardening & Credential Reset:** Restore Remote UAC protection by setting `LocalAccountTokenFilterPolicy` back to `0` (or deleting the key), and reset the compromised `helpdesk` password.
- **Least Privilege Enforcement:** Remove standard support accounts like `helpdesk` from the local `Administrators` group and restrict local admin group modifications via Local Security Policy / GPO.
- **Artifact Cleanup & Log Triage:** Check `C:\Windows\Temp` for leftover temporary `.bat` files created by `impacket-smbexec` and remove them, then review logon (`4624`) and Sysmon (`Event ID 1`) logs to ensure `svc_backup` was not used for further activity.


## Scenario 3: Obfuscated PowerShell Execution (Post-Exploitation)

### Action & Detection

After successfully creating the `svc_backup` backdoor account in **Scenario 2**, I wanted to test whether PowerShell commands could be executed without being flagged by security tools.

In real-world environments, antivirus and other security products often scan command-line arguments for suspicious keywords, such as `password` or known attack tool names. To evade this, an adversary **encodes** the command in Base64 so it does not appear as plain, readable text, avoiding simple keyword based detection.

First, as a demonstration, I encoded a basic `Get-Process` command (printing the first 5 running processes) and executed it remotely through the `svc_backup` account using `impacket-smbexec`:

```bash
echo -n 'Get-Process | Select-Object -First 5' | iconv -t UTF-16LE | base64 -w 0
```

![Encoding the command to Base64 on Kali](screenshots/s3-01-kali-encode-command.jfif)

Then, I connected to `Win10-1` as `svc_backup` via `impacket-smbexec` and launched the encoded command.

```bash
impacket-smbexec WIN10-1/svc_backup:<password>@192.168.10.100
```

```powershell
powershell -enc RwBlAHQALQBQAHIAbwBjAGUAcwBzACAAfAAgAFMAZQBsAGUAYwB0AC0ATwBiAGoAZQBjAHQAIAAtAEYAaQByAHMAdAAgADUA
```

![Successful execution via smbexec as svc_backup](screenshots/s3-02-kali-encoded-powershell.png)

While this technique can evade basic, keyword-based antivirus detection, it does not evade proper endpoint telemetry. As shown below, Sysmon logs the `-EncodedCommand` flag itself as part of the process command line - meaning a SOC with Sysmon and SIEM visibility flags this activity immediately, regardless of what the decoded payload actually does.

![Sysmon Event ID 1 showing the encoded PowerShell execution](screenshots/s3-03-splunk-powershell-sysmon.png)

### Detection Engineering

Building a clean detection rule for Sysmon in this lab required solving two telemetry challenges:
- **Sourcetype & XML Parsing:** Searching `EventCode=1` initially matched unrelated Windows `System` logs, and `XmlWinEventLog` Sysmon events do not auto extract fields like `Image` or `CommandLine`, requiring explicit filtering on `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` and dynamic extraction via `rex field=_raw`.
- **Reducing Wrapper Noise:** Searching for `"-enc"` as free text initially returned wrapper `cmd.exe` processes (from `smbexec` writing temporary `.bat` files and `ParentCommandLine`). Filtering `Image` with a case-insensitive regex for `powershell.exe` eliminated those false positives.
- **Tuning Flag Abbreviations:** `-e\w*` triggered false positives on `-ExecutionPolicy` (`dc-1`). Narrowing to `(?i)\s-(e|en\w*)\s` removes that noise, which is crucial in production, where GPOs run `-ExecutionPolicy` constantly and cause alert fatigue.

 The final generic rule alerts on any `powershell.exe` process launched with the `-enc` flag across any host:

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "<EventID>1</EventID>"
| rex field=_raw "Name='Image'>(?<Image>[^<]+)</Data>"
| rex field=_raw "Name='CommandLine'>(?<CommandLine>[^<]+)</Data>"
| where match(Image, "(?i)powershell\.exe") AND match(CommandLine, "(?i)\s-(e|en\w*)\s")
| table _time, host, Image, CommandLine
```
<img src="screenshots/s3-04-splunk-detection-rule.png" alt="Splunk encoded PowerShell detection rule" width="100%">

- **Detection Rule:** [detections/s3-powershell-encoded.spl](detections/s3-powershell-encoded.spl)

### MITRE ATT&CK Mapping

- **Execution - [T1059.001 (Command and Scripting Interpreter: PowerShell)](https://attack.mitre.org/techniques/T1059/001/):** Abused native `powershell.exe` to enumerate running processes (`Get-Process`) without dropping external binaries onto disk (Living-off-the-Land).
    - **Mitigations:** `M1049` (Antivirus/Antimalware - leverage AMSI to inspect decoded scripts in memory) and `M1042` (Disable or Remove Feature or Program - enforce Constrained Language Mode or AppLocker).

- **Defense Evasion - [T1027.010 (Obfuscated Files or Information: Command Obfuscation)](https://attack.mitre.org/techniques/T1027/010/):** Encoded the command in UTF-16LE Base64 (`-enc`) to hide the plaintext payload from basic keyword-based detection.
    - **Mitigations:** `M1049` (AMSI inspection) and `M1040` (Behavior Prevention on Endpoint - enable ASR rules to block obfuscated scripts).

### OSINT & CTI Context

- **State-Sponsored Espionage - MuddyWater ([MITRE G0069](https://attack.mitre.org/groups/G0069/) /
  [CISA AA22-055A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-055a)):** Active since at least 2017-2018,and Operating under Iran's Ministry of Intelligence and Security (MOIS), MuddyWater obfuscates PowerShell scripts to hide C2 communications and uses Base64-encoded PowerShell commands (`T1140`).

- **Ransomware - Medusa Group** ([MITRE G1051](https://attack.mitre.org/groups/G1051/)) Active since 2021, conducts double extortion ransomware attacks and relies heavily on Living-off-the-Land (LOTL) techniques. According to the
[CISA AA25-071A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a) investigation, Medusa operators evade detection by executing Base64-encoded PowerShell payloads using the exact same `-enc` flag simulated in this scenario:

```powershell
powershell -exec bypass -enc <base64 encrypted command string>
```
### Incident Response & Containment
If this alert triggers in a production environment, an analyst should follow these steps:

1. **Triage & Decode:** Immediately decode the Base64 string (or any obfuscated payload) from the `CommandLine` to see what actually ran, and inspect the Sysmon `ParentImage` (`services.exe -> cmd.exe`) to confirm whether it came from remote execution rather than a local session.
2. **Containment (Before Deletion):** Isolate `Win10-1` from the network to stop further lateral movement or C2 traffic, and **disable** the `svc_backup` account immediately (avoid deleting it until forensic evidence is preserved).
3. **Eradication & Scope Check:** Terminate any unauthorized child processes, hunt across other endpoints in Splunk for activity from the same source IP or `svc_backup`, and delete the backdoor account once investigation is complete.
4. **Hardening (Prevention):** Enable **PowerShell Script Block Logging (`Event ID 4104`)**, keep **AMSI** and **ASR rules** active to block obfuscated scripts, enforce **Constrained Language Mode**, and apply network segmentation with MFA for administrative access.

## Scenario 4: Internal Network Discovery 

### Action & Detection

After establishing persistence via the `svc_backup` account (Scenario 2), the adversary connected remotely from Kali using `impacket-smbexec` and ran a native PowerShell port scan (avoiding external tools like Nmap) to enumerate open services on `dc-1` (`192.168.10.10`) and `Win10-2` (`192.168.10.101`):

```bash
impacket-smbexec WIN10-1/svc_backup:<password>@192.168.10.100
```
To avoid `Test-NetConnection` stalling on filtered ports, the scan uses a 200ms timeout on 5 core enterprise ports (`88, 135, 389, 445, 8000`)

```powershell
powershell -c "foreach($ip in '192.168.10.10','192.168.10.101'){foreach($p in 88,135,389,445,8000){$c=New-Object Net.Sockets.TcpClient;if($c.BeginConnect($ip,$p,$null,$null).AsyncWaitHandle.WaitOne(200,$false) -and $c.Connected){$ip+':'+$p};$c.Close()}}"
```

<img src="screenshots/s4-01-kali-internal-scan.png" alt="Internal PowerShell port scan from Kali via smbexec" width="100%">

After verifying `Sysmon EventID 3` logs were arriving, I ran the scan and extracted `Image`, `DestinationIp`, and `DestinationPort` in Splunk, revealing all 7 outbound connections from `win10-1`:

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "<EventID>3</EventID>" host="win10-1"
| rex field=_raw "Name='Image'>(?<Image>[^<]+)</Data>"
| rex field=_raw "Name='DestinationIp'>(?<DestinationIp>[^<]+)</Data>"
| rex field=_raw "Name='DestinationPort'>(?<DestinationPort>[^<]+)</Data>"
| table _time, host, Image, DestinationIp, DestinationPort
```

<img src="screenshots/s4-02-splunk-network-hunt.png" alt="Splunk hunt showing Sysmon EventID 3 outbound scan connections" width="100%">

### Detection Engineering
To turn the hunt query into a generic detection rule, I removed the `host="win10-1"` filter so it applies across all endpoints, grouped events into 5-minute windows (`bin _time span=5m`), and alerted when any process connects to 5 or more distinct ports (`unique_ports >= 5`).

- **Telemetry Limitation:** `Sysmon EventID 3` logs successful connections only; in production, pairing this with Windows Firewall or NDR logs is needed to catch failed scans against closed ports.
- **False Positive Note:** Monitoring all processes for `unique_ports >= 5` generates false positives from browsers and `svchost.exe`. In production, scope this rule to shell binaries (`powershell.exe`, `cmd.exe`)
  
```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "<EventID>3</EventID>"
| rex field=_raw "Name='Image'>(?<Image>[^<]+)</Data>"
| rex field=_raw "Name='DestinationIp'>(?<DestinationIp>[^<]+)</Data>"
| rex field=_raw "Name='DestinationPort'>(?<DestinationPort>[^<]+)</Data>"
| bin _time span=5m
| stats dc(DestinationPort) as unique_ports, dc(DestinationIp) as unique_ips, values(DestinationPort) as ports, values(DestinationIp) as targets by host, Image, _time
| where unique_ports >= 5
```

<img src="screenshots/s4-03-splunk-detection-rule.png" alt="Splunk internal port scan detection rule" width="100%">

- **Detection Rule:** [detections/s4-internal-port-scan.spl](detections/s4-internal-port-scan.spl)


### MITRE ATT&CK Mapping
This scenario covers two MITRE ATT&CK techniques:
- **Discovery - [T1046 (Network Service Discovery)](https://attack.mitre.org/techniques/T1046/):** Executed a PowerShell port scan from the compromised `Win10-1` host against internal servers (`dc-1` and `Win10-2`) to identify open ports and active services for potential lateral movement.
  - **Mitigations:** [`M1030`](https://attack.mitre.org/mitigations/M1030/) (Network Segmentation - isolate workstations from critical servers like Domain Controllers to prevent lateral discovery) and [`M1031`](https://attack.mitre.org/mitigations/M1031/) (Network Intrusion Prevention - deploy NDR/IPS to detect and block internal port scanning).
- **Execution - [T1059.001 (Command and Scripting Interpreter: PowerShell)](https://attack.mitre.org/techniques/T1059/001/):** Abused native `powershell.exe` (`System.Net.Sockets.TcpClient`) to perform Living-off-the-Land network reconnaissance without dropping external scanning tools like Nmap onto disk.
  - **Mitigations:** [`M1038`](https://attack.mitre.org/mitigations/M1038/) (Execution Prevention - enforce AppLocker/WDAC and Constrained Language Mode to block unauthorized PowerShell script execution and .NET socket instantiation).

### OSINT & CTI Context
- **State-Sponsored Espionage - NIMBUS MANTICORE ([MITRE G1059](https://attack.mitre.org/groups/G1059/)):** An Iran-nexus, IRGC-affiliated cyber espionage threat group targeting aerospace, defense, and telecom sectors globally, mostly in the Middle East. According to MITRE ATT&CK threat intelligence, NIMBUS MANTICORE utilizes custom PowerShell scripts to conduct ping and port scanning across victim internal subnets, mirroring the native Living-off-the-Land reconnaissance technique simulated in this scenario.

### Incident Response & Containment
If this alert triggers in a live SOC environment, the analyst should execute four immediate containment and triage steps:
1. **Endpoint Isolation:** Isolate `Win10-1` from the network immediately to prevent the adversary from exploiting discovered services or moving laterally toward `dc-1` and `Win10-2`.
2. **Account Containment (Disable Before Deletion):** Disable the compromised `svc_backup` account to cut off active access while preserving its SID and audit trail for forensic investigation; delete the account only after the investigation concludes.
3. **Process & Command Line Triage:** Inspect Sysmon process creation logs (`Event ID 1`) around the scan timestamp to trace the parent process (`services.exe -> cmd.exe -> powershell.exe`) and check for follow-up payloads.
4. **Target Scope Check:** Review authentication (`Event ID 4624` / `4625`) and Sysmon logs on the scanned targets (`dc-1` and `Win10-2`) to verify whether the attacker attempted to connect to any of the discovered open ports.


## Scenario 5: AD Kerberoasting Attack

- **Lab Setup:** Since a clean AD lab has no built in service accounts (accounts used to run services like SQL and registered with an SPN in AD), I created `svc_sql` (`MSSQLSvc/dc-1.kernel.com:1433`) as the target, `it_user` as a standard domain user, and confirmed `dc-1` forwards `EventCode=4769` logs to Splunk.

### Action & Detection
Using the compromised `it_user` domain account, the attacker ran `impacket-GetUserSPNs` from Kali against `dc-1` (`192.168.10.10`) to enumerate SPNs and request an RC4-encrypted TGS ticket for `svc_sql`:

```bash
impacket-GetUserSPNs 'kernel.com/it_user:<password>' -dc-ip 192.168.10.10 -request
```

<img src="screenshots/s5-01-kali-kerberoasting.png" alt="Kerberoasting attack from Kali extracting svc_sql TGS ticket" width="100%">

Next, I checked `EventCode=4769` from `dc-1` in Splunk and found the request log showing `it_user@KERNEL.COM`, the target service `svc_sql`, Kali's IP (`192.168.10.50`), and the weak `0x17` (RC4) encryption:

```spl
index=main host="dc-1" EventCode=4769
```

<img src="screenshots/s5-02-splunk-kerberoasting-hunt.png" alt="Splunk Event ID 4769 showing RC4 Kerberoasting request" width="100%">

### Detection Engineering
Based on that log, I built a rule to catch Kerberoasting across the domain. It flags `EventCode=4769` requests using weak RC4 encryption (`0x17`) instead of AES, while excluding `krbtgt` and machine accounts (`*$`) to avoid normal AD noise:

```spl
index=main source="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type="0x17" Service_Name!="krbtgt" Service_Name!="*$"
| table _time, host, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

<img src="screenshots/s5-03-splunk-detection-rule.png" alt="Splunk Kerberoasting detection rule" width="100%">

- **Detection Rule:** [detections/s5-kerberoasting.spl](detections/s5-kerberoasting.spl)

### MITRE ATT&CK Mapping
- **Credential Access - [T1558.003 (Steal or Forge Kerberos Tickets: Kerberoasting)](https://attack.mitre.org/techniques/T1558/003/):** Used `impacket-GetUserSPNs` from Kali as `it_user` to request an RC4-encrypted (`0x17`) TGS ticket for the `svc_sql` SPN (`MSSQLSvc/dc-1.kernel.com:1433`) for offline cracking.
  - **Mitigations:**
  - [`M1041`](https://attack.mitre.org/mitigations/M1041/) - Encrypt Sensitive Information - enforce AES Kerberos encryption instead of RC4.
  - [`M1027`](https://attack.mitre.org/mitigations/M1027/) - Enforce Password Policies - use 25+ character service account passwords or gMSA.
  - [`M1026`](https://attack.mitre.org/mitigations/M1026/) - Privileged Account Management - limit service accounts to least/minimal privileges, including membership in privileged groups.
    

### OSINT & CTI Context
- **Cybercrime & Ransomware - Wizard Spider ([MITRE G0102](https://attack.mitre.org/groups/G0102/)):** A Russia-nexus cybercrime group behind TrickBot and Ryuk/Conti ransomware. According to MITRE ATT&CK, it uses [Rubeus](https://attack.mitre.org/software/S1071/) and `Invoke-Kerberoast` to execute [Kerberoasting (T1558.003)](https://attack.mitre.org/techniques/T1558/003/) for credential theft and privilege escalation, mirroring the service account attack vector simulated in this scenario.

### Incident Response & Containment
If this alert pops up in a real SOC, heres how an analyst should contain and triage it:
1. **Compromised User Containment:** Disable the requesting domain account (`it_user`) immediately to cut off Active Directory enumeration and block further TGS requests.
2. **Service Account Containment:** Change `svc_sql`'s password to a strong 25+ character secret (or gMSA) instead of disabling it, invalidating cracked tickets without breaking production services.
4. **Source Host Isolation:** Identify and isolate the source IP (`192.168.10.50`) or compromised workstation from the network to prevent further reconnaissance or lateral movement.
5. **Target Scope Check:** Review logon (`Event ID 4624` / `4625`) and special privilege (`Event ID 4672`) logs on `dc-1` and other servers to verify whether `svc_sql` was used to authenticate after the ticket request.

## Scenario 6: Anti-Forensics - Event Log Clearing

### Action & Detection
If this were a real attack on the network, what would an attacker do right after finishing their job? Clear their tracks by wiping the event logs so analysts couldn't see what happened. But clearing the logs still triggers a new log clearing event (`1102` or `104`), but for the attacker, leaving one log clearing alert for the analysts is much better than exposing the entire attack trail.

Using `svc_backup` from Kali, the attacker connected to `Win10-1` and cleared all three logs:

```bash
impacket-smbexec WIN10-1/svc_backup:<password>@192.168.10.100
```

```cmd
wevtutil cl Security
wevtutil cl System
wevtutil cl Application
```

<img src="screenshots/s6-01-kali-clear-logs.png" alt="Clearing Security, System, and Application event logs from Kali via smbexec" width="100%">

After that, I moved to `Win10-2` to verify that `1102` and `WinEventLog:System` logs were arriving from `win10-1`:

```spl
index=main host="win10-1" (EventCode=1102 OR source="WinEventLog:System")
| stats count by source, EventCode
```

Once confirmed, I pulled the cleared log events for `win10-1` into a table, showing all three deletions (`1102` for Security, `104` for System and Application):

```spl
index=main host="win10-1" ((source="WinEventLog:Security" EventCode=1102) OR (source="WinEventLog:System" EventCode=104))
| table _time, host, source, EventCode, Message
```

<img src="screenshots/s6-02-splunk-log-clear-hunt.png" alt="Splunk hunt showing Event ID 1102 and 104 log clearing events" width="100%">****

### Detection Engineering
Next, I built a rule that triggers an alert for any log clearing event across the entire network by removing the `host="win10-1"` filter and testing it over `All time` with zero false positives:

```spl
index=main ((source="WinEventLog:Security" EventCode=1102) OR (source="WinEventLog:System" EventCode=104))
| table _time, host, source, EventCode, Message
```

<img src="screenshots/s6-03-splunk-detection-rule.png" alt="Splunk detection rule for Windows event log clearing" width="100%">

- **Detection Rule:** [detections/s6-log-clearing.spl](detections/s6-log-clearing.spl)

### MITRE ATT&CK Mapping
- **Defense Impairment - [T1685.005 (Disable or Modify Tools: Clear Windows Event Logs)](https://attack.mitre.org/techniques/T1685/005/):** Executed `wevtutil cl` via `svc_backup` on `Win10-1` to wipe the Security, System, and Application logs and erase the attack trail.
  - **Mitigations:**
  - [`M1029`](https://attack.mitre.org/mitigations/M1029/) - Remote Data Storage - forward logs in real time to a central SIEM like Splunk so local clearing cannot erase evidence.
  - [`M1022`](https://attack.mitre.org/mitigations/M1022/) - Restrict File and Directory Permissions - lock down local event log files to prevent unauthorized tampering.

### OSINT & CTI Context
- **Cybercrime & Ransomware - FIN8 ([MITRE G0061](https://attack.mitre.org/groups/G0061/)) & BlackCat ([MITRE S1068](https://attack.mitre.org/software/S1068/)):** Active since 2016 and believed to be based in Eastern Europe, FIN8 shifted from POS theft to deploying ransomware like BlackCat (ALPHV). Per MITRE ATT&CK, FIN8 clears logs during post-compromise cleanup ([T1685.005](https://attack.mitre.org/techniques/T1685/005/)), and BlackCat clears Windows Event Logs via `wevtutil.exe` to hinder incident response.

### Incident Response & Containment
If this alert fires in a real SOC, here's how to contain and investigate it:
- **Isolate `Win10-1` immediately:** Log clearing is a major red flag that often happens right before ransomware encryption or after lateral movement.
- **Lock down `svc_backup`:** Disable the account behind the `1102` and `104` events and check the local Administrators group for any other suspicious accounts.
- **Pivot to Splunk:** Since local logs on `Win10-1` are gone, check the centralized logs already sent to `Win10-2` right before the wipe timestamp to see what the attacker did.
- **Prevent it next time:** Remove unnecessary Local Admin rights from service accounts (`M1022`) and keep real-time Splunk forwarding enabled (`M1029`).

## Detection Coverage Matrix

 | Scenario | Attack Technique | MITRE ATT&CK | Key Event IDs | Detection Rule |
 | :--- | :--- | :--- | :--- | :--- |
 | **1** | SMB Password Guessing | `T1110.001` | `4625`, `4624` | [`s1-smb-bruteforce.spl`](detections/s1-smb-bruteforce.spl) |
 | **2** | Local Admin Persistence | `T1136.001` | `4720`, `4732` | [`s2-local-admin-persistence.spl`](detections/s2-local-admin-persistence.spl) |
 | **3** | Obfuscated PowerShell | `T1059.001` | `Sysmon 1` | [`s3-powershell-encoded.spl`](detections/s3-powershell-encoded.spl) |
 | **4** | Internal Port Scan | `T1046` | `Sysmon 3` | [`s4-internal-port-scan.spl`](detections/s4-internal-port-scan.spl) |
 | **5** | Kerberoasting | `T1558.003` | `4769` (`0x17`) | [`s5-kerberoasting.spl`](detections/s5-kerberoasting.spl) |
 | **6** | Clear Windows Event Logs | `T1685.005` | `1102`, `104` | [`s6-log-clearing.spl`](detections/s6-log-clearing.spl) |



## Lessons Learned
Building this lab from scratch taught me a few practical lessons about how real SOC work looks beyond just running tools:
- **Enforce strong password policies & lockout rules (Scenario 1):** Weak passwords and missing account lockout policies are an easy entry point. Organizations must enforce strong, complex passwords across all users with zero exceptions.
- **Harden OS policies & limit permissions (Scenario 2):** Leaving misconfigurations like disabled Remote UAC (`LocalAccountTokenFilterPolicy = 1`) and giving support accounts Local Admin rights makes lateral movement and privilege escalation effortless. Enforcing Least Privilege and proper OS hardening closes these gaps is critical!
- **Tune alerts to avoid noise (Scenarios 3 & 4):** Catching Living-off-the-Land activity requires precise rules. Broad searches trigger too many false positives from normal admin tasks and browsers, so tuning queries is critical for a real SOC.
- **Enforce strong Kerberos encryption & service account security (Scenario 5):** Allowing legacy RC4 encryption (`0x17`) on the Domain Controller and using weak passwords for SPN accounts leaves Active Directory exposed to Kerberoasting. Enforcing AES encryption and using long passwords or gMSAs is essential.
- **Make sure every endpoint sends logs (Scenario 6):** Always verify that all endpoints are properly connected to Splunk so logs are stored centrally. If an attacker wipes local event logs, having them already forwarded to the SIEM is the only way to keep the evidence.
- **Isolate first, investigate thoroughly (All Scenarios):** When a machine is compromised, the first move is to isolate it from the network immediately to stop lateral movement, and then dig deep into the logs to understand the full timeline and root cause.

## Future Improvements
- **Build a Splunk Dashboard:** Now that the detection rules are working and tuned, I want to create a simple visual dashboard to see all alerts, attacked hosts, and MITRE techniques in one screen.
- **Separate Indexes & Add Network Logs:** Instead of sending everything to `index=main`, split logs into separate indexes for different machines and sources (like `index=windows` and `index=network`), and add Windows Firewall logs to catch failed port scans that Sysmon misses.
- **Simulate Full AD Lateral Movement:** Keep `dc-1` running to test a realistic attack chain where an attacker compromises a normal workstation (`Win10-1`), steals credentials from it, and moves laterally to take over the Domain Controller.










