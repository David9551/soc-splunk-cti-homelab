# soc-splunk-cti-homelab
SOC Home Lab: Attack simulation, Splunk detection, MITRE ATT&amp;CK mapping &amp; CTI/OSINT analysis.
# SOC + OSINT + CTI Home Lab

This project documents a home-built Security Operations Center (SOC) and Cyber Threat Intelligence (CTI) lab designed to simulate real-world attacks, collect endpoint telemetry in Splunk, map adversary behavior to MITRE ATT&CK, and contextualize findings with open-source threat intelligence.

## Lab Architecture

The environment runs on VMware Workstation inside an isolated host-only network (`VMnet3`, `192.168.10.0/24`) with NAT disabled on active machines to prevent unintended traffic or background OS updates. Windows Security, System, and Sysmon logs are forwarded from the target endpoints to the Splunk server for centralized detection and analysis.

| Hostname | Role | IP Address | Notes |
| :--- | :--- | :--- | :--- |
| **Win10-2** | Splunk Server | `192.168.10.101` | Log aggregation and SPL queries |
| **Win10-1** | Target Endpoint | `192.168.10.100` | Monitored via local accounts |
| **Kali** | Attacker Machine | `192.168.10.50` | Static `eth1` interface |
| **dc-1** | Domain Controller | `192.168.10.10` | Paused after initial AD testing |

---

## Scenario 1: SMB Password Guessing

### Action & Detection

To simulate an external or internal adversary attempting to compromise a local privileged account, a dictionary-based password guessing attack was launched from the Kali machine against the SMB service (port 445) on `Win10-1`. Using `NetExec` (`nxc`) with local authentication and the `rockyou.txt` wordlist, the attack generated a rapid burst of failed logon attempts against the built-in `Administrator` account.

```bash
nxc smb 192.168.10.100 -u Administrator -p /usr/share/wordlists/rockyou.txt --local-auth --timeout 30 --ignore-pw-decoding
```

<!-- Add screenshot: Kali terminal showing the running nxc attack -->

On the defensive side, each failed SMB authentication attempt triggers Windows Security **Event ID 4625** (`An account failed to log on`) with `Logon Type 3` (Network logon). Running an aggregation query in Splunk isolates the spike in failed attempts, linking the targeted `Administrator` account on `Win10-1` directly back to the attacking source IP (`192.168.10.50`).

```spl
index=* EventCode=4625 ComputerName="Win10-1*"
| stats count by ComputerName, TargetUserName, IpAddress
```

<!-- Add screenshot: Splunk stats output for EventCode=4625 -->

### MITRE ATT&CK Mapping

This activity maps to the **Credential Access** tactic (`TA0006`) under [Brute Force: Password Guessing (`T1110.001`)](https://attack.mitre.org/techniques/T1110/001/), where an adversary systematically guesses credentials against an authentication service without prior knowledge of the password. Effective mitigations include enforcing account lockout thresholds (`M1036`), enabling multi-factor authentication (`M1032`), and applying strong password policies (`M1027`) to reduce the viability of common wordlists.

### OSINT & CTI Context

In real-world operations, `T1110.001` remains a staple technique for both state-sponsored threat actors and financially motivated groups seeking initial access or lateral movement over exposed management and file-sharing protocols such as SMB, RDP, and SSH. According to MITRE ATT&CK threat intelligence, **APT28** (`G0007`) has operated distributed brute-force tooling capable of sending hundreds of authentication attempts per hour against target accounts, while **APT29** (`G0016`), **Salt Typhoon** (`G1045`), and **VOID MANTICORE** (`G1055`) have similarly leveraged password guessing and weak credentials to compromise victim environments. On the tooling and malware side, frameworks like **CrackMapExec** (`S0488`, the predecessor to `NetExec`) alongside malware families such as **Emotet** (`S0367`) and **HermeticWizard** (`S0698`) automate hardcoded password guessing specifically to authenticate across internal SMB shares.

---

## Upcoming Scenarios

Future lab scenarios will expand coverage to local account creation and privilege escalation monitoring (Windows Event IDs `4720` and `4732`), suspicious PowerShell execution analysis using Sysmon Event ID `1`, and network reconnaissance detection via `nmap` paired with host firewall logs.
