# Hypothesis-Driven Threat Hunting Framework (Wazuh + Sysmon + Sigma)

A practical threat hunting exercise using a home SOC lab to test real adversary techniques against Sysmon + Wazuh telemetry, using a hypothesis-driven methodology mapped to MITRE ATT&CK.

## Objective

Rather than waiting for alerts, this project proactively formulates hypotheses about adversary behavior, builds detection logic (Sigma-style rules), simulates the technique safely in a lab, and validates whether the SIEM actually catches it.

## Lab Environment

- **SIEM:** Wazuh (manager + indexer + dashboard)
- **Endpoint:** Windows 11 VM (`Win11-Agent`, agent ID `003`)
- **Telemetry:** Sysmon (Event ID 1, Process Creation) forwarded via Wazuh agent
- **Detection framework:** Sigma rule logic mapped to Wazuh query syntax

Sysmon was verified operational prior to hunting. Process-creation events (`rule.id` `67027`) were confirmed flowing in real time with full command-line, parent process, and user context.

## Methodology

For each hypothesis:

1. Define a specific, testable behavior mapped to an ATT&CK technique
2. Identify or write Sigma detection logic
3. Translate the logic into a Wazuh hunt query
4. Simulate the technique safely on the lab endpoint
5. Execute the hunt and record the result
6. Document findings, including gaps or false negatives

---

## Hypothesis 1: Encoded PowerShell Execution

**ATT&CK:** T1059.001 (PowerShell) + T1027 (Obfuscated Files or Information)

**Detection logic (Sigma-style):**

```yaml
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - '-enc'
      - '-EncodedCommand'
  condition: selection
```

**Simulation:**

```powershell
$cmd = 'Get-Process'
$bytes = [System.Text.Encoding]::Unicode.GetBytes($cmd)
$encoded = [Convert]::ToBase64String($bytes)
powershell.exe -EncodedCommand $encoded
```

**Hunt query:**

```
rule.id:67027 AND data.win.eventdata.commandLine:*EncodedCommand*
```

**Result:** 1 matching event found. Detection confirmed, no false positives.

![Wazuh hit](screenshots/hyp1-encoded-powershell-wazuh-hit.png)
![Wazuh hit, second view](screenshots/hyp1-encoded-powershell-event-detail.png)

**Conclusion:** Detection coverage for encoded PowerShell execution is validated.

---

## Hypothesis 2: Scheduled Task Persistence

**ATT&CK:** T1053.005 (Scheduled Task/Job)

**Detection logic (Sigma-style):**

```yaml
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\schtasks.exe'
    CommandLine|contains: '/create'
  condition: selection
```

**Simulation:**

```cmd
schtasks /create /tn "UpdateCheck" /tr "calc.exe" /sc onlogon
```

**Hunt query:**

```
rule.id:67027 AND data.win.eventdata.commandLine:*schtasks*
```

**Result:** 2 matching events found, about 13 seconds apart. Detection confirmed.

![Wazuh hit](screenshots/hyp2-schtasks-wazuh-hit.png)
![Event detail](screenshots/hyp2-schtasks-event-detail.png)

**Conclusion:** Detection coverage for scheduled task creation is validated.

The two events are worth a closer look. They could be a retry/confirmation step during execution or duplicate telemetry, which is a good example of reading logs critically rather than taking the hit count at face value.

---

## Hypothesis 3: Defender Tampering via Command Line

**ATT&CK:** T1562.001 (Impair Defenses: Disable or Modify Tools)

**Detection logic (Sigma-style):**

```yaml
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - 'Set-MpPreference'
      - 'DisableRealtimeMonitoring'
  condition: selection
  level: high
```

**Test 1: inline cmdlet (within an existing session):**

```powershell
Set-MpPreference -DisableRealtimeMonitoring $true
```

**Result:** 0 hits. The command executed successfully but generated no process-creation event, since no new process was spawned.

![Inline Set-MpPreference test in an elevated PowerShell window](screenshots/hyp3-inline-cmdlet-terminal.png)

**Test 2: new process invocation:**

```powershell
powershell.exe -Command 'Set-MpPreference -DisableRealtimeMonitoring $true'
```

**Hunt query:**

```
rule.id:67027 AND data.win.eventdata.commandLine:DisableRealtimeMonitoring
```

**Result:** 1 matching event found. Detection confirmed.

![Wazuh event detail](screenshots/hyp3-defender-tamper-event-detail.png)

**Conclusion:** Detection reliability depends on *how* the technique is executed. Process-creation telemetry (Sysmon Event ID 1) reliably catches new-process invocations, but has a blind spot for inline cmdlet execution within an already-running session. Closing this gap requires PowerShell Script Block Logging (Event ID 4104), which logs script content independent of process creation. This demonstrates the value of layering multiple telemetry sources rather than relying on a single detection mechanism.

---

## Key Takeaways

- Validated 3 ATT&CK-mapped detections across execution, persistence, and defense evasion tactics using Sysmon + Wazuh.
- Identified a real telemetry blind spot (inline PowerShell cmdlets vs. new-process invocation) and proposed a concrete remediation (Script Block Logging).
- Demonstrated a repeatable hypothesis -> detection -> simulation -> validation workflow applicable to any ATT&CK technique.

## Next Steps

- Enable PowerShell Script Block Logging (Event ID 4104) to close the identified gap
- Expand hunts to additional techniques (e.g., LOLBins, credential access)
- Automate Sigma-to-Wazuh rule conversion using `sigma-cli`

## Repository Structure

```text
hypothesis-driven-threat-hunting/
├── README.md
└── screenshots/
    ├── hyp1-encoded-powershell-wazuh-hit.png
    ├── hyp1-encoded-powershell-event-detail.png
    ├── hyp2-schtasks-wazuh-hit.png
    ├── hyp2-schtasks-event-detail.png
    ├── hyp3-inline-cmdlet-terminal.png
    └── hyp3-defender-tamper-event-detail.png
```

> Screenshots come from an isolated home lab. The local agent IP, Windows username, and machine account SID are redacted in the event-detail screenshots.
