# Hypothesis-Driven Threat Hunting | Wazuh, Windows and Sigma

A controlled home SOC lab demonstrating hypothesis development, hunt execution, evidence review and detection gap analysis using Windows process-creation telemetry.

## Environment and evidence

- Wazuh manager, indexer and dashboard; Windows 11 lab endpoint with Wazuh agent.
- The retained hunt queries use Wazuh rule 67027, mapped to Windows Security Event 4688 (process creation). Sysmon may be installed separately, but Event ID 1 was not independently established by these captures.
- Sigma-style detection logic is included as draft portable logic, not a deployed Wazuh ruleset.

References: [Wazuh 4.14.5 WEF rules](https://github.com/wazuh/wazuh/blob/v4.14.5/ruleset/rules/0955-WEF-baseline_rules.xml), [Windows Event 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688).

## Methodology

Hypothesis → telemetry requirements → hunt query → controlled lab observation → evidence and verdict → limitations and retest.

| Hypothesis | MITRE ATT&CK | Observed result | Interpretation |
|---|---|---|---|
| Encoded PowerShell execution | T1059.001, T1027 | 1 matching process event | Command-line evidence; encoded content is not inherently malicious |
| Scheduled task activity | T1053.005 | 2 matching process events | Original query was broad; task creation itself requires additional evidence such as Event 4698 |
| Defender configuration change attempt | T1562.001 | 0 events for existing shell, 1 when a new process was observed | Process telemetry does not prove a configuration change succeeded; inline activity may require different telemetry |

## Evidence

- [Encoded PowerShell event](screenshots/hyp1-encoded-powershell-event-detail.png) and [hunt result](screenshots/hyp1-encoded-powershell-wazuh-hit.png)
- [Scheduled task process event](screenshots/hyp2-schtasks-event-detail.png) and [hunt result](screenshots/hyp2-schtasks-wazuh-hit.png)
- [Defender process event](screenshots/hyp3-defender-tamper-event-detail.png)

## Detection drafts

See [Sigma draft rules](sigma/) and [validation plan](docs/validation.md). These are candidate rules; no production rollout or additional runtime test was performed. Preserve the original observations, test positive and benign examples before claiming performance, and use event-specific evidence to distinguish attempted behavior from verified outcomes.

## Next steps

- Confirm Windows Security and Sysmon event channels separately.
- Validate PowerShell Script Block Logging (4104) coverage in a controlled environment.
- Correlate task-related observations with successful creation evidence.
- Record false positives, false negatives and retest outcomes rather than claiming zero false positives from a small sample.

Related project: [Wazuh SOC Home Lab](https://github.com/Usman-543/SOC-HomeLab-Wazuh).
