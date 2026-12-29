# Detection validation plan

| Check | Evidence needed |
|---|---|
| Windows Security process creation | Verify channel Security, event 4688 and rule 67027 in raw event records. |
| Sysmon process creation | Independently verify Sysmon Operational channel and event 1; do not infer from rule 67027. |
| Sigma field mapping | Map Image to the observed executable field and CommandLine to the observed command line field. Inspect actual fields before translating to Wazuh queries. |
| Scheduled task creation | Require the creation indicator rather than all task utility execution; corroborate with event 4698 if collected. |
| PowerShell coverage | Verify script-block event 4104 in a controlled lab; document gaps without assuming successful remediation. |
| Retest | Use sanitized test fixtures, positive/negative examples and documented expected/actual outcomes. Count false positives and false negatives only after labeling a defined test set. |

Draft rules under [sigma](../sigma/) have not been deployed. The original broad search and one-hit observations are not equivalent to a measured detection accuracy study.
