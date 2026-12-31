# CASE-001 — Suspicious PowerShell Execution

**Status:** Initial simulation and investigation documented; process-level correlation remains to be validated  
**Activity date:** 2026-12-31  
**Environment:** Windows Sandbox  
**Observed account:** `4913794B-F993-4\\WDAGUtilityAccount`  
**Technique under test:** MITRE ATT&CK T1059.001 — PowerShell  
**Atomic Red Team test:** `T1059.001-17 PowerShell Command Execution`

> This is a controlled Atomic Red Team simulation. The test selection does not predetermine the analyst's verdict.

## 1. Objective

Validate PowerShell telemetry ingestion into Splunk, investigate an encoded PowerShell command, reconstruct the available process context, decode the command, and assess whether the evidence demonstrates malicious behavior.

## 2. Simulation timeline

Times are as displayed by the lab. The PowerShell information record included timezone offset `+05:30`.

| Time | Action / evidence | Interpretation |
|---|---|---|
| 17:17:48.364 | Analyst recorded the reference time using `Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"`. | Used to scope the Splunk search. |
| After reference time | Executed `Invoke-AtomicTest T1059.001 -TestNumbers 17`. | Started the selected Atomic Red Team test. |
| 17:19:06.555 | Sysmon Event ID 1 showed `powershell.exe` and a script path under `C:\Users\WDAGUtilityAccount\AppData\Local\Temp\__PSScriptPolicyTest_....ps1`. | A PowerShell-related temporary script/policy-test artifact was logged. This alone does not prove malicious execution. |
| 17:19:10.936 | PowerShell information record contained `Hello, from PowerShell!`. | Consistent with the test's demonstration output. |
| After execution | Atomic runner reported `Exit code: 0` and `Done executing test`. | Test runner reported successful completion; this does not independently prove all expected events reached Splunk. |

**Correlation caveat:** the supplied excerpts do not show the complete ProcessGuid / ParentProcessGuid chain for every relevant event. Do not assert that the temporary policy-test script and encoded-command process are the same process until identifiers confirm it.

## 3. Detection and initial triage

The initial 24-hour search returned about 25 events. That was a discovery window containing unrelated PowerShell activity, not 25 events that all required full investigation.

Initial SPL:

```spl
index="soc_endpoint" sourcetype="xmlwineventlog" EventID="1" earliest=-24h
| sort -_time
| table _time host Image CommandLine ParentCommandLine ParentImage User ProcessGuid ParentProcessGuid ProcessId ParentProcessId EventID
```

Relevant process context recorded by the analyst:

- **User:** `4913794B-F993-4\\WDAGUtilityAccount`
- **Image:** `powershell.exe`
- **Parent image:** `cmd.exe`
- **Command line:** included `-e` / `-EncodedCommand`
- **Decoded content:** obfuscated expression resolving to a `Write-Host` greeting.

Encoded PowerShell is a triage signal, not a verdict. Decode it, inspect the effective behavior, and correlate the process lineage.

## 4. Decoded command analysis

Decoded content supplied during the investigation:

```powershell
& (gcm ('ie{0}' -f 'x')) ("Wr"+"it"+"e-H"+"ost 'H"+"el"+"lo, fr"+"om P"+"ow"+"erS"+"h"+"ell!'")
```

Interpretation:

1. `gcm` is the alias for `Get-Command`.
2. `('ie{0}' -f 'x')` formats to `iex`.
3. `iex` resolves to `Invoke-Expression`.
4. The concatenated string resolves to `Write-Host 'Hello, from PowerShell!'`.
5. The expression therefore invokes `Invoke-Expression` on a string that prints the greeting.

**Assessment:** the supplied decoded command is obfuscated, but its effective action is a console message. This decoded content does not show downloading a payload, launching a secondary payload, credential access, persistence, or destructive behavior.

The decoded string was repeated in the analyst's notes; it is treated as one command, not two independent executions.

## 5. Evidence assessment

| Evidence | Supports | Does not establish |
|---|---|---|
| Atomic test T1059.001-17 completed with exit code 0 | Controlled PowerShell test completed according to the runner. | That every nearby Splunk event belongs to the test. |
| Encoded PowerShell command | A command was supplied in encoded form and warranted decoding. | Malicious intent by itself. |
| Decoded expression | The supplied command resolves to a greeting printed by `Write-Host`. | Behavior of other PowerShell processes in the 24-hour window. |
| Sysmon Event ID 1 temporary policy-test script path | A PowerShell-related temporary script was logged. | A definitive link to the encoded command without matching process identifiers. |
| Parent `cmd.exe` and Sandbox account | The observed process ran under the Sandbox account in a command-shell context. | Benign intent by themselves. |

## 6. Provisional disposition

**Disposition: Benign activity in the controlled simulation, with a process-correlation limitation.**

The decoded command provided for analysis only prints a greeting, and the Atomic runner reported successful completion. The evidence currently recorded does not demonstrate malicious behavior.

This is a conclusion about the decoded command and controlled test—not a blanket conclusion that all 25 PowerShell events are benign. Keep the temporary policy-test script event as a separate observation until its ProcessGuid / ParentProcessGuid relationship is verified.

## 7. Focused Splunk investigation

Avoid repeatedly reviewing the full 24-hour result set. Narrow by time and image, then pivot on exact process identifiers.

### A. Find PowerShell process creation near the simulation

```spl
index="soc_endpoint" sourcetype="xmlwineventlog" EventID=1
earliest="12/31/2026:17:15:00" latest="12/31/2026:17:22:00"
Image="*powershell.exe*"
| table _time host User Image CommandLine ParentImage ParentCommandLine ProcessGuid ParentProcessGuid ProcessId ParentProcessId
| sort 0 _time
```

Adjust the time syntax if Splunk's search-head timezone differs from the endpoint display.

### B. Pivot on the process GUID

Copy the exact `ProcessGuid` from the relevant event:

```spl
index="soc_endpoint" "PASTE_PROCESS_GUID_HERE"
| sort 0 _time
| table _time host sourcetype EventID User Image CommandLine ParentImage ParentCommandLine ProcessGuid ParentProcessGuid
```

### C. Pivot to the parent

Copy the event's `ParentProcessGuid` and search for that exact value to identify the parent process event. This is more reliable than treating events close in time as related.

## 8. Lessons learned

- A broad time range creates noise. Scope by timestamp, host, user, image, and then process GUID.
- `-EncodedCommand` requires decoding and interpretation, not automatic escalation.
- Resolve aliases, string formatting, and concatenation before deciding what a command does.
- A successful Atomic test and nearby events provide context; process identifiers establish stronger correlation.
- Separate direct observations from assumptions and document evidence gaps.

## 9. Evidence still required for stronger closure

Retain the raw Sysmon Event ID 1 XML or complete fields for both the encoded-command process and temporary policy-test script event, especially:

- `ProcessGuid` and `ParentProcessGuid`
- `ProcessId` and `ParentProcessId`
- `UtcTime`
- `Hashes`
- Full `CommandLine`, `ParentCommandLine`, and image paths

No hashes, network connections, child processes, or follow-on behavior are asserted here because those artifacts were not included in the evidence supplied for this write-up.
