# Investigation report: Executable run from a user's Downloads or Temp folder on ws-031.corp.example (+3 other findings)

- **Investigation ID:** `8ec9d2f0-1903-42fe-a9a5-2cb2eb1434ce`
- **Report ID:** `159fef8d-beb6-4d11-b8bd-be099ec56900` (format 1.0)
- **Generated:** 2026-11-30 16:42:32Z by CyberSentinel 0.1.0.dev0
- **Severity:** medium (highest severity among 4 triggered rule(s) (CS-WIN-005); describes potential impact, not likelihood)
- **Status:** automated analysis complete - pending analyst review

> Automated analysis is decision support. Every finding requires analyst validation against the original events before any response action.

## 1. Summary

### Observed activity (facts)

- 3 alert(s) from 3 source(s) (edr, email-gateway, proxy) between 2026-11-28 08\:40\:12 UTC and 2026-11-28 08\:55\:03 UTC.
- Hosts involved\: ws-031.corp.example.
- Users involved\: CORP\\carol.
- 6 distinct indicator(s) extracted (2 domain, 2 ipv4, 1 md5, 1 sha256).
- 6 threat-intelligence result(s) from mock\: 5 flagged, 0 not flagged, 1 unknown.

### Key conclusions (automated analysis)

- CS-WIN-005 Executable run from a user's Downloads or Temp folder on ws-031.corp.example\: medium severity, high confidence.
- CS-TI-001 Indicator reported malicious by multiple threat-intelligence sources on ws-031.corp.example\: medium severity, high confidence.
- CS-TI-001 Indicator reported malicious by multiple threat-intelligence sources\: medium severity, medium confidence.
- CS-TI-001 Indicator reported malicious by multiple threat-intelligence sources on ws-031.corp.example\: medium severity, medium confidence.
- Related activity (potential)\: 3 alerts over 14m 51s involving host(s) ws-031 and user(s) carol; shared indicators\: domain\:login.pay-portal.example.
- ATT&amp;CK techniques supported by evidence\: T1204.002 User Execution\: Malicious File.

## 2. Observed facts

These sections record what the input contained and what providers returned. 
They contain no judgement by CyberSentinel.

### 2.1 Evidence files

| File | SHA-256 | Records | Alerts | Invalid | Duplicates |
|---|---|---|---|---|---|
| `phishing_defanged.json` | `734b495d988f3d926116260341f4d7496d35fd8895471f57532f2629918c34fb` | 3 | 3 | 0 | 0 |

### 2.2 Alerts

#### Suspicious link in inbound email

- **Alert ID:** `01f6b1ca-b619-477d-a378-83949b76be0c` (source ID: `SYN-0301`)
- **Time:** 2026-11-28 08:40:12Z | **Source:** `email-gateway` | **Reported severity:** medium
- **User:** `CORP\carol`
- **Domain:** `login[.]pay-portal[.]example`

#### User visited newly observed domain

- **Alert ID:** `bd85e10d-9d60-4ddc-a20b-93afb8586a3f` (source ID: `SYN-0302`)
- **Time:** 2026-11-28 08:52:47Z | **Source:** `proxy` | **Reported severity:** medium
- **Host:** `ws-031.corp.example`
- **User:** `CORP\carol`
- **Source IP:** `10.20.30.31`
- **Destination:** `198.51.100.77:443`

#### Downloaded file executed from user profile

- **Alert ID:** `b3f5139b-c0fa-4552-b7cf-0dc78db3d52a` (source ID: `SYN-0303`)
- **Time:** 2026-11-28 08:55:03Z | **Source:** `edr` | **Reported severity:** high
- **Host:** `ws-031.corp.example`
- **User:** `CORP\carol`
- **Process:** `invoice-8812.exe`
- **File hash:** `md5=44d88612fea8a8f36de82e1278abb02f,sha256=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`
- **Command line:**

```text
C:\Users\carol\Downloads\invoice-8812.exe /silent
```

### 2.3 Indicators

| Type | Value | Scope | Alerts | Fields | First seen | Defanged in source |
|---|---|---|---|---|---|---|
| domain | `login.pay-portal.example` | - | 2 | domain, description | 2026-11-28 08:40:12Z | yes |
| domain | `pay-portal.example` | - | 1 | description | 2026-11-28 08:40:12Z | yes |
| ipv4 | `10.20.30.31` | private | 1 | source_ip | 2026-11-28 08:52:47Z | no |
| ipv4 | `198.51.100.77` | documentation | 1 | destination_ip, description | 2026-11-28 08:52:47Z | no |
| md5 | `44d88612fea8a8f36de82e1278abb02f` | - | 1 | file_hash | 2026-11-28 08:55:03Z | no |
| sha256 | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | - | 1 | file_hash | 2026-11-28 08:55:03Z | no |

2 candidate value(s) looked like indicators but failed validation (e.g. file names); see the JSON report for the full list.

### 2.4 Threat-intelligence results

What each provider reported at lookup time. Reputation is not proof; unknown is 
not benign.

| Indicator | Provider | Status | Assessment | Provider summary | Looked up |
|---|---|---|---|---|---|
| `domain:login.pay-portal.example` | `mock` | found | flagged | \[mock data\] 7 of 90 synthetic sources report malicious, 1 suspicious | 2026-11-30 16:42:32Z |
| `domain:pay-portal.example` | `mock` | found | flagged | \[mock data\] 0 of 90 synthetic sources report malicious, 2 suspicious | 2026-11-30 16:42:32Z |
| `ipv4:10.20.30.31` | `mock` | not_found | unknown | \[mock data\] no record for this indicator; unknown is not the same as benign | 2026-11-30 16:42:32Z |
| `ipv4:198.51.100.77` | `mock` | found | flagged | \[mock data\] 3 of 90 synthetic sources report malicious, 0 suspicious | 2026-11-30 16:42:32Z |
| `md5:44d88612fea8a8f36de82e1278abb02f` | `mock` | found | flagged | \[mock data\] 60 of 72 synthetic sources report malicious, 0 suspicious | 2026-11-30 16:42:32Z |
| `sha256:275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | `mock` | found | flagged | \[mock data\] 60 of 72 synthetic sources report malicious, 0 suspicious | 2026-11-30 16:42:32Z |

## 3. Analysis (automated conclusions)

### 3.1 Timeline

| Time | Alert | Source | Title | Host | User | Findings |
|---|---|---|---|---|---|---|
| 2026-11-28 08:40:12Z | `01f6b1ca` | `email-gateway` | Suspicious link in inbound email | - | `CORP\carol` | CS-TI-001 |
| 2026-11-28 08:52:47Z | `bd85e10d` | `proxy` | User visited newly observed domain | `ws-031.corp.example` | `CORP\carol` | CS-TI-001 |
| 2026-11-28 08:55:03Z | `b3f5139b` | `edr` | Downloaded file executed from user profile | `ws-031.corp.example` | `CORP\carol` | CS-WIN-005, CS-TI-001 |

### 3.2 Detection findings

#### CS-WIN-005: Executable run from a user's Downloads or Temp folder

- **Severity:** medium | **Confidence:** high (base low; raised to high by 2 corroborating observation(s)\: The file hash is reported malicious by at least 3 threat-intelligence sources; The file hash is reported malicious by at least 10 sources (broad agreement))
- **Alert:** `b3f5139b-c0fa-4552-b7cf-0dc78db3d52a`
- **Why it matters:** Malware delivered by phishing or drive-by download usually starts from these locations. Users also run legitimate installers from Downloads, so this is weak evidence unless the file itself has a bad reputation.
- **Evidence:**
  - [required] `command_line` = `\Users\carol\Downloads\invoice-8812.exe`: Executable path is inside a user's Downloads or Temp folder (alert b3f5139b-c0fa-4552-b7cf-0dc78db3d52a)
  - [corroborating] `md5:44d88612fea8a8f36de82e1278abb02f` = `[mock data] 60 of 72 synthetic sources report malicious, 0 suspicious`: The file hash is reported malicious by at least 3 threat-intelligence sources (mock lookup at 2026-11-30T16\:42\:32Z)
  - [corroborating] `sha256:275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` = `[mock data] 60 of 72 synthetic sources report malicious, 0 suspicious`: The file hash is reported malicious by at least 3 threat-intelligence sources (mock lookup at 2026-11-30T16\:42\:32Z)
  - [corroborating] `md5:44d88612fea8a8f36de82e1278abb02f` = `[mock data] 60 of 72 synthetic sources report malicious, 0 suspicious`: The file hash is reported malicious by at least 10 sources (broad agreement) (mock lookup at 2026-11-30T16\:42\:32Z)
  - [corroborating] `sha256:275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` = `[mock data] 60 of 72 synthetic sources report malicious, 0 suspicious`: The file hash is reported malicious by at least 10 sources (broad agreement) (mock lookup at 2026-11-30T16\:42\:32Z)
- **Missing:** Whether the user intended to download and run this file is not recorded; confirm with the user or browser history.

#### CS-TI-001: Indicator reported malicious by multiple threat-intelligence sources

- **Severity:** medium | **Confidence:** high (base medium; raised to high by 1 corroborating observation(s)\: Indicator reported malicious by at least 10 sources (broad agreement))
- **Alert:** `b3f5139b-c0fa-4552-b7cf-0dc78db3d52a`
- **Why it matters:** Reputation is evidence about an indicator's history, not proof of what happened in this alert. Requiring several independent sources reduces the effect of single-engine false positives. The threshold of 3 is an explicit judgement that can be tuned; it has not been empirically calibrated.
- **Evidence:**
  - [required] `md5:44d88612fea8a8f36de82e1278abb02f` = `[mock data] 60 of 72 synthetic sources report malicious, 0 suspicious`: Indicator reported malicious by at least 3 sources (mock lookup at 2026-11-30T16\:42\:32Z)
  - [required] `sha256:275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` = `[mock data] 60 of 72 synthetic sources report malicious, 0 suspicious`: Indicator reported malicious by at least 3 sources (mock lookup at 2026-11-30T16\:42\:32Z)
  - [corroborating] `md5:44d88612fea8a8f36de82e1278abb02f` = `[mock data] 60 of 72 synthetic sources report malicious, 0 suspicious`: Indicator reported malicious by at least 10 sources (broad agreement) (mock lookup at 2026-11-30T16\:42\:32Z)
  - [corroborating] `sha256:275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` = `[mock data] 60 of 72 synthetic sources report malicious, 0 suspicious`: Indicator reported malicious by at least 10 sources (broad agreement) (mock lookup at 2026-11-30T16\:42\:32Z)
- **Missing:** Reputation does not show whether the activity succeeded. Confirm in host or network logs that a connection was made or a file executed.

#### CS-TI-001: Indicator reported malicious by multiple threat-intelligence sources

- **Severity:** medium | **Confidence:** medium (base medium; no corroborating observations)
- **Alert:** `01f6b1ca-b619-477d-a378-83949b76be0c`
- **Why it matters:** Reputation is evidence about an indicator's history, not proof of what happened in this alert. Requiring several independent sources reduces the effect of single-engine false positives. The threshold of 3 is an explicit judgement that can be tuned; it has not been empirically calibrated.
- **Evidence:**
  - [required] `domain:login.pay-portal.example` = `[mock data] 7 of 90 synthetic sources report malicious, 1 suspicious`: Indicator reported malicious by at least 3 sources (mock lookup at 2026-11-30T16\:42\:32Z)
- **Missing:** Reputation does not show whether the activity succeeded. Confirm in host or network logs that a connection was made or a file executed.

#### CS-TI-001: Indicator reported malicious by multiple threat-intelligence sources

- **Severity:** medium | **Confidence:** medium (base medium; no corroborating observations)
- **Alert:** `bd85e10d-9d60-4ddc-a20b-93afb8586a3f`
- **Why it matters:** Reputation is evidence about an indicator's history, not proof of what happened in this alert. Requiring several independent sources reduces the effect of single-engine false positives. The threshold of 3 is an explicit judgement that can be tuned; it has not been empirically calibrated.
- **Evidence:**
  - [required] `ipv4:198.51.100.77` = `[mock data] 3 of 90 synthetic sources report malicious, 0 suspicious`: Indicator reported malicious by at least 3 sources (mock lookup at 2026-11-30T16\:42\:32Z)
  - [required] `domain:login.pay-portal.example` = `[mock data] 7 of 90 synthetic sources report malicious, 1 suspicious`: Indicator reported malicious by at least 3 sources (mock lookup at 2026-11-30T16\:42\:32Z)
- **Missing:** Reputation does not show whether the activity succeeded. Confirm in host or network logs that a connection was made or a file executed.

### 3.3 Correlation

Window: 60 minutes. Groups: 1. Unrelated alerts: 0.

*Confirmed* = a specific shared fact links the alerts; *potential* = shared context 
only. Neither means the alerts are malicious or part of one incident.

#### Group 1 (potential): 3 alerts over 14m 51s involving host(s) ws-031 and user(s) carol; shared indicators\: domain\:login.pay-portal.example

- `01f6b1ca` -> `bd85e10d` (+755s, confirmed): shared\_indicator\: both contain domain login.pay-portal.example; shared\_user\: both involve user carol
- `01f6b1ca` -> `b3f5139b` (+891s, potential): shared\_user\: both involve user carol
- `bd85e10d` -> `b3f5139b` (+136s, potential): shared\_host\: both on host ws-031; shared\_user\: both involve user carol

### 3.4 MITRE ATT&CK® techniques (v20.1)

| Technique | Name | Tactic | Rule | Confidence | Rationale |
|---|---|---|---|---|---|
| [T1204.002](https://attack.mitre.org/techniques/T1204/002) | User Execution\: Malicious File | Execution | CS-WIN-005 | medium (lower of finding confidence (high) and mapping fit (medium)) | Running a file from Downloads is normal on its own. Mapped to Malicious File only when threat intelligence reports the file's hash as malicious. |

## 4. Recommendations

- Validate each finding against the original events listed below before acting.
- Obtain the file hash (if not present) and check its reputation. (CS-WIN-005)
- Identify how the file arrived (browser download, email attachment, archive extraction). (CS-WIN-005)
- Review child processes, persistence changes and network connections created after execution. (CS-WIN-005)
- Confirm what the host did with the indicator (connection, DNS resolution, file execution). (CS-TI-001)
- Check when the reputation data was last updated by the provider. (CS-TI-001)
- Search for the indicator across other alerts and hosts. (CS-TI-001)

## 5. Additional evidence to collect

- Whether the user intended to download and run this file is not recorded; confirm with the user or browser history. (CS-WIN-005)
- Reputation does not show whether the activity succeeded. Confirm in host or network logs that a connection was made or a file executed. (CS-TI-001)

## 6. Limitations

- Threat-intelligence results from the 'mock' provider are SYNTHETIC demonstration data, not real intelligence.
- Some correlation groups rely on contextual links (same host or user) only; treat them as leads, not established relationships.
- Detection used 6 rule(s); activity outside their scope is not detected.
- CS-WIN-005\: Installers and portable tools are routinely run from Downloads.
- CS-WIN-005\: Paths using environment variables or short (8.3) names are not matched.
- CS-TI-001\: Shared hosting and CDN IP addresses can carry reputation from unrelated tenants.
- CS-TI-001\: Reputation can be outdated in either direction.
- CS-TI-001\: Detection counts are not comparable across providers.

## 7. Evidence references

| Alert ID | Source alert ID | Fingerprint (SHA-256) |
|---|---|---|
| `01f6b1ca-b619-477d-a378-83949b76be0c` | `SYN-0301` | `b091dff765710623cb78f8b2e5e8b3faa9553760adf4ae8913b35f5329f62e7f` |
| `bd85e10d-9d60-4ddc-a20b-93afb8586a3f` | `SYN-0302` | `928ddeb6f466fa5dc9b2b834cf776413562a581dc6f755714bfd5fd5592a0917` |
| `b3f5139b-c0fa-4552-b7cf-0dc78db3d52a` | `SYN-0303` | `8fa63bcdcb919889d5d1968cd1dd8d21730c9c432ef79033275d5e1f6f5e0d91` |

- **Rules triggered:** CS-TI-001, CS-WIN-005
- **Rules evaluated:** CS-TI-001, CS-WIN-001, CS-WIN-002, CS-WIN-003, CS-WIN-004, CS-WIN-005
- **Enrichment records:**
  - `mock:domain:login.pay-portal.example status=found at 2026-11-30T16:42:32Z`
  - `mock:domain:pay-portal.example status=found at 2026-11-30T16:42:32Z`
  - `mock:ipv4:10.20.30.31 status=not_found at 2026-11-30T16:42:32Z`
  - `mock:ipv4:198.51.100.77 status=found at 2026-11-30T16:42:32Z`
  - `mock:md5:44d88612fea8a8f36de82e1278abb02f status=found at 2026-11-30T16:42:32Z`
  - `mock:sha256:275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f status=found at 2026-11-30T16:42:32Z`

## 8. Reproducibility

- Tool: \0.1.0.dev0
- Analysis: 2026-11-30 16:42:32Z to 2026-11-30 16:42:32Z
- Options:

```json
{
  "cache_path": null,
  "correlation": {
    "group_potential_links": true,
    "ignored_hosts": [
      "unknown",
      "-",
      "localhost",
      "n/a"
    ],
    "ignored_indicators": [],
    "ignored_users": [
      "-",
      "network service",
      "n/a",
      "system",
      "local service",
      "nt authority\\system"
    ],
    "window": "PT1H"
  },
  "default_source": null,
  "enrich": true,
  "max_lookups": 20,
  "providers": [
    "mock"
  ],
  "rules_dir": null
}
```

## Disclaimers

- Automated analysis is decision support. Every finding requires analyst validation against the original events before any response action.
- Severity describes the potential impact of a finding if it is malicious; confidence describes how strongly the alert supports the rule. Neither is a probability of compromise.
- The absence of findings does not establish that activity is benign; it means none of the evaluated rules matched the available evidence.
- Threat-intelligence reputation is evidence about an indicator's history, not proof of malicious activity in this environment; an unknown indicator is not a benign one.

*© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.*
