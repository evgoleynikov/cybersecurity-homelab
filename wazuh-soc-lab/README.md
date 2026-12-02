# Wazuh SOC Home Lab

**SIEM · Linux monitoring · Detection Engineering · Incident Investigation**

> This is an authorized educational lab, not a production deployment or a confirmed cyberattack. Findings below are based on observed tests on owned virtual machines. Example configurations are reconstructed and should be compared with the deployed versions before reuse.

## Overview

I deployed Wazuh **4.14.10** on Ubuntu and connected a **Debian 13** endpoint (agent ID `001`). I configured SSH event collection, File Integrity Monitoring (FIM), Linux Audit / Who-data, a custom alert rule, and a safe Active Response script. I then investigated a controlled scenario involving an SSH login, privileged file modification, and automated notification.

## Architecture

```text
Lenovo Windows host / VirtualBox
    Host-only: 192.168.100.1
              |
      192.168.100.0/24
       /             \
Ubuntu Wazuh       Debian 13
wasuh-soc          linux-client
192.168.100.10     192.168.100.30
Manager            Wazuh Agent 001
Indexer            journald + auditd
Dashboard          FIM + Active Response
Filebeat

Both guests also use NAT for package access.
```

All IPs shown are private lab addresses, not public services.

## Verified outcomes

| Topic | Finding |
|---|---|
| SSH monitoring | Rule **5715** detected successful ED25519 public-key login; other controlled SSH failures were tested |
| FIM | Rule **554** detected file creation, **550** modification, **553** deletion |
| Who-data | Identified original login user `evgeny`, effective user `root`, and modifying process |
| Custom detection | Rule **100100**, level **10**, detected changes to a specified test file |
| Active Response | Python script wrote an agent-side response log; no firewall or account actions |
| Vulnerability assessment | Reviewed GCC-family low-severity and libxml2 high-severity findings, including APT versions and exposure limitations |
| Configuration assessment | CIS Debian 13 check **42060** changed from **Failed** to **Passed** after removing unused Telnet client |
| Incident investigation | Correlated a public-key SSH login, privileged file write, Wazuh detection and response log |

## Incident snapshot — 2026-12-02 (MSK)

| Time | Evidence |
|---|---|
| 13:58:12 | SSH public key accepted for `evgeny` from Windows host, Wazuh rule **5715** |
| 13:58:43 | `whoami` and `hostname` verified `evgeny` and `linux-client` |
| 14:00:23 | Authorized `sudo tee` append to monitored file |
| ~14:00 | Wazuh **100100** alert: `/usr/bin/tee`, PID **13183**, login user `evgeny`, process user `root`, `whodata` |
| 14:00:42 | Active Response log entry for rule **100100** |

The event chain is consistent with the exercise, but without an audit session ID it does not conclusively link every event to a single SSH session. No malicious activity was established.

## Technical documentation

- [Deployment and validation](docs/deployment-notes.md)
- [Incident investigation](docs/incident-investigation.md)
- [Vulnerability assessment](docs/vulnerability-assessment.md)
- [CIS SCA remediation](docs/sca-hardening.md)
- [Custom rule XML](rules/soc_lab_rules.xml)
- [Safe Active Response Python script](active-response/soc-lab-response.py)
- [Evidence checklist](evidence/README.md)

## Security and reproducibility

Do **not** publish SSH private keys, passwords, Wazuh installation credential archives, tokens, or unredacted sensitive logs. This repository publishes illustrative configuration snippets and confirmed outcomes; it does not contain full live system configurations. Screenshot evidence is pending review/redaction.

## Next steps

Add sanitized real screenshots and stronger audit-session correlation; connect this lab to a future read-only AI SOC Assistant.

**Author:** Evgeny Oleynikov
