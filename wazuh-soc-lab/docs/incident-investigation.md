# Controlled incident investigation

**Date:** December 2, 2026  
**Target:** Debian 13 `linux-client`, agent `001`  
**Classification:** Authorized educational exercise; not a genuine attack.

## Evidence timeline (MSK, UTC+03:00)

| Time | Source | Observed event |
|---|---|---|
| 13:58:12.930 | Wazuh rule **5715** | Successful SSH public-key authentication for `evgeny`, source `192.168.100.1`, target `192.168.100.30`, ED25519 |
| 13:58:43 | Terminal | `date -Is`, `whoami`, `hostname` returned `2026-12-02T13:58:43+03:00`, `evgeny`, `linux-client` |
| 14:00:23 | Controlled terminal action | `echo "SOC investigation $(date -Is)" \| sudo tee -a /tmp/wazuh-fim-test/whodata-test.txt` |
| ~14:00 | Wazuh rule **100100**, level 10 | File-modification alert, Who-data attributed process `/usr/bin/tee` (PID 13183, PPID 13182), login user `evgeny`, effective user `root` |
| 14:00:42.822 | Debian Active Response log | Rule **100100** event was recorded by a local Python script |

## Wazuh file-integrity evidence

- `syscheck.path`: `/tmp/wazuh-fim-test/whodata-test.txt`
- `syscheck.mode`: `whodata`
- `syscheck.audit.login_user.name`: `evgeny` (UID 1000)
- `syscheck.audit.user.name`: `root` (UID 0)
- `syscheck.audit.process.name`: `/usr/bin/tee`
- `syscheck.audit.process.id`: `13183`
- Changed attributes included size, mtime, MD5, SHA1, SHA256.

The response log contained:
```text
2026-12-02T11:00:42.822050+00:00 | Rule ID: 100100 | Agent: linux-client | File: /tmp/wazuh-fim-test/whodata-test.txt
```

## Analyst conclusion

The sequence matches the authorized test of an SSH session followed by a privileged modification of a monitored file. Wazuh detected the change and invoked the safe logging response. No unauthorized access, compromise, or malicious intent was demonstrated.

**Attribution limitation:** matching login names and timestamps do not prove every event belongs to the exact same SSH session. Audit session IDs, sudo events, and more complete logs would improve evidentiary strength.

## Improvement ideas

- Capture redacted JSON records and precise timestamps.
- Correlate SSH session identifiers and Auditd session metadata.
- Extend rules to support clear escalation and false-positive handling.
