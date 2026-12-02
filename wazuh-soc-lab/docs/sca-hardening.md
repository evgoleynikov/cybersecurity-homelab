# Security Configuration Assessment — Debian 13

**Policy:** Center for Internet Security Debian Linux 13 Benchmark.

## Initial dashboard score

- Total checks: **207**
- Passed: **78**
- Failed: **109**
- Not applicable: **20**
- Dashboard score: **41%**

This is CIS policy conformity, not a measure of total cybersecurity protection.

## Finding and remediation

**Check 42060:** Ensure telnet client is not installed.

1. Initial result: **Failed**.
2. `dpkg -l` confirmed installed `inetutils-telnet` version `2:2.6-3+deb13u3`.
3. Ran `sudo apt-get -s remove inetutils-telnet`; simulation showed only that package would be removed.
4. Removed the unnecessary package with `sudo apt remove inetutils-telnet`.
5. Confirmed SSH remained active.
6. Restarted the Wazuh Agent to trigger a fresh assessment and verified check **42060 = Passed**.

**Verified improvement:** One CIS check moved from Failed to Passed. The updated aggregate score was **not captured**, so it is not claimed.

This does not prove complete CIS compliance; many checks still require risk-based analysis.
