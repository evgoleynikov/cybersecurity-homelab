#!/usr/bin/env python3
"""Lab-only non-destructive Wazuh Active Response (logging only)."""
import json
import sys
from datetime import datetime, timezone

LOG_FILE = "/var/ossec/logs/soc-lab-response.log"

def main():
    message = json.loads(sys.stdin.readline())
    if message.get("command") != "add":
        return
    alert = message.get("parameters", {}).get("alert", {})
    rule_id = alert.get("rule", {}).get("id", "unknown")
    agent = alert.get("agent", {}).get("name", "unknown")
    file_path = alert.get("syscheck", {}).get("path", "unknown")
    timestamp = datetime.now(timezone.utc).isoformat()
    with open(LOG_FILE, "a", encoding="utf-8") as log:
        log.write(
            f"{timestamp} | Rule ID: {rule_id} | "
            f"Agent: {agent} | File: {file_path}\n"
        )

if __name__ == "__main__":
    main()
