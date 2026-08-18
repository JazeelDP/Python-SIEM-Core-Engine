import json
import re
import os
from collections import Counter
from datetime import datetime

# Path Configurations
AUTH_LOG_PATH = "logs/auth.log"
WEB_LOG_PATH = "logs/web_access.log"
RULES_PATH = "rules.json"
ALERT_OUTPUT_PATH = "alerts.json"

class MiniSIEMEngine:
    def __init__(self, rules_file):
        self.rules = self._load_rules(rules_file)
        self.normalized_events = []
        self.alerts = []

    def _load_rules(self, rules_file):
        if os.path.exists(rules_file):
            with open(rules_file, "r") as f:
                return json.load(f).get("rules", [])
        return []

    def parse_auth_logs(self, file_path):
        """Parse Linux SSH authentication log files into standardized SIEM fields."""
        if not os.path.exists(file_path):
            return

        ssh_failed_pattern = r"Failed password for .* from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
        
        with open(file_path, "r") as f:
            for line in f:
                match = re.search(ssh_failed_pattern, line)
                if match:
                    event = {
                        "timestamp": datetime.utcnow().isoformat(),
                        "log_type": "auth",
                        "event_type": "SSH_FAILED",
                        "source_ip": match.group(1),
                        "raw_log": line.strip()
                    }
                    self.normalized_events.append(event)

    def parse_web_logs(self, file_path):
        """Parse Apache/Nginx web logs into standardized SIEM fields."""
        if not os.path.exists(file_path):
            return

        web_pattern = r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) - - \[.*\] "(GET|POST) (.*?) HTTP/.*"'
        
        with open(file_path, "r") as f:
            for line in f:
                match = re.search(web_pattern, line)
                if match:
                    event = {
                        "timestamp": datetime.utcnow().isoformat(),
                        "log_type": "web",
                        "source_ip": match.group(1),
                        "request_path": match.group(3),
                        "raw_log": line.strip()
                    }
                    self.normalized_events.append(event)

    def evaluate_correlation_rules(self):
        """Correlate normalized log telemetry against active SIEM detection rules."""
        for rule in self.rules:
            # Rule 1: Threshold-based logic (e.g., SSH Brute Force)
            if "field" in rule and "threshold" in rule:
                ip_counter = Counter()
                for event in self.normalized_events:
                    if event.get("log_type") == rule["log_type"] and event.get(rule["field"]) == rule["match_value"]:
                        ip_counter[event["source_ip"]] += 1

                for ip, count in ip_counter.items():
                    if count >= rule["threshold"]:
                        self._trigger_alert(rule, source_ip=ip, count=count)

            # Rule 2: Pattern-matching logic (e.g., Web Exploit Payload)
            if "patterns" in rule:
                for event in self.normalized_events:
                    if event.get("log_type") == rule["log_type"]:
                        path = event.get("request_path", "")
                        for pattern in rule["patterns"]:
                            if pattern in path:
                                self._trigger_alert(rule, source_ip=event["source_ip"], payload=pattern, raw=event["raw_log"])

    def _trigger_alert(self, rule, **kwargs):
        alert = {
            "alert_id": f"ALT-{len(self.alerts) + 101}",
            "timestamp": datetime.utcnow().isoformat(),
            "rule_id": rule["rule_id"],
            "rule_name": rule["name"],
            "severity": rule["severity"],
            "mitre_tactic": rule["mitre_tactic"],
            "mitre_technique": rule["mitre_technique"],
            "details": kwargs
        }
        self.alerts.append(alert)

    def export_alerts(self):
        """Write alerts out to structured JSON for SOC Analyst review."""
        with open(ALERT_OUTPUT_PATH, "w") as f:
            json.dump(self.alerts, f, indent=4)
        
        print("\n========================================================")
        print("          MINI-SIEM THREAT DETECTION SUMMARY            ")
        print("========================================================\n")
        print(f"[+] Total Events Processed: {len(self.normalized_events)}")
        print(f"[!] Security Alerts Generated: {len(self.alerts)}\n")

        for alert in self.alerts:
            print(f"[{alert['severity']}] {alert['rule_name']} (Rule: {alert['rule_id']})")
            print(f" ├─ Target/Source IP: {alert['details'].get('source_ip')}")
            print(f" ├─ MITRE Tactic:     {alert['mitre_tactic']}")
            print(f" └─ MITRE Technique:  {alert['mitre_technique']}\n")


if __name__ == "__main__":
    siem = MiniSIEMEngine(RULES_PATH)
    
    # Ingest and Normalize
    siem.parse_auth_logs(AUTH_LOG_PATH)
    siem.parse_web_logs(WEB_LOG_PATH)
    
    # Correlate and Alert
    siem.evaluate_correlation_rules()
    siem.export_alerts()