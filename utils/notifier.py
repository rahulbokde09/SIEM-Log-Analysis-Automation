import os
import json
import urllib.request
from datetime import datetime
from typing import Dict, Any

class AlertNotifier:
    def __init__(self, config: Dict[str, Any]):
        self.config = config.get("notifications", {})
        self.alert_log_path = self.config.get("alert_log_file", "alerts.log")
        self.console_alerts = self.config.get("console_alerts", True)
        self.webhook_cfg = self.config.get("webhook", {})

    def notify(self, alert: Dict[str, Any]) -> None:
        # 1. Log to alerts.log
        if self.alert_log_path:
            self._log_to_file(alert)

        # 2. Console notification (CLI orchestrator can also handle this, but we log here too as fallback)
        # Note: In real-time tailing mode, the CLI reporter handles visual formatting.

        # 3. Webhook delivery
        if self.webhook_cfg.get("enabled", False):
            self._send_webhook(alert)

    def _log_to_file(self, alert: Dict[str, Any]) -> None:
        try:
            # Append as standard single-line JSON structure
            with open(self.alert_log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert) + "\n")
        except Exception as e:
            print(f"[Notifier Error] Failed to write alert to file {self.alert_log_path}: {e}")

    def _send_webhook(self, alert: Dict[str, Any]) -> None:
        webhook_url = self.webhook_cfg.get("url")
        if not webhook_url or "XXXXXXXXXXXXXXXXXXXXXXXX" in webhook_url:
            return

        provider = self.webhook_cfg.get("provider", "slack").lower()
        payload = {}

        # Construct payload according to provider guidelines
        if provider == "slack":
            color = "#ff0000" if alert["severity"] in ["HIGH", "CRITICAL"] else "#ffaa00"
            payload = {
                "attachments": [
                    {
                        "fallback": f"SIEM Alert: {alert['rule_name']} - {alert['message']}",
                        "color": color,
                        "title": f"🚨 SIEM Alert: {alert['rule_name']}",
                        "text": alert["message"],
                        "fields": [
                            {"title": "Severity", "value": alert["severity"], "short": True},
                            {"title": "Source IP", "value": alert["source_ip"], "short": True},
                            {"title": "User Context", "value": alert["user"] or "N/A", "short": True},
                            {"title": "Time", "value": alert["timestamp"], "short": True}
                        ],
                        "footer": "SIEM Log Analysis Automation"
                    }
                ]
            }
        elif provider == "discord":
            color = 16711680 if alert["severity"] in ["HIGH", "CRITICAL"] else 16755200  # RGB Hex color values
            payload = {
                "embeds": [
                    {
                        "title": f"🚨 SIEM Alert: {alert['rule_name']}",
                        "description": alert["message"],
                        "color": color,
                        "fields": [
                            {"name": "Severity", "value": alert["severity"], "inline": True},
                            {"name": "Source IP", "value": alert["source_ip"], "inline": True},
                            {"name": "User Context", "value": alert["user"] or "N/A", "inline": True},
                            {"name": "Timestamp", "value": alert["timestamp"], "inline": True}
                        ]
                    }
                ]
            }
        else:  # Generic JSON post
            payload = alert

        try:
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                webhook_url,
                data=data,
                headers={"Content-Type": "application/json"}
            )
            # Timeout set to 3 seconds to avoid blocking log processing
            with urllib.request.urlopen(req, timeout=3.0) as response:
                response.read()
        except Exception as e:
            # Fail silently on network errors so the analyzer doesn't crash
            pass
