import re
from datetime import datetime, timedelta
from typing import Dict, Any, List, Tuple

class RuleEngine:
    def __init__(self, config: Dict[str, Any]):
        self.config = config.get("rules", {})
        
        # Sliding window states
        # Key: (ip, user) or (ip), Value: list of datetime timestamps
        self.failed_logins: Dict[Tuple[str, str], List[datetime]] = {}
        self.web_errors: Dict[str, List[datetime]] = {}
        
        # Track already alerted conditions to prevent flooding
        # Key: alert signature e.g. ("brute_force", ip, user) -> timestamp of last alert
        self.alert_cooldowns: Dict[Tuple[str, str, str], datetime] = {}
        self.cooldown_period = timedelta(seconds=30)  # Cooldown alert repeats within 30s

        # Compile regex signatures
        self.signatures = {}
        inj_config = self.config.get("injection_detection", {})
        if inj_config.get("enabled", True):
            for name, pattern in inj_config.get("signatures", {}).items():
                try:
                    self.signatures[name] = re.compile(pattern, re.IGNORECASE)
                except Exception as e:
                    print(f"[Warning] Failed to compile regex pattern for rule '{name}': {e}")

    def _parse_event_time(self, ts_str: str) -> datetime:
        try:
            if ts_str.endswith('Z'):
                ts_str = ts_str[:-1] + '+00:00'
            # Remove any trailing +HH:MM timezone colons for fromisoformat if old python, 
            # but modern python fromisoformat handles it.
            return datetime.fromisoformat(ts_str)
        except Exception:
            return datetime.now()

    def evaluate(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        alerts = []
        event_type = event.get("event_type")
        
        if event_type == "auth":
            alerts.extend(self._check_auth_rules(event))
        elif event_type == "web":
            alerts.extend(self._check_web_rules(event))
            
        return alerts

    def _check_auth_rules(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        alerts = []
        rule_cfg = self.config.get("brute_force", {})
        
        ip = event.get("ip_address") or "unknown_ip"
        user = event.get("user") or "unknown_user"
        event_time = self._parse_event_time(event["timestamp"])
        extra = event.get("extra", {})

        # Rule 1: Auth Brute Force
        if rule_cfg.get("enabled", True) and extra.get("auth_status") in ["failed", "invalid_user"]:
            max_attempts = rule_cfg.get("max_failed_attempts", 5)
            window = rule_cfg.get("window_seconds", 60)
            
            key = (ip, user)
            if key not in self.failed_logins:
                self.failed_logins[key] = []
                
            # Add current attempt
            self.failed_logins[key].append(event_time)
            
            # Clean window
            cutoff = event_time - timedelta(seconds=window)
            self.failed_logins[key] = [t for t in self.failed_logins[key] if t > cutoff]
            
            if len(self.failed_logins[key]) >= max_attempts:
                # Check cooldown to prevent notification flood
                cooldown_key = ("brute_force", ip, user)
                last_alert = self.alert_cooldowns.get(cooldown_key)
                if not last_alert or (event_time - last_alert) > self.cooldown_period:
                    self.alert_cooldowns[cooldown_key] = event_time
                    alerts.append({
                        "timestamp": event["timestamp"],
                        "rule_name": "BruteForceDetected",
                        "severity": "HIGH",
                        "source_ip": ip,
                        "user": user,
                        "message": f"Brute force SSH pattern detected from {ip} for user '{user}' ({len(self.failed_logins[key])} failed attempts within {window}s).",
                        "event_details": event
                    })

        # Rule 2: Privilege Escalation (Direct Root Login or Sudo activity)
        priv_cfg = self.config.get("privilege_escalation", {})
        if priv_cfg.get("enabled", True):
            # Check for accepted root password
            if extra.get("auth_status") == "success" and user == "root" and ip != "127.0.0.1":
                alerts.append({
                    "timestamp": event["timestamp"],
                    "rule_name": "DirectRootLogin",
                    "severity": "CRITICAL",
                    "source_ip": ip,
                    "user": user,
                    "message": f"Successful direct SSH root login from {ip} - highly suspicious operational event.",
                    "event_details": event
                })
            # Check for sudo targeting root commands
            elif extra.get("sudo_target_user") == "root":
                cmd = extra.get("sudo_command", "")
                alerts.append({
                    "timestamp": event["timestamp"],
                    "rule_name": "SudoRootExecution",
                    "severity": "MEDIUM",
                    "source_ip": ip,
                    "user": user,
                    "message": f"User '{user}' executed privileged command via sudo as root: {cmd}",
                    "event_details": event
                })

        return alerts

    def _check_web_rules(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        alerts = []
        ip = event.get("ip_address") or "unknown_ip"
        user = event.get("user") or "unknown_user"
        event_time = self._parse_event_time(event["timestamp"])
        extra = event.get("extra", {})
        
        path = extra.get("path") or ""
        status_code = extra.get("status_code", 200)

        # Rule 1: Injection & Attack Signatures
        inj_cfg = self.config.get("injection_detection", {})
        if inj_cfg.get("enabled", True):
            for attack_type, regex in self.signatures.items():
                # Check path / query parameters for payload
                if regex.search(path):
                    # Severity: Critical for successful attacks, High for others
                    severity = "CRITICAL" if status_code < 400 else "HIGH"
                    alerts.append({
                        "timestamp": event["timestamp"],
                        "rule_name": "WebAttackAttempt",
                        "severity": severity,
                        "source_ip": ip,
                        "user": user,
                        "message": f"Web injection attack payload ({attack_type.upper()}) detected in request path: {path} (HTTP Status {status_code})",
                        "event_details": event
                    })
                    break # Trigger at most one signature alert per request

        # Rule 2: Sensitive Path Access
        sens_cfg = self.config.get("sensitive_access", {})
        if sens_cfg.get("enabled", True):
            for sensitive_path in sens_cfg.get("paths", []):
                # Look for subpath matching (exact or suffix, case-insensitive)
                if sensitive_path.lower() in path.lower():
                    severity = "HIGH" if status_code < 400 else "MEDIUM"
                    alerts.append({
                        "timestamp": event["timestamp"],
                        "rule_name": "SensitiveAccessAttempt",
                        "severity": severity,
                        "source_ip": ip,
                        "user": user,
                        "message": f"Access attempt to sensitive resource/directory: {path} (HTTP Status {status_code})",
                        "event_details": event
                    })
                    break

        # Rule 3: HTTP Error Spike Detection
        err_cfg = self.config.get("error_rate_spike", {})
        if err_cfg.get("enabled", True) and status_code in err_cfg.get("status_codes", []):
            max_errors = err_cfg.get("max_errors", 10)
            window = err_cfg.get("window_seconds", 60)
            
            if ip not in self.web_errors:
                self.web_errors[ip] = []
                
            self.web_errors[ip].append(event_time)
            
            # Clean window
            cutoff = event_time - timedelta(seconds=window)
            self.web_errors[ip] = [t for t in self.web_errors[ip] if t > cutoff]
            
            if len(self.web_errors[ip]) >= max_errors:
                cooldown_key = ("error_spike", ip, "")
                last_alert = self.alert_cooldowns.get(cooldown_key)
                if not last_alert or (event_time - last_alert) > self.cooldown_period:
                    self.alert_cooldowns[cooldown_key] = event_time
                    alerts.append({
                        "timestamp": event["timestamp"],
                        "rule_name": "SuspiciousErrorRate",
                        "severity": "MEDIUM",
                        "source_ip": ip,
                        "user": user,
                        "message": f"Excessive web server errors spikes from IP {ip} ({len(self.web_errors[ip])} errors in {window}s). Possible port/endpoint scanning.",
                        "event_details": event
                    })

        return alerts
