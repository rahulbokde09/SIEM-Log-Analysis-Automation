import re
from datetime import datetime
from typing import Dict, Any, Optional
from parsers.base_parser import BaseParser

class SyslogParser(BaseParser):
    MONTH_MAP = {
        "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
    }

    # RFC 5424 format (modern syslog)
    # Example: <34>1 2026-06-25T11:20:00.003Z hostname service 1234 - - message
    RFC5424_REGEX = re.compile(
        r'^<(?P<pri>\d+)>(?P<ver>\d+)\s+(?P<timestamp>\S+)\s+(?P<hostname>\S+)\s+(?P<appname>\S+)\s+(?P<pid>\S+)\s+(?P<msgid>\S+)\s+(?P<structured_data>(?:\[.*?\]|-))\s+(?P<message>.*)$'
    )

    # RFC 3164 format (legacy BSD syslog)
    # Example: Jun 25 11:20:00 hostname service[1234]: message
    RFC3164_REGEX = re.compile(
        r'^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<hostname>\S+)\s+(?P<service>[a-zA-Z0-9_\-\[\]]+):\s+(?P<message>.*)$'
    )

    def _get_severity_from_pri(self, pri: int) -> str:
        # Priority = Facility * 8 + Severity
        severity_code = pri % 8
        severity_map = {
            0: "CRITICAL",  # Emergency
            1: "CRITICAL",  # Alert
            2: "CRITICAL",  # Critical
            3: "ERROR",     # Error
            4: "WARNING",   # Warning
            5: "NOTICE",    # Notice
            6: "INFO",      # Informational
            7: "DEBUG"      # Debug
        }
        return severity_map.get(severity_code, "INFO")

    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        if not line.strip():
            return None

        # 1. Try RFC5424
        match_5424 = self.RFC5424_REGEX.match(line)
        if match_5424:
            data = match_5424.groupdict()
            pri = int(data['pri'])
            severity = self._get_severity_from_pri(pri)
            
            timestamp = data['timestamp']
            # Clean up ISO timezone issues if any, just pass as string
            
            return {
                "timestamp": timestamp,
                "ip_address": None,
                "user": None,
                "severity": severity,
                "event_type": "syslog",
                "message": data['message'],
                "raw_line": line,
                "extra": {
                    "syslog_version": 5424,
                    "hostname": data['hostname'],
                    "appname": data['appname'],
                    "pid": data['pid'],
                    "msgid": data['msgid']
                }
            }

        # 2. Try RFC3164
        match_3164 = self.RFC3164_REGEX.match(line)
        if match_3164:
            data = match_3164.groupdict()
            
            try:
                current_year = datetime.now().year
                month_num = self.MONTH_MAP.get(data['month'], 1)
                day_num = int(data['day'])
                time_obj = datetime.strptime(data['time'], '%H:%M:%S').time()
                dt = datetime(current_year, month_num, day_num, time_obj.hour, time_obj.minute, time_obj.second)
                timestamp_iso = dt.isoformat()
            except Exception:
                timestamp_iso = datetime.now().isoformat()

            # Inspect message for obvious errors
            message = data['message']
            severity = "INFO"
            if any(term in message.lower() for term in ["error", "fail", "unable to", "critical"]):
                severity = "WARNING"

            return {
                "timestamp": timestamp_iso,
                "ip_address": None,
                "user": None,
                "severity": severity,
                "event_type": "syslog",
                "message": message,
                "raw_line": line,
                "extra": {
                    "syslog_version": 3164,
                    "hostname": data['hostname'],
                    "service": data['service']
                }
            }

        return None
