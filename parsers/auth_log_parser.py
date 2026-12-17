import re
from datetime import datetime
from typing import Dict, Any, Optional
from parsers.base_parser import BaseParser

class AuthLogParser(BaseParser):
    MONTH_MAP = {
        "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
    }
    
    # Matching syslog headers: "Jun 25 11:20:00 hostname service[pid]: message"
    HEADER_REGEX = re.compile(
        r'^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<hostname>\S+)\s+(?P<service>[a-zA-Z0-9_\-\[\]]+):\s+(?P<message>.*)$'
    )

    # Detailed patterns for sshd and sudo
    FAILED_SSHD = re.compile(r'(?:Failed password|Failed keyboard-interactive/pam) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)')
    ACCEPTED_SSHD = re.compile(r'Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)')
    INVALID_USER_SSHD = re.compile(r'Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?')
    SUDO_CMD = re.compile(r'^\s*(?P<operator>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>.*?)\s*;\s*USER=(?P<user>\S+)\s*;\s*COMMAND=(?P<command>.*)$')

    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        if not line.strip():
            return None
            
        header_match = self.HEADER_REGEX.match(line)
        if not header_match:
            return None

        data = header_match.groupdict()
        message = data['message']
        service = data['service']

        # Construct timestamp
        try:
            current_year = datetime.now().year
            month_num = self.MONTH_MAP.get(data['month'], 1)
            day_num = int(data['day'])
            time_obj = datetime.strptime(data['time'], '%H:%M:%S').time()
            dt = datetime(current_year, month_num, day_num, time_obj.hour, time_obj.minute, time_obj.second)
            timestamp_iso = dt.isoformat()
        except Exception:
            timestamp_iso = datetime.now().isoformat()

        event = {
            "timestamp": timestamp_iso,
            "ip_address": None,
            "user": None,
            "severity": "INFO",
            "event_type": "auth",
            "message": message,
            "raw_line": line,
            "extra": {
                "service": service,
                "hostname": data['hostname']
            }
        }

        # Check for sshd failures
        if 'sshd' in service:
            # Check Failed logins
            failed_match = self.FAILED_SSHD.search(message)
            if failed_match:
                fm = failed_match.groupdict()
                event["ip_address"] = fm["ip"]
                event["user"] = fm["user"]
                event["severity"] = "WARNING"
                event["extra"]["auth_status"] = "failed"
                event["extra"]["port"] = fm["port"]
                event["extra"]["is_invalid_user"] = bool(fm["invalid"])
                event["message"] = f"Failed login attempt for user '{fm['user']}' from {fm['ip']}"
                return event
                
            # Check Accepted logins
            accepted_match = self.ACCEPTED_SSHD.search(message)
            if accepted_match:
                am = accepted_match.groupdict()
                event["ip_address"] = am["ip"]
                event["user"] = am["user"]
                event["severity"] = "INFO"
                event["extra"]["auth_status"] = "success"
                event["extra"]["port"] = am["port"]
                event["message"] = f"Successful login for user '{am['user']}' from {am['ip']}"
                return event

            # Check Invalid users list
            invalid_user_match = self.INVALID_USER_SSHD.search(message)
            if invalid_user_match:
                im = invalid_user_match.groupdict()
                event["ip_address"] = im["ip"]
                event["user"] = im["user"]
                event["severity"] = "WARNING"
                event["extra"]["auth_status"] = "invalid_user"
                event["extra"]["port"] = im.get("port")
                event["message"] = f"Connection attempt with invalid user '{im['user']}' from {im['ip']}"
                return event

        # Check for sudo commands
        elif 'sudo' in service:
            sudo_match = self.SUDO_CMD.search(message)
            if sudo_match:
                sm = sudo_match.groupdict()
                event["user"] = sm["operator"]
                event["severity"] = "NOTICE" if sm["user"] == "root" else "INFO"
                event["extra"]["sudo_target_user"] = sm["user"]
                event["extra"]["sudo_command"] = sm["command"]
                event["extra"]["sudo_pwd"] = sm["pwd"]
                event["message"] = f"User '{sm['operator']}' executed command via sudo as '{sm['user']}': {sm['command']}"
                return event

        return event
