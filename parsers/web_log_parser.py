import re
from datetime import datetime
from typing import Dict, Any, Optional
from parsers.base_parser import BaseParser

class WebLogParser(BaseParser):
    # Regex to parse Common and Combined Log Formats
    WEB_REGEX = re.compile(
        r'^(?P<ip>\S+)\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d+)\s+(?P<bytes>\S+)(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
    )

    REQUEST_REGEX = re.compile(r'^(?P<method>\S+)\s+(?P<path>\S+)(?:\s+(?P<version>HTTP/\d\.\d))?$')

    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        if not line.strip():
            return None
            
        match = self.WEB_REGEX.match(line)
        if not match:
            return None

        data = match.groupdict()
        
        # Parse timestamp: e.g., "25/Jun/2026:11:20:00 +0300"
        raw_ts = data['timestamp']
        try:
            # Try parsing with timezone offset
            dt = datetime.strptime(raw_ts.split()[0], '%d/%b/%Y:%H:%M:%S')
            timestamp_iso = dt.isoformat()
        except Exception:
            try:
                # Fallback to current time if parse fails
                timestamp_iso = datetime.now().isoformat()
            except Exception:
                timestamp_iso = datetime.now().isoformat()

        # Parse request line: "GET /index.html HTTP/1.1"
        import urllib.parse
        request = data['request']
        method = None
        path = request
        http_version = None
        
        req_match = self.REQUEST_REGEX.match(request)
        if req_match:
            rm = req_match.groupdict()
            method = rm['method']
            path = urllib.parse.unquote(rm['path'])
            http_version = rm.get('version')

        # Clean user (often '-' in web logs)
        user = data['user']
        if user == '-':
            user = None

        # Clean bytes
        bytes_sent = data['bytes']
        try:
            bytes_sent = int(bytes_sent) if bytes_sent != '-' else 0
        except ValueError:
            bytes_sent = 0

        status_code = int(data['status'])
        
        # Base severity based on response status
        if status_code >= 500:
            severity = "ERROR"
        elif status_code >= 400:
            severity = "WARNING"
        else:
            severity = "INFO"

        event = {
            "timestamp": timestamp_iso,
            "ip_address": data['ip'],
            "user": user,
            "severity": severity,
            "event_type": "web",
            "message": f"Web request: {method or 'UNKNOWN'} {path} - Status: {status_code}",
            "raw_line": line,
            "extra": {
                "method": method,
                "path": path,
                "status_code": status_code,
                "bytes_sent": bytes_sent,
                "referrer": data.get('referrer'),
                "user_agent": data.get('user_agent')
            }
        }
        
        return event
