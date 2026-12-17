import os
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, Iterator

class BaseParser(ABC):
    @abstractmethod
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parses a single line of log data.
        
        Returns:
            Dict containing:
                - timestamp (str): ISO format datetime string
                - ip_address (str or None): Source IP address
                - user (str or None): User associated with event
                - severity (str): E.g., INFO, WARNING, ERROR, CRITICAL
                - event_type (str): E.g., auth, web, syslog
                - message (str): Event description
                - raw_line (str): The raw log line
                - extra (dict): Parser-specific metadata (e.g. status code, http method, process name)
            Or None if the line cannot be parsed or should be ignored.
        """
        pass

    def parse_file(self, filepath: str) -> Iterator[Dict[str, Any]]:
        """
        Parses an entire file, yielding parsed event dictionaries.
        """
        if not os.path.exists(filepath):
            return
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                event = self.parse_line(line.rstrip('\r\n'))
                if event:
                    yield event
