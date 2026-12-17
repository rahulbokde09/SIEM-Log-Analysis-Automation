import json
from datetime import datetime
from typing import Dict, Any, List

class JSONReporter:
    @staticmethod
    def write_report(filepath: str, alerts: List[Dict[str, Any]], stats: Dict[str, Any]) -> None:
        """
        Writes a security audit summary report to the specified file in JSON format.
        """
        report_data = {
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "tool": "SIEM Log Analysis Automation"
            },
            "summary_statistics": stats,
            "alerts_triggered": alerts
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=4)
