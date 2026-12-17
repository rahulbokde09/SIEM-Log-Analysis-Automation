import os
import sys
import yaml
import argparse
from datetime import datetime
from typing import Dict, Any, List

# Import project packages
from parsers import AuthLogParser, WebLogParser, SyslogParser
from rules import RuleEngine
from utils import AlertNotifier, LogTailer
from reporters import JSONReporter, CLIReporter, HTMLReporter

def load_config(config_path: str) -> Dict[str, Any]:
    """
    Loads YAML configuration from the path. Fallbacks to empty dict if missing.
    """
    if not os.path.exists(config_path):
        print(f"[Warning] Config file not found at {config_path}. Using internal defaults.")
        return {}
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception as e:
        print(f"[Error] Failed to read configuration file: {e}")
        sys.exit(1)

def run_batch(args: argparse.Namespace, config: Dict[str, Any], cli: CLIReporter, notifier: AlertNotifier, engine: RuleEngine) -> None:
    """
    Processes logs in high-speed sequential batch mode.
    """
    cli.print_banner()
    print("[*] Starting batch log analysis...")

    # Set up parser mappings
    targets = []
    if args.auth:
        targets.append(("auth", args.auth, AuthLogParser()))
    if args.web:
        targets.append(("web", args.web, WebLogParser()))
    if args.syslog:
        targets.append(("syslog", args.syslog, SyslogParser()))

    stats = {
        "total_lines": 0,
        "total_events": 0,
        "severity_counts": {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "NOTICE": 0,
            "INFO": 0,
            "DEBUG": 0
        }
    }
    alerts: List[Dict[str, Any]] = []

    for category, filepath, parser in targets:
        if not os.path.exists(filepath):
            print(f"[Warning] Target log file not found: {filepath}. Skipping.")
            continue

        print(f"[*] Analyzing {category.upper()} log: {filepath} ...")
        
        # Count lines for stats
        line_count = 0
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for _ in f:
                    line_count += 1
            stats["total_lines"] += line_count
        except Exception:
            pass

        # Parse log events
        for event in parser.parse_file(filepath):
            stats["total_events"] += 1
            
            # Evaluate event against rules
            triggered_alerts = engine.evaluate(event)
            for alert in triggered_alerts:
                alerts.append(alert)
                
                # Notify
                notifier.notify(alert)
                
                # Update stats
                sev = alert["severity"]
                stats["severity_counts"][sev] = stats["severity_counts"].get(sev, 0) + 1

    # Write reports
    if args.output_json:
        print(f"[*] Exporting JSON report to: {args.output_json}")
        JSONReporter.write_report(args.output_json, alerts, stats)
        
    if args.output_html:
        print(f"[*] Exporting HTML dashboard report to: {args.output_html}")
        HTMLReporter.write_report(args.output_html, alerts, stats)

    # CLI Dashboard Display
    cli.render_batch_summary(stats, alerts)

def run_tail(args: argparse.Namespace, config: Dict[str, Any], cli: CLIReporter, notifier: AlertNotifier, engine: RuleEngine) -> None:
    """
    Monitors log files in real-time, displaying live events and alerts.
    """
    cli.print_banner()
    
    tail_map = {}
    parsers = {}
    
    if args.auth:
        tail_map["auth"] = args.auth
        parsers["auth"] = AuthLogParser()
    if args.web:
        tail_map["web"] = args.web
        parsers["web"] = WebLogParser()
    if args.syslog:
        tail_map["syslog"] = args.syslog
        parsers["syslog"] = SyslogParser()

    if not tail_map:
        print("[Error] No files specified for real-time tailing. Use --auth, --web, or --syslog.")
        sys.exit(1)

    print("[*] Starting real-time security monitoring (Tailing mode)...")
    for category, path in tail_map.items():
        print(f"    - Monitoring {category.upper()}: {path}")
    print("[*] Press Ctrl+C to terminate session.\n" + "="*73)

    tailer = LogTailer(tail_map)
    alerts_seen = []
    lines_scanned = 0
    events_parsed = 0
    severity_counts = {}

    try:
        for category, line in tailer.tail():
            lines_scanned += 1
            parser = parsers[category]
            event = parser.parse_line(line)
            
            if event:
                events_parsed += 1
                cli.print_event(event)
                
                triggered_alerts = engine.evaluate(event)
                for alert in triggered_alerts:
                    alerts_seen.append(alert)
                    notifier.notify(alert)
                    cli.print_alert(alert)
                    
                    sev = alert["severity"]
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1
                    
    except KeyboardInterrupt:
        print("\n\n[*] Shutdown requested by operator.")
    finally:
        tailer.close()
        
        # Write reports summarising what happened in tail mode before exit
        stats = {
            "total_lines": lines_scanned,
            "total_events": events_parsed,
            "severity_counts": severity_counts
        }
        
        if alerts_seen:
            if args.output_json:
                print(f"[*] Saving session JSON report to: {args.output_json}")
                JSONReporter.write_report(args.output_json, alerts_seen, stats)
            if args.output_html:
                print(f"[*] Saving session HTML report to: {args.output_html}")
                HTMLReporter.write_report(args.output_html, alerts_seen, stats)
                
        print("[*] SIEM log tailer deactivated successfully. Goodbye.")

def main():
    parser = argparse.ArgumentParser(description="SIEM Log Analysis & Threat Detection Automation Engine")
    
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml rule settings")
    parser.add_argument("--auth", help="Path to Linux Authentication log (e.g. auth.log)")
    parser.add_argument("--web", help="Path to Apache/Nginx web log (e.g. access.log)")
    parser.add_argument("--syslog", help="Path to system syslog file")
    
    parser.add_argument("--tail", action="store_true", help="Monitor logs in real-time")
    
    parser.add_argument("--output-html", default="security_report.html", help="Path to output HTML report dashboard")
    parser.add_argument("--output-json", default="security_report.json", help="Path to output JSON summary file")

    args = parser.parse_args()

    # Out-of-the-box user experience defaults:
    # If no files are specified, look for local mock files.
    if not (args.auth or args.web or args.syslog):
        has_any_default = False
        if os.path.exists("mock_auth.log"):
            args.auth = "mock_auth.log"
            has_any_default = True
        if os.path.exists("mock_web.log"):
            args.web = "mock_web.log"
            has_any_default = True
        if os.path.exists("mock_syslog.log"):
            args.syslog = "mock_syslog.log"
            has_any_default = True
            
        if not has_any_default:
            print("[Info] No active log files specified and no local mock logs found.")
            print("[*] Suggestion: Run 'python generate_mock_logs.py' to generate test data.")
            print("    Or run with explicit parameters: python siem_analyzer.py --auth <file> --web <file>")
            sys.exit(0)

    # Initialize Engine
    config = load_config(args.config)
    engine = RuleEngine(config)
    notifier = AlertNotifier(config)
    cli = CLIReporter()

    if args.tail:
        run_tail(args, config, cli, notifier, engine)
    else:
        run_batch(args, config, cli, notifier, engine)

if __name__ == "__main__":
    main()
