from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from typing import Dict, Any, List

class CLIReporter:
    def __init__(self):
        self.console = Console()

    def print_banner(self) -> None:
        banner = """
+-----------------------------------------------------------------------+
|                SIEM LOG ANALYSIS & DETECTION ENGINE                   |
|                            Version 1.0.0                              |
+-----------------------------------------------------------------------+
        """
        self.console.print(Text(banner, style="cyan"))

    def render_batch_summary(self, stats: Dict[str, Any], alerts: List[Dict[str, Any]]) -> None:
        self.console.print("\n[bold green][+][/bold green] [bold white]Log analysis completed.[/bold white]\n")

        # Construct Statistics Table
        stats_table = Table(show_header=True, header_style="bold cyan", box=None)
        stats_table.add_column("Activity Metric", width=30)
        stats_table.add_column("Count", justify="right", style="bold magenta")
        
        stats_table.add_row("Total Lines Scanned", f"{stats.get('total_lines', 0):,}")
        stats_table.add_row("Valid Log Events Parsed", f"{stats.get('total_events', 0):,}")
        stats_table.add_row("Security Alerts Triggered", f"{len(alerts):,}")
        
        # Construct Severity Table
        sev_counts = stats.get("severity_counts", {})
        severity_table = Table(show_header=True, header_style="bold yellow", box=None)
        severity_table.add_column("Severity Category", width=30)
        severity_table.add_column("Count", justify="right", style="bold")
        
        severity_table.add_row("CRITICAL", str(sev_counts.get("CRITICAL", 0)))
        severity_table.add_row("HIGH", str(sev_counts.get("HIGH", 0)))
        severity_table.add_row("MEDIUM", str(sev_counts.get("MEDIUM", 0)))
        severity_table.add_row("LOW", str(sev_counts.get("LOW", 0)))
        severity_table.add_row("NOTICE", str(sev_counts.get("NOTICE", 0)))

        # Display Stats Panels side-by-side using Panels
        stats_panel = Panel(stats_table, title="[bold cyan]Scan Performance[/bold cyan]", border_style="cyan", expand=False)
        severity_panel = Panel(severity_table, title="[bold yellow]Threat Severity Breakdown[/bold yellow]", border_style="yellow", expand=False)
        
        from rich.columns import Columns
        self.console.print(Columns([stats_panel, severity_panel]))

        if alerts:
            self.console.print("\n[bold red][!] Triggered Security Alerts (Top 50)[/bold red]")
            alerts_table = Table(show_header=True, header_style="bold magenta")
            alerts_table.add_column("Timestamp", style="dim")
            alerts_table.add_column("Rule Triggered", style="bold")
            alerts_table.add_column("Severity")
            alerts_table.add_column("IP Source", style="cyan")
            alerts_table.add_column("User Context", style="green")
            alerts_table.add_column("Security Message", style="white")

            for alert in alerts[:50]:
                sev = alert["severity"]
                if sev == "CRITICAL":
                    sev_str = f"[bold red]{sev}[/bold red]"
                elif sev == "HIGH":
                    sev_str = f"[bold orange1]{sev}[/bold orange1]"
                elif sev == "MEDIUM":
                    sev_str = f"[bold yellow]{sev}[/bold yellow]"
                else:
                    sev_str = f"[bold blue]{sev}[/bold blue]"

                # Format timestamp
                ts = alert["timestamp"][:19].replace("T", " ")
                alerts_table.add_row(
                    ts,
                    alert["rule_name"],
                    sev_str,
                    alert["source_ip"] or "N/A",
                    alert["user"] or "N/A",
                    alert["message"]
                )
            
            self.console.print(alerts_table)
            if len(alerts) > 50:
                self.console.print(f"\n[dim]... and {len(alerts) - 50} more alerts (saved to HTML/JSON reports).[/dim]")
        else:
            self.console.print("\n[bold green][+] No security anomalies detected in this log set.[/bold green]\n")

    def print_event(self, event: Dict[str, Any]) -> None:
        """
        Prints a single event in syslog format to show active scanning.
        """
        ts = event["timestamp"][:19].replace("T", " ")
        etype = event["event_type"].upper()
        
        if etype == "WEB":
            extra = event.get("extra", {})
            method = extra.get("method") or "GET"
            path = extra.get("path") or "/"
            status = extra.get("status_code") or 200
            status_style = "green" if status < 400 else "yellow" if status < 500 else "red"
            msg = f"{event['ip_address']} -> {method} [cyan]{path}[/cyan] [[{status_style}]{status}[/{status_style}]]"
            self.console.print(f"[dim]{ts}[/dim] [[blue]WEB[/blue]] {msg}")
        elif etype == "AUTH":
            service = event.get("extra", {}).get("service") or "auth"
            self.console.print(f"[dim]{ts}[/dim] [[magenta]{service}[/magenta]] {event['message']}")
        else:
            hostname = event.get("extra", {}).get("hostname") or "syslog"
            self.console.print(f"[dim]{ts}[/dim] [[green]{hostname}[/green]] {event['message']}")

    def print_alert(self, alert: Dict[str, Any]) -> None:
        """
        Displays a structured, high-visibility panel for active alerts.
        """
        sev = alert["severity"]
        if sev == "CRITICAL":
            border = "bright_red"
            text_color = "red"
            icon = "[CRITICAL]"
        elif sev == "HIGH":
            border = "red"
            text_color = "orange1"
            icon = "[HIGH]"
        elif sev == "MEDIUM":
            border = "yellow"
            text_color = "yellow"
            icon = "[WARN]"
        else:
            border = "blue"
            text_color = "blue"
            icon = "[INFO]"

        title = f"[bold {text_color}]{icon} SECURITY ALERT: {alert['rule_name']}[/bold {text_color}]"
        
        info = (
            f"[dim]Time:[/dim] {alert['timestamp']}\n"
            f"[dim]Source IP:[/dim] [cyan]{alert['source_ip'] or 'N/A'}[/cyan]   [dim]User Context:[/dim] [green]{alert['user'] or 'N/A'}[/green]\n"
            f"[bold white]{alert['message']}[/bold white]"
        )
        self.console.print(Panel(info, title=title, border_style=border, expand=True))
