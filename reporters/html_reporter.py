import os
from datetime import datetime
from typing import Dict, Any, List
from jinja2 import Template

class HTMLReporter:
    TEMPLATE_STRING = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="SIEM Log Analysis automated audit report dashboard. Real-time security events, threat logs, and network indicators.">
    <title>SIEM Security Analysis Dashboard</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
    
    <style>
        :root {
            --bg: #0b0f19;
            --card-bg: rgba(17, 24, 39, 0.7);
            --card-border: rgba(55, 65, 81, 0.5);
            --card-hover-border: rgba(0, 229, 255, 0.4);
            
            --text-main: #f3f4f6;
            --text-muted: #9ca3af;
            
            --neon-blue: #00e5ff;
            --neon-purple: #b388ff;
            
            --critical: #ff1744;
            --high: #ff9100;
            --medium: #ffea00;
            --low: #00e676;
            --notice: #2979ff;
            
            --critical-bg: rgba(255, 23, 68, 0.15);
            --high-bg: rgba(255, 145, 0, 0.15);
            --medium-bg: rgba(255, 234, 0, 0.1);
            --low-bg: rgba(0, 230, 118, 0.15);
            --notice-bg: rgba(41, 121, 255, 0.15);
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            font-family: 'Outfit', sans-serif;
            background-color: var(--bg);
            color: var(--text-main);
            line-height: 1.6;
            padding-bottom: 60px;
            background-image: 
                radial-gradient(at 10% 20%, rgba(26, 32, 60, 0.3) 0px, transparent 50%),
                radial-gradient(at 90% 80%, rgba(18, 50, 60, 0.2) 0px, transparent 50%);
            background-attachment: fixed;
        }

        header {
            padding: 40px 5% 20px;
            background: linear-gradient(180deg, rgba(17, 24, 39, 0.9) 0%, rgba(11, 15, 25, 0) 100%);
            border-bottom: 1px solid rgba(55, 65, 81, 0.2);
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 20px;
        }

        .header-title h1 {
            font-size: 2.2rem;
            font-weight: 800;
            background: linear-gradient(90deg, var(--neon-blue), var(--neon-purple));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            letter-spacing: -0.5px;
        }

        .header-title p {
            color: var(--text-muted);
            font-size: 0.95rem;
            margin-top: 4px;
        }

        .header-meta {
            text-align: right;
        }

        .header-meta .badge {
            background-color: rgba(0, 229, 255, 0.1);
            border: 1px solid var(--neon-blue);
            color: var(--neon-blue);
            padding: 6px 14px;
            border-radius: 20px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.85rem;
            box-shadow: 0 0 15px rgba(0, 229, 255, 0.15);
        }

        main {
            max-width: 90%;
            margin: 30px auto;
            display: grid;
            gap: 30px;
        }

        /* Metrics grid */
        .metrics-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 20px;
        }

        .metric-card {
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 16px;
            padding: 24px;
            position: relative;
            overflow: hidden;
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            backdrop-filter: blur(10px);
        }

        .metric-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 4px;
            background: linear-gradient(90deg, transparent, transparent);
            transition: all 0.3s ease;
        }

        .metric-card:hover {
            transform: translateY(-5px);
            border-color: var(--card-hover-border);
            box-shadow: 0 10px 25px rgba(0, 229, 255, 0.05);
        }

        .metric-card.critical:hover {
            border-color: var(--critical);
            box-shadow: 0 10px 25px rgba(255, 23, 68, 0.1);
        }

        .metric-card.critical::before {
            background: var(--critical);
        }

        .metric-card.high::before {
            background: var(--high);
        }

        .metric-card.total::before {
            background: var(--neon-blue);
        }

        .metric-card.scanned::before {
            background: var(--neon-purple);
        }

        .metric-label {
            font-size: 0.85rem;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: var(--text-muted);
            font-weight: 600;
        }

        .metric-value {
            font-size: 2.5rem;
            font-weight: 800;
            margin-top: 10px;
            font-family: 'Outfit', sans-serif;
        }

        /* Dashboard layout */
        .dashboard-body {
            display: grid;
            grid-template-columns: 350px 1fr;
            gap: 30px;
        }

        @media (max-width: 1100px) {
            .dashboard-body {
                grid-template-columns: 1fr;
            }
        }

        .sidebar-section {
            display: flex;
            flex-direction: column;
            gap: 30px;
        }

        .glass-panel {
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 16px;
            padding: 24px;
            backdrop-filter: blur(10px);
        }

        .glass-panel h2 {
            font-size: 1.25rem;
            font-weight: 700;
            margin-bottom: 20px;
            border-left: 4px solid var(--neon-blue);
            padding-left: 12px;
            letter-spacing: -0.2px;
        }

        /* SVG chart styling */
        .chart-container {
            display: flex;
            flex-direction: column;
            gap: 15px;
            margin-top: 10px;
        }

        .chart-row {
            display: flex;
            flex-direction: column;
            gap: 6px;
        }

        .chart-info {
            display: flex;
            justify-content: space-between;
            font-size: 0.85rem;
        }

        .chart-label {
            color: var(--text-main);
            font-weight: 500;
            word-break: break-all;
        }

        .chart-value {
            font-family: 'JetBrains Mono', monospace;
            color: var(--neon-blue);
        }

        .chart-bar-bg {
            background: rgba(255, 255, 255, 0.05);
            height: 10px;
            border-radius: 5px;
            overflow: hidden;
            width: 100%;
        }

        .chart-bar-fill {
            height: 100%;
            border-radius: 5px;
            background: linear-gradient(90deg, var(--neon-blue), var(--neon-purple));
            width: 0%;
            transition: width 1s ease-out;
        }

        /* Filters and Tables */
        .alerts-section h2 {
            margin-bottom: 20px;
            font-size: 1.5rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .controls-row {
            display: flex;
            gap: 15px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }

        .search-box {
            flex: 1;
            min-width: 250px;
            position: relative;
        }

        .search-box input {
            width: 100%;
            background: rgba(17, 24, 39, 0.8);
            border: 1px solid var(--card-border);
            color: var(--text-main);
            padding: 12px 20px;
            border-radius: 10px;
            font-family: inherit;
            font-size: 0.95rem;
            outline: none;
            transition: border 0.3s;
        }

        .search-box input:focus {
            border-color: var(--neon-blue);
            box-shadow: 0 0 10px rgba(0, 229, 255, 0.1);
        }

        .filter-buttons {
            display: flex;
            gap: 8px;
            flex-wrap: wrap;
        }

        .filter-btn {
            background: rgba(17, 24, 39, 0.8);
            border: 1px solid var(--card-border);
            color: var(--text-muted);
            padding: 10px 18px;
            border-radius: 10px;
            cursor: pointer;
            font-family: inherit;
            font-size: 0.9rem;
            font-weight: 500;
            transition: all 0.2s;
        }

        .filter-btn:hover {
            color: var(--text-main);
            border-color: var(--text-muted);
        }

        .filter-btn.active {
            background: var(--neon-blue);
            color: #000;
            font-weight: 600;
            border-color: var(--neon-blue);
            box-shadow: 0 0 15px rgba(0, 229, 255, 0.2);
        }

        /* Custom buttons per severity when active */
        .filter-btn[data-sev="CRITICAL"].active { background: var(--critical); color: #fff; border-color: var(--critical); box-shadow: 0 0 15px rgba(255, 23, 68, 0.3); }
        .filter-btn[data-sev="HIGH"].active { background: var(--high); color: #fff; border-color: var(--high); box-shadow: 0 0 15px rgba(255, 145, 0, 0.3); }
        .filter-btn[data-sev="MEDIUM"].active { background: var(--medium); color: #000; border-color: var(--medium); box-shadow: 0 0 15px rgba(255, 234, 0, 0.3); }
        .filter-btn[data-sev="LOW"].active { background: var(--low); color: #000; border-color: var(--low); box-shadow: 0 0 15px rgba(0, 230, 118, 0.3); }

        .alerts-table-container {
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 16px;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
        }

        table {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
        }

        th {
            background: rgba(17, 24, 39, 0.9);
            padding: 16px 20px;
            font-size: 0.85rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            color: var(--text-muted);
            border-bottom: 1px solid var(--card-border);
        }

        td {
            padding: 18px 20px;
            font-size: 0.95rem;
            border-bottom: 1px solid rgba(55, 65, 81, 0.3);
            vertical-align: top;
        }

        tr.alert-row {
            cursor: pointer;
            transition: background-color 0.2s;
        }

        tr.alert-row:hover {
            background-color: rgba(255, 255, 255, 0.02);
        }

        .badge-sev {
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 0.75rem;
            font-weight: 700;
            font-family: 'JetBrains Mono', monospace;
            display: inline-block;
            text-transform: uppercase;
        }

        .badge-sev.critical { background: var(--critical-bg); color: var(--critical); border: 1px solid rgba(255, 23, 68, 0.3); }
        .badge-sev.high { background: var(--high-bg); color: var(--high); border: 1px solid rgba(255, 145, 0, 0.3); }
        .badge-sev.medium { background: var(--medium-bg); color: var(--medium); border: 1px solid rgba(255, 234, 0, 0.3); }
        .badge-sev.low { background: var(--low-bg); color: var(--low); border: 1px solid rgba(0, 230, 118, 0.3); }
        .badge-sev.notice { background: var(--notice-bg); color: var(--notice); border: 1px solid rgba(41, 121, 255, 0.3); }

        .time-col {
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.85rem;
            color: var(--text-muted);
            white-space: nowrap;
        }

        .ip-col {
            font-family: 'JetBrains Mono', monospace;
            color: var(--neon-blue);
        }

        .rule-col {
            font-weight: 600;
        }

        /* Collapsible details styling */
        .detail-row {
            display: none;
            background-color: rgba(17, 24, 39, 0.95);
        }

        .detail-row.expanded {
            display: table-row;
        }

        .detail-content {
            padding: 24px;
            border-left: 4px solid var(--neon-blue);
        }

        .detail-content.critical { border-left-color: var(--critical); }
        .detail-content.high { border-left-color: var(--high); }
        .detail-content.medium { border-left-color: var(--medium); }

        .detail-title {
            font-weight: 700;
            margin-bottom: 12px;
            font-size: 1.05rem;
        }

        .raw-log-title {
            color: var(--text-muted);
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin: 15px 0 6px;
            font-weight: 700;
        }

        .raw-log {
            font-family: 'JetBrains Mono', monospace;
            background: #07090e;
            padding: 14px 18px;
            border-radius: 8px;
            border: 1px solid var(--card-border);
            font-size: 0.85rem;
            overflow-x: auto;
            color: #a5b4fc;
            white-space: pre-wrap;
            word-break: break-all;
        }

        .meta-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-top: 15px;
        }

        .meta-item {
            background: rgba(255, 255, 255, 0.02);
            border: 1px solid rgba(255, 255, 255, 0.05);
            padding: 10px 14px;
            border-radius: 8px;
        }

        .meta-label {
            font-size: 0.75rem;
            color: var(--text-muted);
            text-transform: uppercase;
            font-weight: 600;
        }

        .meta-value {
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.85rem;
            margin-top: 4px;
            color: var(--neon-purple);
            word-break: break-all;
        }

        footer {
            text-align: center;
            padding: 40px;
            color: var(--text-muted);
            font-size: 0.85rem;
            border-top: 1px solid rgba(55, 65, 81, 0.2);
            margin-top: 60px;
        }

        footer a {
            color: var(--neon-blue);
            text-decoration: none;
        }

        footer a:hover {
            text-decoration: underline;
        }

        .risk-gauge-container {
            display: flex;
            align-items: center;
            justify-content: center;
            flex-direction: column;
            margin: 20px 0;
        }

        .gauge-svg {
            width: 180px;
            height: 100px;
        }

        .gauge-bg {
            fill: none;
            stroke: #1f2937;
            stroke-width: 12;
            stroke-linecap: round;
        }

        .gauge-fill {
            fill: none;
            stroke: url(#gauge-grad);
            stroke-width: 12;
            stroke-linecap: round;
            stroke-dasharray: 220;
            stroke-dashoffset: 220; /* 220 is empty, 0 is full */
            transition: stroke-dashoffset 1.5s ease-out;
        }

        .gauge-text {
            font-size: 24px;
            font-weight: 800;
            fill: var(--text-main);
            text-anchor: middle;
            font-family: 'Outfit', sans-serif;
        }

        .gauge-desc {
            font-size: 0.85rem;
            text-transform: uppercase;
            font-weight: 700;
            letter-spacing: 0.5px;
            margin-top: -10px;
        }
    </style>
</head>
<body>

    <header>
        <div class="header-title">
            <h1 id="main-title">SIEM Analytics Center</h1>
            <p>Security Information & Threat Intelligence Log Audit Report</p>
        </div>
        <div class="header-meta">
            <span class="badge" id="report-timestamp">Audit Time: {{ audit_time }}</span>
        </div>
    </header>

    <main>
        <!-- Metrics Summary Grid -->
        <section class="metrics-grid" aria-label="Security Metrics Summary">
            <div class="metric-card scanned" id="metric-scanned">
                <div class="metric-label">Lines Scanned</div>
                <div class="metric-value">{{ stats.total_lines }}</div>
            </div>
            <div class="metric-card total" id="metric-events">
                <div class="metric-label">Parsed Events</div>
                <div class="metric-value">{{ stats.total_events }}</div>
            </div>
            <div class="metric-card critical" id="metric-alerts">
                <div class="metric-label">Total Alerts</div>
                <div class="metric-value">{{ alerts|length }}</div>
            </div>
            <div class="metric-card high" id="metric-high-risk">
                <div class="metric-label">High/Critical Alerts</div>
                <div class="metric-value">{{ stats.high_critical_count }}</div>
            </div>
        </section>

        <!-- Dashboard Core Panels -->
        <div class="dashboard-body">
            <!-- Sidebar (Charts and threat ratings) -->
            <section class="sidebar-section" aria-label="Risk Metrics & Charts">
                <!-- Threat Assessment Gauge -->
                <div class="glass-panel">
                    <h2>Threat Assessment</h2>
                    <div class="risk-gauge-container">
                        <svg class="gauge-svg" viewBox="0 0 100 60">
                            <defs>
                                <linearGradient id="gauge-grad" x1="0%" y1="0%" x2="100%" y2="0%">
                                    <stop offset="0%" stop-color="#00e676" />
                                    <stop offset="50%" stop-color="#ffea00" />
                                    <stop offset="100%" stop-color="#ff1744" />
                                </linearGradient>
                            </defs>
                            <path class="gauge-bg" d="M15 50 A 35 35 0 0 1 85 50" />
                            <path id="threat-gauge" class="gauge-fill" d="M15 50 A 35 35 0 0 1 85 50" />
                            <text x="50" y="48" class="gauge-text" id="gauge-score-text">0</text>
                        </svg>
                        <div class="gauge-desc" id="gauge-label">Secure</div>
                    </div>
                </div>

                <!-- Top Attackers Panel -->
                <div class="glass-panel">
                    <h2>Top Threat Sources</h2>
                    <div class="chart-container" id="source-ips-chart">
                        {% if top_ips %}
                            {% for ip, count in top_ips %}
                            <div class="chart-row">
                                <div class="chart-info">
                                    <span class="chart-label">{{ ip }}</span>
                                    <span class="chart-value">{{ count }} alerts</span>
                                </div>
                                <div class="chart-bar-bg">
                                    <div class="chart-bar-fill" data-pct="{{ (count / max_ip_alerts * 100)|int }}%"></div>
                                </div>
                            </div>
                            {% endfor %}
                        {% else %}
                            <p style="color: var(--text-muted); font-size: 0.9rem;">No threats recorded</p>
                        {% endif %}
                    </div>
                </div>

                <!-- Threat Breakdown Panel -->
                <div class="glass-panel">
                    <h2>Threat Vectors</h2>
                    <div class="chart-container" id="threat-vectors-chart">
                        {% if top_rules %}
                            {% for rule, count in top_rules %}
                            <div class="chart-row">
                                <div class="chart-info">
                                    <span class="chart-label">{{ rule }}</span>
                                    <span class="chart-value">{{ count }} alerts</span>
                                </div>
                                <div class="chart-bar-bg">
                                    <div class="chart-bar-fill" data-pct="{{ (count / max_rule_alerts * 100)|int }}%"></div>
                                </div>
                            </div>
                            {% endfor %}
                        {% else %}
                            <p style="color: var(--text-muted); font-size: 0.9rem;">No threats recorded</p>
                        {% endif %}
                    </div>
                </div>
            </section>

            <!-- Table Alerts (Right Panel) -->
            <section class="alerts-section" aria-label="Triggered Alerts Log">
                <h2>
                    Triggered Alerts
                    <span style="font-size: 0.85rem; color: var(--text-muted); font-weight: normal;" id="filtered-count-badge">
                        Showing all {{ alerts|length }} events
                    </span>
                </h2>

                <div class="controls-row">
                    <div class="search-box">
                        <input type="text" id="search-input" placeholder="Search by IP, user, rule name or message content..." aria-label="Search alerts">
                    </div>
                    <div class="filter-buttons" role="tablist" aria-label="Filter alerts by severity">
                        <button class="filter-btn active" data-sev="ALL" role="tab" aria-selected="true" id="btn-filter-all">All</button>
                        <button class="filter-btn" data-sev="CRITICAL" role="tab" aria-selected="false" id="btn-filter-critical">Critical</button>
                        <button class="filter-btn" data-sev="HIGH" role="tab" aria-selected="false" id="btn-filter-high">High</button>
                        <button class="filter-btn" data-sev="MEDIUM" role="tab" aria-selected="false" id="btn-filter-medium">Medium</button>
                        <button class="filter-btn" data-sev="LOW" role="tab" aria-selected="false" id="btn-filter-low">Low/Notice</button>
                    </div>
                </div>

                <div class="alerts-table-container">
                    <table id="alerts-table">
                        <thead>
                            <tr>
                                <th>Timestamp</th>
                                <th>Rule</th>
                                <th>Severity</th>
                                <th>IP Address</th>
                                <th>User Context</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for alert in alerts %}
                            <tr class="alert-row" data-severity="{{ alert.severity }}" onclick="toggleDetail('{{ loop.index }}')">
                                <td class="time-col">{{ alert.timestamp[:19].replace('T', ' ') }}</td>
                                <td class="rule-col">{{ alert.rule_name }}</td>
                                <td>
                                    <span class="badge-sev {{ alert.severity|lower }}">{{ alert.severity }}</span>
                                </td>
                                <td class="ip-col">{{ alert.source_ip or 'N/A' }}</td>
                                <td style="color: var(--neon-purple);">{{ alert.user or 'N/A' }}</td>
                            </tr>
                            <tr class="detail-row" id="detail-{{ loop.index }}" data-severity="{{ alert.severity }}">
                                <td colspan="5">
                                    <div class="detail-content {{ alert.severity|lower }}">
                                        <div class="detail-title">{{ alert.message }}</div>
                                        
                                        <div class="meta-grid">
                                            <div class="meta-item">
                                                <div class="meta-label">Detection Rule</div>
                                                <div class="meta-value">{{ alert.rule_name }}</div>
                                            </div>
                                            <div class="meta-item">
                                                <div class="meta-label">Severity Level</div>
                                                <div class="meta-value">{{ alert.severity }}</div>
                                            </div>
                                            <div class="meta-item">
                                                <div class="meta-label">Log Event Type</div>
                                                <div class="meta-value">{{ alert.event_details.event_type }}</div>
                                            </div>
                                            <div class="meta-item">
                                                <div class="meta-label">Source Identity</div>
                                                <div class="meta-value">IP: {{ alert.source_ip or 'N/A' }} | User: {{ alert.user or 'N/A' }}</div>
                                            </div>
                                        </div>

                                        <div class="raw-log-title">Raw Log Source Line</div>
                                        <div class="raw-log">{{ alert.event_details.raw_line }}</div>

                                        {% if alert.event_details.extra %}
                                        <div class="raw-log-title">Parsed Context Meta</div>
                                        <div class="raw-log" style="color: #a7f3d0;">{{ alert.event_details.extra | tojson(indent=2) }}</div>
                                        {% endif %}
                                    </div>
                                </td>
                            </tr>
                            {% endfor %}
                            {% if not alerts %}
                            <tr>
                                <td colspan="5" style="text-align: center; color: var(--text-muted); padding: 40px 0;">
                                    No alerts logged. System is operating within normal parameters.
                                </td>
                            </tr>
                            {% endif %}
                        </tbody>
                    </table>
                </div>
            </section>
        </div>
    </main>

    <footer>
        <p>SIEM Security Analysis Dashboard. Generated by Antigravity AI Engine. &copy; 2026. <a href="#">Automation SecOps System</a>.</p>
    </footer>

    <script>
        // Set gauge values dynamically
        window.addEventListener('DOMContentLoaded', () => {
            const score = {{ threat_score }};
            const strokeVal = 220 - (220 * (score / 100));
            
            const gauge = document.getElementById('threat-gauge');
            const gaugeText = document.getElementById('gauge-score-text');
            const label = document.getElementById('gauge-label');
            
            setTimeout(() => {
                if(gauge) gauge.style.strokeDashoffset = strokeVal;
                
                // Animate score counter
                let current = 0;
                const interval = setInterval(() => {
                    if (current >= score) {
                        clearInterval(interval);
                    } else {
                        current += 1;
                        if(gaugeText) gaugeText.textContent = current;
                    }
                }, 15);
            }, 100);

            // Set labels
            if (score >= 75) {
                label.textContent = 'Critical Threat';
                label.style.color = 'var(--critical)';
            } else if (score >= 45) {
                label.textContent = 'High Threat';
                label.style.color = 'var(--high)';
            } else if (score >= 15) {
                label.textContent = 'Medium Threats';
                label.style.color = 'var(--medium)';
            } else {
                label.textContent = 'Secure Status';
                label.style.color = 'var(--low)';
            }

            // Animate sidebar charts bars
            const bars = document.querySelectorAll('.chart-bar-fill');
            setTimeout(() => {
                bars.forEach(bar => {
                    const pct = bar.getAttribute('data-pct');
                    bar.style.width = pct;
                });
            }, 300);

            // Set up live filtering
            const searchInput = document.getElementById('search-input');
            const filterBtns = document.querySelectorAll('.filter-btn');
            
            if (searchInput) {
                searchInput.addEventListener('input', filterAlerts);
            }
            
            filterBtns.forEach(btn => {
                btn.addEventListener('click', (e) => {
                    filterBtns.forEach(b => {
                        b.classList.remove('active');
                        b.setAttribute('aria-selected', 'false');
                    });
                    btn.classList.add('active');
                    btn.setAttribute('aria-selected', 'true');
                    filterAlerts();
                });
            });
        });

        function toggleDetail(index) {
            const detailRow = document.getElementById(`detail-${index}`);
            if (detailRow) {
                detailRow.classList.toggle('expanded');
            }
        }

        function filterAlerts() {
            const query = document.getElementById('search-input').value.toLowerCase();
            const activeBtn = document.querySelector('.filter-btn.active');
            const targetSev = activeBtn ? activeBtn.getAttribute('data-sev') : 'ALL';
            
            const rows = document.querySelectorAll('#alerts-table tbody tr.alert-row');
            let visibleCount = 0;

            rows.forEach(row => {
                const index = row.rowIndex;
                // Since details is next row, we target it dynamically
                const detailRow = row.nextElementSibling;
                
                const sev = row.getAttribute('data-severity').toUpperCase();
                const content = row.innerText.toLowerCase() + (detailRow ? detailRow.innerText.toLowerCase() : '');
                
                let matchesSearch = content.includes(query);
                let matchesSeverity = false;

                if (targetSev === 'ALL') {
                    matchesSeverity = true;
                } else if (targetSev === 'LOW') {
                    matchesSeverity = (sev === 'LOW' || sev === 'NOTICE' || sev === 'INFO');
                } else {
                    matchesSeverity = (sev === targetSev);
                }

                if (matchesSearch && matchesSeverity) {
                    row.style.display = 'table-row';
                    visibleCount++;
                } else {
                    row.style.display = 'none';
                    if (detailRow && detailRow.classList.contains('detail-row')) {
                        detailRow.classList.remove('expanded');
                    }
                }
            });

            // Update badge text
            const badge = document.getElementById('filtered-count-badge');
            if (badge) {
                badge.textContent = `Showing ${visibleCount} of ${rows.length} alerts`;
            }
        }
    </script>
</body>
</html>
"""

    @classmethod
    def write_report(cls, filepath: str, alerts: List[Dict[str, Any]], stats: Dict[str, Any]) -> None:
        """
        Compiles the HTML template and writes the responsive dashboard report to the file system.
        """
        # 1. Analyze threat details
        top_ips_dict = {}
        top_rules_dict = {}
        high_critical = 0

        for alert in alerts:
            ip = alert.get("source_ip") or "Local / Internal"
            top_ips_dict[ip] = top_ips_dict.get(ip, 0) + 1
            
            rule = alert.get("rule_name")
            top_rules_dict[rule] = top_rules_dict.get(rule, 0) + 1
            
            if alert.get("severity") in ["HIGH", "CRITICAL"]:
                high_critical += 1

        stats["high_critical_count"] = high_critical

        # Sorting dictionaries
        top_ips = sorted(top_ips_dict.items(), key=lambda x: x[1], reverse=True)[:5]
        top_rules = sorted(top_rules_dict.items(), key=lambda x: x[1], reverse=True)[:5]

        max_ip_alerts = top_ips[0][1] if top_ips else 1
        max_rule_alerts = top_rules[0][1] if top_rules else 1

        # 2. Calculate threat score (0 to 100)
        # Weighting: Critical=25, High=15, Medium=5, Low/Notice=1
        threat_score = 0
        if alerts:
            score_total = 0
            for alert in alerts:
                sev = alert.get("severity", "INFO")
                if sev == "CRITICAL":
                    score_total += 25
                elif sev == "HIGH":
                    score_total += 15
                elif sev == "MEDIUM":
                    score_total += 5
                else:
                    score_total += 1
            # Cap at 100, normalize base
            threat_score = min(score_total, 100)

        # Update stats
        stats["severity_counts"] = stats.get("severity_counts", {})

        # Compile template
        template = Template(cls.TEMPLATE_STRING)
        html_content = template.render(
            audit_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"),
            alerts=alerts,
            stats=stats,
            top_ips=top_ips,
            top_rules=top_rules,
            max_ip_alerts=max_ip_alerts,
            max_rule_alerts=max_rule_alerts,
            threat_score=threat_score
        )

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_content)
