# SIEM Log Analysis Deployment Guide

This guide details how to deploy the **SIEM Log Analysis Automation** engine in a production Linux environment. It covers local systemd service deployment, central syslog receiver setups, log rotation handling, and security permissions.

---

## 1. Run as a System Service (Daemon Mode)

To run the SIEM Analyzer as a persistent background daemon that starts automatically when the server boots, use `systemd`.

### Step 1: Create a Systemd Service File
Create the service configuration file `/etc/systemd/system/siem-analyzer.service` using a text editor (e.g., `sudo nano`):

```ini
[Unit]
Description=SIEM Log Analysis Automation Engine
After=network.target

[Service]
Type=simple
User=siem
Group=adm
WorkingDirectory=/opt/siem-analyzer
Environment=PATH=/opt/siem-analyzer/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
ExecStart=/opt/siem-analyzer/venv/bin/python siem_analyzer.py --auth /var/log/auth.log --web /var/log/nginx/access.log --tail --output-html /var/www/html/siem_report.html --output-json /opt/siem-analyzer/security_report.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

*Note: In the service configuration above, we run the Python tailer writing the HTML report directly to `/var/www/html/` so that the security dashboard can be viewed on an internal web browser dashboard.*

### Step 2: Enable and Start the Service
Reload the systemd manager configuration, enable the service to launch at boot, and start it:
```bash
sudo systemctl daemon-reload
sudo systemctl enable siem-analyzer.service
sudo systemctl start siem-analyzer.service
```

### Step 3: Check Status and Log Output
Verify that the service is running and inspect stdout/stderr stream outputs:
```bash
sudo systemctl status siem-analyzer.service
sudo journalctl -u siem-analyzer.service -f
```

---

## 2. Deploy in a Centralized Rsyslog Architecture

In a production enterprise network, logs from multiple client nodes are forwarded to a centralized Syslog Server. The SIEM analyzer is deployed on the centralized server to parse and flag incoming threats.

```
+------------+       Rsyslog Forwarding (Port 514)
| Client 01  | ----------------------------------+
+------------+                                   |
                                                 v
+------------+        Rsyslog Forwarding     +---------------+      Analyzes logs      +---------------------+
| Client 02  | ----------------------------> | Central SIEM  | ----------------------> | siem_analyzer.py    |
+------------+                               | Syslog Server |                         +---------------------+
                                             +---------------+                                    |
                                                                                                  v
                                                                                       Slack / Discord Webhooks
                                                                                       HTML Dashboard Reports
```

### Step A: Configure Client Machines (Log Forwarders)
Open `/etc/rsyslog.conf` or create `/etc/rsyslog.d/50-forward.conf` on each client machine and append the forwarding rules (replace with your Central Server IP):
```rsyslog
# Forward all system auth and daemon logs to the central syslog collector via TCP
auth,authpriv.*   @@192.168.1.100:514
daemon.*          @@192.168.1.100:514
```
Restart Rsyslog to apply changes:
```bash
sudo systemctl restart rsyslog
```

### Step B: Configure Central Syslog Server (Log Collector)
1. **Enable Listeners**: Edit `/etc/rsyslog.conf` on the central server to enable incoming UDP/TCP syslog listeners:
   ```rsyslog
   # Provide TCP syslog reception
   module(load="imtcp")
   input(type="imtcp" port="514")

   # Provide UDP syslog reception
   module(load="imudp")
   input(type="imudp" port="514")
   ```

2. **Dynamically Organize Log Directories by Client Hostname**: Set up an Rsyslog template to store incoming logs in separate folders depending on which server forwarded them:
   ```rsyslog
   $template RemoteAuthLog,"/var/log/remote/%HOSTNAME%/auth.log"
   $template RemoteSysLog,"/var/log/remote/%HOSTNAME%/syslog.log"

   # Write remote logs to custom directory paths and prevent them from leaking into local logs
   if ($hosts_or_ips != '127.0.0.1') then {
       if $syslogfacility-text == 'auth' or $syslogfacility-text == 'authpriv' then ?RemoteAuthLog
       else ?RemoteSysLog
       stop
   }
   ```
   Restart Rsyslog on the central server:
   ```bash
   sudo systemctl restart rsyslog
   ```

### Step C: Point the SIEM Analyzer to Centralized Folders
Once Rsyslog organizes remote client directories (e.g. `/var/log/remote/app-server-01/auth.log`, `/var/log/remote/db-server-01/auth.log`), you can:
- **Run a single script instance per machine**: Define individual systemd service instances targeting each server path.
- **Run periodic batch audits**: Create a shell script cronjob that loops through active folders and compiles dashboards:
  ```bash
  #!/bin/bash
  for dir in /var/log/remote/*; do
      hostname=$(basename "$dir")
      if [ -f "$dir/auth.log" ]; then
          python /opt/siem-analyzer/siem_analyzer.py \
            --auth "$dir/auth.log" \
            --output-html "/var/www/html/siem_report_${hostname}.html" \
            --output-json "/opt/siem-reports/report_${hostname}.json"
      fi
  done
  ```

---

## 3. Log Rotation Handling (Logrotate Integration)

Linux servers rotate logs regularly (e.g., daily or weekly) to prevent disk space exhaustion. Standard tools like `logrotate` compress or truncate active log files (such as `/var/log/auth.log` or `/var/log/nginx/access.log`).

### How the Tailer Survives Rotations
The SIEM Analyzer's non-locking tailer (`utils/log_tailer.py`) uses **offset polling**:
1. It reads the file size dynamically using `os.path.getsize(path)`.
2. If `logrotate` truncates the file or replaces it (making `current_size < last_offset`), the tailer automatically catches this condition, resets the file pointer offset to `0` (start of file), and resumes processing.
3. Because files are closed immediately after reading new lines, there are no locked handles that interfere with logrotate renaming active logs.

---

## 4. Security Hardening & Permissions

To maintain strong server hygiene, do not run the SIEM Analyzer script directly as `root`. Run it under a dedicated unprivileged security user.

### Step 1: Create a System User
Create a system user `siem` with no login shell or home directory:
```bash
sudo useradd -r -s /bin/false siem
```

### Step 2: Grant Read Permissions to Logs
In Debian/Ubuntu systems, active security log files in `/var/log/` belong to the `adm` or `syslog` group. Add the `siem` user to the `adm` group to grant read access:
```bash
sudo usermod -aG adm siem
```

### Step 3: Set Ownership of Application Directory
Assign directory permissions to the `siem` user:
```bash
sudo chown -R siem:siem /opt/siem-analyzer
# Allow the dashboard HTML output path to be writable by siem
sudo chown -R siem:www-data /var/www/html
```

### Step 4: Restrict Configuration Access
Since `config.yaml` can contain sensitive API webhooks (like Slack/Discord paths), restrict its access so only the `siem` owner can read it:
```bash
sudo chmod 600 /opt/siem-analyzer/config.yaml
```
