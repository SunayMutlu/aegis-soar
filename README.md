# Aegis-SOAR: Multi-Node Linux Threat Detection & Active Defense Engine

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Framework](https://img.shields.io/badge/MITRE-ATT%26CK-red)

**Aegis-SOAR** is a lightweight, multi-node **Security Orchestration, Automation, and Response (SOAR)** and **Host-Based Intrusion Prevention (HIPS)** engine written in Python for cloud Linux servers.

It monitors systemd journal logs (`journalctl`) in real time, enriches attacker indicators with **AbuseIPDB** and **IP Geolocation** threat intelligence, classifies behaviors against the **MITRE ATT&CK** framework, checks critical files with **SHA-256 File Integrity Monitoring (FIM)**, automatically enforces **UFW firewall quarantines**, and delivers interactive **Telegram ChatOps** alerts.

---

## Architecture

```mermaid
flowchart LR
    A["Linux Journal Logs\n(SSH, Sudo, Logins)"] --> B["Real-Time Parser\n(Regex Engine)"]
    F["Critical File Paths\n(/etc/passwd, sshd_config)"] --> G["SHA-256 FIM\nWatchdog"]
    B --> C["Async Event Queue\n(Thread-Safe Worker)"]
    G --> C
    C --> D["Threat Enrichment\n(AbuseIPDB + IP-API)"]
    C --> E["MITRE ATT&CK\nClassifier"]
    D --> H{"Risk Threshold\n(>=3 hits or >=80% Abuse)"}
    E --> H
    H -->|"Auto-Quarantine"| I["UFW Firewall Rule\n(Validated IP Block)"]
    H -->|"Report IOC"| J["AbuseIPDB Report API"]
    H -->|"HTML Alert / ChatOps"| K["Telegram Bot\n(Master Polling + Agent Push)"]
    C --> L[("SQLite Incident DB\n(incidents.db)")]
```

### Multi-Node Design (Conflict-Free Telegram ChatOps)
* **Master Node (`role: "master"`):** Monitors its local logs, enforces local UFW rules, serves `/status` and `/report` commands, handles inline quarantine callbacks, and optionally exposes an authenticated HTTP cluster receiver (`X-Cluster-Secret`).
* **Agent Nodes (`role: "agent"`):** Monitor local logs and enforce local UFW rules independently while pushing HTML-formatted alerts directly to the shared Telegram channel—avoiding Telegram API `409 Conflict` (`getUpdates` collision) errors across distributed servers.

---

## Key Capabilities

* **Real-Time Log Threat Hunting:**
  * Detects SSH brute-force and user enumeration (`Invalid user`, `Failed password`, dropped pre-auth sessions).
  * Detects internal privilege escalation attempts (`sudo` authentication failures).
  * Alerts immediately on successful SSH logins (**Login Watchdog**) with source IP and geolocation.
* **MITRE ATT&CK Classification:**
  * `T1110.001` — Password Guessing (`TA0006`)
  * `T1548.003` — Sudo & Sudo Caching Abuse (`TA0004`)
  * `T1190` — Exploit Public-Facing Application (`TA0001` — targeted ERP/Odoo/SAP probing)
  * `T1609` — Container Administration/Execution Probing (`TA0002` — Docker/K8s)
  * `T1595.002` — Vulnerability Scanning (`TA0001`)
  * `T1098` — Account / Config Manipulation (via SHA-256 FIM)
* **Bi-Directional Threat Intelligence:**
  * Queries **AbuseIPDB** confidence scores and historical report counts before deciding response severity.
  * Automatically reports persistent brute-force IPs back to AbuseIPDB (`Categories 18, 22`).
* **Secure-by-Design Implementation:**
  * Strict IP validation via Python `ipaddress` before invoking UFW (no `shell=True`, preventing command injection).
  * HTML-escaped Telegram payloads (`html.escape`) so attacker-controlled usernames never break message formatting.
  * Secrets isolated in `config.json` (`chmod 600`), never committed to source control.

---

## Quick Start

### 1. Clone & Configure
```bash
git clone https://github.com/SunayMutlu/aegis-soar.git
cd aegis-soar
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp config.example.json config.json
chmod 600 config.json
```

Edit `config.json` with your Telegram bot token, chat ID, node name, and AbuseIPDB key.

### 2. Run Unit Tests
```bash
python3 -m unittest discover -s tests -v
```

### 3. Deploy as a Systemd Service
```bash
sudo cp systemd/aegis-soar.service /etc/systemd/system/aegis-soar.service
# Update WorkingDirectory and ExecStart paths if needed
sudo systemctl daemon-reload
sudo systemctl enable --now aegis-soar.service
sudo systemctl status aegis-soar.service
```

---

## Telegram ChatOps Commands (Master Node)

| Command | Description |
| :--- | :--- |
| `/status` | Displays node uptime, RAM usage, active UFW deny rule count, total logged incidents, and queue depth. |
| `/report` | Summarizes the last 24 hours of blocked threats, unique attacker IPs, per-node breakdown, and top targeted usernames. |
| **Inline Ban Button** | One-click firewall quarantine (`ufw insert 1 deny`) and AbuseIPDB reporting on suspicious pre-threshold probes. |

---

## License

MIT License — see [LICENSE](LICENSE) for details.
