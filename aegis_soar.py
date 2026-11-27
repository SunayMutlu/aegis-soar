# -*- coding: utf-8 -*-
"""Aegis-SOAR: Multi-Node Linux Threat Detection, MITRE ATT&CK Classification & Active Defense Engine."""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import os
import queue
import re
import sqlite3
import subprocess
import threading
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import requests
except ImportError:
    requests = None

try:
    import telebot
    from telebot.types import InlineKeyboardButton, InlineKeyboardMarkup
except ImportError:  # Allows pure-logic unit tests to run without third-party packages installed.
    telebot = None
    InlineKeyboardButton = None
    InlineKeyboardMarkup = None

DEFAULT_CONFIG_PATH = os.getenv("AEGIS_CONFIG_PATH", "/opt/aegis-soar/config.json")

SSH_FAIL_PATTERNS = (
    re.compile(r"Invalid user (\S+) from ([\d.:a-fA-F]+)"),
    re.compile(r"Connection (?:reset|closed) by (?:invalid user|authenticating user) (\S+) ([\d.:a-fA-F]+)"),
    re.compile(r"Failed password for (?:invalid user )?(\S+) from ([\d.:a-fA-F]+)"),
)
SSH_SUCCESS_PATTERN = re.compile(r"Accepted (?:publickey|password|keyboard-interactive) for (\S+) from ([\d.:a-fA-F]+)")
SUDO_FAIL_PATTERN = re.compile(r"sudo:.*authentication failure;.*user=(\S+)")


def esc(val: Any) -> str:
    """Escape dynamic text for safe Telegram HTML rendering."""
    return html.escape(str(val))


def is_valid_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid public (non-private, non-loopback, non-reserved) IP."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def parse_journal_line(line: str, node_name: str) -> Optional[Dict[str, str]]:
    """Parse a single journalctl line into a normalized security event dict, or None."""
    sudo_match = SUDO_FAIL_PATTERN.search(line)
    if sudo_match:
        return {
            "node": node_name,
            "ip": "127.0.0.1",
            "username": sudo_match.group(1),
            "event_type": "sudo",
        }

    success_match = SSH_SUCCESS_PATTERN.search(line)
    if success_match:
        return {
            "node": node_name,
            "ip": success_match.group(2),
            "username": success_match.group(1),
            "event_type": "ssh_login_success",
        }

    for pat in SSH_FAIL_PATTERNS:
        match = pat.search(line)
        if match:
            return {
                "node": node_name,
                "ip": match.group(2),
                "username": match.group(1),
                "event_type": "ssh",
            }
    return None


def analyze_threat(username: str, attack_count: int, event_type: str = "ssh") -> Dict[str, str]:
    """Map an observed event to MITRE ATT&CK techniques, severity, and defensive context."""
    u = username.lower()
    if event_type == "sudo":
        return {
            "mitre": "T1548.003 - Sudo and Sudo Caching",
            "tactic": "TA0004 (Privilege Escalation)",
            "danger": "CRITICAL INSIDER THREAT",
            "why": f"Local user '{esc(username)}' failed sudo authentication attempting root elevation.",
            "lesson": "Monitor sudo failures in real time and enforce least-privilege sudoers policies.",
        }

    if event_type == "fim":
        return {
            "mitre": "T1098 - Account Manipulation",
            "tactic": "TA0003 (Persistence)",
            "danger": "CRITICAL INTEGRITY ALERT",
            "why": f"SHA-256 hash changed on critical file '{esc(username)}'.",
            "lesson": "Critical identity and SSH config files should trigger immediate integrity alerts.",
        }

    if u in {"odoo", "erp", "sap"}:
        return {
            "mitre": "T1190 - Exploit Public-Facing Application",
            "tactic": "TA0001 (Initial Access)",
            "danger": "HIGH",
            "why": "Targeted probe looking for enterprise ERP/financial service accounts.",
            "lesson": "Never expose internal ERP management interfaces directly to the public internet.",
        }

    if u in {"docker", "k8s", "kubernetes", "container"}:
        return {
            "mitre": "T1609 - Container Administration Command",
            "tactic": "TA0002 (Execution)",
            "danger": "CRITICAL",
            "why": "Attempt to compromise container runtime / orchestration management accounts.",
            "lesson": "Isolate container daemons and disable password logins for orchestration users.",
        }

    if u in {"root", "admin", "administrator"}:
        return {
            "mitre": "T1110.001 - Password Guessing",
            "tactic": "TA0006 (Credential Access)",
            "danger": "CRITICAL" if attack_count > 1 else "MEDIUM",
            "why": "Brute-force dictionary attack targeting privileged administrative accounts.",
            "lesson": "Set PermitRootLogin no and PasswordAuthentication no in sshd_config.",
        }

    return {
        "mitre": "T1595.002 - Vulnerability Scanning",
        "tactic": "TA0001 (Reconnaissance)",
        "danger": "MEDIUM",
        "why": f"Automated scanner enumerating account '{esc(username)}'.",
        "lesson": "Enforce key-only SSH auth and restrict exposure behind VPN/allowlists.",
    }


def init_db(db_path: str) -> None:
    """Initialize SQLite incidents table if it does not already exist."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL,
                node TEXT,
                ip TEXT,
                username TEXT,
                country TEXT,
                city TEXT,
                isp TEXT,
                abuse_score INTEGER,
                mitre_technique TEXT,
                reported INTEGER DEFAULT 0
            )"""
        )
        conn.commit()
    finally:
        conn.close()


def record_incident(
    db_path: str,
    timestamp: float,
    node: str,
    ip: str,
    username: str,
    loc: Dict[str, str],
    abuse_score: int,
    mitre_id: str,
    reported_flag: int,
) -> None:
    """Persist a security incident record into SQLite."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO incidents (timestamp, node, ip, username, country, city, isp, abuse_score, mitre_technique, reported) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (timestamp, node, ip, username, loc["country"], loc["city"], loc["isp"], abuse_score, mitre_id, reported_flag),
        )
        conn.commit()
    finally:
        conn.close()


def build_report_summary(db_path: str, since_ts: float) -> Dict[str, Any]:
    """Aggregate 24h threat metrics from incidents.db."""
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        total, unique_ips = cur.execute(
            "SELECT COUNT(*), COUNT(DISTINCT ip) FROM incidents WHERE timestamp > ?", (since_ts,)
        ).fetchone()
        nodes = cur.execute(
            "SELECT node, COUNT(*) FROM incidents WHERE timestamp > ? GROUP BY node", (since_ts,)
        ).fetchall()
        top_users = cur.execute(
            "SELECT username, COUNT(*) FROM incidents WHERE timestamp > ? GROUP BY username ORDER BY COUNT(*) DESC LIMIT 3",
            (since_ts,),
        ).fetchall()
        return {"total": total, "unique_ips": unique_ips, "nodes": nodes, "top_users": top_users}
    finally:
        conn.close()


class FileIntegrityMonitor:
    """SHA-256 File Integrity Monitoring (FIM) for critical authentication/system files."""

    def __init__(self, watch_paths: List[str]):
        self.watch_paths = watch_paths
        self.baselines: Dict[str, Optional[str]] = {p: self._sha256(p) for p in watch_paths}

    @staticmethod
    def _sha256(path: str) -> Optional[str]:
        p = Path(path)
        if not p.is_file():
            return None
        digest = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(8192), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def check_changes(self) -> List[str]:
        """Return paths whose SHA-256 digest changed since baseline and update baseline."""
        changed: List[str] = []
        for path in self.watch_paths:
            current = self._sha256(path)
            if current != self.baselines.get(path):
                changed.append(path)
                self.baselines[path] = current
        return changed


class AegisSOAR:
    """Core multi-node SOAR engine coordinating detection, enrichment, and active defense."""

    def __init__(self, cfg: Dict[str, Any]):
        if telebot is None or requests is None:
            raise RuntimeError("pyTelegramBotAPI and requests are required to run AegisSOAR.")
        self.node_name: str = cfg.get("node_name", "Aegis-Node-1")
        self.role: str = cfg.get("role", "master").lower()
        self.db_path: str = cfg.get("db_path", "/opt/aegis-soar/incidents.db")
        self.bot_token: str = cfg["telegram_token"]
        self.chat_id: int = int(cfg["chat_id"])
        self.abuseipdb_key: str = cfg.get("abuseipdb_key", "")
        self.cluster_secret: str = cfg.get("cluster_secret", "")
        self.cluster_port: int = int(cfg.get("cluster_port", 7777))
        self.ban_threshold: int = int(cfg.get("ban_threshold", 3))
        self.abuse_ban_score: int = int(cfg.get("abuse_ban_score", 80))
        self.fim_paths: List[str] = cfg.get("fim_paths", ["/etc/passwd", "/etc/ssh/sshd_config"])

        init_db(self.db_path)
        self.bot = telebot.TeleBot(self.bot_token)
        self.event_queue: queue.Queue = queue.Queue()
        self.fail_tracker: Dict[str, List[float]] = defaultdict(list)
        self.banned_ips: set[str] = set()
        self.fim = FileIntegrityMonitor(self.fim_paths)

    def safe_send(self, text: str, markup: Any = None) -> None:
        try:
            self.bot.send_message(self.chat_id, text, parse_mode="HTML", reply_markup=markup)
        except Exception:
            plain = re.sub(r"<[^>]+>", "", text)
            self.bot.send_message(self.chat_id, plain, reply_markup=markup)

    def report_to_abuseipdb(self, ip: str, comment: str) -> bool:
        if not self.abuseipdb_key or "YOUR_" in self.abuseipdb_key or not is_valid_public_ip(ip):
            return False
        try:
            res = requests.post(
                "https://api.abuseipdb.com/api/v2/report",
                headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                data={
                    "ip": ip,
                    "categories": "18,22",
                    "comment": f"Aegis-SOAR automated defense: {comment} Node: {self.node_name}",
                },
                timeout=5,
            ).json()
            return "data" in res
        except Exception:
            return False

    def check_abuseipdb(self, ip: str) -> Dict[str, Any]:
        if not self.abuseipdb_key or "YOUR_" in self.abuseipdb_key or not is_valid_public_ip(ip):
            return {"score": 0, "reports": 0, "badge": "⚪ <b>Intel:</b> AbuseIPDB Inactive"}
        try:
            res = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
                timeout=4,
            ).json()
            data = res.get("data", {})
            score = int(data.get("abuseConfidenceScore", 0))
            reports = int(data.get("totalReports", 0))
            if score >= 80:
                badge = f"🔴 <b>KNOWN BOTNET ({score}%)</b> — Reported <b>{reports}</b> times globally"
            elif score >= 30:
                badge = f"🟡 <b>SUSPICIOUS ({score}%)</b> — {reports} reports"
            else:
                badge = f"🟢 <b>LOW/NEW ACTOR ({score}%)</b>"
            return {"score": score, "reports": reports, "badge": badge}
        except Exception:
            return {"score": 0, "reports": 0, "badge": "⚠️ <b>AbuseIPDB:</b> Unreachable"}

    @staticmethod
    def get_ip_info(ip: str) -> Dict[str, str]:
        if not is_valid_public_ip(ip):
            return {"country": "Local", "city": "Loopback/LAN", "isp": "Internal"}
        try:
            res = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp", timeout=3).json()
            if res.get("status") == "success":
                return {
                    "country": res.get("country", "Unknown"),
                    "city": res.get("city", "Unknown"),
                    "isp": res.get("isp", "Unknown"),
                }
        except Exception:
            pass
        return {"country": "Unknown", "city": "Unknown", "isp": "Unknown"}

    def ban_ip_system(self, ip: str) -> bool:
        if not is_valid_public_ip(ip) or ip in self.banned_ips:
            return False
        subprocess.run(["sudo", "ufw", "insert", "1", "deny", "from", ip], check=False)
        self.banned_ips.add(ip)
        return True

    def event_worker(self) -> None:
        while True:
            event = self.event_queue.get()
            try:
                node = event.get("node", self.node_name)
                ip = str(event.get("ip", ""))
                username = str(event.get("username", "unknown"))
                event_type = str(event.get("event_type", "ssh"))

                if event_type == "ssh_login_success":
                    loc = self.get_ip_info(ip)
                    self.safe_send(
                        f"🔓 <b>SUCCESSFUL SSH LOGIN</b>\n\n"
                        f"🏢 <b>Node:</b> <code>{esc(node)}</code>\n"
                        f"👤 <b>User:</b> <code>{esc(username)}</code>\n"
                        f"🌐 <b>IP:</b> <code>{esc(ip)}</code>\n"
                        f"📍 <b>Location:</b> {esc(loc['country'])} / {esc(loc['city'])} ({esc(loc['isp'])})"
                    )
                    continue

                if event_type == "fim":
                    analysis = analyze_threat(username, 1, "fim")
                    self.safe_send(
                        f"🧬 <b>FILE INTEGRITY ALERT (FIM)</b>\n\n"
                        f"🏢 <b>Node:</b> <code>{esc(node)}</code>\n"
                        f"📄 <b>Modified Path:</b> <code>{esc(username)}</code>\n"
                        f"🎯 <b>MITRE ATT&amp;CK:</b> <code>{esc(analysis['mitre'])}</code>"
                    )
                    continue

                if event_type == "ssh" and not is_valid_public_ip(ip):
                    continue

                now = time.time()
                self.fail_tracker[ip] = [t for t in self.fail_tracker[ip] if now - t < 300]
                self.fail_tracker[ip].append(now)
                attempts = len(self.fail_tracker[ip])

                loc = self.get_ip_info(ip)
                abuse = self.check_abuseipdb(ip)
                analysis = analyze_threat(username, attempts, event_type)
                reported_flag = 0

                if attempts >= self.ban_threshold or abuse["score"] >= self.abuse_ban_score or event_type == "sudo":
                    self.ban_ip_system(ip)
                    if self.report_to_abuseipdb(ip, f"Persistent brute-force. Target user: {username}"):
                        reported_flag = 1
                    report_note = "\n📢 <b>Threat Share:</b> Reported to AbuseIPDB global blocklist." if reported_flag else ""
                    self.safe_send(
                        f"⚔️ <b>AUTO-QUARANTINE &amp; INTEL REPORT</b> ⚔️\n\n"
                        f"🏢 <b>Node:</b> <code>{esc(node)}</code>\n"
                        f"🌐 <b>Attacker IP:</b> <code>{esc(ip)}</code>\n"
                        f"📍 <b>Location:</b> {esc(loc['country'])} / {esc(loc['city'])} ({esc(loc['isp'])})\n"
                        f"{abuse['badge']}\n\n"
                        f"👤 <b>Target User:</b> <code>{esc(username)}</code> (Hits: {attempts})\n"
                        f"🎯 <b>MITRE ATT&amp;CK:</b> <code>{esc(analysis['mitre'])}</code>\n"
                        f"🏷️ <b>Tactic:</b> {esc(analysis['tactic'])}\n\n"
                        f"🛡️ <b>Action:</b> Blocked at firewall via UFW.{report_note}"
                    )
                else:
                    markup = InlineKeyboardMarkup()
                    markup.add(InlineKeyboardButton(f"🚫 Quarantine {ip}", callback_data=f"ban_{ip}"))
                    self.safe_send(
                        f"🎣 <b>SUSPICIOUS PROBE DETECTED</b> ({attempts}/{self.ban_threshold})\n\n"
                        f"🏢 <b>Node:</b> <code>{esc(node)}</code>\n"
                        f"🌐 <b>IP:</b> <code>{esc(ip)}</code>\n"
                        f"📍 <b>Location:</b> {esc(loc['country'])} / {esc(loc['city'])} ({esc(loc['isp'])})\n"
                        f"{abuse['badge']}\n\n"
                        f"👤 <b>Tried User:</b> <code>{esc(username)}</code>\n"
                        f"⚠️ <b>Severity:</b> {esc(analysis['danger'])}\n"
                        f"🎯 <b>MITRE ATT&amp;CK:</b> <code>{esc(analysis['mitre'])}</code>",
                        markup=markup,
                    )

                record_incident(
                    self.db_path,
                    now,
                    node,
                    ip,
                    username,
                    loc,
                    abuse["score"],
                    analysis["mitre"].split()[0],
                    reported_flag,
                )
            except Exception as exc:
                print(f"[Aegis-SOAR] Worker error: {exc}")
            finally:
                self.event_queue.task_done()

    def watch_local_logs(self) -> None:
        proc = subprocess.Popen(
            ["journalctl", "-f", "-n", "0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdout is not None
        for line in proc.stdout:
            event = parse_journal_line(line, self.node_name)
            if event is not None:
                self.event_queue.put(event)

    def watch_fim(self, interval_sec: int = 60) -> None:
        while True:
            time.sleep(interval_sec)
            for path in self.fim.check_changes():
                self.event_queue.put({"node": self.node_name, "ip": "127.0.0.1", "username": path, "event_type": "fim"})

    def register_telegram_handlers(self) -> None:
        @self.bot.message_handler(commands=["status", "durum"])
        def handle_status(message: Any) -> None:
            if message.chat.id != self.chat_id:
                return
            uptime = subprocess.check_output(["uptime", "-p"], text=True).strip()
            ufw_out = subprocess.check_output(["sudo", "ufw", "status"], text=True)
            ufw_count = sum(1 for ln in ufw_out.splitlines() if "DENY" in ln)
            conn = sqlite3.connect(self.db_path)
            total_events = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            node_count = conn.execute("SELECT COUNT(DISTINCT node) FROM incidents").fetchone()[0]
            conn.close()
            self.safe_send(
                f"👑 <b>AEGIS-SOAR HUB STATUS</b>\n\n"
                f"🏢 <b>Node:</b> <code>{esc(self.node_name)}</code>\n"
                f"⏱️ <b>Uptime:</b> {esc(uptime)}\n"
                f"🚫 <b>UFW Deny Rules:</b> {ufw_count}\n"
                f"📁 <b>Logged Incidents:</b> {total_events} ({node_count} nodes)"
            )

        @self.bot.message_handler(commands=["report", "rapor"])
        def handle_report(message: Any) -> None:
            if message.chat.id != self.chat_id:
                return
            summary = build_report_summary(self.db_path, time.time() - 86400)
            nodes_txt = "\n".join(f"• <code>{esc(n)}</code>: {cnt} events" for n, cnt in summary["nodes"]) or "Quiet"
            users_txt = ", ".join(f"<code>{esc(u)}</code> ({cnt}x)" for u, cnt in summary["top_users"]) or "None"
            self.safe_send(
                f"📈 <b>24H CLUSTER SECURITY BRIEFING</b>\n\n"
                f"⚔️ <b>Threats Mitigated:</b> {summary['total']}\n"
                f"🥷 <b>Unique Attackers:</b> {summary['unique_ips']}\n\n"
                f"🏢 <b>Node Breakdown:</b>\n{nodes_txt}\n\n"
                f"🎯 <b>Top Targeted Users:</b> {users_txt}"
            )

        @self.bot.callback_query_handler(func=lambda call: call.data.startswith("ban_"))
        def handle_ban(call: Any) -> None:
            if call.message.chat.id != self.chat_id:
                return
            ip = call.data.split("_", 1)[1]
            if not is_valid_public_ip(ip):
                self.bot.answer_callback_query(call.id, text="Invalid or non-public IP rejected.")
                return
            self.ban_ip_system(ip)
            self.report_to_abuseipdb(ip, "Manual admin quarantine via Telegram SOAR button.")
            self.bot.answer_callback_query(call.id, text=f"{ip} quarantined and reported.")
            self.bot.edit_message_text(
                chat_id=call.message.chat.id,
                message_id=call.message.message_id,
                text=f"{esc(call.message.text)}\n\n🛑 <b>ADMIN ACTION:</b> <code>{esc(ip)}</code> quarantined via UFW.",
                parse_mode="HTML",
            )

    def start_cluster_listener(self) -> None:
        engine = self

        class ClusterReceiver(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                if self.path != "/api/report_threat":
                    self.send_response(404)
                    self.end_headers()
                    return
                if not engine.cluster_secret or self.headers.get("X-Cluster-Secret") != engine.cluster_secret:
                    self.send_response(403)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                engine.event_queue.put(payload)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "queued"}).encode("utf-8"))

            def log_message(self, format: str, *args: Any) -> None:
                return

        HTTPServer(("0.0.0.0", self.cluster_port), ClusterReceiver).serve_forever()

    def run(self) -> None:
        threading.Thread(target=self.event_worker, daemon=True).start()
        threading.Thread(target=self.watch_local_logs, daemon=True).start()
        threading.Thread(target=self.watch_fim, daemon=True).start()

        self.safe_send(
            f"🛡️ <b>[AEGIS-SOAR ACTIVE]</b>\n"
            f"🏢 <b>Node:</b> <code>{esc(self.node_name)}</code> (Role: <code>{esc(self.role)}</code>)\n"
            f"📡 <b>Watchdogs:</b> SSH Brute-Force, Sudo Escalation, Login Alert, SHA-256 FIM."
        )

        if self.role == "master":
            if self.cluster_secret:
                threading.Thread(target=self.start_cluster_listener, daemon=True).start()
            self.register_telegram_handlers()
            self.bot.infinity_polling()
        else:
            while True:
                time.sleep(3600)


if __name__ == "__main__":
    with open(DEFAULT_CONFIG_PATH, "r", encoding="utf-8") as cfg_file:
        loaded_cfg = json.load(cfg_file)
    AegisSOAR(loaded_cfg).run()
