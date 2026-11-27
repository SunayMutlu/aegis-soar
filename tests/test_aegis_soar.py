# -*- coding: utf-8 -*-
import os
import tempfile
import time
import unittest

from aegis_soar import (
    FileIntegrityMonitor,
    analyze_threat,
    build_report_summary,
    esc,
    init_db,
    is_valid_public_ip,
    parse_journal_line,
    record_incident,
)


class TestAegisSOAR(unittest.TestCase):
    def test_public_ip_validation(self) -> None:
        self.assertTrue(is_valid_public_ip("8.8.8.8"))
        self.assertTrue(is_valid_public_ip("1.1.1.1"))
        self.assertFalse(is_valid_public_ip("203.0.113.45"))  # RFC 5737 documentation block
        self.assertFalse(is_valid_public_ip("127.0.0.1"))
        self.assertFalse(is_valid_public_ip("10.7.0.1"))
        self.assertFalse(is_valid_public_ip("192.168.1.50"))
        self.assertFalse(is_valid_public_ip("172.16.0.10"))
        self.assertFalse(is_valid_public_ip("not-an-ip; rm -rf /"))

    def test_parse_journal_lines(self) -> None:
        fail_line = "Nov 25 10:47:05 node1 sshd[123]: Invalid user frappe from 118.145.238.115 port 55210"
        ev_fail = parse_journal_line(fail_line, "Oracle-Node-1")
        self.assertEqual(ev_fail, {"node": "Oracle-Node-1", "ip": "118.145.238.115", "username": "frappe", "event_type": "ssh"})

        sudo_line = "Nov 25 11:00:01 node1 sudo[99]: pam_unix(sudo:auth): authentication failure; logname=ubuntu uid=1000 user=ubuntu"
        ev_sudo = parse_journal_line(sudo_line, "Oracle-Node-1")
        self.assertEqual(ev_sudo, {"node": "Oracle-Node-1", "ip": "127.0.0.1", "username": "ubuntu", "event_type": "sudo"})

        ok_line = "Nov 25 12:00:05 node1 sshd[444]: Accepted publickey for ubuntu from 198.51.100.7 port 60123 ssh2"
        ev_ok = parse_journal_line(ok_line, "Oracle-Node-1")
        self.assertEqual(ev_ok, {"node": "Oracle-Node-1", "ip": "198.51.100.7", "username": "ubuntu", "event_type": "ssh_login_success"})

        self.assertIsNone(parse_journal_line("Normal cron heartbeat message", "Oracle-Node-1"))

    def test_mitre_classification_and_html_escape(self) -> None:
        sudo_res = analyze_threat("alice", 1, "sudo")
        self.assertTrue(sudo_res["mitre"].startswith("T1548.003"))

        root_res = analyze_threat("root", 3, "ssh")
        self.assertTrue(root_res["mitre"].startswith("T1110.001"))
        self.assertEqual(root_res["danger"], "CRITICAL")

        erp_res = analyze_threat("odoo", 1, "ssh")
        self.assertTrue(erp_res["mitre"].startswith("T1190"))

        self.assertEqual(esc("<script>a_b</script>"), "&lt;script&gt;a_b&lt;/script&gt;")

    def test_fim_detects_modification(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "sshd_config")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("PasswordAuthentication no\n")

            fim = FileIntegrityMonitor([target])
            self.assertEqual(fim.check_changes(), [])

            with open(target, "a", encoding="utf-8") as fh:
                fh.write("PermitRootLogin yes\n")

            self.assertEqual(fim.check_changes(), [target])
            self.assertEqual(fim.check_changes(), [])

    def test_sqlite_incident_logging_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "incidents.db")
            init_db(db_path)
            now = time.time()
            record_incident(
                db_path,
                now,
                "Oracle-Node-1",
                "198.51.100.10",
                "root",
                {"country": "TestLand", "city": "TestCity", "isp": "TestISP"},
                95,
                "T1110.001",
                1,
            )
            summary = build_report_summary(db_path, now - 3600)
            self.assertEqual(summary["total"], 1)
            self.assertEqual(summary["unique_ips"], 1)
            self.assertEqual(summary["nodes"], [("Oracle-Node-1", 1)])
            self.assertEqual(summary["top_users"], [("root", 1)])


if __name__ == "__main__":
    unittest.main()
