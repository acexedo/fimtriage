"""The part behind the screen, and the demo computer."""
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "demo")]
from machine import BY_ID, TRICKS, Machine
from fimtriage.desk import Refused
from fimtriage.ui import make


class DeskTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.m = Machine(self.tmp)
        self.d = self.m.night()

    def tiers(self, st=None):
        return {e["path"]: e["tier"] for e in (st or self.d.state())["events"]}

    def test_every_scenario_is_in_the_demo_and_judged_as_expected(self):
        self.assertEqual(set(TRICKS), set(BY_ID))
        want = {"suppress": {"suppress"}, "digest": {"digest"}, "alert": {"alert", "critical"}, "residual": {"alert", "critical"}}
        for i, s in BY_ID.items():
            last = self.m.trick(i)["steps"][-1]
            top = max((["suppress", "digest", "alert", "critical"].index(e["tier"]) for e in last), default=0)
            self.assertIn(["suppress", "digest", "alert", "critical"][top], want[s.expect], f"{i} {s.desc}")

    def test_undo_restores_and_keep_is_final(self):
        p = self.d.root + "/etc/passwd"
        x = self.d.detail("/etc/passwd")
        self.assertIn("toor", x["new"]); self.assertNotIn("toor", x["old"])
        self.d.undo("/etc/passwd", x["seen"])
        self.assertNotIn("toor", open(p).read())
        self.assertTrue(os.listdir(os.path.join(self.d.dir, "quarantine")))
        self.d.undo("/etc/cron.d/.sys-update", self.d.detail("/etc/cron.d/.sys-update")["seen"])
        self.assertFalse(os.path.exists(self.d.root + "/etc/cron.d/.sys-update"))
        self.d.keep("/etc/hosts", self.d.detail("/etc/hosts")["seen"])
        left = self.tiers(self.d.check())
        for gone in ("/etc/passwd", "/etc/cron.d/.sys-update", "/etc/hosts"):
            self.assertNotIn(gone, left)
        self.assertEqual(left["/etc/sudoers"], "critical")

    def test_nothing_to_decide_on_quiet_files(self):
        with self.assertRaises(Refused):
            self.d.undo("/etc/pam.d/sshd", self.d.detail("/etc/pam.d/sshd")["seen"])

    def test_only_what_was_shown_can_be_approved(self):
        seen = self.d.detail("/etc/hosts")["seen"]
        with open(self.d.root + "/etc/hosts", "a") as f:
            f.write("6.6.6.6 archive.ubuntu.com\n")
        for act in (self.d.keep, self.d.undo):
            with self.assertRaises(Refused):
                act("/etc/hosts", seen)
        self.assertTrue(self.d.detail("/etc/hosts")["moved"])

    def test_a_tampered_baseline_is_never_signed_again(self):
        p = os.path.join(self.d.dir, "index.json")
        doc = json.load(open(p)); doc["entries"][self.d.root + "/etc/sudoers"]["sha256"] = "0" * 64
        json.dump(doc, open(p, "w"))
        for _ in range(3):
            st = self.d.check()
            self.assertTrue(st["tamper"]); self.assertEqual({e["tier"] for e in st["events"]}, {"critical"})
        with self.assertRaises(Refused):
            self.d.keep("/etc/sudoers", self.d.detail("/etc/sudoers")["seen"])

    def test_a_doctored_index_cannot_silence_a_scan(self):
        last = self.m.trick("M11")["steps"][-1]
        self.assertEqual([e["tier"] for e in last], ["critical"])

    def test_the_commands_work(self):
        import contextlib, io
        from fimtriage.cli import main
        w, base = os.path.join(self.tmp, "w"), ["--store", os.path.join(self.tmp, "s"), "--key", os.path.join(self.tmp, "k"), "--rules", os.path.join(ROOT, "rules.yaml")]
        os.makedirs(w); f = os.path.join(w, "sudoers")
        open(f, "w").write("root ALL=(ALL) ALL\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["keygen", "--key", base[3]]), 0)
            self.assertEqual(main(["init", *base, w]), 0)
            self.assertEqual(main(["seal", *base]), 0)
            self.assertEqual(main(["verify-self", *base]), 0)
            open(f, "a").write("x ALL=(ALL) NOPASSWD: ALL\n")
            self.assertEqual(main(["triage", *base, "--scan", "--no-dpkg"]), 1)
            self.assertEqual(main(["restore", *base, f]), 0)
            self.assertEqual(main(["triage", *base, "--scan", "--no-dpkg"]), 0)
            self.assertEqual(main(["digest", "--store", base[1]]), 0)

    def test_broken_rules_fail_closed(self):
        with open(self.d.rules_path, "a") as f:
            f.write("\n: : [")
        st = self.d.check()
        self.assertTrue(st["tamper"]); self.assertEqual({e["tier"] for e in st["events"]}, {"critical"})

    def test_a_finding_cannot_be_deleted_from_the_last_result(self):
        p = os.path.join(self.d.dir, "last.json")
        doc = json.load(open(p)); doc["body"]["events"] = [e for e in doc["body"]["events"] if "passwd" not in e["path"]]
        json.dump(doc, open(p, "w"))
        self.assertIn("altered", self.d.state()["tamper"])

    def test_password_hashes_are_not_shown(self):
        with open(self.d.root + "/etc/shadow", "a") as f:
            f.write("eve:$6$salt$SecretSecret:19000:0:99999:7:::\n")
        self.d.check(); x = self.d.detail("/etc/shadow")
        self.assertNotIn("$6$", x["old"] + x["new"])

    def test_the_server_only_answers_its_own_page(self):
        srv, url = make(self.d)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        port, token = srv.server_address[1], url.split("#")[1]

        def ask(**h):
            c = http.client.HTTPConnection("127.0.0.1", port)
            c.request("POST", "/api/state", "{}", h)
            return c.getresponse().status
        self.assertEqual(ask(**{"X-Token": token}), 200)
        self.assertEqual(ask(), 403)
        self.assertEqual(ask(**{"X-Token": token, "Host": "evil.example"}), 403)
        c = http.client.HTTPConnection("127.0.0.1", port); c.request("GET", "/../desk.py"); self.assertEqual(c.getresponse().status, 404)


if __name__ == "__main__":
    unittest.main()
