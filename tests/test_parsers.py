"""Tests des analyseurs (sans root, sans réseau, sans Windows) : python3 -m unittest discover tests"""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src", "common"), os.path.join(ROOT, "src", "windows")]
os.environ.setdefault("STATE_DIRECTORY", os.path.join(ROOT, "tests", ".state"))


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(ROOT, path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class Ports(unittest.TestCase):
    def test_ss_and_analyze(self):
        ports = load("src/common/secwatch-ports", "ports")
        socks = ports.parse_ss(
            'tcp LISTEN 0 4096 0.0.0.0:22000 0.0.0.0:* users:(("syncthing",pid=1,fd=3))\n'
            'tcp LISTEN 0 4096 127.0.0.1:19990 0.0.0.0:* users:(("python3",pid=2,fd=3))\n'
            'udp UNCONN 0 0 [::]:41234 [::]:* users:(("avahi-daemon",pid=3,fd=4))\n'
            'tcp LISTEN 0 128 [fe80::1%wlan0]:8080 [::]:* users:(("dev",pid=4,fd=5))\n')
        exposed, local = ports.analyze(socks)
        self.assertEqual(local, 1)
        self.assertIn("tcp|syncthing|22000", exposed)
        self.assertIn("udp|avahi-daemon|éphémère", exposed)
        self.assertIn("tcp|dev|8080", exposed)


class Cve(unittest.TestCase):
    def setUp(self):
        self.cve = load("src/linux/secwatch-cve", "cve")

    def test_debsecan(self):
        allv, fix = self.cve.parse_debsecan(
            "CVE-2024-0001 openssl (fixed, remotely exploitable, high urgency)\n"
            "CVE-2024-0002 openssl (low urgency)\n"
            "CVE-2024-0003 bash (low urgency)\n"
            "TEMP-0000001-ABCDEF vim\n")
        self.assertEqual([r[0] for r in allv], ["bash", "openssl"])
        self.assertEqual([r[0] for r in fix], ["openssl"])
        self.assertEqual(fix[0][1], "High")

    def test_dnf(self):
        allv, fix = self.cve.parse_dnf(
            "FEDORA-2024-aaa Important/Sec. openssl-libs-3.2.1-2.fc40.x86_64\n"
            "FEDORA-2024-bbb Moderate/Sec.  curl-8.6.0-7.fc40.x86_64\n"
            "FEDORA-2024-ccc Critical/Sec.  openssl-libs-3.2.1-3.fc40.x86_64\n"
            "Last metadata expiration check: 0:10:00 ago\n")
        names = {r[0]: r for r in fix}
        self.assertEqual(set(names), {"openssl-libs", "curl"})
        self.assertEqual(names["openssl-libs"][1], "Critical")


class Windows(unittest.TestCase):
    def test_ps_date(self):
        import secwatch_win as w
        self.assertEqual(w.ps_date("/Date(1700000000000)/"), 1700000000)
        self.assertIsNone(w.ps_date("/Date(-62135596800000)/"))
        self.assertIsNone(w.ps_date(None))

    def test_image_from_cmd(self):
        integ = load("src/windows/secwatch-integrity", "integ")
        self.assertEqual(integ.image_from_cmd('"C:\\Program Files\\App\\app.exe" --bg'), "C:\\Program Files\\App\\app.exe")
        self.assertEqual(integ.image_from_cmd("C:\\Tools\\x.exe /run"), "C:\\Tools\\x.exe")
        self.assertTrue(integ.image_from_cmd("\\??\\C:\\drv\\a.sys").startswith("C:\\drv"))


class Dashboard(unittest.TestCase):
    def state(self, platform):
        code = ("import sys,json,importlib.machinery as m,importlib.util as u;"
                "sys.argv=['x','--demo' + ('=windows' if %r=='windows' else '')];"
                "l=m.SourceFileLoader('d',%r);s=u.spec_from_loader('d',l);d=u.module_from_spec(s);l.exec_module(d);"
                "print(json.dumps(d.state()))") % (platform, os.path.join(ROOT, "src/common/secwatch-dashboard"))
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
        return json.loads(out)

    def test_demo_linux(self):
        s = self.state("linux")
        self.assertEqual(s["platform"], "linux")
        self.assertEqual(len(s["checks"]), 7)
        self.assertTrue(all(c["state"] == "ok" for c in s["checks"]))

    def test_demo_windows(self):
        s = self.state("windows")
        self.assertEqual(s["platform"], "windows")
        self.assertEqual({c["key"] for c in s["checks"]},
                         {"integrity", "defender", "updates", "hardening", "ports", "events"})


if __name__ == "__main__":
    unittest.main()
