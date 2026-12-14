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


class Net(unittest.TestCase):
    LOCAL, GW, GW_MAC = "10.0.0.5", "10.0.0.1", "aa:aa:aa:aa:aa:01"

    def setUp(self):
        self.net = load("src/linux/secwatch-net", "net")
        self.an = self.net.Analyzer()
        self.an.set_network({self.LOCAL}, {self.GW}, self.GW, self.GW_MAC)
        self.t = 1765700000

    def feed(self, **kw):
        """Simule une ligne tshark : les points des noms de champs deviennent des _."""
        fields = self.net.FIELDS
        kw.setdefault("frame_time_epoch", str(self.t))
        kw.setdefault("frame_len", "100")
        line = "\t".join(kw.get(f.replace(".", "_"), "") for f in fields)
        self.an.packet(self.net.parse_line(line, fields))

    def texts(self):
        return [a[2] for a in self.an.take_alerts()]

    def test_categories(self):
        c = self.net.category
        self.assertEqual(c("eth:ethertype:ip:tcp:tls"), "chiffre")
        self.assertEqual(c("eth:ethertype:ip:udp:quic"), "quic")
        self.assertEqual(c("eth:ethertype:ip:udp:dns"), "dns")
        self.assertEqual(c("eth:ethertype:ip:tcp:http"), "clair")
        self.assertEqual(c("eth:ethertype:ip:tcp"), "autre")
        self.assertEqual(self.net.registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(self.net.registrable("rr3---sn-x.googlevideo.com"), "googlevideo.com")

    def test_random_names(self):
        for w in ("x7k2qp9vd3m1zt", "qwxkzjhvbnmtrp", "kqzbvhgtwxmdl"):
            self.assertTrue(self.net.looks_random(w), w)
        for w in ("googleusercontent", "msftconnecttest", "cloudflareinsights", "googlesyndication",
                  "stackoverflow", "digitalocean", "1password", "xn--80ak6aa92e", "sentry-cdn"):
            self.assertFalse(self.net.looks_random(w), w)

    def test_dns(self):
        q = dict(frame_protocols="eth:ethertype:ip:udp:dns", ip_src=self.LOCAL, udp_srcport="5000",
                 udp_dstport="53", dns_flags_response="False")
        self.feed(ip_dst=self.GW, dns_qry_name="www.example.com", **q)
        self.feed(ip_dst=self.GW, dns_qry_name="printer.local", **q)
        self.assertEqual(self.texts(), [])
        self.feed(ip_dst=self.GW, dns_qry_name="x7k2qp9vd3m1zt.top", **q)
        self.feed(ip_dst="8.8.8.8", dns_qry_name="www.example.com", **q)
        self.feed(ip_dst="8.8.8.8", dns_qry_name="www.example.org", **q)  # une seule alerte par résolveur
        t = self.texts()
        self.assertEqual(len(t), 2)
        self.assertIn("x7k2qp9vd3m1zt.top", t[0])
        self.assertIn("8.8.8.8", t[1])
        st, _ = self.an.status(now=self.t + 60)
        self.assertEqual(st["domains_24h"], 3)  # printer.local ignoré
        self.assertEqual(st["suspects"], ["x7k2qp9vd3m1zt.top"])

    def test_resolver_refresh(self):
        self.an.resolvers_refresh = lambda: {self.GW, "9.9.9.9"}  # réseau qui vient de changer
        self.feed(frame_protocols="eth:ethertype:ip:udp:dns", ip_src=self.LOCAL, ip_dst="9.9.9.9",
                  udp_srcport="5000", udp_dstport="53", dns_flags_response="0", dns_qry_name="example.com")
        self.assertEqual(self.texts(), [])

    def test_cleartext_secret_never_stored(self):
        self.feed(frame_protocols="eth:ethertype:ip:udp:dns", ip_src=self.GW, ip_dst=self.LOCAL,
                  udp_srcport="53", udp_dstport="5001", dns_flags_response="True",
                  dns_qry_name="intranet.example.com", dns_a="192.0.2.7")
        self.feed(frame_protocols="eth:ethertype:ip:tcp:http", ip_src=self.LOCAL, ip_dst="192.0.2.7",
                  tcp_srcport="40000", tcp_dstport="80", http_authorization="Basic dXNlcjpzZWNyZXQ=")
        self.feed(frame_protocols="eth:ethertype:ip:tcp", frame_len="1500", ip_src="192.0.2.7",
                  ip_dst=self.LOCAL, tcp_srcport="80", tcp_dstport="40000")
        t = self.texts()
        self.assertEqual(len(t), 1)
        self.assertIn("intranet.example.com:80", t[0])
        st, _ = self.an.status(now=self.t + 60)
        self.assertEqual(st["clear"][0][:3], ["HTTP", "intranet.example.com:80", 1600])  # suite du flux comptée
        self.assertNotIn("dXNlcjpzZWNyZXQ", json.dumps(st))

    def test_arp_spoofing(self):
        arp = dict(frame_protocols="eth:ethertype:arp", arp_opcode="2", arp_src_proto_ipv4=self.GW)
        self.feed(arp_src_hw_mac=self.GW_MAC, **arp)
        self.assertEqual(self.texts(), [])
        self.feed(arp_src_hw_mac="bb:bb:bb:bb:bb:02", **arp)
        t = self.texts()
        self.assertEqual(len(t), 1)
        self.assertIn("bb:bb:bb:bb:bb:02", t[0])
        # nouveau réseau, même adresse de passerelle : nouvelle référence, pas d'alerte
        self.an.set_network({self.LOCAL}, {self.GW}, "192.168.1.1")
        self.an.set_network({self.LOCAL}, {self.GW}, self.GW, "cc:cc:cc:cc:cc:03")
        self.feed(arp_src_hw_mac="cc:cc:cc:cc:cc:03", **arp)
        self.assertEqual(self.texts(), [])

    def test_state_roundtrip(self):
        self.feed(frame_protocols="eth:ethertype:ip:tcp:tls", ip_src=self.LOCAL, ip_dst="198.51.100.1",
                  tcp_srcport="40001", tcp_dstport="443", tls_handshake_extensions_server_name="api.example.net")
        st, m = self.an.status(now=self.t + 60)
        again = self.net.Analyzer(json.loads(json.dumps(st)), dict(self.an.known))
        st2, m2 = again.status(now=self.t + 60)
        self.assertEqual(m, m2)
        self.assertEqual(st2["dest"][0][:2], ["example.net", "TLS"])

    def test_default_route(self):
        route = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
                 "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n"
                 "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\n"
                 "eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\n")
        self.assertEqual(self.net.default_route(route), ("eth0", "10.0.0.1"))
        self.assertEqual(self.net.arp_cache("10.0.0.1", "IP address HW type Flags HW address Mask Device\n"
                                            "10.0.0.1 0x1 0x2 AA:BB:CC:DD:EE:FF * eth0\n"), "aa:bb:cc:dd:ee:ff")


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
        self.assertEqual(len(s["checks"]), 8)
        self.assertTrue(all(c["state"] == "ok" for c in s["checks"]))
        net = s["network"]
        self.assertEqual(net["durations"], [30, 60, 300])
        self.assertFalse([k for k in net["status"] if k.startswith("_")])

    def test_demo_windows(self):
        s = self.state("windows")
        self.assertEqual(s["platform"], "windows")
        self.assertEqual({c["key"] for c in s["checks"]},
                         {"integrity", "defender", "updates", "hardening", "ports", "events"})
        self.assertIsNone(s["network"])


if __name__ == "__main__":
    unittest.main()
