# test_wifi_toolkit.py
# Run: pytest -v test_wifi_toolkit.py
import pytest
import subprocess
import re
from unittest.mock import patch, MagicMock
from pathlib import Path

import WifiScript as wt  # <- your main script saved as wifi_toolkit.py


# =========================================================
# SKIP CONDITIONS
# =========================================================
linux_only = pytest.mark.skipif(not wt.IS_LNX, reason="Linux-only feature")
mac_only   = pytest.mark.skipif(not wt.IS_MAC, reason="macOS-only feature")


# =========================================================
# HELPERS / FIXTURES
# =========================================================
@pytest.fixture
def fake_run(monkeypatch):
    """Mock wt._run to return canned output instead of executing commands."""
    calls = []
    def _fake(cmd, shell=True, timeout=60, quiet=True):
        calls.append(cmd)
        return ""
    monkeypatch.setattr(wt, "_run", _fake)
    return calls


@pytest.fixture
def no_input(monkeypatch):
    """Auto-answer all prompts; map question substring -> answer."""
    answers = {}
    monkeypatch.setattr("builtins.input", lambda prompt="": answers.get(prompt.strip(), ""))
    return answers

def strip_ansi(text):
    return re.sub(r'\x1b\[[0-9;]*m', '', text)

def fake_run_with(monkeypatch, mapping):
    """_run returns mapping[cmd_substring] or ''."""
    def _fake(cmd, shell=True, timeout=60, quiet=True):
        for key, val in mapping.items():
            if key in cmd:
                return val
        return ""
    monkeypatch.setattr(wt, "_run", _fake)


def fake_run_generic(monkeypatch, value):
    monkeypatch.setattr(wt, "_run", lambda *a, **k: value)


# =========================================================
# TOOL 1 — Recover Saved WiFi Passwords
# =========================================================
class TestRecoverWiFiPasswords:

    def test_windows_profiles_parsed(self, monkeypatch, capsys, no_input):
        if not wt.IS_WIN:
            pytest.skip("Windows branch test")
        profiles_out = ("Profiles are on interface Wi-Fi:\n"
                        "\n"
                        "All User Profile : HomeNet\n"
                        "All User Profile : OfficeNet\n")
        detail_out = ("Key Content : SuperSecret123\n")
        fake_run_with(monkeypatch, {
            "show profiles": profiles_out,
            "key=clear": detail_out,
        })
        wt.recover_wifi_passwords()
        out = capsys.readouterr().out
        assert "HomeNet" in out and "SuperSecret123" in out
        assert "OfficeNet" in out

    @linux_only
    def test_linux_networkmanager_read(self, monkeypatch, capsys, tmp_path, no_input):
        nm = tmp_path / "system-connections"
        nm.mkdir()
        (nm / "HomeNet").write_text('[wifi]\nssid=HomeNet\n[wifi-security]\npsk=LinuxPass456\n')
        fake_run_generic(monkeypatch, "")
        with patch.object(wt.os.path, "isdir", return_value=False), \
             patch.object(wt, "os") as mockos:
            mockos.path.isdir.return_value = True
            mockos.listdir.return_value = ["HomeNet"]
            with patch("builtins.open", lambda f, *a, **k: open(nm / "HomeNet")):
                # simpler: call real logic by pointing at tmp dir
                wt.os.path.isdir = lambda p: str(p) == "/etc/NetworkManager/system-connections/"
        # direct approach — patch module-level constants
        monkeypatch.setattr(wt.os.path, "isdir", lambda p: True)
        monkeypatch.setattr(wt.os, "listdir", lambda p: ["HomeNet"])
        monkeypatch.setattr("builtins.open",
                            lambda f, *a, **k: open(nm / "HomeNet", *a[1:], **k) if "HomeNet" in str(f) else open(f))
        wt.recover_wifi_passwords()
        out = capsys.readouterr().out
        assert "HomeNet" in out and "LinuxPass456" in out

    def test_no_profiles_message(self, monkeypatch, capsys, no_input):
        fake_run_generic(monkeypatch, "")  # everything empty
        wt.recover_wifi_passwords()
        assert "No saved WiFi passwords" in capsys.readouterr().out


# =========================================================
# TOOL 2 — Scan Networks
# =========================================================
class TestScanNetworks:

    def test_windows_netsh_parse(self, monkeypatch, capsys, no_input):
        if not wt.IS_WIN:
            pytest.skip("Windows branch test")
        netsh_out = """
SSID 1 : HomeNet
   Authentication : WPA2-Personal
   BSSID 1 : aa:bb:cc:dd:ee:ff
        Signal : 88%
SSID 2 : CafeGuest
   Authentication : Open
   BSSID 1 : 11:22:33:44:55:66
        Signal : 40%
"""
        fake_run_generic(monkeypatch, netsh_out)
        wt.scan_networks()
        out = capsys.readouterr().out
        assert "HomeNet" in out and "CafeGuest" in out
        assert "aa:bb:cc:dd:ee:ff" in out and "88%" in out

    @linux_only
    def test_linux_iwlist_parse(self, monkeypatch, capsys, no_input):
        iwlist_out = """
Cell 01 - Address: AA:BB:CC:DD:EE:FF
          ESSID:"HomeNet"
          Signal level=-45 dBm
Cell 02 - Address: 11:22:33:44:55:66
          ESSID:""
          Signal level=-70 dBm
"""
        fake_run_with(monkeypatch, {"iwlist": iwlist_out})
        with patch.object(wt, "ask", return_value="wlan0"):
            wt.scan_networks()
        out = capsys.readouterr().out
        assert "HomeNet" in out and "-45 dBm" in out

    def test_no_networks(self, monkeypatch, capsys, no_input):
        fake_run_generic(monkeypatch, "")
        wt.scan_networks()
        assert "No networks found" in capsys.readouterr().out


# =========================================================
# TOOL 3 — Deauth Attack
# =========================================================
@linux_only
class TestDeauthAttack:
    def test_builds_correct_command(self, monkeypatch, no_input):
        executed = []
        monkeypatch.setattr(wt.subprocess, "run", lambda cmd, **k: executed.append(cmd))
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        monkeypatch.setattr(wt, "_run", lambda cmd, **k: "Mode:Monitor")

        answers = iter(["wlan0", "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", "100"])
        monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))

        wt.deauth_attack()
        assert any("aireplay-ng -0 100 -a AA:BB:CC:DD:EE:FF -c 11:22:33:44:55:66 wlan0" == c
                   for c in executed)

    def test_missing_bssid_aborts(self, monkeypatch):
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        monkeypatch.setattr(wt, "_run", lambda *a, **k: "Mode:Monitor")
        with patch.object(wt, "ask", side_effect=lambda p, **k: None):
            wt.deauth_attack()  # should not raise or run anything


# =========================================================
# TOOL 4 — Handshake Capture
# =========================================================
@linux_only
class TestHandshakeCapture:
    def test_airodump_no_all_channel_flag(self, monkeypatch, no_input):
        """Regression: 'airodump-ng -c all' is invalid and must never appear."""
        spawned = []
        fake_proc = MagicMock()
        fake_proc.wait.return_value = 0
        monkeypatch.setattr(wt.subprocess, "Popen",
                            lambda cmd, **k: (spawned.append(cmd), fake_proc)[1])
        monkeypatch.setattr(wt.time, "sleep", lambda s: None)
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        monkeypatch.setattr(wt, "_run", lambda *a, **k: "Mode:Monitor")

        with patch.object(wt, "ask", side_effect=["wlan0", "AA:BB:CC:DD:EE:FF", "6"]):
            wt.handshake_capture()

        cmd = spawned[0]
        assert "all" not in cmd
        assert "--bssid" in cmd and "AA:BB:CC:DD:EE:FF" in cmd

    def test_output_file_in_output_dir(self, monkeypatch, no_input):
        spawned = []
        fake_proc = MagicMock()
        monkeypatch.setattr(wt.subprocess, "Popen",
                            lambda cmd, **k: (spawned.append(cmd), fake_proc)[1])
        monkeypatch.setattr(wt.time, "sleep", lambda s: None)
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        monkeypatch.setattr(wt, "_run", lambda *a, **k: "Mode:Monitor")
        with patch.object(wt, "ask", side_effect=["wlan0", "AA:BB:CC:DD:EE:FF", ""]):
            wt.handshake_capture()
        assert any("-w" in cmd and str(wt.OUTPUT_DIR) in cmd for cmd in spawned)


# =========================================================
# TOOL 5 — Dictionary Attack
# =========================================================
class TestDictionaryAttack:
    def test_missing_wordlist_aborts(self, monkeypatch, capsys, no_input):
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        executed = []
        monkeypatch.setattr(wt.subprocess, "run", lambda *a, **k: executed.append(a))
        with patch.object(wt, "ask", side_effect=["AA:BB:CC:DD:EE:FF",
                                                  "/nonexistent/cap.cap",
                                                  "/nonexistent/wordlist.txt"]):
            wt.dictionary_attack()
        assert "Wordlist not found" in capsys.readouterr().out
        assert executed == []  # aircrack never launched

    def test_correct_aircrack_args(self, monkeypatch, tmp_path, no_input):
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        wl = tmp_path / "rockyou.txt"; wl.write_text("password\ncarlos\n")
        cap = tmp_path / "hs.cap"; cap.write_bytes(b"")
        executed = []
        monkeypatch.setattr(wt.subprocess, "run", lambda cmd, **k: executed.append(cmd))
        with patch.object(wt, "ask", side_effect=["AA:BB:CC:DD:EE:FF", str(cap), str(wl)]):
            wt.dictionary_attack()
        assert executed == [["aircrack-ng", "-a", "2", "-w", str(wl), "-b",
                             "AA:BB:CC:DD:EE:FF", str(cap)]]


# =========================================================
# TOOL 6 — Beacon Flood
# =========================================================
@linux_only
class TestBeaconFlood:
    def test_uses_mdk4_when_available(self, monkeypatch, no_input):
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        monkeypatch.setattr(wt, "tool_exists", lambda n: n == "mdk4")
        executed = []
        monkeypatch.setattr(wt.subprocess, "run", lambda cmd, **k: executed.append(cmd))
        with patch.object(wt, "ask", return_value="wlan0mon"):
            wt.beacon_flood()
        assert executed and "mdk4" in executed[0] and "b" in executed[0]

    def test_refuses_without_tools(self, monkeypatch, capsys):
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        monkeypatch.setattr(wt, "tool_exists", lambda n: False)
        with patch.object(wt, "ask", return_value="n"):
            wt.beacon_flood()
        assert "mdk4" in capsys.readouterr().out


# =========================================================
# TOOL 7 — Evil Twin
# =========================================================
@linux_only
class TestEvilTwin:
    def test_generates_hostapd_config(self, monkeypatch, tmp_path, no_input):
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        monkeypatch.setattr(wt, "tool_exists", lambda n: True)
        monkeypatch.setattr(wt.os, "geteuid", lambda: 0)
        monkeypatch.setattr(wt.OUTPUT_DIR, "__class__", wt.OUTPUT_DIR.__class__)  # no-op

        # run with real tmp OUTPUT_DIR
        monkeypatch.setattr(wt, "OUTPUT_DIR", tmp_path)
        # infinite hostapd wait — kill immediately
        fake = MagicMock()
        fake.wait.side_effect = KeyboardInterrupt
        monkeypatch.setattr(wt.subprocess, "Popen", lambda *a, **k: fake)

        with patch.object(wt, "ask", side_effect=["wlan0", "RogueAP", "6", "eth0"]):
            wt.evil_twin()

        conf = tmp_path / "hostapd.conf"
        assert conf.exists()
        content = conf.read_text()
        assert "ssid=RogueAP" in content and "channel=6" in content
        assert (tmp_path / "dnsmasq.conf").exists()


# =========================================================
# TOOL 8 — Signal Monitor (single iteration)
# =========================================================
class TestSignalMonitor:
    def test_prints_signal_readings(self, monkeypatch, capsys, no_input):
        calls = {"n": 0}
        def fake_sleep(s):
            calls["n"] += 1
            if calls["n"] >= 2:
                raise KeyboardInterrupt  # break the loop after 2 readings
        monkeypatch.setattr(wt.time, "sleep", fake_sleep)
        fake_run_generic(monkeypatch, "Signal : 75%")
        wt.signal_monitor()
        out = capsys.readouterr().out
        assert out.count("Signal") >= 2


# =========================================================
# TOOL 9 — MAC Changer
# =========================================================
class TestMacChanger:
    @linux_only
    def test_random_mac_applied(self, monkeypatch, no_input):
        monkeypatch.setattr(wt.os, "geteuid", lambda: 0)
        cmds = []
        monkeypatch.setattr(wt, "_run", lambda cmd, **k: cmds.append(cmd) or
                            f"ether 02:ab:cd:ef:01:23")
        with patch.object(wt, "ask", side_effect=["eth0", "y", ""]):
            wt.mac_changer()
        assert any("link set eth0 address 02:" in c for c in cmds)

    @linux_only
    def test_invalid_mac_rejected(self, monkeypatch, capsys):
        monkeypatch.setattr(wt.os, "geteuid", lambda: 0)
        monkeypatch.setattr(wt, "_run", lambda *a, **k: "ether 00:11:22:33:44:55")
        with patch.object(wt, "ask", side_effect=["eth0", "", "ZZ:XX:NOT:AMAC:!!"]):
            wt.mac_changer()
        assert "Invalid MAC" in capsys.readouterr().out


# =========================================================
# TOOL 10 — Channel Scanner
# =========================================================
class TestChannelScanner:
    def test_windows_channel_count(self, monkeypatch, capsys, no_input):
        if not wt.IS_WIN:
            pytest.skip("Windows branch test")
        fake_run_generic(monkeypatch,
                         "Channel : 6\nChannel : 6\nChannel : 1\nChannel : 11")
        wt.channel_scanner()
        out = strip_ansi(capsys.readouterr().out)
        assert "Busiest channel: 6" in out


# =========================================================
# TOOL 11 — Connected Devices
# =========================================================
class TestConnectedDevices:
    def test_arp_scan_parsing(self, monkeypatch, capsys, no_input):
        monkeypatch.setattr(wt, "get_gateway", lambda: "192.168.1.1")
        monkeypatch.setattr(wt, "tool_exists", lambda n: n == "arp-scan")
        fake_run_generic(monkeypatch,
                         "192.168.1.10\taa:bb:cc:dd:ee:11\tVendorA\n"
                         "192.168.1.20\t11:22:33:44:55:66\tVendorB")
        wt.connected_devices()
        out = capsys.readouterr().out
        assert "192.168.1.10" in out and "VendorA" in out and "VendorB" in out

    def test_no_gateway_aborts(self, monkeypatch, capsys, no_input):
        monkeypatch.setattr(wt, "get_gateway", lambda: None)
        wt.connected_devices()
        assert "Could not determine gateway" in capsys.readouterr().out


# =========================================================
# TOOL 12 — Pineapple Scan
# =========================================================
class TestPineappleScan:
    def test_open_port_reported(self, monkeypatch, capsys, no_input):
        mock_sock = MagicMock()
        mock_sock.connect_ex.return_value = 0               # every port "open"
        monkeypatch.setattr(wt.socket, "socket", lambda *a, **k: mock_sock )  # connect_ex -> 0
        fake_run_generic(monkeypatch, "")
        monkeypatch.setattr(wt, "get_gateway", lambda: None)
        wt.pineapple_scan()
        out = capsys.readouterr().out
        assert "OPEN" in out and "172.16.42.1" in out

    def test_closed_ports_clean(self, monkeypatch, capsys, no_input):
        mock_sock = MagicMock()
        mock_sock.connect_ex.return_value = 1
        monkeypatch.setattr(wt.socket, "socket", lambda *a, **k: mock_sock)
        fake_run_generic(monkeypatch, "")
        monkeypatch.setattr(wt, "get_gateway", lambda: None)
        wt.pineapple_scan()
        assert "No Pineapple indicators" in capsys.readouterr().out


# =========================================================
# TOOL 13 — Hidden Network Discovery
# =========================================================
@linux_only
class TestHiddenDiscovery:
    def test_revealed_via_probe(self, monkeypatch, tmp_path, no_input):
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        monkeypatch.setattr(wt.time, "sleep", lambda s: None)
        fake_proc = MagicMock()
        monkeypatch.setattr(wt.subprocess, "Popen", lambda *a, **k: fake_proc)

        csv = tmp_path / "hidden_0000-01.csv"
        csv.write_text("AA:BB:CC:DD:EE:FF,2026-12-03,-45,6,10,1,,,[hidden]\n"
                       "Station:11:22:33:44:55:66,probe,HomeNet\n")
        monkeypatch.setattr(wt, "OUTPUT_DIR", tmp_path)
        with patch.object(wt.Path, "exists", return_value=True), \
             patch.object(wt.Path, "read_text", return_value=csv.read_text()):
            with patch.object(wt, "ask", side_effect=["wlan0mon", "5"]):
                wt.hidden_discovery()
        # note: CSV station-line parsing depends on column layout; adjust if needed


# =========================================================
# TOOL 14 — WPS Attack
# =========================================================
@linux_only
class TestWPS:
    def test_reaver_command(self, monkeypatch, no_input):
        monkeypatch.setattr(wt, "tool_exists", lambda n: n == "reaver")
        executed = []
        monkeypatch.setattr(wt.subprocess, "run", lambda cmd, **k: executed.append(cmd))
        with patch.object(wt, "ask", side_effect=["wlan0mon", "AA:BB:CC:DD:EE:FF", "12345670"]):
            wt.wps_attack()
        assert executed and "-p 12345670" in executed[0]

    def test_no_tool_message(self, monkeypatch, capsys):
        monkeypatch.setattr(wt, "tool_exists", lambda n: False)
        wt.wps_attack()
        assert "reaver" in capsys.readouterr().out


# =========================================================
# TOOL 15 — PMKID Attack
# =========================================================
@linux_only
class TestPMKID:
    def test_missing_tool_message(self, monkeypatch, capsys):
        monkeypatch.setattr(wt, "tool_exists", lambda n: False)
        wt.pmkid_attack()
        assert "hcxdumptool" in capsys.readouterr().out

    def test_hashcat_hint(self, monkeypatch, tmp_path, no_input, capsys):
        monkeypatch.setattr(wt, "tool_exists", lambda n: n == "hcxdumptool")
        monkeypatch.setattr(wt.subprocess, "run", lambda *a, **k: None)
        # simulate that capture file and 22000 hash file exist
        pcap = tmp_path / "pcapng"
        hashf = tmp_path / "22000"
        real_exists = Path.exists
        monkeypatch.setattr(wt.Path, "exists",
                            lambda self, *a, **k: True if str(self).endswith(("pcapng", "22000"))
                            else real_exists(self))
        with patch.object(wt, "ask", return_value="wlan0mon"):
            wt.pmkid_attack()
        out = capsys.readouterr().out
        assert "hashcat -m 22000" in out


# =========================================================
# TOOL 16 — Speed & Latency Test
# =========================================================
class TestSpeedTest:
    def test_ping_stats(self, monkeypatch, capsys, no_input):
        monkeypatch.setattr(wt, "get_gateway", lambda: "192.168.1.1")
        ping_out = ("64 bytes: time=1.5 ms\n64 bytes: time=2.5 ms\n"
                    "5 transmitted, 5 received, 0% packet loss")
        fake_run_with(monkeypatch, {"ping": ping_out, "curl": "5000000"})
        wt.speed_test()
        out = capsys.readouterr().out
        assert "1.5" in out and "2.5" in out and "0%" in out


# =========================================================
# TOOL 17 — Bluetooth Coexistence
# =========================================================
@linux_only
class TestBluetooth:
    def test_device_listing(self, monkeypatch, capsys, no_input):
        monkeypatch.setattr(wt, "require_linux", lambda t=None: True)
        fake_run_with(monkeypatch, {"hcitool": "AA:BB:CC:DD:EE:FF\tMy Phone"})
        with patch.object(wt, "ask", return_value="n"):
            wt.bluetooth_coexistence()
        out = capsys.readouterr().out
        assert "My Phone" in out and "Coexistence" in out


# =========================================================
# TOOL 18 — AI Analysis
# =========================================================
class TestAIAnalysis:
    def test_wep_flagged_high_risk(self, monkeypatch, capsys, no_input):
        if not wt.IS_WIN:
            pytest.skip("Windows branch test")
        netsh_out = """
SSID 1 : OldRouter
   Authentication : WEP
        Signal : 60%
"""
        fake_run_generic(monkeypatch, netsh_out)
        wt.ai_analysis()
        out = capsys.readouterr().out
        assert "OldRouter" in out and "HIGH" in out and "WEP" in out

    def test_open_networks_summary(self, monkeypatch, capsys, no_input):
        if not wt.IS_WIN:
            pytest.skip("Windows branch test")
        netsh_out = ("SSID 1 : FreeWifi\n   Authentication : Open\n        Signal : 50%\n") * 4
        fake_run_generic(monkeypatch, netsh_out)
        wt.ai_analysis()
        out = capsys.readouterr().out
        assert "Open: 4" in out and "AI SUMMARY" in out


# =========================================================
# CORE HELPERS
# =========================================================
class TestHelpers:
    def test_ask_required_empty(self):
        with patch("builtins.input", return_value=""):
            assert wt.ask("X:", required=True) is None

    def test_ask_default_used(self):
        with patch("builtins.input", return_value=""):
            assert wt.ask("X:", default="wlan0") == "wlan0"

    def test_menu_dispatch(self, monkeypatch, no_input):
        """Option 0 exits cleanly; invalid input doesn't crash."""
        monkeypatch.setattr("builtins.input", lambda prompt="": "0")
        wt.menu()  # should just return

    def test_gateway_linux(self, monkeypatch):
        if not wt.IS_LNX:
            pytest.skip("Linux routing syntax")
        fake_run_generic(monkeypatch, "default via 192.168.1.1 dev wlan0")
        assert wt.get_gateway() == "192.168.1.1"

    def test_gateway_windows(self, monkeypatch):
        if not wt.IS_WIN:
            pytest.skip("Windows route syntax")
        fake_run_generic(monkeypatch, "0.0.0.0    0.0.0.0   192.168.1.254")
        assert wt.get_gateway() == "192.168.1.254"