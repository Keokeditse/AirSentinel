# 📡 WiFi Hacking & Password Recovery Toolkit

A cross-platform (Windows / Linux / macOS) Python toolkit for WiFi security
assessment, wireless auditing, and credential recovery. Built for
**authorized** penetration testing of networks you own or have written
permission to test.

> ⚠️ **Legal Notice** — Using these tools against networks without explicit
> authorization is illegal in most jurisdictions (e.g., CFAA, Computer Misuse
> Act). Use only in labs, your own networks, or sanctioned engagements.

---

## Table of Contents
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Functionality Overview](#functionality-overview)
  - [Tool 1 — Recover Saved WiFi Passwords](#tool-1--recover-saved-wifi-passwords)
  - [Tool 2 — Scan Nearby WiFi Networks](#tool-2--scan-nearby-wifi-networks)
  - [Tool 3 — WiFi Deauthentication Attack](#tool-3--wifi-deauthentication-attack)
  - [Tool 4 — WPA/WPA2 Handshake Capture](#tool-4--wpawpa2-handshake-capture)
  - [Tool 5 — WPA/WPA2 Dictionary Attack](#tool-5--wpawpa2-dictionary-attack)
  - [Tool 6 — WiFi Jamming (Beacon Flood)](#tool-6--wifi-jamming-beacon-flood)
  - [Tool 7 — Evil Twin Access Point Setup](#tool-7--evil-twin-access-point-setup)
  - [Tool 8 — WiFi Signal Strength Monitor](#tool-8--wifi-signal-strength-monitor)
  - [Tool 9 — MAC Address Changer](#tool-9--mac-address-changer)
  - [Tool 10 — WiFi Channel Scanner](#tool-10--wifi-channel-scanner)
  - [Tool 11 — Connected Devices Scanner](#tool-11--connected-devices-scanner)
  - [Tool 12 — WiFi Pineapple Basic Scan](#tool-12--wifi-pineapple-basic-scan)
  - [Tool 13 — Hidden Network Discovery](#tool-13--hidden-network-discovery)
  - [Tool 14 — WPS PIN Bruteforce](#tool-14--wps-pin-bruteforce)
  - [Tool 15 — PMKID Attack](#tool-15--pmkid-attack)
  - [Tool 16 — WiFi Speed & Latency Test](#tool-16--wifi-speed--latency-test)
  - [Tool 17 — Bluetooth Coexistence Attack](#tool-17--bluetooth-coexistence-attack)
  - [Tool 18 — AI-Powered WiFi Analysis](#tool-18--ai-powered-wifi-analysis)
- [OS Compatibility Matrix](#os-compatibility-matrix)
- [Running in a Virtual Machine](#running-in-a-virtual-machine)
- [Testing](#testing)
- [Project Structure](#project-structure)

---

## Requirements

| Component     | Version / Notes                          |
|---------------|------------------------------------------|
| Python        | 3.9+                                     |
| colorama      | `pip install colorama`                   |
| OS            | Windows, Linux (preferred), or macOS     |
| Privileges    | Root/sudo for most RF tools              |
| Hardware      | USB WiFi adapter with **monitor mode + packet injection** (e.g. Atheros AR9271) for wireless attack tools |

### External Tool Dependencies (Linux)

```bash
sudo apt install aircrack-ng mdk4 hostapd dnsmasq reaver \
                 hcxdumptool hcxtools macchanger arp-scan nmap
```

---

## Installation

```bash
git clone <repo-url>
cd wifi-toolkit
pip install -r requirements.txt   # or: pip install colorama
```

---

## Usage

```bash
# Linux (most features require root)
sudo python3 wifi_toolkit.py

# Windows (run PowerShell as Administrator for full netsh access)
python wifi_toolkit.py
```

Navigate the numbered menu, enter the option you want, and follow the
prompts. All session output is logged to the `output/` directory.

---

## Functionality Overview

### Tool 1 — Recover Saved WiFi Passwords
Extracts stored WiFi credentials from the local machine.

- **Windows:** enumerates all `netsh wlan` profiles and reveals stored keys (`key=clear`).
- **Linux:** parses `/etc/NetworkManager/system-connections/` for SSID/PSK pairs.
- **macOS:** enumerates preferred networks via `networksetup` and pulls each key from the Keychain (`security find-generic-password`).

✅ Works on all 3 OSes · ❌ No special hardware needed

### Tool 2 — Scan Nearby WiFi Networks
Discovers all wireless networks within radio range.

- **Windows:** parses `netsh wlan show networks mode=bssid` (SSID, BSSID, signal %, authentication).
- **Linux:** `iwlist` scan parsing (ESSID, MAC, signal dBm, encryption).
- **macOS:** Apple `airport -s` utility.
- Displays results in a formatted table.

### Tool 3 — WiFi Deauthentication Attack
Forces clients off a target AP by injecting deauthentication frames
(`aireplay-ng -0`). Used to trigger handshake captures (Tool 4) or test
client resilience. Linux only; requires monitor mode.

### Tool 4 — WPA/WPA2 Handshake Capture
Captures the 4-way WPA handshake using `airodump-ng` targeted at a specific
BSSID. Output saved to `output/handshake_*.cap`, ready for cracking with
Tool 5. Verifies monitor mode and validates capture files afterwards.

### Tool 5 — WPA/WPA2 Dictionary Attack
Cracks a captured handshake using `aircrack-ng -a 2` with a user-supplied
wordlist (e.g. rockyou.txt). Validates wordlist and capture file exist
before launching.

### Tool 6 — WiFi Jamming (Beacon Flood)
Denial-of-service jamming via `mdk4`/`mdk3` beacon flood mode (random SSID
flooding on channels 1/6/11), with a deauth-flood fallback. Linux only.

### Tool 7 — Evil Twin Access Point Setup
Deploys a rogue access point for captive-portal or MITM testing:

- Auto-generates `hostapd.conf` and `dnsmasq.conf` (DHCP range 192.168.87.x).
- Optional NAT/internet sharing through a chosen upstream interface via iptables.
- Clean teardown on Ctrl+C (kills services, removes iptables rules).

Linux only; requires hostapd + dnsmasq.

### Tool 8 — WiFi Signal Strength Monitor
Live-updating display (every 2 s) of the current connection's signal
strength and BSSID, with a visual bar. Works on all OSes; useful for
positioning antennas or detecting signal instability.

### Tool 9 — MAC Address Changer
Spoofs your network adapter's MAC address:

- Random (locally-administered) or manual MAC entry with format validation.
- Uses `macchanger` when available; otherwise raw `ip link` / `ifconfig`.
- Verifies the change took effect.

### Tool 10 — WiFi Channel Scanner
Aggregates AP distribution per channel and visualizes congestion with bar
graphs. Recommends the least congested 2.4 GHz channel (1/6/11 planning).
Works via `iwlist` (Linux) or `netsh` (Windows).

### Tool 11 — Connected Devices Scanner
Network host discovery on the current subnet:

- Preferred: `arp-scan --localnet` (MAC + OUI vendor).
- Fallback: `nmap -sn` ping sweep, then a raw ping + ARP-table scan.
- Detects the gateway automatically.

### Tool 12 — WiFi Pineapple Basic Scan
Detects indicators of a WiFi Pineapple / rogue AP in your environment:

- Port-scans Pineapple default management IPs (172.16.42.1/.42) on mgmt ports (80, 1471, 22).
- Flags suspicious SSIDs (Pineapple/Mana/evil-twin naming).
- Dumps the ARP table to check for gateway-MAC anomalies (MITM indicator).

### Tool 13 — Hidden Network Discovery
Reveals hidden-SSID networks by running `airodump-ng` across all channels
and parsing the CSV output:

- Hidden APs with **no probe seen** are listed as "keep listening".
- Hidden APs **revealed by client probe requests** are shown with their real SSID.

Linux only.

### Tool 14 — WPS PIN Bruteforce
WPS registrar PIN attacks via `reaver` (with auto-resume support) or
`bully`. Supports targeted single-PIN attempts or full bruteforce.
Linux only; can take hours against vulnerable targets.

### Tool 15 — PMKID Attack
**Clientless** WPA cracking: captures PMKID frames with `hcxdumptool`,
converts them with `hcxpcapngtool` to hashcat format 22000, and prints the
ready-to-run `hashcat -m 22000` command. No client deauth required.
Linux only.

### Tool 16 — WiFi Speed & Latency Test
Quick network health check:

- Ping statistics (min/avg/max latency, packet loss) to the gateway.
- Download throughput measurement via Cloudflare's speed endpoint (curl or urllib fallback).

Works on all OSes.

### Tool 17 — Bluetooth Coexistence Attack
Bluetooth/2.4 GHz spectrum analysis:

- Discovers nearby Bluetooth devices (`hcitool scan`).
- Documents channel-overlap risks between Bluetooth hops and WiFi channels 1/6/11.
- Optional inquiry-storm interference test.

Linux only; requires a Bluetooth adapter.

### Tool 18 — AI-Powered WiFi Analysis
Heuristic security scorer for all networks in range:

- Classifies encryption posture (WPA3 → LOW, WPA2 → LOW-MED, WPA/TKIP → MED, WEP/Open → HIGH).
- Computes area risk density (high open/WEP density ⇒ evil-twin/honeypot warning).
- Prints per-network assessments and an overall environment summary.

---

## OS Compatibility Matrix

| # | Tool                         | Windows | Linux | macOS |
|---|------------------------------|:-------:|:-----:|:-----:|
| 1 | Password Recovery            |   ✅    |  ✅   |  ✅   |
| 2 | Network Scanner              |   ✅    |  ✅   |  ✅   |
| 3 | Deauth Attack                |   ❌    |  ✅   |  ⚠️*  |
| 4 | Handshake Capture            |   ❌    |  ✅   |  ❌   |
| 5 | Dictionary Attack            |   ❌    |  ✅   |  ⚠️*  |
| 6 | Beacon Flood                 |   ❌    |  ✅   |  ❌   |
| 7 | Evil Twin                    |   ❌    |  ✅   |  ❌   |
| 8 | Signal Monitor               |   ✅    |  ✅   |  ✅   |
| 9 | MAC Changer                  |   ⚠️    |  ✅   |  ✅   |
| 10| Channel Scanner              |   ✅    |  ✅   |  ❌   |
| 11| Device Scanner               |   ✅    |  ✅   |  ✅   |
| 12| Pineapple Scan               |   ✅    |  ✅   |  ✅   |
| 13| Hidden Networks              |   ❌    |  ✅   |  ❌   |
| 14| WPS Bruteforce               |   ❌    |  ✅   |  ❌   |
| 15| PMKID Attack                 |   ❌    |  ✅   |  ❌   |
| 16| Speed & Latency              |   ✅    |  ✅   |  ✅   |
| 17| Bluetooth Coexistence        |   ❌    |  ✅   |  ⚠️*  |
| 18| AI Analysis                  |   ✅    |  ✅   |  ❌   |

⚠️* Requires aircrack-suite compiled for macOS / external adapter.
❌ Requires raw RF access not exposed by the OS or VM.

---

## Running in a Virtual Machine

Most RF attack tools **require real wireless hardware** — a VM's default
virtual NIC is wired-only emulation and cannot enter monitor mode.

To make RF tools work in a VM:

1. Use a **USB WiFi adapter with monitor mode + injection** (Atheros AR9271 recommended).
2. Pass it through to the VM:
   - **VirtualBox:** Devices → USB → select the adapter (install Extension Pack).
   - **VMware:** VM → Removable Devices → Connect.
3. Verify inside the guest: `lsusb` then `ip link` (look for `wlan0`).
4. Enable monitor mode:
   ```bash
   sudo ip link set wlan0 down
   sudo iwconfig wlan0 mode monitor
   sudo ip link set wlan0 up
   ```
5. Stop NetworkManager during attacks: `sudo systemctl stop NetworkManager`

Non-RF tools (1, 8, 10, 11, 12, 16) work in a VM without passthrough.

---

## Testing

The project ships with a full pytest suite (`WiFi_Tests.py`, 37 tests)
covering every tool:

- All `subprocess` / `Popen` calls are **mocked** — no real attacks run during tests.
- Linux-only tests auto-skip on Windows/macOS via `@pytest.mark.skipif`.
- Includes regression tests (e.g., asserts `airodump-ng -c all` can never be constructed).

```bash
pip install pytest
pytest -v WiFi_Tests.py
```

---

## Project Structure

```
.
├── wifi_toolkit.py      # Main toolkit (menu-driven)
├── WiFi_Tests.py        # Pytest suite (37 tests)
├── requirements.txt     # Python dependencies
└── output/              # Logs, captures, hostapd/dnsmasq configs
    ├── wifi_toolkit_*.log
    ├── handshake_*.cap
    ├── hostapd.conf
    └── dnsmasq.conf
```

---

## License & Disclaimer

Provided for educational and authorized security-testing purposes only.
The authors accept no liability for misuse.
