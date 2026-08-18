import json
import shlex
import shutil
import logging
from typing import Optional

_logger = logging.getLogger(__name__)

WIRELESS_TOOLS = {
    "aircrack-ng": {
        "description": "WPA/WPA2 PSK cracker — captures and cracks handshakes",
        "check": "aircrack-ng",
        "needs_root": True,
    },
    "airmon-ng": {
        "description": "Enable monitor mode on wireless interfaces",
        "check": "airmon-ng",
        "needs_root": True,
    },
    "airodump-ng": {
        "description": "Packet capture for wireless networks — BSSID, channel, encryption, clients",
        "check": "airodump-ng",
        "needs_root": True,
    },
    "aireplay-ng": {
        "description": "Packet injection for deauth attacks and handshake capture",
        "check": "aireplay-ng",
        "needs_root": True,
    },
    "reaver": {
        "description": "WPS PIN brute-force attack",
        "check": "reaver",
        "needs_root": True,
    },
    "hcxdumptool": {
        "description": "Capture PMKID and handshakes for WPA3/WPA2",
        "check": "hcxdumptool",
        "needs_root": True,
    },
    "kismet": {
        "description": "Wireless network detector, sniffer, and IDS",
        "check": "kismet",
        "needs_root": False,
    },
    "bluetoothctl": {
        "description": "Bluetooth device scanning and pairing",
        "check": "bluetoothctl",
        "needs_root": False,
    },
    "bettercap": {
        "description": "WiFi, BLE, and HID attack framework",
        "check": "bettercap",
        "needs_root": False,
    },
}

FIRMWARE_TOOLS = {
    "binwalk": {
        "description": "Firmware analysis, extraction, and signature scanning",
        "check": "binwalk",
    },
    "firmware-mod-kit": {
        "description": "Firmware modification toolkit — extract, modify, repack",
        "check": "fmk",
    },
    "sasquatch": {
        "description": "SquashFS extraction tool (non-standard variants)",
        "check": "sasquatch",
    },
    "jefferson": {
        "description": "JFFS2 filesystem extraction",
        "check": "jefferson",
    },
    "ubi_reader": {
        "description": "UBIFS filesystem extraction",
        "check": "ubireader_extract_images",
    },
}


class WirelessManager:
    def __init__(self):
        self.wifi_available = {name: shutil.which(info["check"]) is not None for name, info in WIRELESS_TOOLS.items()}
        self.firmware_available = {name: shutil.which(info["check"]) is not None for name, info in FIRMWARE_TOOLS.items()}

    def generate_wifi_scan_cmd(self, interface: str = "wlan0") -> str:
        return f"sudo iw dev {interface} scan 2>/dev/null | grep -E 'SSID:|freq:|signal:|capability' | head -40 || iw dev {interface} scan 2>/dev/null | grep -E 'SSID:|freq:|signal:|capability' | head -40 || echo 'No wireless interface or insufficient permissions'"

    def generate_bt_scan_cmd(self) -> str:
        return "timeout 10 bluetoothctl devices 2>/dev/null; timeout 10 bluetoothctl scan on 2>/dev/null | head -20 || echo 'Bluetooth not available'"

    def generate_firmware_analysis_cmds(self, filepath: str) -> list[str]:
        return [
            f"binwalk -Me {shlex.quote(filepath)} 2>/dev/null | head -50",
            f"binwalk -Me -o /tmp/fw_extract {shlex.quote(filepath)} 2>/dev/null",
            f"strings {shlex.quote(filepath)} | grep -i 'version\\|model\\|build\\|firmware' | head -20",
            f"hexdump -C {shlex.quote(filepath)} | head -40",
            f"file {shlex.quote(filepath)}",
        ]


async def run_wifi_scan(interface: str = "wlan0") -> str:
    from app.services.gated_exec import gated_exec
    mgr = WirelessManager()
    res = await gated_exec(["iw", "dev", interface, "scan"],
                           source="wireless", timeout=30)
    return json.dumps({
        "interface": interface,
        "scan_results": (res.stdout or res.stderr)[:3000],
        "tools_available": mgr.wifi_available,
        "gated": res.gated,
    }, indent=2)


async def run_bt_scan() -> str:
    from app.services.gated_exec import gated_exec, deprecated_action
    mgr = WirelessManager()
    res = await gated_exec(["bluetoothctl", "devices"],
                           source="wireless", timeout=30)
    scan_on = deprecated_action("bluetoothctl scan on (streaming mode) is not "
                                "expressible as typed argv through the gate")
    return json.dumps({
        "bluetooth_devices": (res.stdout or res.stderr)[:2000],
        "tool_available": shutil.which("bluetoothctl") is not None,
        "gated": res.gated,
        "notes": [scan_on.stderr],
    }, indent=2)


async def run_firmware_analysis(filepath: str) -> str:
    from app.services.gated_exec import gated_exec, deprecated_action
    mgr = WirelessManager()
    results = {"filepath": filepath, "analyses": []}
    for argv, name in (
        (["binwalk", "-M", "-e", filepath], "binwalk"),
        (["strings", filepath], "strings"),
        (["hexdump", "-C", filepath], "hexdump"),
        (["file", filepath], "file"),
    ):
        res = await gated_exec(argv, source="wireless", timeout=120)
        results["analyses"].append({
            "command": name,
            "output": (res.stdout or res.stderr)[:1000],
            "code": res.return_code,
        })
    deprecated = deprecated_action("binwalk -o (explicit output directory) is "
                                   "not expressible as typed argv through the gate")
    results["analyses"].append({
        "command": "binwalk_o",
        "output": deprecated.stderr,
        "code": deprecated.return_code,
    })
    return json.dumps(results, indent=2)


def list_wireless_tools() -> str:
    mgr = WirelessManager()
    return json.dumps({"wifi": mgr.wifi_available, "firmware": mgr.firmware_available}, indent=2)


def list_firmware_tools() -> str:
    return json.dumps(FIRMWARE_TOOLS, indent=2)
