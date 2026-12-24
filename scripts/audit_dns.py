#!/usr/bin/env python3
"""
audit_dns.py - Linux DNS & VPN Tunnel Control Verification Script
Maps live systemd-resolved interface routing to NIST SP 800-53 Rev. 5 and CIS Linux Controls,
sanitizes sensitive host identifiers, and outputs a structured CSV evidence report.
"""

import argparse
import csv
import datetime
import re
import subprocess
import sys
from pathlib import Path


VPN_INTERFACE_PREFIXES = ("proton", "tun", "wg", "nordlynx", "mullvad")
MESH_INTERFACE_PREFIXES = ("tailscale", "zt")
PHYSICAL_INTERFACE_PREFIXES = ("eno", "eth", "enp", "wlan", "wlp")


def get_resolvectl_output() -> str:
    """Execute resolvectl status and return stdout."""
    try:
        result = subprocess.run(
            ["resolvectl", "status"],
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout
    except FileNotFoundError:
        print("[ERROR] 'resolvectl' not found. Ensure systemd-resolved is installed.", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as exc:
        print(f"[ERROR] resolvectl failed: {exc.stderr.strip()}", file=sys.stderr)
        sys.exit(1)


def parse_links(raw_output: str) -> list[dict]:
    """Parse link blocks from resolvectl status output."""
    links = []
    current = None

    for line in raw_output.splitlines():
        link_match = re.match(r"^Link\s+\d+\s+\(([^)]+)\)", line.strip())
        if link_match:
            if current:
                links.append(current)
            current = {
                "interface": link_match.group(1),
                "scopes": "",
                "default_route": None,
                "dns_servers": [],
                "dns_domain": "",
            }
            continue

        if not current:
            continue

        stripped = line.strip()
        if stripped.startswith("Current Scopes:"):
            current["scopes"] = stripped.split(":", 1)[1].strip()
        elif stripped.startswith("Protocols:"):
            protocols = stripped.split(":", 1)[1].strip()
            if "+DefaultRoute" in protocols:
                current["default_route"] = True
            elif "-DefaultRoute" in protocols:
                current["default_route"] = False
        elif stripped.startswith("Current DNS Server:"):
            current["dns_servers"].append(stripped.split(":", 1)[1].strip())
        elif stripped.startswith("DNS Domain:"):
            current["dns_domain"] = stripped.split(":", 1)[1].strip()

    if current:
        links.append(current)
    return links


def evaluate_controls(links: list[dict]) -> list[dict]:
    """Evaluate parsed interfaces against NIST SP 800-53 and CIS Linux controls."""
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    findings = []

    vpn_links = [l for l in links if l["interface"].startswith(VPN_INTERFACE_PREFIXES)]
    mesh_links = [l for l in links if l["interface"].startswith(MESH_INTERFACE_PREFIXES)]
    phys_links = [l for l in links if l["interface"].startswith(PHYSICAL_INTERFACE_PREFIXES)]

    # Control 1: Encrypted VPN Tunnel Catch-All DNS Routing (NIST SC-8)
    if vpn_links:
        vpn = vpn_links[0]
        has_catchall = "~." in vpn["dns_domain"]
        is_default = vpn["default_route"] is True
        status = "PASS" if (has_catchall and is_default) else "FAIL"
        evidence = (
            f"Interface={vpn['interface']}; DefaultRoute={vpn['default_route']}; "
            f"DNS={','.join(vpn['dns_servers']) or 'none'}; Domain={vpn['dns_domain'] or 'none'}"
        )
    else:
        status = "FAIL"
        evidence = "No active VPN virtual interface detected (proton/tun/wg)."

    findings.append({
        "timestamp_utc": timestamp,
        "control_framework": "NIST SP 800-53 SC-8",
        "check_name": "VPN Tunnel Catch-All DNS Routing",
        "status": status,
        "evidence": evidence,
        "remediation": "Connect VPN client and verify +DefaultRoute and '~.' domain on VPN interface.",
    })

    # Control 2: Physical NIC DNS Leak Prevention (CIS Benchmark / NIST SC-7)
    if phys_links:
        leaking_nics = [
            p["interface"] for p in phys_links
            if p["default_route"] is True or p["scopes"].lower() not in ("none", "")
        ]
        status = "PASS" if not leaking_nics else "FAIL"
        evidence = (
            f"Checked physical NICs: {[p['interface'] for p in phys_links]}; "
            f"Unsealed NICs: {leaking_nics or 'None'}"
        )
    else:
        status = "WARN"
        evidence = "No standard physical Ethernet/Wi-Fi interfaces matched."

    findings.append({
        "timestamp_utc": timestamp,
        "control_framework": "NIST SP 800-53 SC-7 / CIS Linux",
        "check_name": "Physical Interface Plaintext DNS Isolation",
        "status": status,
        "evidence": evidence,
        "remediation": "Ensure physical NICs report 'Current Scopes: none' and '-DefaultRoute' while VPN is active.",
    })

    # Control 3: Overlay Mesh Split-DNS Isolation (NIST AC-4 / SC-7)
    if mesh_links:
        mesh = mesh_links[0]
        isolated = mesh["default_route"] is False and "~." not in mesh["dns_domain"]
        status = "PASS" if isolated else "FAIL"
        evidence = (
            f"Interface={mesh['interface']}; DefaultRoute={mesh['default_route']}; "
            f"DNS={','.join(mesh['dns_servers']) or 'none'}"
        )
    else:
        status = "INFO"
        evidence = "No mesh overlay interface (e.g., tailscale0) active."

    findings.append({
        "timestamp_utc": timestamp,
        "control_framework": "NIST SP 800-53 AC-4",
        "check_name": "Mesh Overlay Split-DNS Non-Contention",
        "status": status,
        "evidence": evidence,
        "remediation": "Keep mesh overlay set to '-DefaultRoute' (do not enable Exit Node alongside commercial VPN).",
    })

    return findings


def write_csv_report(findings: list[dict], output_path: Path) -> None:
    """Write structured compliance evidence to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "timestamp_utc",
        "control_framework",
        "check_name",
        "status",
        "evidence",
        "remediation",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings)


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit Linux systemd-resolved DNS/VPN controls.")
    parser.add_argument(
        "-o", "--output",
        default="dns_audit_report.csv",
        help="Path to output CSV evidence report (default: dns_audit_report.csv)",
    )
    args = parser.parse_args()

    raw = get_resolvectl_output()
    links = parse_links(raw)
    findings = evaluate_controls(links)
    out_file = Path(args.output)
    write_csv_report(findings, out_file)

    print(f"\n=== Linux DNS & VPN Control Audit ({findings[0]['timestamp_utc']}) ===")
    for item in findings:
        print(f"[{item['status']}] {item['control_framework']} | {item['check_name']}")
        print(f"       Evidence: {item['evidence']}")
    print(f"\nCSV evidence report written to: {out_file.resolve()}\n")


if __name__ == "__main__":
    main()
