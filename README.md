# Linux Network Privacy, DNS Security & Tunnel Leak Audit Runbook

> **Security Engineering Lab & Portfolio Artifact** | **Phase 1: Linux, Networking & Endpoint Hardening**  
> A vendor-agnostic diagnostic runbook and automated verification script (`audit_dns.py`) for auditing OS-level DNS routing (`systemd-resolved`), encrypted VPN tunnels, split-DNS mesh overlays, browser WebRTC leak protections, and wire-level packet encapsulation on Debian/Ubuntu-based Linux systems.

---

## 1. Security Problem & Control Framework Mapping

Misconfigured DNS resolvers, dual-stack IPv6 routing gaps, browser-level DNS-over-HTTPS (DoH) overrides, and WebRTC peer-discovery requests frequently expose user traffic and internal network topology even when an encrypted VPN tunnel is active. This repository validates defense-in-depth across the OS resolver, browser, and physical network interface:

| Framework | Relevant Control / Category | Verification Objective |
| :--- | :--- | :--- |
| **NIST SP 800-53 Rev. 5** | `SC-8` (Transmission Confidentiality & Integrity), `SC-7` (Boundary Protection) | Verifies all outbound DNS and application traffic traverses encrypted tunnel interfaces with fail-closed leak protection. |
| **CIS Linux Benchmark** | Network Configuration & Firewall Hardening | Confirms physical interfaces drop unencrypted default routes and egress firewall rules enforce per-process isolation. |
| **OWASP WSTG / Privacy** | `WSTG-CLNT-01` / Browser Client-Side Exposure | Validates browser secure-DNS alignment, HTTPS enforcement, and WebRTC local/public IP masking. |

---

## 2. Core Networking & DNS Security Concepts

| Concept / Component | Technical Definition | Architectural Role |
| :--- | :--- | :--- |
| **`systemd-resolved`** | Linux system daemon managing local DNS caching and per-interface split-DNS routing via a local stub listener (`127.0.0.53`). | Enforces interface priority so public queries route through the VPN interface while private overlay domains stay isolated. |
| **Tunnel-Encapsulated DNS** | Internal DNS resolver IP (e.g., `10.2.0.1`) reachable exclusively inside a WireGuard or OpenVPN virtual interface (`tun0` / `wg0`). | Protects DNS queries from ISP inspection and enables upstream DNS-based malware/tracker filtering. |
| **Split-DNS Overlay (Mesh VPN)** | A secondary virtual interface (e.g., `tailscale0`) configured without a default route (`-DefaultRoute`). | Resolves private overlay domains (e.g., `*.ts.net`) and CGNAT ranges (`100.64.0.0/10`) without hijacking public internet traffic. |
| **DNS-over-TLS (DoT)** | Encrypts DNS over TCP port `853` at the OS resolver layer. | Typically disabled (`-DNSOverTLS`) when DNS is already encapsulated inside a full-tunnel VPN to avoid redundant overhead. |
| **DNS-over-HTTPS (DoH)** | Encrypts DNS over HTTPS port `443` inside the browser. | Configured to **OS Default** (or **Off**) when using a system VPN so browser queries do not bypass VPN DNS filtering or local split-DNS. |
| **WebRTC IP Discovery** | Browser peer-to-peer media APIs that use STUN/ICE candidates to discover local LAN and public IPs. | Must mask private RFC1918/CGNAT addresses behind mDNS/loopback (`127.0.0.1`) and expose only the VPN exit IP. |
| **TLS SNI (Server Name Indication)** | Unencrypted hostname sent in the TLS `ClientHello` handshake. | Encrypted inside the VPN tunnel, but exposed to the local ISP for any application or domain exempted via Split Tunneling. |

---

## 3. Repeatable 4-Step Audit Procedure

### Step 1: Verify OS Resolver & Interface Routing (`systemd-resolved`)
Inspect active DNS scopes, default routes, and leak-prevention dummy interfaces:
```bash
resolvectl status
```
* **Pass Criteria:**
  * **VPN Virtual Interface (`tun0` / `wg0` / `proton0`):** Displays `+DefaultRoute`, an internal tunnel DNS IP, and catch-all domain routing (`DNS Domain: ~.`).
  * **Overlay / Mesh Interface (if used):** Displays `-DefaultRoute` and restricts routing strictly to private overlay domains.
  * **Physical NICs (`eth0` / `eno1` / `wlan0`):** Show `Current Scopes: none` and `-DefaultRoute` so plaintext DNS cannot bypass the tunnel.

### Step 2: Audit Browser Secure DNS & HTTPS Enforcement
Open browser security settings (e.g., `brave://settings/security` or `chrome://settings/security`):
* **Pass Criteria:**
  * **HTTPS-First / Always Use Secure Connections:** Enabled to upgrade plaintext HTTP requests.
  * **Use Secure DNS (DoH):** Set to **OS default (when available)** or **Off** so the browser honors OS split-DNS and VPN tunnel resolvers rather than sending queries to a third-party DoH endpoint.

### Step 3: Execute Application-Layer Leak Tests (DNS, IPv6 & WebRTC)
While connected to the VPN, run extended DNS and WebRTC leak checks (`dnsleaktest.com` and `browserleaks.com/webrtc`):
* **Pass Criteria:**
  * **DNS Resolvers:** 100% of detected IPv4 and IPv6 resolvers belong to the VPN provider's ASN/datacenter infrastructure; zero ISP resolvers appear.
  * **WebRTC Local IP:** Reports `N/A` or `-` (private LAN `192.168.x.x` / `10.x.x.x` / CGNAT addresses are masked).
  * **WebRTC Public IP & Media Devices:** Matches the active VPN exit IP, and hardware media device IDs are anonymized.

### Step 4: Perform Wire-Level Packet Inspection (`tcpdump`)
Identify your active physical NIC via `ip -br link`, then capture non-local, non-VPN packets to confirm zero unencrypted egress:
```bash
sudo tcpdump -i <INTERFACE> -n -c 100 "not net 192.168.0.0/16 and not net 10.0.0.0/8 and not port 51820 and not port 1194"
```
* **Pass Criteria:** Zero outbound packets on UDP/TCP port `53` (DNS), port `853` (DoT), or ports `80/443` destined for public web IPs. Only Layer-2 switch frames (`LLDP`/`STP`), local IPv6 link-local multicast (`fe80::`), or encrypted mesh VPN traffic (e.g., UDP `41641`) should be observed.

---

## 4. Automated Evidence Script (`audit_dns.py`)

Run the included Python verification script to automatically parse `resolvectl status`, validate NIST SP 800-53 / CIS controls, and generate a sanitized CSV compliance report:

```bash
python3 audit_dns.py --output sample-reports/dns_audit_report.csv
```

---

## 5. Architectural Trade-Offs & Threat Model Notes

* **Fail-Closed Kill Switch:** Enable a system-level VPN Kill Switch (`iptables`/`nftables` rules) so transient link drops block outbound packets instead of falling back to the ISP gateway.
* **Split-Tunneling Visibility:** Exempting specific browsers or domains via Split Tunneling exposes DNS queries and TLS SNI headers for those sessions directly to the local ISP.
* **Exit Node Route Contention:** Avoid activating an overlay mesh exit node simultaneously with a commercial VPN client, as competing `0.0.0.0/0` default routes cause routing loops or DNS leaks.
* **Application-Layer Egress Firewalls:** When using per-binary firewalls (e.g., OpenSnitch), document explicit allow rules for system resolvers and tunnel daemons to prevent silent DNS blackholing.

---

## 6. Audit Execution Log (Sanitized Evidence)

| Audit Date | OS & Interface | VPN / DNS Stack | DNS & WebRTC Result | `tcpdump` Verification | Notes / Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `YYYY-MM-DD` | Ubuntu/Zorin (`eno1`) | WireGuard + `systemd-resolved` | `PASS (0 leaks)` | `PASS (0 external plaintext)` | Baseline verified |
| `YYYY-MM-DD` | `[Interface]` | `[VPN + Browser Config]` | `[PASS / FAIL]` | `[PASS / FAIL]` | `[Any rule adjustments]` |
