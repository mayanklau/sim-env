"""
Simulated Network Topology — Contained Test Environment
For ExploitSLM v3 / Exploitation Agent (Agent #9)

Defines a virtual network with hosts, services, vulnerabilities,
and security controls for realistic testing.
"""
import uuid
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from enum import Enum


class HostOS(Enum):
    WINDOWS_10 = "Windows 10 Enterprise"
    WINDOWS_SERVER = "Windows Server 2019"
    UBUNTU = "Ubuntu 22.04 LTS"
    CENTOS = "CentOS 7"
    MACOS = "macOS 13 Ventura"


class ServiceState(Enum):
    RUNNING = "running"
    STOPPED = "stopped"
    VULNERABLE = "vulnerable"
    PATCHED = "patched"
    EXPLOITED = "exploited"


class SecurityControl(Enum):
    EDR = "Endpoint Detection & Response"
    NDR = "Network Detection & Response"
    WAF = "Web Application Firewall"
    SIEM = "Security Info & Event Management"
    DLP = "Data Loss Prevention"
    IDS = "Intrusion Detection System"
    IPS = "Intrusion Prevention System"
    AV = "Antivirus"


@dataclass
class Vulnerability:
    cve_id: str
    service: str
    severity: str  # critical, high, medium, low
    attack_vector: str  # network, local, adjacent
    exploit_available: bool = True
    description: str = ""
    mitre_tid: str = ""

    @property
    def cvss_score(self):
        return {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5}[self.severity]


@dataclass
class Service:
    name: str
    version: str
    port: int
    protocol: str = "TCP"
    state: ServiceState = ServiceState.RUNNING
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    banner: str = ""


@dataclass
class Host:
    hostname: str
    ip: str
    os: HostOS
    role: str  # workstation, server, domain_controller, database, web_server, etc.
    services: List[Service] = field(default_factory=list)
    security_controls: List[SecurityControl] = field(default_factory=list)
    credentials: Dict[str, str] = field(default_factory=dict)  # user -> hash
    is_compromised: bool = False
    compromise_history: List[Dict] = field(default_factory=list)

    def get_vuln_services(self):
        return [s for s in self.services if s.vulnerabilities]


@dataclass
class NetworkSegment:
    name: str
    cidr: str
    vlan_id: int
    hosts: List[Host] = field(default_factory=list)
    has_firewall: bool = True
    allowed_egress: List[str] = field(default_factory=list)  # allowed outbound ports


# =============================================================================
#  PRE-BUILT VULNERABILITY DATABASE
# =============================================================================

VULN_DB = [
    Vulnerability("CVE-2024-21762", "FortiOS", "critical", "network", True,
                  "FortiOS out-of-bounds write enabling RCE", "T1190"),
    Vulnerability("CVE-2024-3400", "PAN-OS", "critical", "network", True,
                  "Palo Alto GlobalProtect command injection", "T1190"),
    Vulnerability("CVE-2023-44228", "Log4j", "critical", "network", True,
                  "Apache Log4j RCE via JNDI lookup", "T1190"),
    Vulnerability("CVE-2024-1709", "ScreenConnect", "critical", "network", True,
                  "ConnectWise ScreenConnect auth bypass", "T1190"),
    Vulnerability("CVE-2023-46805", "Ivanti Connect", "critical", "network", True,
                  "Ivanti Connect Secure auth bypass", "T1190"),
    Vulnerability("CVE-2024-27198", "TeamCity", "critical", "network", True,
                  "JetBrains TeamCity auth bypass RCE", "T1190"),
    Vulnerability("CVE-2024-6387", "OpenSSH", "high", "network", True,
                  "OpenSSH regreSSHion RCE", "T1210"),
    Vulnerability("CVE-2023-4966", "Citrix NetScaler", "critical", "network", True,
                  "Citrix Bleed sensitive info disclosure", "T1190"),
    Vulnerability("CVE-2024-0012", "PAN-OS Mgmt", "critical", "network", True,
                  "PAN-OS management interface auth bypass", "T1190"),
    Vulnerability("CVE-2023-22515", "Confluence", "critical", "network", True,
                  "Atlassian Confluence privilege escalation", "T1068"),
    Vulnerability("CVE-2024-21887", "Ivanti Policy", "critical", "network", True,
                  "Ivanti command injection via web", "T1059"),
    Vulnerability("CVE-2024-38063", "Windows TCP/IP", "critical", "network", True,
                  "Windows TCP/IP RCE via IPv6", "T1210"),
    Vulnerability("CVE-2023-36884", "MS Office", "high", "local", True,
                  "Microsoft Office RCE via crafted doc", "T1566.001"),
    Vulnerability("CVE-2024-30088", "Windows Kernel", "high", "local", True,
                  "Windows kernel privilege escalation", "T1068"),
    Vulnerability("CVE-2023-38831", "WinRAR", "high", "local", True,
                  "WinRAR spoofing to code execution", "T1203"),
    Vulnerability("CVE-2024-4577", "PHP-CGI", "critical", "network", True,
                  "PHP-CGI argument injection RCE", "T1059"),
]


# =============================================================================
#  SIMULATED NETWORK FACTORY
# =============================================================================

class SimulatedNetwork:
    """
    Creates a realistic enterprise network topology with:
    - DMZ (web servers, VPN gateway)
    - Corporate LAN (workstations, file servers)
    - Server VLAN (AD, databases, app servers)
    - Management VLAN (jump hosts, security tools)
    """

    def __init__(self, seed: int = 42, complexity: str = "medium"):
        random.seed(seed)
        self.segments: Dict[str, NetworkSegment] = {}
        self.hosts: Dict[str, Host] = {}  # ip -> host
        self.c2_servers: List[str] = []   # external C2 IPs
        self.complexity = complexity
        self._build_network()

    def _build_network(self):
        # External C2 infrastructure (simulated attacker-controlled)
        self.c2_servers = [
            f"{random.randint(100,220)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
            for _ in range(5)
        ]

        # --- DMZ ---
        dmz = NetworkSegment("DMZ", "172.16.0.0/24", 10, allowed_egress=["80", "443"])
        dmz.hosts = [
            Host("web-prod-01", "172.16.0.10", HostOS.UBUNTU, "web_server",
                 services=[
                     Service("nginx", "1.22.1", 443, "TCP", ServiceState.VULNERABLE,
                             [VULN_DB[2]], "nginx/1.22.1"),  # Log4j behind proxy
                     Service("nginx", "1.22.1", 80, "TCP"),
                 ],
                 security_controls=[SecurityControl.WAF, SecurityControl.IDS]),
            Host("web-prod-02", "172.16.0.11", HostOS.UBUNTU, "web_server",
                 services=[
                     Service("Apache", "2.4.57", 443, "TCP", ServiceState.VULNERABLE,
                             [VULN_DB[11]], "Apache/2.4.57"),  # PHP-CGI
                     Service("PHP-FPM", "8.2.0", 9000, "TCP"),
                 ],
                 security_controls=[SecurityControl.WAF]),
            Host("vpn-gw-01", "172.16.0.20", HostOS.CENTOS, "vpn_gateway",
                 services=[
                     Service("FortiOS", "7.2.3", 443, "TCP", ServiceState.VULNERABLE,
                             [VULN_DB[0]], "FortiGate VPN"),
                     Service("OpenSSH", "9.0", 22, "TCP", ServiceState.VULNERABLE,
                             [VULN_DB[6]]),
                 ],
                 security_controls=[SecurityControl.IPS, SecurityControl.NDR]),
            Host("mail-gw-01", "172.16.0.30", HostOS.WINDOWS_SERVER, "mail_server",
                 services=[
                     Service("Exchange", "2019 CU14", 443, "TCP"),
                     Service("SMTP", "Exchange", 25, "TCP"),
                 ],
                 security_controls=[SecurityControl.AV, SecurityControl.DLP]),
        ]

        # --- Corporate LAN ---
        corp = NetworkSegment("Corporate", "10.10.0.0/24", 20, allowed_egress=["80", "443", "53"])
        workstations = []
        num_ws = {"low": 3, "medium": 6, "high": 12}[self.complexity]
        for i in range(num_ws):
            ws = Host(
                f"ws-{i+1:03d}", f"10.10.0.{100+i}",
                random.choice([HostOS.WINDOWS_10, HostOS.MACOS]),
                "workstation",
                services=[
                    Service("RDP", "10.0", 3389, "TCP") if random.random() > 0.3 else Service("SSH", "9.0", 22, "TCP"),
                    Service("SMB", "3.1.1", 445, "TCP"),
                ],
                security_controls=[SecurityControl.EDR, SecurityControl.AV],
                credentials={f"user{i+1}": f"NTLM:{uuid.uuid4().hex[:32]}"}
            )
            if random.random() < 0.3:
                ws.services.append(Service("WinRAR", "6.22", 0, "local", ServiceState.VULNERABLE, [VULN_DB[14]]))
            workstations.append(ws)
        corp.hosts = workstations

        # --- Server VLAN ---
        srv = NetworkSegment("Servers", "10.20.0.0/24", 30, allowed_egress=["443", "53"])
        srv.hosts = [
            Host("dc-01", "10.20.0.10", HostOS.WINDOWS_SERVER, "domain_controller",
                 services=[
                     Service("LDAP", "AD DS", 389, "TCP"),
                     Service("Kerberos", "5", 88, "TCP"),
                     Service("SMB", "3.1.1", 445, "TCP"),
                     Service("DNS", "AD-Integrated", 53, "UDP"),
                     Service("RDP", "10.0", 3389, "TCP"),
                 ],
                 security_controls=[SecurityControl.EDR, SecurityControl.SIEM],
                 credentials={"administrator": f"NTLM:{uuid.uuid4().hex[:32]}",
                              "krbtgt": f"NTLM:{uuid.uuid4().hex[:32]}"}),
            Host("dc-02", "10.20.0.11", HostOS.WINDOWS_SERVER, "domain_controller",
                 services=[
                     Service("LDAP", "AD DS", 389, "TCP"),
                     Service("Kerberos", "5", 88, "TCP"),
                     Service("SMB", "3.1.1", 445, "TCP"),
                 ],
                 security_controls=[SecurityControl.EDR]),
            Host("db-01", "10.20.0.20", HostOS.UBUNTU, "database",
                 services=[
                     Service("PostgreSQL", "15.4", 5432, "TCP"),
                     Service("Redis", "7.2", 6379, "TCP"),
                     Service("SSH", "9.0", 22, "TCP"),
                 ],
                 security_controls=[SecurityControl.NDR]),
            Host("db-02", "10.20.0.21", HostOS.WINDOWS_SERVER, "database",
                 services=[
                     Service("MSSQL", "2022", 1433, "TCP"),
                     Service("RDP", "10.0", 3389, "TCP"),
                 ],
                 security_controls=[SecurityControl.EDR]),
            Host("app-01", "10.20.0.30", HostOS.UBUNTU, "app_server",
                 services=[
                     Service("Confluence", "8.5.3", 8090, "TCP", ServiceState.VULNERABLE,
                             [VULN_DB[9]]),  # Confluence priv esc
                     Service("SSH", "9.0", 22, "TCP"),
                 ]),
            Host("ci-01", "10.20.0.40", HostOS.UBUNTU, "ci_server",
                 services=[
                     Service("TeamCity", "2023.11", 8111, "TCP", ServiceState.VULNERABLE,
                             [VULN_DB[5]]),  # TeamCity auth bypass
                     Service("Docker", "24.0", 2376, "TCP"),
                     Service("SSH", "9.0", 22, "TCP"),
                 ]),
            Host("file-01", "10.20.0.50", HostOS.WINDOWS_SERVER, "file_server",
                 services=[
                     Service("SMB", "3.1.1", 445, "TCP"),
                     Service("RDP", "10.0", 3389, "TCP"),
                 ],
                 security_controls=[SecurityControl.DLP],
                 credentials={"svc-backup": f"NTLM:{uuid.uuid4().hex[:32]}"}),
        ]

        # --- Management VLAN ---
        mgmt = NetworkSegment("Management", "10.30.0.0/24", 40)
        mgmt.hosts = [
            Host("jump-01", "10.30.0.10", HostOS.UBUNTU, "jump_host",
                 services=[Service("SSH", "9.3", 22, "TCP")],
                 security_controls=[SecurityControl.EDR, SecurityControl.SIEM]),
            Host("siem-01", "10.30.0.20", HostOS.UBUNTU, "siem",
                 services=[
                     Service("Splunk", "9.1", 8089, "TCP"),
                     Service("Syslog", "rsyslog", 514, "UDP"),
                 ]),
            Host("edr-console", "10.30.0.30", HostOS.UBUNTU, "security_tool",
                 services=[Service("CrowdStrike Falcon", "6.x", 443, "TCP")]),
        ]

        self.segments = {"dmz": dmz, "corporate": corp, "servers": srv, "management": mgmt}
        for seg in self.segments.values():
            for host in seg.hosts:
                self.hosts[host.ip] = host

    def get_host(self, ip: str) -> Optional[Host]:
        return self.hosts.get(ip)

    def get_vulnerable_hosts(self) -> List[Host]:
        return [h for h in self.hosts.values() if h.get_vuln_services()]

    def get_segment_hosts(self, segment: str) -> List[Host]:
        seg = self.segments.get(segment)
        return seg.hosts if seg else []

    def get_attack_surface(self) -> Dict:
        """Returns a summary of the attack surface."""
        vulns = []
        for host in self.hosts.values():
            for svc in host.services:
                for v in svc.vulnerabilities:
                    vulns.append({
                        "host": host.ip,
                        "hostname": host.hostname,
                        "service": f"{svc.name}/{svc.version}",
                        "port": svc.port,
                        "cve": v.cve_id,
                        "severity": v.severity,
                        "mitre": v.mitre_tid,
                    })
        return {
            "total_hosts": len(self.hosts),
            "total_segments": len(self.segments),
            "vulnerable_hosts": len(self.get_vulnerable_hosts()),
            "total_vulns": len(vulns),
            "c2_infrastructure": self.c2_servers,
            "vulnerabilities": vulns,
        }

    def topology_summary(self) -> str:
        lines = ["=" * 70, "  SIMULATED NETWORK TOPOLOGY", "=" * 70]
        for name, seg in self.segments.items():
            lines.append(f"\n[{name.upper()}] {seg.name} — {seg.cidr} (VLAN {seg.vlan_id})")
            for h in seg.hosts:
                vuln_count = sum(len(s.vulnerabilities) for s in h.services)
                vuln_tag = f" ⚠ {vuln_count} vulns" if vuln_count else ""
                controls = ", ".join(c.name for c in h.security_controls) if h.security_controls else "none"
                lines.append(f"  {h.hostname:<20} {h.ip:<16} {h.os.value:<25} [{h.role}]{vuln_tag}")
                for s in h.services:
                    v_mark = " 🔴" if s.vulnerabilities else ""
                    lines.append(f"    ├─ {s.name}/{s.version} :{s.port}/{s.protocol}{v_mark}")
                lines.append(f"    └─ Controls: {controls}")
        lines.append(f"\n  External C2: {', '.join(self.c2_servers)}")
        lines.append("=" * 70)
        return "\n".join(lines)
