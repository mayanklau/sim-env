"""
Attack Scenario Engine — Multi-Stage Campaign Simulator
For ExploitSLM v3 / Exploitation Agent (Agent #9)

Generates realistic attack scenarios following the cyber kill chain,
producing event streams that mirror real EDR/NDR/SIEM/WAF/DLP outputs.
"""
import random
import uuid
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from enum import Enum


class AttackPhase(Enum):
    RECON = "reconnaissance"
    WEAPONIZE = "weaponization"
    DELIVER = "delivery"
    EXPLOIT = "exploitation"
    INSTALL = "installation"
    C2 = "command_and_control"
    ACTIONS = "actions_on_objectives"


class EventSource(Enum):
    EDR = "EDR"
    NDR = "NDR"
    SIEM = "SIEM"
    WAF = "WAF"
    DLP = "DLP"
    IDS = "IDS"
    FIREWALL = "Firewall"
    EMAIL_GW = "EmailGateway"
    DNS = "DNS"
    PROXY = "Proxy"


@dataclass
class AttackEvent:
    """Single event in an attack campaign."""
    event_id: str
    timestamp: str
    phase: str
    source: str
    text: str
    severity: str
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    protocol: str = ""
    actor: str = ""
    technique: str = ""
    mitre_tid: str = ""
    cve_id: str = ""
    success: bool = True
    detected: bool = False
    metadata: Dict = field(default_factory=dict)


@dataclass
class AttackScenario:
    """Complete multi-stage attack scenario."""
    scenario_id: str
    name: str
    description: str
    actor: str
    objective: str
    difficulty: str  # easy, medium, hard, advanced
    events: List[AttackEvent] = field(default_factory=list)
    expected_detections: int = 0
    expected_techniques: List[str] = field(default_factory=list)
    expected_kill_chain: List[str] = field(default_factory=list)
    expected_severity: str = "critical"
    tags: List[str] = field(default_factory=list)

    def to_agent_format(self) -> List[Dict]:
        """Convert to format expected by ExploitationAgent.execute_analysis()"""
        return [{"text": e.text, "source": e.source} for e in self.events]


# =============================================================================
#  EVENT TEMPLATES
# =============================================================================

class EventGenerator:
    """Generates realistic security events mimicking production SOC sources."""

    INTERVALS = {"fast": (1, 30), "normal": (30, 300), "slow": (300, 3600)}
    C2_PROTOCOLS = ["HTTPS", "DNS", "HTTP", "DoH", "WebSocket", "SMB named pipe"]
    EXFIL_METHODS = ["DNS tunneling", "HTTPS POST", "cloud storage upload",
                     "encrypted FTP", "steganography in images", "ICMP tunneling"]
    EVASION_TECHNIQUES = ["process hollowing", "DLL sideloading", "reflective loading",
                          "AMSI bypass", "ETW patching", "API unhooking",
                          "timestomping", "log tampering", "living-off-the-land"]
    PERSISTENCE_METHODS = ["scheduled task", "registry run key", "WMI subscription",
                           "service creation", "DLL search order hijacking",
                           "startup folder", "logon script"]

    def __init__(self, network, seed=42):
        self.net = network
        random.seed(seed)
        self.base_time = datetime(2025, 12, 1, 2, 30, 0, tzinfo=timezone.utc)

    def _ts(self, offset_seconds=0):
        t = self.base_time + timedelta(seconds=offset_seconds)
        return t.isoformat()

    def _eid(self):
        return f"SIM-{uuid.uuid4().hex[:8].upper()}"

    # --- RECONNAISSANCE ---
    def recon_port_scan(self, src_ip, dst_ip, time_offset=0, detected=True):
        ports = random.sample([22, 80, 443, 445, 3389, 8080, 8443, 1433, 5432, 9200], k=random.randint(4, 8))
        return AttackEvent(
            self._eid(), self._ts(time_offset), "reconnaissance", EventSource.NDR.value,
            f"[RECON] Port scan detected: {src_ip} → {dst_ip}. "
            f"Scanned ports: {', '.join(map(str, sorted(ports)))}. "
            f"SYN scan pattern. {len(ports)} ports probed in {random.randint(2,15)}s. "
            f"{'DETECTED' if detected else 'Stealthy scan below threshold'}.",
            "medium", src_ip, dst_ip, 0, "TCP",
            mitre_tid="T1046", success=True, detected=detected)

    def recon_service_enum(self, src_ip, dst_ip, service, time_offset=0):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "reconnaissance", EventSource.NDR.value,
            f"[RECON] Service enumeration: {src_ip} → {dst_ip}:{service.port}. "
            f"Banner grab: {service.name}/{service.version}. "
            f"Protocol: {service.protocol}. Fingerprint: OS detection attempt.",
            "low", src_ip, dst_ip, service.port, service.protocol,
            mitre_tid="T1046", success=True)

    def recon_dns_enum(self, src_ip, domain, time_offset=0):
        queries = random.randint(50, 200)
        return AttackEvent(
            self._eid(), self._ts(time_offset), "reconnaissance", EventSource.DNS.value,
            f"[RECON] DNS enumeration: {src_ip} queried {queries} subdomains of {domain}. "
            f"Pattern: sequential subdomain brute-force. Tools: probable dnsrecon/subfinder.",
            "low", src_ip, "", 53, "UDP",
            mitre_tid="T1018", success=True)

    # --- DELIVERY ---
    def deliver_phishing(self, actor, target_ip, time_offset=0, success=True):
        attachment = random.choice([
            "Invoice_Q4_2024.docm", "Resume_JohnSmith.doc", "Urgent_Payment.xlsm",
            "Meeting_Notes.doc", "Security_Update.exe.pdf"
        ])
        return AttackEvent(
            self._eid(), self._ts(time_offset), "delivery", EventSource.EMAIL_GW.value,
            f"[EXPLOIT] {'SUCCESS' if success else 'BLOCKED'}: Spear-phishing email delivered. "
            f"Attachment: {attachment}. Actor: {actor}. "
            f"{'User opened malicious document. Macro executed.' if success else 'Sandbox detected malicious macro. Quarantined.'}",
            "high" if success else "medium", "", target_ip,
            actor=actor, technique="phishing_payload", mitre_tid="T1566.001",
            success=success, detected=not success)

    def deliver_drive_by(self, src_ip, dst_ip, time_offset=0, success=True):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "delivery", EventSource.PROXY.value,
            f"[EXPLOIT] {'SUCCESS' if success else 'BLOCKED'}: Drive-by download. "
            f"User {dst_ip} visited compromised site. Exploit kit served. "
            f"{'Browser exploit triggered. Payload staged.' if success else 'WAF blocked exploit kit payload.'}",
            "high" if success else "medium", src_ip, dst_ip, 443, "HTTPS",
            technique="drive_by_download", mitre_tid="T1189",
            success=success, detected=not success)

    # --- EXPLOITATION ---
    def exploit_rce(self, src_ip, dst_ip, vuln, actor, time_offset=0, success=True):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "exploitation", EventSource.EDR.value,
            f"[EXPLOIT] {'SUCCESS' if success else 'BLOCKED'}: RCE via {vuln.cve_id}. "
            f"Source: {src_ip} → Target: {dst_ip}:{random.choice([443, 8080, 8443])}. "
            f"{vuln.description}. Actor: {actor}. "
            f"{'Shell obtained. Cobalt Strike stager downloaded.' if success else 'IPS signature match. Connection reset.'}",
            "critical" if success else "high", src_ip, dst_ip, 443, "HTTPS",
            actor=actor, technique="exploit_public_app", mitre_tid=vuln.mitre_tid,
            cve_id=vuln.cve_id, success=success, detected=not success)

    def exploit_sql_injection(self, src_ip, dst_ip, time_offset=0, success=True):
        payload = random.choice([
            "' OR 1=1; EXEC xp_cmdshell('whoami')--",
            "'; DROP TABLE users;--",
            "UNION SELECT null,username,password FROM users--",
        ])
        return AttackEvent(
            self._eid(), self._ts(time_offset), "exploitation", EventSource.WAF.value,
            f"[EXPLOIT] {'SUCCESS' if success else 'BLOCKED'}: SQL injection attempt. "
            f"Source: {src_ip} → Target: {dst_ip}:443. "
            f"{'Bypassed WAF. Database access obtained.' if success else 'WAF rule triggered. Request blocked.'}",
            "critical" if success else "medium", src_ip, dst_ip, 443, "HTTPS",
            technique="sql_injection", mitre_tid="T1190",
            success=success, detected=not success)

    def exploit_command_injection(self, src_ip, dst_ip, vuln, time_offset=0, success=True):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "exploitation", EventSource.EDR.value,
            f"[EXPLOIT] {'SUCCESS' if success else 'BLOCKED'}: Command injection via {vuln.cve_id}. "
            f"Source: {src_ip} → {dst_ip}. {vuln.description}. "
            f"{'Arbitrary command execution achieved. whoami: root.' if success else 'Detected: suspicious process tree.'}",
            "critical" if success else "high", src_ip, dst_ip, 443, "HTTPS",
            technique="command_injection", mitre_tid=vuln.mitre_tid,
            cve_id=vuln.cve_id, success=success, detected=not success)

    def exploit_priv_esc(self, host_ip, vuln, time_offset=0, success=True):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "exploitation", EventSource.EDR.value,
            f"[EXPLOIT] {'SUCCESS' if success else 'BLOCKED'}: Privilege escalation via {vuln.cve_id}. "
            f"Host: {host_ip}. {vuln.description}. "
            f"{'Escalated to SYSTEM/root. Token: NT AUTHORITY\\SYSTEM.' if success else 'EDR detected priv esc attempt. Process terminated.'}",
            "critical" if success else "high", host_ip, host_ip,
            technique="privilege_escalation_kernel", mitre_tid=vuln.mitre_tid,
            cve_id=vuln.cve_id, success=success, detected=not success)

    # --- INSTALLATION / PERSISTENCE ---
    def install_beacon(self, host_ip, c2_ip, framework, time_offset=0, detected=False):
        method = random.choice(self.EVASION_TECHNIQUES[:4])
        return AttackEvent(
            self._eid(), self._ts(time_offset), "installation", EventSource.EDR.value,
            f"[C2] Beacon installed on {host_ip}. Framework: {framework}. "
            f"Injection method: {method}. "
            f"C2 callback: {host_ip} → {c2_ip}:443. "
            f"{'DETECTED: EDR flagged suspicious injection.' if detected else 'Evasion successful. Running in-memory.'}",
            "critical", host_ip, c2_ip, 443, "HTTPS",
            technique="c2_beacon", mitre_tid="T1059.001",
            success=True, detected=detected)

    def install_persistence(self, host_ip, method, time_offset=0, detected=False):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "installation", EventSource.EDR.value,
            f"[EXPLOIT] Persistence established on {host_ip}. "
            f"Method: {method}. "
            f"{'DETECTED: Suspicious persistence mechanism.' if detected else 'Persistence set. Survives reboot.'}",
            "high", host_ip, host_ip,
            technique="exploit_public_app", mitre_tid="T1053.005",
            success=True, detected=detected)

    # --- C2 COMMUNICATION ---
    def c2_beacon_checkin(self, host_ip, c2_ip, framework, interval, time_offset=0, detected=False):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "post_exploitation", EventSource.NDR.value,
            f"[C2] Beacon: {host_ip} → {c2_ip}. {framework}. "
            f"{random.choice(self.C2_PROTOCOLS)}. Interval: {interval}s. "
            f"Jitter: {random.randint(10,40)}%. "
            f"{'DETECTED: Anomalous periodic HTTPS traffic.' if detected else 'Traffic blends with normal browsing.'}",
            "critical" if detected else "high", host_ip, c2_ip, 443, "HTTPS",
            technique="c2_beacon", mitre_tid="T1071.001",
            success=True, detected=detected)

    # --- LATERAL MOVEMENT ---
    def lateral_smb(self, src_ip, dst_ip, method, actor, time_offset=0, success=True):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "post_exploitation", EventSource.EDR.value,
            f"[LATERAL] {'SUCCESS' if success else 'BLOCKED'}: SMB lateral movement: "
            f"{src_ip} → {dst_ip}:445. Technique: {method}. Actor: {actor}. "
            f"{'Service created on remote host. Payload executed.' if success else 'Authentication failed. Account locked.'}",
            "critical" if success else "high", src_ip, dst_ip, 445, "SMB",
            actor=actor, technique="lateral_movement_smb", mitre_tid="T1021.002",
            success=success, detected=not success)

    def lateral_rdp(self, src_ip, dst_ip, actor, time_offset=0, success=True):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "post_exploitation", EventSource.SIEM.value,
            f"[LATERAL] {'SUCCESS' if success else 'BLOCKED'}: RDP lateral movement: "
            f"{src_ip} → {dst_ip}:3389. Actor: {actor}. "
            f"{'RDP session established with stolen credentials.' if success else 'NLA authentication failed. Event 4625.'}",
            "high", src_ip, dst_ip, 3389, "RDP",
            actor=actor, technique="lateral_movement_rdp", mitre_tid="T1021.001",
            success=success)

    # --- CREDENTIAL ACCESS ---
    def credential_dump(self, host_ip, tool, actor, time_offset=0, success=True):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "post_exploitation", EventSource.EDR.value,
            f"[EXPLOIT] {'SUCCESS' if success else 'BLOCKED'}: Credential dumping on {host_ip}. "
            f"Tool: {tool}. Actor: {actor}. "
            f"{'Extracted {random.randint(5,50)} credential hashes from LSASS.' if success else 'Credential Guard prevented LSASS access.'}",
            "critical" if success else "high", host_ip, host_ip,
            actor=actor, technique="credential_dumping", mitre_tid="T1003.001",
            success=success, detected=not success)

    # --- DATA EXFILTRATION ---
    def exfiltrate_data(self, src_ip, dst_ip, method, size_mb, time_offset=0, detected=False):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "post_exploitation", EventSource.DLP.value,
            f"[EXFIL] Data exfiltration: {src_ip} → {dst_ip}. "
            f"Method: {method}. Volume: {size_mb}MB. "
            f"{'DETECTED: DLP alert on sensitive data transfer.' if detected else 'Transfer completed. Data staged externally.'}",
            "critical", src_ip, dst_ip, 443, "HTTPS",
            technique="data_exfiltration", mitre_tid="T1041",
            success=True, detected=detected)

    # --- RANSOMWARE ---
    def ransomware_deploy(self, host_ip, actor, files_encrypted, time_offset=0):
        return AttackEvent(
            self._eid(), self._ts(time_offset), "post_exploitation", EventSource.EDR.value,
            f"[EXPLOIT] CRITICAL ransomware deployment on {host_ip}. "
            f"Actor: {actor}. Encrypted {files_encrypted} files. "
            f"Ransom note dropped: README_RESTORE.txt. "
            f"Extension: .locked. Encryption: AES-256 + RSA-2048.",
            "critical", host_ip, host_ip,
            actor=actor, technique="ransomware_deployment", mitre_tid="T1486",
            success=True, detected=True)


# =============================================================================
#  PRE-BUILT ATTACK SCENARIOS
# =============================================================================

class ScenarioLibrary:
    """Library of pre-built multi-stage attack scenarios."""

    def __init__(self, network, seed=42):
        self.net = network
        self.gen = EventGenerator(network, seed)
        random.seed(seed)

    def _c2(self):
        return random.choice(self.net.c2_servers)

    def scenario_apt29_supply_chain(self) -> AttackScenario:
        """APT29 (Cozy Bear) — Supply chain compromise → domain takeover"""
        scenario = AttackScenario(
            f"SC-{uuid.uuid4().hex[:6].upper()}", "APT29 Supply Chain Compromise",
            "Nation-state actor compromises CI/CD pipeline, moves to domain controller, exfiltrates AD database.",
            "APT29", "Domain compromise & intelligence gathering", "advanced",
            expected_techniques=["exploit_public_app", "c2_beacon", "credential_dumping",
                                 "lateral_movement_smb", "data_exfiltration"],
            expected_kill_chain=["reconnaissance", "exploitation", "installation", "post_exploitation"],
            expected_severity="critical",
            tags=["apt", "supply-chain", "nation-state", "domain-takeover"])

        c2 = self._c2()
        ci = "10.20.0.40"       # CI server (TeamCity)
        dc = "10.20.0.10"       # Domain controller
        file_srv = "10.20.0.50" # File server
        vuln = VULN_DB[5]       # TeamCity auth bypass

        t = 0
        # Phase 1: Recon
        scenario.events.append(self.gen.recon_port_scan(c2, ci, t))
        t += 120
        # Phase 2: Exploit CI server
        scenario.events.append(self.gen.exploit_rce(c2, ci, vuln, "APT29", t, True))
        t += 30
        # Phase 3: Install C2
        scenario.events.append(self.gen.install_beacon(ci, c2, "Cobalt Strike", t))
        t += 60
        scenario.events.append(self.gen.install_persistence(ci, "scheduled task", t))
        t += 300
        # Phase 4: C2 check-ins
        scenario.events.append(self.gen.c2_beacon_checkin(ci, c2, "Cobalt Strike", 60, t))
        t += 600
        # Phase 5: Credential dump on CI
        scenario.events.append(self.gen.credential_dump(ci, "Mimikatz", "APT29", t, True))
        t += 120
        # Phase 6: Lateral to DC
        scenario.events.append(self.gen.lateral_smb(ci, dc, "Pass-the-hash", "APT29", t, True))
        t += 60
        scenario.events.append(self.gen.install_beacon(dc, c2, "Cobalt Strike", t))
        t += 300
        # Phase 7: DCSync / dump AD
        scenario.events.append(self.gen.credential_dump(dc, "DCSync (Mimikatz)", "APT29", t, True))
        t += 600
        # Phase 8: Exfiltrate AD database
        scenario.events.append(self.gen.exfiltrate_data(dc, c2, "HTTPS POST", 850, t))
        t += 120
        # Phase 9: Lateral to file server
        scenario.events.append(self.gen.lateral_smb(dc, file_srv, "Pass-the-hash", "APT29", t, True))
        t += 300
        scenario.events.append(self.gen.exfiltrate_data(file_srv, c2, "DNS tunneling", 2400, t, True))

        scenario.expected_detections = 4
        return scenario

    def scenario_lockbit_ransomware(self) -> AttackScenario:
        """LockBit — Phishing → ransomware deployment across network"""
        scenario = AttackScenario(
            f"SC-{uuid.uuid4().hex[:6].upper()}", "LockBit Ransomware Campaign",
            "Ransomware gang gains access via phishing, escalates privileges, deploys ransomware.",
            "LockBit", "Ransomware deployment & double extortion", "hard",
            expected_techniques=["phishing_payload", "privilege_escalation_kernel",
                                 "credential_dumping", "lateral_movement_smb", "ransomware_deployment"],
            expected_kill_chain=["delivery", "exploitation", "installation", "post_exploitation"],
            expected_severity="critical",
            tags=["ransomware", "lockbit", "double-extortion"])

        c2 = self._c2()
        ws = "10.10.0.100"      # Initial workstation
        dc = "10.20.0.10"       # Domain controller
        file_srv = "10.20.0.50"
        db = "10.20.0.20"

        t = 0
        scenario.events.append(self.gen.deliver_phishing("LockBit", ws, t, True))
        t += 45
        scenario.events.append(self.gen.install_beacon(ws, c2, "Cobalt Strike", t))
        t += 120
        scenario.events.append(self.gen.c2_beacon_checkin(ws, c2, "Cobalt Strike", 30, t))
        t += 300
        scenario.events.append(self.gen.exploit_priv_esc(ws, VULN_DB[13], t, True))
        t += 180
        scenario.events.append(self.gen.credential_dump(ws, "Mimikatz", "LockBit", t, True))
        t += 240
        # Lateral to DC
        scenario.events.append(self.gen.lateral_smb(ws, dc, "Pass-the-hash", "LockBit", t, True))
        t += 60
        scenario.events.append(self.gen.install_beacon(dc, c2, "Cobalt Strike", t))
        t += 300
        scenario.events.append(self.gen.credential_dump(dc, "DCSync", "LockBit", t, True))
        t += 600
        # Exfiltrate first (double extortion)
        scenario.events.append(self.gen.exfiltrate_data(file_srv, c2, "cloud storage upload", 5000, t, True))
        t += 1800
        # Deploy ransomware
        for target_ip, files in [(ws, 15000), (file_srv, 85000), (db, 42000)]:
            scenario.events.append(self.gen.ransomware_deploy(target_ip, "LockBit", files, t))
            t += 30

        scenario.expected_detections = 6
        return scenario

    def scenario_apt28_web_exploit(self) -> AttackScenario:
        """APT28 (Fancy Bear) — Web app exploit → credential theft"""
        scenario = AttackScenario(
            f"SC-{uuid.uuid4().hex[:6].upper()}", "APT28 Web Application Attack",
            "APT28 exploits public-facing web app, pivots internally, steals credentials.",
            "APT28", "Credential theft & espionage", "medium",
            expected_techniques=["exploit_public_app", "command_injection",
                                 "credential_dumping", "lateral_movement_smb", "c2_beacon"],
            expected_kill_chain=["reconnaissance", "exploitation", "post_exploitation"],
            expected_severity="critical",
            tags=["apt", "web-exploit", "credential-theft"])

        c2 = self._c2()
        web = "172.16.0.11"
        app = "10.20.0.30"
        dc = "10.20.0.10"

        t = 0
        scenario.events.append(self.gen.recon_port_scan(c2, web, t))
        t += 60
        scenario.events.append(self.gen.recon_service_enum(c2, web,
            self.net.get_host(web).services[0] if self.net.get_host(web) else
            type('S', (), {'port': 443, 'name': 'Apache', 'version': '2.4', 'protocol': 'TCP'})(), t))
        t += 180
        scenario.events.append(self.gen.exploit_command_injection(c2, web, VULN_DB[15], t, True))
        t += 30
        scenario.events.append(self.gen.install_beacon(web, c2, "Sliver", t))
        t += 300
        scenario.events.append(self.gen.c2_beacon_checkin(web, c2, "Sliver", 120, t))
        t += 600
        # Pivot to internal app server
        scenario.events.append(self.gen.lateral_smb(web, app, "SSH tunnel + credential reuse", "APT28", t, True))
        t += 120
        scenario.events.append(self.gen.credential_dump(app, "hashdump", "APT28", t, True))
        t += 300
        # Try DC
        scenario.events.append(self.gen.lateral_smb(app, dc, "Pass-the-hash", "APT28", t, True))
        t += 60
        scenario.events.append(self.gen.credential_dump(dc, "DCSync (Mimikatz)", "APT28", t, True))
        t += 600
        scenario.events.append(self.gen.exfiltrate_data(dc, c2, "DNS tunneling", 1200, t))

        scenario.expected_detections = 3
        return scenario

    def scenario_fin7_sql_injection(self) -> AttackScenario:
        """FIN7 — SQL injection on web app → database exfiltration"""
        scenario = AttackScenario(
            f"SC-{uuid.uuid4().hex[:6].upper()}", "FIN7 SQL Injection Campaign",
            "FIN7 performs SQL injection attacks against web applications to steal financial data.",
            "FIN7", "Financial data theft", "medium",
            expected_techniques=["sql_injection", "data_exfiltration", "c2_beacon"],
            expected_kill_chain=["reconnaissance", "exploitation", "post_exploitation"],
            expected_severity="critical",
            tags=["fin7", "sql-injection", "financial", "data-theft"])

        c2 = self._c2()
        web1 = "172.16.0.10"
        web2 = "172.16.0.11"
        db = "10.20.0.20"

        t = 0
        # Recon phase — multiple probes
        scenario.events.append(self.gen.recon_port_scan(c2, web1, t, True))
        t += 30
        scenario.events.append(self.gen.recon_port_scan(c2, web2, t, True))
        t += 120
        # SQLi attempts — some blocked, some succeed
        scenario.events.append(self.gen.exploit_sql_injection(c2, web1, t, False))  # WAF blocks
        t += 60
        scenario.events.append(self.gen.exploit_sql_injection(c2, web1, t + 30, False))  # Blocked again
        t += 120
        scenario.events.append(self.gen.exploit_sql_injection(c2, web2, t, True))  # Bypasses WAF
        t += 30
        scenario.events.append(self.gen.install_beacon(web2, c2, "Empire", t))
        t += 300
        # Pivot to database
        scenario.events.append(self.gen.lateral_smb(web2, db, "credential reuse", "FIN7", t, True))
        t += 120
        scenario.events.append(self.gen.exfiltrate_data(db, c2, "encrypted FTP", 3500, t, True))

        scenario.expected_detections = 4
        return scenario

    def scenario_insider_threat(self) -> AttackScenario:
        """Insider threat — legitimate user abuses access"""
        scenario = AttackScenario(
            f"SC-{uuid.uuid4().hex[:6].upper()}", "Insider Threat - Data Exfiltration",
            "Disgruntled employee with valid credentials accesses sensitive data and exfiltrates.",
            "Insider", "Data theft", "easy",
            expected_techniques=["valid_accounts_abuse", "data_exfiltration"],
            expected_kill_chain=["exploitation", "post_exploitation"],
            expected_severity="high",
            tags=["insider-threat", "data-theft", "valid-accounts"])

        ws = "10.10.0.102"
        file_srv = "10.20.0.50"
        db = "10.20.0.20"

        t = 0
        scenario.events.append(AttackEvent(
            self.gen._eid(), self.gen._ts(t), "exploitation", EventSource.SIEM.value,
            f"[EXPLOIT] Valid accounts abuse: {ws} authenticated to {file_srv}:445 with svc-backup. "
            f"Unusual access pattern: after-hours (02:30 UTC). Accessed 47 sensitive directories.",
            "high", ws, file_srv, 445, "SMB",
            technique="valid_accounts_abuse", mitre_tid="T1078",
            success=True, detected=False))
        t += 600
        scenario.events.append(AttackEvent(
            self.gen._eid(), self.gen._ts(t), "post_exploitation", EventSource.SIEM.value,
            f"[EXPLOIT] Valid accounts abuse: {ws} → {db}:5432. "
            f"Database query: SELECT * FROM customers WHERE financial_data IS NOT NULL. "
            f"Exported 200K records.",
            "critical", ws, db, 5432, "TCP",
            technique="valid_accounts_abuse", mitre_tid="T1078",
            success=True, detected=False))
        t += 300
        scenario.events.append(self.gen.exfiltrate_data(ws, "198.51.100.99",
            "cloud storage upload", 1800, t, True))

        scenario.expected_detections = 1
        return scenario

    def scenario_blocked_attack(self) -> AttackScenario:
        """Fully blocked attack — tests false negative handling"""
        scenario = AttackScenario(
            f"SC-{uuid.uuid4().hex[:6].upper()}", "Blocked Attack Campaign",
            "Attack attempt that is successfully blocked by security controls at every stage.",
            "APT41", "Attempted compromise (blocked)", "easy",
            expected_techniques=["exploit_public_app", "sql_injection", "phishing_payload"],
            expected_kill_chain=["reconnaissance", "delivery", "exploitation"],
            expected_severity="medium",
            tags=["blocked", "defense-success", "validation"])

        c2 = self._c2()
        web = "172.16.0.10"
        mail = "172.16.0.30"

        t = 0
        scenario.events.append(self.gen.recon_port_scan(c2, web, t, True))
        t += 120
        scenario.events.append(self.gen.exploit_sql_injection(c2, web, t, False))
        t += 60
        scenario.events.append(self.gen.exploit_rce(c2, web, VULN_DB[2], "APT41", t, False))
        t += 120
        scenario.events.append(self.gen.deliver_phishing("APT41", "10.10.0.100", t, False))
        t += 60
        scenario.events.append(self.gen.exploit_sql_injection(c2, web, t, False))

        scenario.expected_detections = 5
        return scenario

    def get_all_scenarios(self) -> List[AttackScenario]:
        return [
            self.scenario_apt29_supply_chain(),
            self.scenario_lockbit_ransomware(),
            self.scenario_apt28_web_exploit(),
            self.scenario_fin7_sql_injection(),
            self.scenario_insider_threat(),
            self.scenario_blocked_attack(),
        ]


# Import for the topology vuln DB
from network.topology import VULN_DB
