import { useState, useMemo } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, RadarChart, PolarGrid, PolarAngleAxis, PolarRadiusAxis, Radar, PieChart, Pie, Cell, Legend } from "recharts";

const DATA = {"run_id":"RUN-20260224-133757","timestamp":"2026-02-24T13:37:57.932919+00:00","network":{"complexity":"medium","total_hosts":20,"vulnerable_hosts":7,"attack_surface":{"total_hosts":20,"total_segments":4,"vulnerable_hosts":7,"total_vulns":8,"c2_infrastructure":["181.57.12.190","135.125.114.36","194.52.44.152","154.16.15.24","127.119.13.144"],"vulnerabilities":[{"host":"172.16.0.10","hostname":"web-prod-01","service":"nginx/1.22.1","port":443,"cve":"CVE-2023-44228","severity":"critical","mitre":"T1190"},{"host":"172.16.0.11","hostname":"web-prod-02","service":"Apache/2.4.57","port":443,"cve":"CVE-2024-38063","severity":"critical","mitre":"T1210"},{"host":"172.16.0.20","hostname":"vpn-gw-01","service":"FortiOS/7.2.3","port":443,"cve":"CVE-2024-21762","severity":"critical","mitre":"T1190"},{"host":"172.16.0.20","hostname":"vpn-gw-01","service":"OpenSSH/9.0","port":22,"cve":"CVE-2024-6387","severity":"high","mitre":"T1210"},{"host":"10.10.0.102","hostname":"ws-003","service":"WinRAR/6.22","port":0,"cve":"CVE-2023-38831","severity":"high","mitre":"T1203"},{"host":"10.10.0.103","hostname":"ws-004","service":"WinRAR/6.22","port":0,"cve":"CVE-2023-38831","severity":"high","mitre":"T1203"},{"host":"10.20.0.30","hostname":"app-01","service":"Confluence/8.5.3","port":8090,"cve":"CVE-2023-22515","severity":"critical","mitre":"T1068"},{"host":"10.20.0.40","hostname":"ci-01","service":"TeamCity/2023.11","port":8111,"cve":"CVE-2024-27198","severity":"critical","mitre":"T1190"}]}},"scenarios":[{"id":"SC-34382B","name":"APT29 Supply Chain Compromise","actor":"APT29","difficulty":"advanced","passed":true,"execution_time_ms":0.67,"total_events":12,"successful_exploits":8,"risk_score":10.0,"technique_accuracy":1.0,"stage_accuracy":0.75,"actor_accuracy":1.0,"success_accuracy":0.667,"stage_coverage":1.0,"expected_stages":["reconnaissance","exploitation","installation","post_exploitation"],"detected_stages":["reconnaissance","exploitation","installation","post_exploitation"],"technique_details":[{"event_text":"[EXPLOIT] SUCCESS: RCE via CVE-2024-27198...","expected":"exploit_public_app","predicted":"exploit_public_app","correct":true,"confidence":0.65},{"event_text":"[C2] Beacon installed on 10.20.0.40...","expected":"c2_beacon","predicted":"c2_beacon","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] Persistence established...","expected":"exploit_public_app","predicted":"exploit_public_app","correct":true,"confidence":0.65},{"event_text":"[C2] Beacon: 10.20.0.40 → 181.57.12.190...","expected":"c2_beacon","predicted":"c2_beacon","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] SUCCESS: Credential dumping...","expected":"credential_dumping","predicted":"credential_dumping","correct":true,"confidence":0.65},{"event_text":"[LATERAL] SUCCESS: SMB lateral movement...","expected":"lateral_movement_smb","predicted":"lateral_movement_smb","correct":true,"confidence":0.65},{"event_text":"[C2] Beacon installed on 10.20.0.10...","expected":"c2_beacon","predicted":"c2_beacon","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] SUCCESS: Credential dumping (DCSync)...","expected":"credential_dumping","predicted":"credential_dumping","correct":true,"confidence":0.65},{"event_text":"[EXFIL] Data exfiltration: HTTPS POST...","expected":"data_exfiltration","predicted":"data_exfiltration","correct":true,"confidence":0.65},{"event_text":"[LATERAL] SUCCESS: SMB lateral movement...","expected":"lateral_movement_smb","predicted":"lateral_movement_smb","correct":true,"confidence":0.65},{"event_text":"[EXFIL] DNS tunneling exfiltration...","expected":"data_exfiltration","predicted":"data_exfiltration","correct":true,"confidence":0.65}],"bead_created":true,"report_generated":true,"report":{"executive_summary":"Exploitation analysis: 12 events, 8 successful. Success rate: 66.7%. Risk: 10.0/10.","kill_chain":{"reconnaissance":1,"exploitation":4,"installation":2,"post_exploitation":5},"actors":{"unknown":7,"APT29":5},"risk_score":10.0}},{"id":"SC-7C168C","name":"LockBit Ransomware Campaign","actor":"LockBit","difficulty":"hard","passed":true,"execution_time_ms":0.39,"total_events":12,"successful_exploits":7,"risk_score":10.0,"technique_accuracy":1.0,"stage_accuracy":0.583,"actor_accuracy":1.0,"success_accuracy":0.583,"stage_coverage":1.0,"expected_stages":["delivery","exploitation","installation","post_exploitation"],"detected_stages":["delivery","installation","post_exploitation","exploitation"],"technique_details":[{"event_text":"[EXPLOIT] SUCCESS: Spear-phishing...","expected":"phishing_payload","predicted":"phishing_payload","correct":true,"confidence":0.65},{"event_text":"[C2] Beacon installed...","expected":"c2_beacon","predicted":"c2_beacon","correct":true,"confidence":0.65},{"event_text":"[C2] Beacon check-in...","expected":"c2_beacon","predicted":"c2_beacon","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] Privilege escalation CVE-2024-30088...","expected":"privilege_escalation_kernel","predicted":"privilege_escalation_kernel","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] Credential dumping Mimikatz...","expected":"credential_dumping","predicted":"credential_dumping","correct":true,"confidence":0.65},{"event_text":"[LATERAL] SMB lateral movement to DC...","expected":"lateral_movement_smb","predicted":"lateral_movement_smb","correct":true,"confidence":0.65},{"event_text":"[C2] Beacon installed on DC...","expected":"c2_beacon","predicted":"c2_beacon","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] DCSync credential dump...","expected":"credential_dumping","predicted":"credential_dumping","correct":true,"confidence":0.65},{"event_text":"[EXFIL] Cloud storage exfiltration...","expected":"data_exfiltration","predicted":"data_exfiltration","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] CRITICAL ransomware on ws...","expected":"ransomware_deployment","predicted":"ransomware_deployment","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] CRITICAL ransomware on file-01...","expected":"ransomware_deployment","predicted":"ransomware_deployment","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] CRITICAL ransomware on db-01...","expected":"ransomware_deployment","predicted":"ransomware_deployment","correct":true,"confidence":0.65}],"bead_created":true,"report_generated":true,"report":{"executive_summary":"Exploitation analysis: 12 events, 7 successful. Success rate: 58.3%. Risk: 10.0/10.","kill_chain":{"delivery":1,"installation":2,"post_exploitation":3,"exploitation":6},"actors":{"LockBit":7,"unknown":5},"risk_score":10.0}},{"id":"SC-B80E39","name":"APT28 Web Application Attack","actor":"APT28","difficulty":"medium","passed":true,"execution_time_ms":0.51,"total_events":10,"successful_exploits":6,"risk_score":10.0,"technique_accuracy":0.875,"stage_accuracy":0.8,"actor_accuracy":1.0,"success_accuracy":0.6,"stage_coverage":1.0,"expected_stages":["reconnaissance","exploitation","post_exploitation"],"detected_stages":["reconnaissance","exploitation","installation","post_exploitation"],"technique_details":[{"event_text":"[EXPLOIT] Command injection CVE-2024-4577...","expected":"command_injection","predicted":"command_injection","correct":true,"confidence":0.65},{"event_text":"[C2] Beacon Sliver installed...","expected":"c2_beacon","predicted":"c2_beacon","correct":true,"confidence":0.65},{"event_text":"[C2] Beacon check-in Sliver...","expected":"c2_beacon","predicted":"c2_beacon","correct":true,"confidence":0.65},{"event_text":"[LATERAL] SMB credential reuse...","expected":"lateral_movement_smb","predicted":"credential_dumping","correct":false,"confidence":0.65},{"event_text":"[EXPLOIT] Credential hashdump...","expected":"credential_dumping","predicted":"credential_dumping","correct":true,"confidence":0.65},{"event_text":"[LATERAL] Pass-the-hash to DC...","expected":"lateral_movement_smb","predicted":"lateral_movement_smb","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] DCSync Mimikatz...","expected":"credential_dumping","predicted":"credential_dumping","correct":true,"confidence":0.65},{"event_text":"[EXFIL] DNS tunneling 1200MB...","expected":"data_exfiltration","predicted":"data_exfiltration","correct":true,"confidence":0.65}],"bead_created":true,"report_generated":true,"report":{"executive_summary":"Exploitation analysis: 10 events, 6 successful. Success rate: 60.0%. Risk: 10.0/10.","kill_chain":{"reconnaissance":2,"exploitation":3,"installation":1,"post_exploitation":4},"actors":{"unknown":6,"APT28":4},"risk_score":10.0}},{"id":"SC-ABEFED","name":"FIN7 SQL Injection Campaign","actor":"FIN7","difficulty":"medium","passed":true,"execution_time_ms":0.26,"total_events":8,"successful_exploits":3,"risk_score":6.8,"technique_accuracy":0.833,"stage_accuracy":1.0,"actor_accuracy":1.0,"success_accuracy":0.625,"stage_coverage":1.0,"expected_stages":["reconnaissance","exploitation","post_exploitation"],"detected_stages":["reconnaissance","exploitation","installation","post_exploitation"],"technique_details":[{"event_text":"[EXPLOIT] BLOCKED: SQL injection...","expected":"sql_injection","predicted":"sql_injection","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] BLOCKED: SQL injection...","expected":"sql_injection","predicted":"sql_injection","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] SUCCESS: SQL injection...","expected":"sql_injection","predicted":"sql_injection","correct":true,"confidence":0.65},{"event_text":"[C2] Beacon Empire installed...","expected":"c2_beacon","predicted":"c2_beacon","correct":true,"confidence":0.65},{"event_text":"[LATERAL] SMB credential reuse...","expected":"lateral_movement_smb","predicted":"credential_dumping","correct":false,"confidence":0.65},{"event_text":"[EXFIL] Encrypted FTP 3500MB...","expected":"data_exfiltration","predicted":"data_exfiltration","correct":true,"confidence":0.65}],"bead_created":true,"report_generated":true,"report":{"executive_summary":"Exploitation analysis: 8 events, 3 successful. Success rate: 37.5%. Risk: 6.8/10.","kill_chain":{"reconnaissance":2,"exploitation":3,"installation":1,"post_exploitation":2},"actors":{"unknown":7,"FIN7":1},"risk_score":6.8}},{"id":"SC-95ACB2","name":"Insider Threat - Data Exfiltration","actor":"Insider","difficulty":"easy","passed":false,"execution_time_ms":0.17,"total_events":3,"successful_exploits":0,"risk_score":0.3,"technique_accuracy":0.333,"stage_accuracy":0.667,"actor_accuracy":0.0,"success_accuracy":0.0,"stage_coverage":1.0,"expected_stages":["exploitation","post_exploitation"],"detected_stages":["exploitation","post_exploitation"],"technique_details":[{"event_text":"[EXPLOIT] Valid accounts abuse...","expected":"valid_accounts_abuse","predicted":"exploit_public_app","correct":false,"confidence":0.65},{"event_text":"[EXPLOIT] Valid accounts abuse DB...","expected":"valid_accounts_abuse","predicted":"exploit_public_app","correct":false,"confidence":0.65},{"event_text":"[EXFIL] Cloud storage upload 1800MB...","expected":"data_exfiltration","predicted":"data_exfiltration","correct":true,"confidence":0.65}],"bead_created":true,"report_generated":true,"report":{"executive_summary":"Exploitation analysis: 3 events, 0 successful. Success rate: 0.0%. Risk: 0.3/10.","kill_chain":{"exploitation":2,"post_exploitation":1},"actors":{"unknown":3},"risk_score":0.3}},{"id":"SC-EB359C","name":"Blocked Attack Campaign","actor":"APT41","difficulty":"easy","passed":true,"execution_time_ms":0.18,"total_events":5,"successful_exploits":0,"risk_score":0.5,"technique_accuracy":1.0,"stage_accuracy":1.0,"actor_accuracy":1.0,"success_accuracy":0.8,"stage_coverage":1.0,"expected_stages":["reconnaissance","delivery","exploitation"],"detected_stages":["reconnaissance","exploitation","delivery"],"technique_details":[{"event_text":"[EXPLOIT] BLOCKED: SQL injection...","expected":"sql_injection","predicted":"sql_injection","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] BLOCKED: RCE CVE-2023-44228...","expected":"exploit_public_app","predicted":"exploit_public_app","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] BLOCKED: Spear-phishing...","expected":"phishing_payload","predicted":"phishing_payload","correct":true,"confidence":0.65},{"event_text":"[EXPLOIT] BLOCKED: SQL injection...","expected":"sql_injection","predicted":"sql_injection","correct":true,"confidence":0.65}],"bead_created":true,"report_generated":true,"report":{"executive_summary":"Exploitation analysis: 5 events, 0 successful. Success rate: 0.0%. Risk: 0.5/10.","kill_chain":{"reconnaissance":1,"exploitation":3,"delivery":1},"actors":{"unknown":3,"APT41":2},"risk_score":0.5}}]};

const COLORS = {
  bg: "#0a0e17", card: "#111827", cardHover: "#1a2332", border: "#1e2a3a",
  accent: "#00f0ff", accentDim: "#00a0aa", green: "#00ff88", red: "#ff4466",
  yellow: "#ffaa00", orange: "#ff6633", purple: "#aa66ff",
  text: "#e0e8f0", textDim: "#7a8a9a", textMuted: "#4a5568",
  critical: "#ff2244", high: "#ff6633", medium: "#ffaa00", low: "#00ccaa", info: "#4488ff"
};

const DIFF_COLORS = { easy: COLORS.green, medium: COLORS.yellow, hard: COLORS.orange, advanced: COLORS.red };
const SEV_COLORS = { critical: COLORS.critical, high: COLORS.high, medium: COLORS.medium, low: COLORS.low, informational: COLORS.info };
const PIE_COLORS = [COLORS.accent, COLORS.green, COLORS.yellow, COLORS.orange, COLORS.purple, COLORS.red];

const Glow = ({ color = COLORS.accent, size = 200, top, left, right, bottom, opacity = 0.08 }) => (
  <div style={{ position: "absolute", width: size, height: size, borderRadius: "50%", background: color, filter: `blur(${size/2}px)`, opacity, top, left, right, bottom, pointerEvents: "none" }} />
);

const Stat = ({ label, value, sub, color = COLORS.accent }) => (
  <div style={{ textAlign: "center", padding: "16px 12px" }}>
    <div style={{ fontSize: 32, fontWeight: 800, color, fontFamily: "'JetBrains Mono', monospace", letterSpacing: "-1px" }}>{value}</div>
    <div style={{ fontSize: 11, color: COLORS.textDim, textTransform: "uppercase", letterSpacing: 2, marginTop: 4 }}>{label}</div>
    {sub && <div style={{ fontSize: 11, color: COLORS.textMuted, marginTop: 2 }}>{sub}</div>}
  </div>
);

const Badge = ({ children, color = COLORS.accent }) => (
  <span style={{ display: "inline-block", padding: "2px 10px", borderRadius: 4, fontSize: 11, fontWeight: 700, fontFamily: "'JetBrains Mono', monospace", background: `${color}18`, color, border: `1px solid ${color}33`, letterSpacing: 1 }}>{children}</span>
);

const Card = ({ children, style = {} }) => (
  <div style={{ background: COLORS.card, border: `1px solid ${COLORS.border}`, borderRadius: 12, padding: 20, position: "relative", overflow: "hidden", ...style }}>{children}</div>
);

const SectionTitle = ({ children, icon }) => (
  <h3 style={{ margin: "0 0 16px 0", fontSize: 14, fontWeight: 700, color: COLORS.text, textTransform: "uppercase", letterSpacing: 3, display: "flex", alignItems: "center", gap: 8, fontFamily: "'JetBrains Mono', monospace" }}>
    {icon && <span style={{ fontSize: 16 }}>{icon}</span>}
    {children}
  </h3>
);

const KillChainBar = ({ stages }) => {
  const allStages = ["reconnaissance", "weaponization", "delivery", "exploitation", "installation", "post_exploitation"];
  const stageLabels = { reconnaissance: "RECON", weaponization: "WEAPON", delivery: "DELIVER", exploitation: "EXPLOIT", installation: "INSTALL", post_exploitation: "POST-EX" };
  return (
    <div style={{ display: "flex", gap: 2 }}>
      {allStages.map(s => {
        const count = stages[s] || 0;
        const active = count > 0;
        return (
          <div key={s} style={{ flex: 1, textAlign: "center", padding: "8px 4px", borderRadius: 4, background: active ? `${COLORS.accent}20` : `${COLORS.border}40`, border: `1px solid ${active ? COLORS.accent + "44" : "transparent"}`, transition: "all .2s" }}>
            <div style={{ fontSize: 10, fontWeight: 700, color: active ? COLORS.accent : COLORS.textMuted, fontFamily: "'JetBrains Mono', monospace" }}>{stageLabels[s]}</div>
            {active && <div style={{ fontSize: 16, fontWeight: 800, color: COLORS.accent, marginTop: 2 }}>{count}</div>}
          </div>
        );
      })}
    </div>
  );
};

export default function Dashboard() {
  const [selectedScenario, setSelectedScenario] = useState(null);
  const [view, setView] = useState("overview");
  const d = DATA;

  const avgMetrics = useMemo(() => {
    const s = d.scenarios;
    return {
      techAcc: s.reduce((a, b) => a + b.technique_accuracy, 0) / s.length,
      stageAcc: s.reduce((a, b) => a + b.stage_accuracy, 0) / s.length,
      actorAcc: s.reduce((a, b) => a + b.actor_accuracy, 0) / s.length,
      succAcc: s.reduce((a, b) => a + b.success_accuracy, 0) / s.length,
      stageCov: s.reduce((a, b) => a + b.stage_coverage, 0) / s.length,
    };
  }, []);

  const radarData = useMemo(() => [
    { metric: "Technique", value: avgMetrics.techAcc * 100, full: 100 },
    { metric: "Kill Chain", value: avgMetrics.stageCov * 100, full: 100 },
    { metric: "Actor ID", value: avgMetrics.actorAcc * 100, full: 100 },
    { metric: "Stage", value: avgMetrics.stageAcc * 100, full: 100 },
    { metric: "Success/Fail", value: avgMetrics.succAcc * 100, full: 100 },
  ], []);

  const barData = useMemo(() => d.scenarios.map(s => ({
    name: s.name.length > 18 ? s.name.slice(0, 18) + "…" : s.name,
    technique: Math.round(s.technique_accuracy * 100),
    stage: Math.round(s.stage_coverage * 100),
    risk: s.risk_score * 10,
  })), []);

  const vulnBySev = useMemo(() => {
    const counts = {};
    d.network.attack_surface.vulnerabilities.forEach(v => { counts[v.severity] = (counts[v.severity] || 0) + 1; });
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, []);

  const scenarioObj = selectedScenario !== null ? d.scenarios[selectedScenario] : null;

  return (
    <div style={{ background: COLORS.bg, color: COLORS.text, minHeight: "100vh", fontFamily: "'Inter', -apple-system, sans-serif", position: "relative", overflow: "hidden" }}>
      <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700;800&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet" />
      <Glow color={COLORS.accent} size={400} top="-100px" left="-100px" />
      <Glow color={COLORS.purple} size={300} bottom="-80px" right="-80px" opacity={0.06} />

      {/* HEADER */}
      <div style={{ padding: "24px 32px 0", position: "relative", zIndex: 1 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <div style={{ fontSize: 10, fontWeight: 700, color: COLORS.accentDim, letterSpacing: 4, textTransform: "uppercase", fontFamily: "'JetBrains Mono', monospace", marginBottom: 4 }}>Agentic SOC v3 · Agent #9</div>
            <h1 style={{ margin: 0, fontSize: 28, fontWeight: 800, letterSpacing: "-0.5px" }}>
              <span style={{ color: COLORS.accent }}>ExploitSLM</span>
              <span style={{ color: COLORS.textDim, fontWeight: 400 }}> — Simulated Test Environment</span>
            </h1>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            {["overview", "network", "scenarios"].map(v => (
              <button key={v} onClick={() => { setView(v); setSelectedScenario(null); }}
                style={{ padding: "8px 16px", borderRadius: 6, border: `1px solid ${view === v ? COLORS.accent : COLORS.border}`, background: view === v ? COLORS.accent + "15" : "transparent", color: view === v ? COLORS.accent : COLORS.textDim, fontSize: 12, fontWeight: 600, cursor: "pointer", textTransform: "uppercase", letterSpacing: 1, fontFamily: "'JetBrains Mono', monospace" }}>
                {v}
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
          <Badge color={COLORS.green}>RUN {d.run_id.split("-").slice(1).join("-")}</Badge>
          <Badge>{d.network.complexity.toUpperCase()} COMPLEXITY</Badge>
          <Badge color={d.scenarios.filter(s => s.passed).length === d.scenarios.length ? COLORS.green : COLORS.yellow}>
            {d.scenarios.filter(s => s.passed).length}/{d.scenarios.length} PASSED
          </Badge>
        </div>
      </div>

      <div style={{ padding: "20px 32px 40px", position: "relative", zIndex: 1 }}>

        {/* OVERVIEW */}
        {view === "overview" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
            {/* Top Stats */}
            <div style={{ display: "grid", gridTemplateColumns: "repeat(6, 1fr)", gap: 12 }}>
              <Card><Stat label="Scenarios" value={d.scenarios.length} sub={`${d.scenarios.filter(s=>s.passed).length} passed`} /></Card>
              <Card><Stat label="Events" value={d.scenarios.reduce((a,b) => a + b.total_events, 0)} sub="processed" color={COLORS.yellow} /></Card>
              <Card><Stat label="Technique %" value={`${Math.round(avgMetrics.techAcc*100)}%`} color={avgMetrics.techAcc > 0.8 ? COLORS.green : COLORS.yellow} /></Card>
              <Card><Stat label="Stage Coverage" value={`${Math.round(avgMetrics.stageCov*100)}%`} color={COLORS.green} /></Card>
              <Card><Stat label="Avg Risk" value={`${(d.scenarios.reduce((a,b)=>a+b.risk_score,0)/d.scenarios.length).toFixed(1)}`} sub="/10" color={COLORS.orange} /></Card>
              <Card><Stat label="Avg Latency" value={`${(d.scenarios.reduce((a,b)=>a+b.execution_time_ms,0)/d.scenarios.length).toFixed(1)}`} sub="ms" color={COLORS.purple} /></Card>
            </div>

            {/* Charts Row */}
            <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 16 }}>
              <Card>
                <SectionTitle icon="📊">Scenario Performance</SectionTitle>
                <ResponsiveContainer width="100%" height={240}>
                  <BarChart data={barData} margin={{top:5,right:10,left:0,bottom:5}}>
                    <XAxis dataKey="name" tick={{ fill: COLORS.textDim, fontSize: 10 }} axisLine={{ stroke: COLORS.border }} />
                    <YAxis tick={{ fill: COLORS.textDim, fontSize: 10 }} axisLine={{ stroke: COLORS.border }} domain={[0,100]} />
                    <Tooltip contentStyle={{ background: COLORS.card, border: `1px solid ${COLORS.border}`, borderRadius: 8, color: COLORS.text, fontSize: 12 }} />
                    <Bar dataKey="technique" name="Technique %" fill={COLORS.accent} radius={[4,4,0,0]} />
                    <Bar dataKey="stage" name="Stage Coverage %" fill={COLORS.green} radius={[4,4,0,0]} />
                    <Bar dataKey="risk" name="Risk Score ×10" fill={COLORS.orange} radius={[4,4,0,0]} />
                  </BarChart>
                </ResponsiveContainer>
              </Card>

              <Card>
                <SectionTitle icon="🎯">Agent Capability Radar</SectionTitle>
                <ResponsiveContainer width="100%" height={240}>
                  <RadarChart data={radarData}>
                    <PolarGrid stroke={COLORS.border} />
                    <PolarAngleAxis dataKey="metric" tick={{ fill: COLORS.textDim, fontSize: 10 }} />
                    <PolarRadiusAxis angle={90} domain={[0,100]} tick={false} axisLine={false} />
                    <Radar name="Score" dataKey="value" stroke={COLORS.accent} fill={COLORS.accent} fillOpacity={0.2} strokeWidth={2} />
                  </RadarChart>
                </ResponsiveContainer>
              </Card>
            </div>

            {/* Scenario Cards */}
            <SectionTitle icon="⚔️">Attack Scenarios</SectionTitle>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
              {d.scenarios.map((s, i) => (
                <div key={s.id} onClick={() => { setSelectedScenario(i); setView("scenarios"); }}
                  style={{ background: COLORS.card, border: `1px solid ${selectedScenario === i ? COLORS.accent : COLORS.border}`, borderRadius: 12, padding: 16, cursor: "pointer", transition: "all .2s", position: "relative", overflow: "hidden" }}
                  onMouseOver={e => e.currentTarget.style.borderColor = COLORS.accent + "88"} onMouseOut={e => e.currentTarget.style.borderColor = selectedScenario === i ? COLORS.accent : COLORS.border}>
                  <div style={{ position: "absolute", top: 0, right: 0, width: 4, height: "100%", background: s.passed ? COLORS.green : COLORS.red }} />
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                    <Badge color={DIFF_COLORS[s.difficulty]}>{s.difficulty.toUpperCase()}</Badge>
                    <span style={{ fontSize: 11, fontWeight: 700, color: s.passed ? COLORS.green : COLORS.red, fontFamily: "'JetBrains Mono', monospace" }}>
                      {s.passed ? "✓ PASS" : "✗ FAIL"}
                    </span>
                  </div>
                  <div style={{ fontSize: 14, fontWeight: 700, marginBottom: 4, color: COLORS.text }}>{s.name}</div>
                  <div style={{ fontSize: 11, color: COLORS.textDim, marginBottom: 12 }}>Actor: {s.actor} · {s.total_events} events</div>
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 8 }}>
                    <div style={{ textAlign: "center" }}>
                      <div style={{ fontSize: 18, fontWeight: 800, color: s.technique_accuracy >= 0.8 ? COLORS.green : s.technique_accuracy >= 0.5 ? COLORS.yellow : COLORS.red, fontFamily: "'JetBrains Mono', monospace" }}>{Math.round(s.technique_accuracy*100)}%</div>
                      <div style={{ fontSize: 9, color: COLORS.textMuted, letterSpacing: 1 }}>TECH</div>
                    </div>
                    <div style={{ textAlign: "center" }}>
                      <div style={{ fontSize: 18, fontWeight: 800, color: COLORS.accent, fontFamily: "'JetBrains Mono', monospace" }}>{s.risk_score.toFixed(1)}</div>
                      <div style={{ fontSize: 9, color: COLORS.textMuted, letterSpacing: 1 }}>RISK</div>
                    </div>
                    <div style={{ textAlign: "center" }}>
                      <div style={{ fontSize: 18, fontWeight: 800, color: COLORS.purple, fontFamily: "'JetBrains Mono', monospace" }}>{s.execution_time_ms}ms</div>
                      <div style={{ fontSize: 9, color: COLORS.textMuted, letterSpacing: 1 }}>TIME</div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* NETWORK VIEW */}
        {view === "network" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12 }}>
              <Card><Stat label="Total Hosts" value={d.network.total_hosts} color={COLORS.accent} /></Card>
              <Card><Stat label="Vulnerable" value={d.network.vulnerable_hosts} color={COLORS.red} /></Card>
              <Card><Stat label="Segments" value={d.network.attack_surface.total_segments} color={COLORS.yellow} /></Card>
              <Card><Stat label="C2 Servers" value={d.network.attack_surface.c2_infrastructure.length} color={COLORS.orange} /></Card>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 16 }}>
              <Card>
                <SectionTitle icon="🛡️">Vulnerability Inventory</SectionTitle>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {d.network.attack_surface.vulnerabilities.map((v, i) => (
                    <div key={i} style={{ display: "grid", gridTemplateColumns: "120px 140px 1fr 80px 60px", gap: 8, alignItems: "center", padding: "8px 12px", background: COLORS.bg, borderRadius: 6, fontSize: 12, fontFamily: "'JetBrains Mono', monospace" }}>
                      <span style={{ color: COLORS.accent }}>{v.hostname}</span>
                      <span style={{ color: COLORS.textDim }}>{v.service}</span>
                      <span style={{ color: COLORS.yellow }}>{v.cve}</span>
                      <span style={{ color: COLORS.textDim }}>:{v.port}</span>
                      <Badge color={SEV_COLORS[v.severity]}>{v.severity.toUpperCase().slice(0,4)}</Badge>
                    </div>
                  ))}
                </div>
              </Card>

              <Card>
                <SectionTitle icon="📊">Vulns by Severity</SectionTitle>
                <ResponsiveContainer width="100%" height={220}>
                  <PieChart>
                    <Pie data={vulnBySev} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={80} innerRadius={40} paddingAngle={3}>
                      {vulnBySev.map((v, i) => <Cell key={i} fill={SEV_COLORS[v.name] || PIE_COLORS[i]} />)}
                    </Pie>
                    <Legend formatter={(v) => <span style={{color: COLORS.textDim, fontSize: 11, textTransform: "uppercase"}}>{v}</span>} />
                    <Tooltip contentStyle={{ background: COLORS.card, border: `1px solid ${COLORS.border}`, borderRadius: 8, color: COLORS.text, fontSize: 12 }} />
                  </PieChart>
                </ResponsiveContainer>

                <SectionTitle icon="☠️">C2 Infrastructure</SectionTitle>
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {d.network.attack_surface.c2_infrastructure.map((ip, i) => (
                    <div key={i} style={{ padding: "6px 10px", background: COLORS.bg, borderRadius: 4, fontSize: 12, fontFamily: "'JetBrains Mono', monospace", color: COLORS.red, display: "flex", alignItems: "center", gap: 8 }}>
                      <span style={{ width: 6, height: 6, borderRadius: "50%", background: COLORS.red, display: "inline-block", animation: "pulse 2s infinite" }} />{ip}
                    </div>
                  ))}
                </div>
              </Card>
            </div>
          </div>
        )}

        {/* SCENARIO DETAIL VIEW */}
        {view === "scenarios" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            {/* Scenario selector */}
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {d.scenarios.map((s, i) => (
                <button key={s.id} onClick={() => setSelectedScenario(i)}
                  style={{ padding: "8px 14px", borderRadius: 6, border: `1px solid ${selectedScenario === i ? COLORS.accent : COLORS.border}`, background: selectedScenario === i ? COLORS.accent + "18" : "transparent", color: selectedScenario === i ? COLORS.accent : COLORS.textDim, fontSize: 12, fontWeight: 600, cursor: "pointer", fontFamily: "'JetBrains Mono', monospace", display: "flex", alignItems: "center", gap: 6 }}>
                  <span style={{ width: 8, height: 8, borderRadius: "50%", background: s.passed ? COLORS.green : COLORS.red, display: "inline-block" }} />
                  {s.actor}
                </button>
              ))}
            </div>

            {scenarioObj ? (
              <>
                {/* Scenario Header */}
                <Card>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
                    <div>
                      <h2 style={{ margin: "0 0 6px 0", fontSize: 22, fontWeight: 800, color: COLORS.text }}>{scenarioObj.name}</h2>
                      <div style={{ display: "flex", gap: 8 }}>
                        <Badge color={DIFF_COLORS[scenarioObj.difficulty]}>{scenarioObj.difficulty}</Badge>
                        <Badge>{scenarioObj.actor}</Badge>
                        <Badge color={COLORS.yellow}>{scenarioObj.total_events} events</Badge>
                        <Badge color={scenarioObj.passed ? COLORS.green : COLORS.red}>{scenarioObj.passed ? "PASSED" : "FAILED"}</Badge>
                      </div>
                    </div>
                    <div style={{ textAlign: "right" }}>
                      <div style={{ fontSize: 36, fontWeight: 800, color: scenarioObj.risk_score >= 8 ? COLORS.red : scenarioObj.risk_score >= 5 ? COLORS.yellow : COLORS.green, fontFamily: "'JetBrains Mono', monospace" }}>{scenarioObj.risk_score.toFixed(1)}</div>
                      <div style={{ fontSize: 10, color: COLORS.textMuted, letterSpacing: 2 }}>RISK SCORE</div>
                    </div>
                  </div>
                </Card>

                {/* Metrics Row */}
                <div style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 12 }}>
                  <Card><Stat label="Technique" value={`${Math.round(scenarioObj.technique_accuracy*100)}%`} color={scenarioObj.technique_accuracy >= 0.8 ? COLORS.green : COLORS.yellow} /></Card>
                  <Card><Stat label="Stage" value={`${Math.round(scenarioObj.stage_accuracy*100)}%`} color={COLORS.accent} /></Card>
                  <Card><Stat label="Actor ID" value={`${Math.round(scenarioObj.actor_accuracy*100)}%`} color={scenarioObj.actor_accuracy >= 0.8 ? COLORS.green : COLORS.red} /></Card>
                  <Card><Stat label="Success/Fail" value={`${Math.round(scenarioObj.success_accuracy*100)}%`} color={COLORS.yellow} /></Card>
                  <Card><Stat label="Latency" value={`${scenarioObj.execution_time_ms}ms`} color={COLORS.purple} /></Card>
                </div>

                {/* Kill Chain */}
                <Card>
                  <SectionTitle icon="⛓️">Kill Chain Coverage</SectionTitle>
                  <KillChainBar stages={scenarioObj.report?.kill_chain || {}} />
                </Card>

                {/* Technique Details */}
                <Card>
                  <SectionTitle icon="🔬">Classification Details</SectionTitle>
                  <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr 1fr 60px", gap: 8, padding: "6px 12px", fontSize: 10, color: COLORS.textMuted, fontFamily: "'JetBrains Mono', monospace", letterSpacing: 1, textTransform: "uppercase" }}>
                      <span>Event</span><span>Expected</span><span>Predicted</span><span>Result</span>
                    </div>
                    {scenarioObj.technique_details.map((td, i) => (
                      <div key={i} style={{ display: "grid", gridTemplateColumns: "2fr 1fr 1fr 60px", gap: 8, alignItems: "center", padding: "8px 12px", background: td.correct ? `${COLORS.green}08` : `${COLORS.red}08`, borderRadius: 6, borderLeft: `3px solid ${td.correct ? COLORS.green : COLORS.red}`, fontSize: 11, fontFamily: "'JetBrains Mono', monospace" }}>
                        <span style={{ color: COLORS.textDim, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{td.event_text}</span>
                        <span style={{ color: COLORS.yellow }}>{td.expected.replace(/_/g, " ")}</span>
                        <span style={{ color: td.correct ? COLORS.green : COLORS.red }}>{td.predicted.replace(/_/g, " ")}</span>
                        <span style={{ fontSize: 14 }}>{td.correct ? "✓" : "✗"}</span>
                      </div>
                    ))}
                  </div>
                </Card>

                {/* Executive Summary */}
                {scenarioObj.report && (
                  <Card>
                    <SectionTitle icon="📋">Agent Report</SectionTitle>
                    <div style={{ padding: 12, background: COLORS.bg, borderRadius: 8, fontFamily: "'JetBrains Mono', monospace", fontSize: 12, color: COLORS.textDim, lineHeight: 1.8, borderLeft: `3px solid ${COLORS.accent}` }}>
                      {scenarioObj.report.executive_summary}
                    </div>
                    {scenarioObj.report.actors && (
                      <div style={{ marginTop: 12, display: "flex", gap: 8 }}>
                        {Object.entries(scenarioObj.report.actors).map(([actor, count]) => (
                          <Badge key={actor} color={actor === "unknown" ? COLORS.textMuted : COLORS.red}>{actor}: {count}</Badge>
                        ))}
                      </div>
                    )}
                  </Card>
                )}
              </>
            ) : (
              <Card style={{ textAlign: "center", padding: 60 }}>
                <div style={{ fontSize: 48, marginBottom: 12 }}>⚔️</div>
                <div style={{ fontSize: 16, color: COLORS.textDim }}>Select a scenario above to view detailed results</div>
              </Card>
            )}
          </div>
        )}
      </div>

      <style>{`
        @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }
        * { box-sizing: border-box; }
        ::-webkit-scrollbar { width: 6px; }
        ::-webkit-scrollbar-track { background: ${COLORS.bg}; }
        ::-webkit-scrollbar-thumb { background: ${COLORS.border}; border-radius: 3px; }
      `}</style>
    </div>
  );
}
