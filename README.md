# ExploitSLM v3 — Simulated Test Environment

**Contained environment for testing the Exploitation Agent (Agent #9, Agentic SOC v3)**

## Architecture

```
sim-env/
├── run_sim.py                    ← Entry point — runs all scenarios
├── dashboard.jsx                 ← Interactive React results dashboard
├── network/
│   └── topology.py               ← Simulated enterprise network (20 hosts, 4 VLANs)
├── scenarios/
│   └── attack_engine.py          ← Multi-stage attack campaign generator
├── harness/
│   └── test_harness.py           ← Test runner + evaluation metrics
└── results/
    └── test_results.json         ← Exported results (JSON)
```

## Quick Start

```bash
# From the repo root (ensure exploitation-agent is cloned alongside)
cd sim-env
python run_sim.py
```

## Simulated Network

A realistic 4-VLAN enterprise topology with 20 hosts:

| Segment      | VLAN | Hosts | Purpose                              |
|-------------|------|-------|--------------------------------------|
| DMZ         | 10   | 4     | Web servers, VPN gateway, mail       |
| Corporate   | 20   | 6     | User workstations                    |
| Servers     | 30   | 7     | DC, databases, CI/CD, file server    |
| Management  | 40   | 3     | Jump host, SIEM, EDR console         |

**8 real CVEs** planted across hosts (Log4j, FortiOS, TeamCity, etc.), plus **5 simulated C2 servers** for attacker infrastructure.

## Attack Scenarios

| # | Scenario                        | Actor   | Difficulty | Kill Chain Stages |
|---|--------------------------------|---------|------------|-------------------|
| 1 | APT29 Supply Chain Compromise  | APT29   | Advanced   | Recon → Exploit → Install → Post-Ex |
| 2 | LockBit Ransomware Campaign    | LockBit | Hard       | Deliver → Exploit → Install → Post-Ex |
| 3 | APT28 Web Application Attack   | APT28   | Medium     | Recon → Exploit → Post-Ex |
| 4 | FIN7 SQL Injection Campaign    | FIN7    | Medium     | Recon → Exploit → Post-Ex |
| 5 | Insider Threat Exfiltration     | Insider | Easy       | Exploit → Post-Ex |
| 6 | Blocked Attack Campaign         | APT41   | Easy       | Recon → Deliver → Exploit (all blocked) |

Each scenario generates 3-12 realistic events mimicking EDR, NDR, SIEM, WAF, and DLP outputs.

## Evaluation Metrics

The harness measures:

- **Technique Accuracy** — ATT&CK technique classification correctness
- **Stage Coverage** — Kill chain stages identified vs. expected
- **Actor Attribution** — Threat actor identification accuracy
- **Success/Fail Detection** — Exploit success/blocked classification
- **Risk Score** — Computed campaign risk (0-10)
- **Execution Latency** — Processing time per scenario

## Latest Results (Heuristic Mode)

```
Scenarios:    5/6 passed (83%)
Total Events: 50
Avg Technique Accuracy: 84%
Avg Stage Coverage:     100%
Avg Risk Score:         6.3/10
Avg Latency:           0.4ms
```

**Known gap:** Insider threat (valid accounts abuse) — the heuristic classifier doesn't have a keyword match for this technique, defaulting to `exploit_public_app`. This is a strong candidate for SLM-mode improvement.

## Dashboard

The `dashboard.jsx` file is an interactive React artifact with:
- Overview with aggregate metrics and radar chart
- Network topology and vulnerability inventory
- Per-scenario drill-down with kill chain visualization
- Classification detail table (expected vs. predicted)

## Adding Custom Scenarios

```python
from scenarios.attack_engine import ScenarioLibrary, AttackScenario
from network.topology import SimulatedNetwork

net = SimulatedNetwork(seed=42)
lib = ScenarioLibrary(net)

# Create a custom scenario
custom = AttackScenario(
    "CUSTOM-001", "My Custom Attack",
    "Description of the attack",
    "APT99", "Custom objective", "hard"
)
custom.events.append(lib.gen.exploit_rce(
    "1.2.3.4", "10.20.0.30", VULN_DB[9], "APT99", 0, True
))
# ... add more events
```
