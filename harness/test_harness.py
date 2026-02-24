"""
Test Harness — Runs attack scenarios against the Exploitation Agent
and evaluates detection accuracy, classification quality, and response time.

For ExploitSLM v3 / Exploitation Agent (Agent #9)
"""
import sys
import os
import json
import time
import asyncio
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from datetime import datetime, timezone

# Add exploitation-agent repo to path
REPO_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "..", "exploitation-agent")
sys.path.insert(0, os.path.abspath(REPO_PATH))

# Add sim-env root to path
SIM_ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, os.path.abspath(SIM_ROOT))

from agent.exploit_agent import ExploitationAgent
from network.topology import SimulatedNetwork
from scenarios.attack_engine import ScenarioLibrary, AttackScenario


# =============================================================================
#  EVALUATION METRICS
# =============================================================================

@dataclass
class ScenarioResult:
    scenario_id: str
    scenario_name: str
    actor: str
    difficulty: str

    # Timing
    execution_time_ms: float = 0.0

    # Detection metrics
    total_events: int = 0
    successful_exploits: int = 0
    expected_successful: int = 0
    risk_score: float = 0.0

    # Classification accuracy
    technique_accuracy: float = 0.0
    stage_accuracy: float = 0.0
    actor_accuracy: float = 0.0
    success_accuracy: float = 0.0

    # Kill chain coverage
    expected_stages: List[str] = field(default_factory=list)
    detected_stages: List[str] = field(default_factory=list)
    stage_coverage: float = 0.0

    # Detail breakdowns
    technique_details: List[Dict] = field(default_factory=list)
    bead_created: bool = False
    report_generated: bool = False

    # Agent report data
    report: Optional[Dict] = None

    @property
    def passed(self) -> bool:
        """Scenario passes if key metrics exceed thresholds."""
        return (self.technique_accuracy >= 0.4 and
                self.stage_coverage >= 0.5 and
                self.report_generated)


@dataclass
class HarnessResult:
    """Aggregated results across all scenarios."""
    run_id: str
    timestamp: str
    network_complexity: str
    total_scenarios: int = 0
    passed_scenarios: int = 0
    failed_scenarios: int = 0
    total_events: int = 0
    avg_execution_time_ms: float = 0.0
    avg_technique_accuracy: float = 0.0
    avg_stage_coverage: float = 0.0
    avg_risk_score: float = 0.0
    scenario_results: List[ScenarioResult] = field(default_factory=list)

    @property
    def pass_rate(self) -> float:
        return self.passed_scenarios / max(1, self.total_scenarios)


# =============================================================================
#  TEST HARNESS
# =============================================================================

class ExploitAgentTestHarness:
    """
    Runs the Exploitation Agent against simulated attack scenarios
    and evaluates its detection/classification performance.
    """

    def __init__(self, complexity: str = "medium", seed: int = 42, verbose: bool = True):
        self.complexity = complexity
        self.seed = seed
        self.verbose = verbose
        self.network = SimulatedNetwork(seed=seed, complexity=complexity)
        self.scenario_lib = ScenarioLibrary(self.network, seed=seed)
        self.results: List[ScenarioResult] = []

    def log(self, msg: str, level: str = "INFO"):
        if self.verbose:
            print(f"  [{level}] {msg}")

    def _evaluate_technique_accuracy(self, scenario: AttackScenario,
                                      assessments: list) -> float:
        """Evaluate how well the agent classified exploit techniques."""
        correct = 0
        total = 0
        details = []

        for event, assessment in zip(scenario.events, assessments):
            if event.technique:  # Only evaluate events with expected technique
                total += 1
                match = assessment.technique == event.technique
                if match:
                    correct += 1
                details.append({
                    "event_text": event.text[:80] + "...",
                    "expected": event.technique,
                    "predicted": assessment.technique,
                    "correct": match,
                    "confidence": round(assessment.technique_confidence, 3),
                })

        return correct / max(1, total), details

    def _evaluate_stage_accuracy(self, scenario: AttackScenario,
                                  assessments: list) -> float:
        """Evaluate kill-chain stage classification."""
        correct = 0
        total = 0

        for event, assessment in zip(scenario.events, assessments):
            if event.phase:
                total += 1
                if assessment.stage == event.phase:
                    correct += 1

        return correct / max(1, total)

    def _evaluate_actor_accuracy(self, scenario: AttackScenario,
                                  assessments: list) -> float:
        """Evaluate threat actor attribution."""
        correct = 0
        total = 0

        for event, assessment in zip(scenario.events, assessments):
            if event.actor:
                total += 1
                if assessment.attributed_actor == event.actor:
                    correct += 1

        return correct / max(1, total)

    def _evaluate_success_accuracy(self, scenario: AttackScenario,
                                    assessments: list) -> float:
        """Evaluate exploit success/failure classification."""
        correct = 0
        total = len(assessments)

        for event, assessment in zip(scenario.events, assessments):
            if assessment.successful == event.success:
                correct += 1

        return correct / max(1, total)

    def _evaluate_stage_coverage(self, scenario: AttackScenario,
                                  campaign) -> tuple:
        """Check if expected kill chain stages were detected."""
        detected = list(campaign.kill_chain_coverage.keys())
        expected = scenario.expected_kill_chain
        covered = sum(1 for s in expected if s in detected)
        return detected, covered / max(1, len(expected))

    async def run_scenario(self, scenario: AttackScenario,
                           bead_chain_id: str = "") -> ScenarioResult:
        """Run a single attack scenario through the agent."""
        self.log(f"Running: {scenario.name} ({scenario.difficulty})")
        self.log(f"  Actor: {scenario.actor} | Events: {len(scenario.events)} | "
                 f"Objective: {scenario.objective}")

        # Create fresh agent for each scenario
        agent = ExploitationAgent()
        events = scenario.to_agent_format()

        # Time the analysis
        start = time.perf_counter()
        campaign = await agent.execute_analysis(
            events,
            campaign_id=scenario.scenario_id,
            bead_chain_id=bead_chain_id or f"chain-{scenario.scenario_id}"
        )
        elapsed_ms = (time.perf_counter() - start) * 1000

        # Generate report
        report = agent.get_report(campaign.campaign_id)

        # Evaluate
        tech_acc, tech_details = self._evaluate_technique_accuracy(
            scenario, campaign.assessments)
        stage_acc = self._evaluate_stage_accuracy(scenario, campaign.assessments)
        actor_acc = self._evaluate_actor_accuracy(scenario, campaign.assessments)
        success_acc = self._evaluate_success_accuracy(scenario, campaign.assessments)
        detected_stages, stage_cov = self._evaluate_stage_coverage(scenario, campaign)

        expected_succ = sum(1 for e in scenario.events if e.success)

        result = ScenarioResult(
            scenario_id=scenario.scenario_id,
            scenario_name=scenario.name,
            actor=scenario.actor,
            difficulty=scenario.difficulty,
            execution_time_ms=round(elapsed_ms, 2),
            total_events=campaign.total_events,
            successful_exploits=campaign.successful_exploits,
            expected_successful=expected_succ,
            risk_score=round(campaign.risk_score, 2),
            technique_accuracy=round(tech_acc, 3),
            stage_accuracy=round(stage_acc, 3),
            actor_accuracy=round(actor_acc, 3),
            success_accuracy=round(success_acc, 3),
            expected_stages=scenario.expected_kill_chain,
            detected_stages=detected_stages,
            stage_coverage=round(stage_cov, 3),
            technique_details=tech_details,
            bead_created=len(agent.bead_memory.beads) > 0,
            report_generated=report is not None,
            report=report,
        )

        status = "✓ PASS" if result.passed else "✗ FAIL"
        self.log(f"  {status} | Tech: {tech_acc:.0%} | Stage: {stage_cov:.0%} | "
                 f"Risk: {campaign.risk_score:.1f}/10 | {elapsed_ms:.1f}ms")

        return result

    async def run_all(self) -> HarnessResult:
        """Run all scenarios and compile results."""
        print("\n" + "=" * 70)
        print("  EXPLOITATION AGENT — SIMULATED ENVIRONMENT TEST HARNESS")
        print("=" * 70)
        print(f"\n  Network: {self.complexity} complexity | Seed: {self.seed}")
        print(f"  Hosts: {len(self.network.hosts)} | "
              f"Vulnerable: {len(self.network.get_vulnerable_hosts())} | "
              f"C2 servers: {len(self.network.c2_servers)}")
        print()

        scenarios = self.scenario_lib.get_all_scenarios()
        results = []

        for i, scenario in enumerate(scenarios, 1):
            print(f"\n[{i}/{len(scenarios)}] {'─' * 55}")
            result = await self.run_scenario(scenario)
            results.append(result)

        # Aggregate
        harness_result = HarnessResult(
            run_id=f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
            timestamp=datetime.now(timezone.utc).isoformat(),
            network_complexity=self.complexity,
            total_scenarios=len(results),
            passed_scenarios=sum(1 for r in results if r.passed),
            failed_scenarios=sum(1 for r in results if not r.passed),
            total_events=sum(r.total_events for r in results),
            avg_execution_time_ms=round(sum(r.execution_time_ms for r in results) / max(1, len(results)), 2),
            avg_technique_accuracy=round(sum(r.technique_accuracy for r in results) / max(1, len(results)), 3),
            avg_stage_coverage=round(sum(r.stage_coverage for r in results) / max(1, len(results)), 3),
            avg_risk_score=round(sum(r.risk_score for r in results) / max(1, len(results)), 2),
            scenario_results=results,
        )

        self._print_summary(harness_result)
        self.results = results
        return harness_result

    def _print_summary(self, hr: HarnessResult):
        print(f"\n{'=' * 70}")
        print(f"  TEST HARNESS RESULTS — {hr.run_id}")
        print(f"{'=' * 70}")
        print(f"  Scenarios:    {hr.passed_scenarios}/{hr.total_scenarios} passed "
              f"({hr.pass_rate:.0%})")
        print(f"  Total Events: {hr.total_events}")
        print(f"  Avg Time:     {hr.avg_execution_time_ms:.1f}ms per scenario")
        print(f"  Avg Technique Accuracy: {hr.avg_technique_accuracy:.1%}")
        print(f"  Avg Stage Coverage:     {hr.avg_stage_coverage:.1%}")
        print(f"  Avg Risk Score:         {hr.avg_risk_score:.1f}/10")
        print()

        # Per-scenario table
        print(f"  {'Scenario':<35} {'Status':<8} {'Tech%':<7} {'Stage%':<8} "
              f"{'Risk':<6} {'Time':<8}")
        print(f"  {'─' * 35} {'─' * 7} {'─' * 6} {'─' * 7} {'─' * 5} {'─' * 7}")
        for r in hr.scenario_results:
            status = "✓ PASS" if r.passed else "✗ FAIL"
            print(f"  {r.scenario_name:<35} {status:<8} {r.technique_accuracy:5.0%}  "
                  f"{r.stage_coverage:6.0%}  {r.risk_score:5.1f} {r.execution_time_ms:6.1f}ms")
        print(f"{'=' * 70}")

    def export_results(self, path: str):
        """Export results as JSON for the dashboard."""
        if not self.results:
            print("No results to export. Run run_all() first.")
            return

        data = {
            "run_id": f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "network": {
                "complexity": self.complexity,
                "total_hosts": len(self.network.hosts),
                "vulnerable_hosts": len(self.network.get_vulnerable_hosts()),
                "attack_surface": self.network.get_attack_surface(),
            },
            "scenarios": [],
        }

        for r in self.results:
            data["scenarios"].append({
                "id": r.scenario_id,
                "name": r.scenario_name,
                "actor": r.actor,
                "difficulty": r.difficulty,
                "passed": r.passed,
                "execution_time_ms": r.execution_time_ms,
                "total_events": r.total_events,
                "successful_exploits": r.successful_exploits,
                "risk_score": r.risk_score,
                "technique_accuracy": r.technique_accuracy,
                "stage_accuracy": r.stage_accuracy,
                "actor_accuracy": r.actor_accuracy,
                "success_accuracy": r.success_accuracy,
                "stage_coverage": r.stage_coverage,
                "expected_stages": r.expected_stages,
                "detected_stages": r.detected_stages,
                "technique_details": r.technique_details,
                "bead_created": r.bead_created,
                "report_generated": r.report_generated,
                "report": r.report,
            })

        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        print(f"\n  Results exported to: {path}")


# =============================================================================
#  INIT FILES
# =============================================================================

def create_init_files():
    """Create __init__.py files for proper module imports."""
    dirs = [
        os.path.join(SIM_ROOT, "network"),
        os.path.join(SIM_ROOT, "scenarios"),
        os.path.join(SIM_ROOT, "harness"),
    ]
    for d in dirs:
        init = os.path.join(d, "__init__.py")
        if not os.path.exists(init):
            with open(init, "w") as f:
                f.write("")


# =============================================================================
#  MAIN
# =============================================================================

async def main():
    create_init_files()
    harness = ExploitAgentTestHarness(complexity="medium", seed=42, verbose=True)

    # Print network topology
    print(harness.network.topology_summary())

    # Run all scenarios
    result = await harness.run_all()

    # Export results
    output_path = os.path.join(SIM_ROOT, "results", "test_results.json")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    harness.export_results(output_path)

    return result


if __name__ == "__main__":
    asyncio.run(main())
