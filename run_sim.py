#!/usr/bin/env python3
"""
ExploitSLM v3 — Simulated Test Environment Runner
Runs attack scenarios against the Exploitation Agent and exports results.
"""
import sys
import os
import asyncio

# Setup paths
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "..", "exploitation-agent"))

from harness.test_harness import ExploitAgentTestHarness


async def main():
    print("\n╔══════════════════════════════════════════════════════════════╗")
    print("║  ExploitSLM v3 — Simulated Test Environment                ║")
    print("║  Agentic SOC v3 | Agent #9: Exploitation Analysis          ║")
    print("╚══════════════════════════════════════════════════════════════╝\n")

    harness = ExploitAgentTestHarness(complexity="medium", seed=42, verbose=True)

    # Show network topology
    print(harness.network.topology_summary())

    # Show attack surface
    surface = harness.network.get_attack_surface()
    print(f"\n  Attack Surface: {surface['vulnerable_hosts']} vulnerable hosts, "
          f"{surface['total_vulns']} vulnerabilities\n")

    # Run all attack scenarios
    result = await harness.run_all()

    # Export results for dashboard
    output_path = os.path.join(ROOT, "results", "test_results.json")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    harness.export_results(output_path)

    return 0 if result.pass_rate >= 0.5 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
