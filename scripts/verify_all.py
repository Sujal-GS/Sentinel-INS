"""SENTINEL Master Health & System Verification Runner.

Executes all verification checks in sequence:
1. Automated Test Suite (46 Unit, Integration & Security Tests)
2. Staged Attack-Defense Demo (Full Closed-Loop)
3. Real Snort 2.9 & ML Multi-Seed Benchmark
4. Research Paper Validation & PDF Status
"""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYTHON = sys.executable

def header(title: str):
    print("\n" + "=" * 75)
    print(f"  {title.upper()}")
    print("=" * 75)

def run_step(step_num: int, title: str, cmd: list) -> bool:
    header(f"Step {step_num}: {title}")
    print(f"[*] Command: {' '.join(cmd)}")
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=str(ROOT))
    dt = time.perf_counter() - t0
    if res.returncode == 0:
        print(f"\n[PASS] {title} completed successfully in {dt:.2f}s")
        return True
    else:
        print(f"\n[FAIL] {title} failed with exit code {res.returncode}")
        return False

def main():
    print("=" * 75)
    print("   PROJECT SENTINEL - COMPLETE HEALTH & OPERATIONAL AUDIT RUNNER")
    print("=" * 75)
    
    results = []

    # 1. Test Suite
    results.append(("Test Suite (51 Tests)", run_step(1, "Automated Test Suite", [PYTHON, "-m", "pytest", "-q"])))
    
    # 2. Closed-Loop Demo
    results.append(("Staged Demo Scenario", run_step(2, "Closed-Loop Attack & Defense Demo", [PYTHON, "scripts/run_staged_demo.py"])))
    
    # 3. Real Snort Benchmark
    results.append(("Snort 2.9 & ML Benchmark", run_step(3, "Real Snort 2.9 vs ML Benchmark", [PYTHON, "bench/benchmark_real_snort.py"])))
    
    # 4. Research Papers Build (Optional if paper directory exists)
    if (ROOT / "paper" / "compile_papers.py").exists():
        results.append(("5 IEEE Research Papers", run_step(4, "Validate & Build Research Papers", [PYTHON, "paper/compile_papers.py"])))

    header("SYSTEM VERIFICATION SUMMARY")
    all_ok = True
    for name, ok in results:
        status = "[ OK ]" if ok else "[FAIL]"
        if not ok:
            all_ok = False
        print(f"  {status}  {name}")
    print("-" * 75)
    
    if all_ok:
        print("[SUCCESS] ALL SUBSYSTEMS ARE HEALTHY, AUDITED, AND OPERATIONAL!")
        print("\nTo launch the live interactive Web Dashboard:")
        print(f"  py dashboard/app.py   (or python dashboard/app.py)")
        print("  Then open: http://127.0.0.1:8000")
    else:
        print("[WARNING] One or more components encountered issues. Check logs above.")
        sys.exit(1)

if __name__ == "__main__":
    main()
