#!/usr/bin/env python3
"""
Development utility script for crypto-backup-analyzer
"""
import sys
import subprocess
from pathlib import Path

def run_cmd(cmd, description=""):
    """Run a command and handle errors"""
    print(f"\n{'='*60}")
    print(f"Running: {description or cmd}")
    print(f"{'='*60}")
    result = subprocess.run(cmd, shell=True, cwd=Path(__file__).parent)
    if result.returncode != 0:
        print(f"❌ Command failed with exit code {result.returncode}")
        return False
    else:
        print(f"✅ Command completed successfully")
        return True

def main():
    if len(sys.argv) < 2:
        print("Usage: python dev.py <command>")
        print("\nAvailable commands:")
        print("  test          - Run all tests")
        print("  coverage      - Run tests with coverage")
        print("  property      - Run property-based tests")
        print("  fuzz          - Run fuzz/corruption tests")
        print("  fuzz-tool     - Run standalone fuzz tool")
        print("  mypy          - Run type checking")
        print("  install       - Install dev dependencies")
        print("  clean         - Clean temporary files")
        print("  benchmark     - Run benchmark experiments")
        print("  benchmark-quick - Run quick benchmark (fewer repeats)")
        print("  plots         - Generate plots from benchmark results")
        return 1
    
    command = sys.argv[1]
    
    if command == "test":
        return 0 if run_cmd("pytest -q", "Running all tests") else 1
    
    elif command == "coverage":
        success = run_cmd("pytest --cov=./ --cov-report=term-missing", "Running tests with coverage")
        return 0 if success else 1
    
    elif command == "property":
        return 0 if run_cmd("pytest tests/test_property_roundtrip.py -v", "Running property-based tests") else 1
    
    elif command == "fuzz":
        return 0 if run_cmd("pytest tests/test_fuzz_corruption.py -v", "Running fuzz/corruption tests") else 1
    
    elif command == "fuzz-tool":
        return 0 if run_cmd("python tools/fuzz_corrupt_runner.py --iterations 10", "Running standalone fuzz tool") else 1
    
    elif command == "mypy":
        success = run_cmd("mypy backup/create.py backup/restore.py --ignore-missing-imports", "Running type checking")
        return 0 if success else 1
    
    elif command == "install":
        success1 = run_cmd("pip install -r requirements.txt", "Installing runtime dependencies")
        success2 = run_cmd("pip install -r requirements-dev.txt", "Installing dev dependencies")
        return 0 if (success1 and success2) else 1
    
    elif command == "benchmark":
        success = run_cmd("python -c \"from analyzer.runner import run_experiments; run_experiments('experiments/example_matrix.json', 'results/bench_results.csv', warmups=1, repeats=3, cleanup=True)\"", "Running benchmark experiments")
        return 0 if success else 1
    
    elif command == "benchmark-quick":
        success = run_cmd("python -c \"from analyzer.runner import run_experiments; run_experiments('experiments/example_matrix.json', 'results/bench_quick.csv', warmups=0, repeats=1, cleanup=True)\"", "Running quick benchmark")
        return 0 if success else 1
    
    elif command == "plots":
        # Try to find the most recent results file
        import os
        csv_file = None
        for name in ['results/bench_results.csv', 'results/bench_quick.csv']:
            if os.path.exists(name):
                csv_file = name
                break
        if not csv_file:
            print("No benchmark results found. Run 'python dev.py benchmark' or 'python dev.py benchmark-quick' first.")
            return 1
        success = run_cmd(f"python -c \"from analyzer.plots import plot_all; plot_all('{csv_file}', 'plots')\"", f"Generating diagnostic plots from {csv_file}")
        return 0 if success else 1
    
    elif command == "clean":
        commands = [
            "python -c \"import shutil; shutil.rmtree('coverage_html', ignore_errors=True)\"",
            "python -c \"import pathlib; [p.unlink() for p in pathlib.Path('.').rglob('*.pyc')]\"",
            "python -c \"import shutil; shutil.rmtree('backups', ignore_errors=True)\"",
            "python -c \"import shutil; shutil.rmtree('.pytest_cache', ignore_errors=True)\""
        ]
        success = all(run_cmd(cmd, f"Cleaning step {i+1}") for i, cmd in enumerate(commands))
        return 0 if success else 1
    
    else:
        print(f"Unknown command: {command}")
        return 1

if __name__ == "__main__":
    sys.exit(main())