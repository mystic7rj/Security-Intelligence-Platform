#!/usr/bin/env python
"""Run all tests and output results to a file."""

import subprocess
import sys
import os

os.chdir(os.path.dirname(os.path.abspath(__file__)))

print("Running all tests...")
result = subprocess.run(
    [sys.executable, "-m", "pytest", "tests/", "-v", "--tb=short", "-q"],
    capture_output=False,
    text=True
)
print(f"\nExit code: {result.returncode}")
sys.exit(result.returncode)
