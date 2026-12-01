#!/usr/bin/env python3
"""HolSeeker launcher. Run with: python3 run.py <command> [options]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from holseeker.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
