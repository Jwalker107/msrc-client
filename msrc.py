#!/usr/bin/env python3
"""Run the msrc-client CLI without installing the package.

    python msrc.py updates --limit 5
    python msrc.py vuln CVE-2025-62215
    python msrc.py downloads KB5068861 --arch x64 --verify

Equivalent to the ``msrc`` console script that ``pip install .`` provides.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from msrc_client.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
