#!/usr/bin/env python3
"""Start the MSRC MCP server (stdio) without installing the package.

    python scripts/msrc-mcp.py [--cache-dir DIR] [--no-cache] [-v]

Used by .mcp.json (plugin) and by `claude mcp add msrc -- python <path>/scripts/msrc-mcp.py`.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from msrc_client.mcp_server import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
