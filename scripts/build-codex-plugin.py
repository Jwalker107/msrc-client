#!/usr/bin/env python3
"""Build a local Codex marketplace from the same sources as the CLI and Claude."""

import argparse
import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def build_marketplace(destination: Path) -> None:
    config = ROOT / "codex"
    name = json.loads((config / "plugin.json").read_text(encoding="utf-8"))["name"]
    destination.mkdir(parents=True, exist_ok=True)
    plugins = destination / "plugins"
    plugins.mkdir(exist_ok=True)
    installed = plugins / name

    with TemporaryDirectory(prefix=".msrc-build-", dir=destination) as directory:
        staging = Path(directory)
        package = staging / name
        skill = package / "skills" / name
        skill.mkdir(parents=True)
        shutil.copyfile(config / "SKILL.md", skill / "SKILL.md")
        for filename in ("plugin.json", "mcp.json"):
            shutil.copyfile(config / filename, package / filename)
        shutil.copytree(
            ROOT / "src" / "msrc_client", package / "src" / "msrc_client",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        launcher = package / "scripts" / "msrc-mcp.py"
        launcher.parent.mkdir()
        shutil.copyfile(ROOT / "scripts" / launcher.name, launcher)

        previous = staging / "previous"
        if installed.exists():
            installed.rename(previous)
        try:
            package.rename(installed)
        except OSError:
            if previous.exists():
                previous.rename(installed)
            raise

    catalog = destination / ".agents" / "plugins" / "marketplace.json"
    catalog.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(config / catalog.name, catalog)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, default=ROOT / "build" / "codex",
        help="directory for the generated marketplace",
    )
    output = parser.parse_args().output.resolve()
    build_marketplace(output)
    print(output)
