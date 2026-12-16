#!/usr/bin/env python3
"""Build a local Codex marketplace or a private ChatGPT skill package."""

import argparse
import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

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


def build_chatgpt(destination: Path) -> Path:
    config = ROOT / "codex"
    manifest = json.loads((config / "plugin.json").read_text(encoding="utf-8"))
    name = manifest["name"]
    destination.mkdir(parents=True, exist_ok=True)
    archive = destination / f"{name}.zip"
    with TemporaryDirectory(prefix=".msrc-build-", dir=destination) as directory:
        staged = Path(directory) / archive.name
        with ZipFile(staged, "w", compression=ZIP_DEFLATED) as bundle:
            bundle.write(config / "plugin.json", "plugin.json")
            instructions = (config / "SKILL.md").read_text(encoding="utf-8")
            instructions += (
                "\nWhen the MSRC tools are unavailable in ChatGPT, use Microsoft's public "
                "Security Update Guide and Update Catalog or an MSRC export the user supplies. "
                "Use the bundled reference for endpoint and field definitions. Report the source "
                "for each KB, package URL, size, and hash, and flag any field you could not verify.\n"
            )
            skill = Path("skills") / name
            bundle.writestr((skill / "SKILL.md").as_posix(), instructions)
            reference = ROOT / "reference"
            for path in sorted(reference.iterdir()):
                if path.is_file():
                    bundle.write(path, (skill / "reference" / path.name).as_posix())
        staged.replace(archive)
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("codex", "chatgpt"), default="codex")
    parser.add_argument("--output", type=Path, help="generated marketplace or ZIP directory")
    args = parser.parse_args()
    output = (args.output or ROOT / "build" / args.profile).resolve()
    if args.profile == "codex":
        build_marketplace(output)
        print(output)
    else:
        print(build_chatgpt(output))
