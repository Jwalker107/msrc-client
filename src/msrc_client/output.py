"""Render results as JSON (default), XML, or a fixed-width table."""
from __future__ import annotations

import json
import re
import sys
from typing import Any, Iterable, Optional
from xml.sax.saxutils import escape

FORMATS = ("json", "xml", "table")

_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]")


def to_json(obj: Any, *, indent: int = 2) -> str:
    return json.dumps(obj, indent=indent, ensure_ascii=False, default=str)


def _xml_name(key: Any) -> str:
    s = _NAME_RE.sub("_", str(key)) or "item"
    if not re.match(r"[A-Za-z_]", s):
        s = "_" + s
    return s


def to_xml(obj: Any, root: str = "result", *, item: str = "item") -> str:
    out: list[str] = ['<?xml version="1.0" encoding="utf-8"?>']

    def emit(name: str, value: Any, depth: int) -> None:
        pad = "  " * depth
        if isinstance(value, dict):
            out.append(f"{pad}<{name}>")
            for k, v in value.items():
                emit(_xml_name(k), v, depth + 1)
            out.append(f"{pad}</{name}>")
        elif isinstance(value, (list, tuple)):
            out.append(f"{pad}<{name}>")
            child = name[:-1] if name.endswith("s") and len(name) > 1 else item
            for v in value:
                emit(child, v, depth + 1)
            out.append(f"{pad}</{name}>")
        elif value is None:
            out.append(f"{pad}<{name}/>")
        elif isinstance(value, bool):
            out.append(f"{pad}<{name}>{'true' if value else 'false'}</{name}>")
        else:
            out.append(f"{pad}<{name}>{escape(str(value))}</{name}>")

    emit(_xml_name(root), obj, 0)
    return "\n".join(out) + "\n"


def _cell(v: Any, width: int = 60) -> str:
    if v is None:
        s = ""
    elif isinstance(v, bool):
        s = "yes" if v else "no"
    elif isinstance(v, (list, tuple)):
        s = ", ".join(_cell(x, width) for x in v)
    elif isinstance(v, dict):
        s = json.dumps(v, default=str)
    else:
        s = str(v).replace("\n", " ")
    return s if len(s) <= width else s[: width - 3] + "..."


def to_table(obj: Any, columns: Optional[Iterable[str]] = None, *, max_width: int = 60) -> str:
    """List of dicts -> columns; dict -> key/value rows; scalar -> str."""
    if isinstance(obj, dict) and "value" in obj and isinstance(obj["value"], list):
        obj = obj["value"]
    if isinstance(obj, list):
        if not obj:
            return "(no results)\n"
        if not all(isinstance(r, dict) for r in obj):
            return "\n".join(_cell(r, 200) for r in obj) + "\n"
        cols = list(columns) if columns else []
        if not cols:
            for r in obj:
                for k in r:
                    if k not in cols:
                        cols.append(k)
        rows = [[_cell(r.get(c), max_width) for c in cols] for r in obj]
        widths = [max(len(c), *(len(row[i]) for row in rows)) for i, c in enumerate(cols)]
        line = "  ".join(c.ljust(widths[i]) for i, c in enumerate(cols))
        sep = "  ".join("-" * w for w in widths)
        body = "\n".join("  ".join(row[i].ljust(widths[i]) for i in range(len(cols))) for row in rows)
        return f"{line}\n{sep}\n{body}\n"
    if isinstance(obj, dict):
        width = max((len(str(k)) for k in obj), default=0)
        lines = []
        for k, v in obj.items():
            if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
                lines.append(f"{k}:")
                lines.append(_indent(to_table(v, max_width=max_width)))
            elif isinstance(v, dict):
                lines.append(f"{k}:")
                lines.append(_indent(to_table(v, max_width=max_width)))
            else:
                lines.append(f"{str(k).ljust(width)}  {_cell(v, 2000)}")
        return "\n".join(lines) + "\n"
    return f"{obj}\n"


def _indent(block: str, n: int = 2) -> str:
    pad = " " * n
    return "\n".join(pad + ln if ln else ln for ln in block.rstrip("\n").split("\n"))


def render(obj: Any, fmt: str, *, root: str = "result", columns: Optional[Iterable[str]] = None,
           raw_text: Optional[str] = None) -> str:
    """``raw_text`` is server-native output (XML from the API) that bypasses conversion."""
    if raw_text is not None:
        return raw_text if raw_text.endswith("\n") else raw_text + "\n"
    if fmt == "json":
        return to_json(obj) + "\n"
    if fmt == "xml":
        return to_xml(obj, root)
    if fmt == "table":
        return to_table(obj, columns)
    raise ValueError(f"unknown format {fmt!r}")


def write_output(text: str, out_path: Optional[str]) -> None:
    if out_path and out_path != "-":
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print(f"wrote {out_path} ({len(text.encode('utf-8'))} bytes)", file=sys.stderr)
    else:
        try:
            sys.stdout.write(text)
        except UnicodeEncodeError:
            sys.stdout.buffer.write(text.encode("utf-8", "replace"))
