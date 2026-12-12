"""Check that download URLs exist, and optionally hash their content."""
from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any, Optional

from .catalog import b64_to_hex
from .http import HttpClient, HttpError

log = logging.getLogger("msrc_client.verify")

BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) msrc-client"


def head_check(http: HttpClient, url: str) -> dict[str, Any]:
    """HEAD the URL (falling back to a 1-byte ranged GET) and report what the server says.

    The catalog's CDN returns an ETag equal to the base64 SHA1 of the file, which
    is surfaced as ``etag_sha1`` so callers can compare without downloading.
    """
    out: dict[str, Any] = {"url": url, "exists": False, "status": None, "size": None,
                           "last_modified": None, "content_type": None, "etag": None, "etag_sha1": None, "method": "HEAD"}
    headers = {"User-Agent": BROWSER_UA}
    try:
        resp = http.head(url, headers=headers, ok_statuses=(403, 404, 405, 410))
        if resp.status in (405, 403):  # some hosts refuse HEAD; try a tiny ranged GET
            resp = http.get(url, headers={**headers, "Range": "bytes=0-0"}, use_cache=False, ok_statuses=(404, 410, 416))
            out["method"] = "GET range"
    except HttpError as exc:
        out["status"] = exc.status
        out["error"] = str(exc)
        return out
    out["status"] = resp.status
    h = resp.headers
    out["exists"] = resp.status in (200, 206)
    size = h.get("content-length")
    if resp.status == 206 and h.get("content-range", "").rpartition("/")[2].isdigit():
        size = h["content-range"].rpartition("/")[2]
    out["size"] = int(size) if size and size.isdigit() else None
    out["last_modified"] = h.get("last-modified")
    out["content_type"] = h.get("content-type")
    etag = (h.get("etag") or "").strip('"')
    out["etag"] = etag or None
    if etag:
        hx = b64_to_hex(etag)
        if hx and len(hx) == 40:
            out["etag_sha1"] = hx
    return out


def hash_url(http: HttpClient, url: str, *, save_to: Optional[Path] = None, chunk_size: int = 1 << 20) -> dict[str, Any]:
    """Download the content (streaming) and compute size, SHA1 and SHA256."""
    sha1, sha256, size = hashlib.sha1(), hashlib.sha256(), 0
    fh = open(save_to, "wb") if save_to else None
    try:
        for chunk in http.stream(url, headers={"User-Agent": BROWSER_UA}, chunk_size=chunk_size):
            sha1.update(chunk)
            sha256.update(chunk)
            size += len(chunk)
            if fh:
                fh.write(chunk)
    finally:
        if fh:
            fh.close()
    out = {"url": url, "size": size, "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
    if save_to:
        out["saved_to"] = str(save_to)
    return out


def verify_file_entry(http: HttpClient, entry: dict[str, Any], *, compute_hashes: bool = False,
                      save_dir: Optional[Path] = None) -> dict[str, Any]:
    """Enrich a catalog file dict (url/sha1/sha256) with existence, size and optional hash checks."""
    check = head_check(http, entry["url"])
    entry = dict(entry)
    entry["exists"] = check["exists"]
    entry["http_status"] = check["status"]
    entry["size"] = check["size"]
    entry["last_modified"] = check["last_modified"]
    if check.get("etag_sha1") and entry.get("sha1"):
        entry["etag_matches_sha1"] = check["etag_sha1"] == entry["sha1"]
    if compute_hashes and check["exists"]:
        target = (save_dir / entry.get("file_name", "download.bin")) if save_dir else None
        h = hash_url(http, entry["url"], save_to=target)
        entry["computed"] = h
        entry["sha1_verified"] = (h["sha1"] == entry.get("sha1")) if entry.get("sha1") else None
        entry["sha256_verified"] = (h["sha256"] == entry.get("sha256")) if entry.get("sha256") else None
    return entry
