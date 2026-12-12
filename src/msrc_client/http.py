"""Minimal HTTP layer: urllib only, retries with backoff, optional on-disk cache.

Why not ``requests``: the skill must run standalone with nothing but a Python
interpreter. Everything here is standard library.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from . import __version__

log = logging.getLogger("msrc_client.http")

DEFAULT_USER_AGENT = (
    f"msrc-client/{__version__} (Python-urllib/{sys.version_info.major}.{sys.version_info.minor})"
)
# Statuses worth retrying. 500 is included because api.msrc.microsoft.com
# occasionally returns transient 500s; a persistent 500 (for example an
# unsupported $filter) still surfaces after the retry budget is spent.
RETRY_STATUSES = {408, 429, 500, 502, 503, 504}


class HttpError(Exception):
    """Raised for non-2xx responses (after retries) and for transport failures."""

    def __init__(self, message: str, *, status: Optional[int] = None, url: str = "", body: bytes = b""):
        super().__init__(message)
        self.status = status
        self.url = url
        self.body = body

    def body_text(self, limit: int = 500) -> str:
        return self.body[:limit].decode("utf-8", "replace")


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    from_cache: bool = False
    fetched_at: float = field(default_factory=time.time)

    def text(self, encoding: Optional[str] = None) -> str:
        enc = encoding or _charset(self.headers.get("content-type", "")) or "utf-8"
        return self.body.decode(enc, "replace")

    def json(self) -> Any:
        return json.loads(self.text())

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()


def _charset(content_type: str) -> Optional[str]:
    for part in content_type.split(";"):
        part = part.strip()
        if part.lower().startswith("charset="):
            return part.split("=", 1)[1].strip('" ')
    return None


def default_cache_dir() -> Path:
    env = os.environ.get("MSRC_CACHE_DIR")
    if env:
        return Path(env)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "msrc-client" / "cache"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "msrc-client"


class DiskCache:
    """Content-addressed cache of GET responses with a time-to-live in seconds."""

    def __init__(self, directory: Path, ttl: float = 6 * 3600):
        self.directory = Path(directory)
        self.ttl = float(ttl)

    @staticmethod
    def key_for(method: str, url: str, accept: str) -> str:
        return hashlib.sha256(f"{method}\n{url}\n{accept}".encode("utf-8")).hexdigest()

    def _paths(self, key: str) -> tuple[Path, Path]:
        return self.directory / f"{key}.body", self.directory / f"{key}.meta.json"

    def get(self, key: str, ttl: Optional[float] = None) -> Optional[HttpResponse]:
        body_path, meta_path = self._paths(key)
        if not body_path.exists() or not meta_path.exists():
            return None
        try:
            meta = json.loads(meta_path.read_text("utf-8"))
        except (OSError, ValueError):
            return None
        max_age = self.ttl if ttl is None else ttl
        if time.time() - float(meta.get("fetched_at", 0)) > max_age:
            return None
        try:
            body = body_path.read_bytes()
        except OSError:
            return None
        return HttpResponse(
            status=200,
            headers=meta.get("headers", {}),
            body=body,
            url=meta.get("url", ""),
            from_cache=True,
            fetched_at=float(meta.get("fetched_at", 0)),
        )

    def put(self, key: str, response: HttpResponse) -> None:
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            body_path, meta_path = self._paths(key)
            tmp = body_path.with_suffix(".tmp")
            tmp.write_bytes(response.body)
            os.replace(tmp, body_path)
            meta_path.write_text(
                json.dumps({"url": response.url, "headers": response.headers, "fetched_at": response.fetched_at}),
                "utf-8",
            )
        except OSError as exc:  # the cache is best-effort
            log.debug("cache write failed: %s", exc)

    def clear(self) -> int:
        count = 0
        if not self.directory.exists():
            return 0
        for p in self.directory.iterdir():
            if p.suffix in (".body", ".json", ".tmp"):
                try:
                    p.unlink()
                    count += 1
                except OSError:
                    pass
        return count

    def stats(self) -> dict[str, Any]:
        files = list(self.directory.glob("*.body")) if self.directory.exists() else []
        return {
            "directory": str(self.directory),
            "entries": len(files),
            "bytes": sum(p.stat().st_size for p in files),
            "ttl_seconds": self.ttl,
        }


class HttpClient:
    """GET/HEAD/POST with retries. ``cache`` applies to GET requests only."""

    def __init__(
        self,
        *,
        timeout: float = 60.0,
        retries: int = 4,
        backoff: float = 1.5,
        user_agent: str = DEFAULT_USER_AGENT,
        cache: Optional[DiskCache] = None,
        default_headers: Optional[Mapping[str, str]] = None,
    ):
        self.timeout = timeout
        self.retries = max(0, int(retries))
        self.backoff = backoff
        self.user_agent = user_agent
        self.cache = cache
        self.default_headers = dict(default_headers or {})
        self.requests_made = 0

    # -- public helpers -----------------------------------------------------
    def get(self, url: str, **kw: Any) -> HttpResponse:
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw: Any) -> HttpResponse:
        kw.setdefault("use_cache", False)
        return self.request("HEAD", url, **kw)

    def post(self, url: str, data: Mapping[str, str] | bytes, **kw: Any) -> HttpResponse:
        kw.setdefault("use_cache", False)
        return self.request("POST", url, data=data, **kw)

    def stream(
        self, url: str, *, headers: Optional[Mapping[str, str]] = None, chunk_size: int = 1 << 20
    ) -> Iterable[bytes]:
        """Yield the body of ``url`` in chunks (never cached, never retried mid-stream)."""
        req = urllib.request.Request(url, headers=self._headers(headers, None), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                while True:
                    chunk = resp.read(chunk_size)
                    if not chunk:
                        break
                    yield chunk
        except urllib.error.HTTPError as exc:
            raise HttpError(f"HTTP {exc.code} for GET {url}", status=exc.code, url=url) from None
        except (urllib.error.URLError, OSError) as exc:
            raise HttpError(f"{type(exc).__name__} for GET {url}: {exc}", url=url) from exc

    # -- core ---------------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        data: Mapping[str, str] | bytes | None = None,
        headers: Optional[Mapping[str, str]] = None,
        accept: Optional[str] = None,
        use_cache: bool = True,
        cache_ttl: Optional[float] = None,
        ok_statuses: Iterable[int] = (),
    ) -> HttpResponse:
        if params:
            query = urllib.parse.urlencode(
                {k: v for k, v in params.items() if v is not None}, quote_via=urllib.parse.quote
            )
            url = f"{url}{'&' if '?' in url else '?'}{query}"
        hdrs = self._headers(headers, accept)
        cache_key = None
        if method == "GET" and use_cache and self.cache is not None:
            cache_key = DiskCache.key_for(method, url, hdrs.get("Accept", ""))
            cached = self.cache.get(cache_key, cache_ttl)
            if cached is not None:
                log.debug("cache hit %s", url)
                return cached

        body: Optional[bytes] = None
        if data is not None:
            if isinstance(data, (bytes, bytearray)):
                body = bytes(data)
            else:
                body = urllib.parse.urlencode(data).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")

        ok = set(ok_statuses)
        attempt = 0
        while True:
            attempt += 1
            self.requests_made += 1
            req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
            log.debug("%s %s (attempt %d)", method, url, attempt)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = b"" if method == "HEAD" else resp.read()
                    response = HttpResponse(
                        status=resp.status, headers=_lower(resp.headers.items()), body=raw, url=resp.geturl()
                    )
            except urllib.error.HTTPError as exc:
                raw = b""
                try:
                    raw = exc.read()
                except Exception:
                    pass
                if exc.code in ok:
                    return HttpResponse(status=exc.code, headers=_lower(exc.headers.items()), body=raw, url=url)
                if exc.code in RETRY_STATUSES and attempt <= self.retries:
                    self._sleep(attempt, exc.headers.get("Retry-After"))
                    continue
                raise HttpError(
                    f"HTTP {exc.code} for {method} {url}: {raw[:200].decode('utf-8', 'replace')}",
                    status=exc.code,
                    url=url,
                    body=raw,
                ) from None
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
                if attempt <= self.retries:
                    self._sleep(attempt, None)
                    continue
                raise HttpError(f"{type(exc).__name__} for {method} {url}: {exc}", url=url) from exc

            if cache_key is not None and response.status == 200:
                self.cache.put(cache_key, response)
            return response

    def _headers(self, headers: Optional[Mapping[str, str]], accept: Optional[str]) -> dict[str, str]:
        hdrs = {"User-Agent": self.user_agent, **self.default_headers}
        if accept:
            hdrs["Accept"] = accept
        if headers:
            hdrs.update(headers)
        return hdrs

    def _sleep(self, attempt: int, retry_after: Optional[str]) -> None:
        delay = self.backoff**attempt
        if retry_after:
            try:
                delay = max(delay, float(retry_after))
            except ValueError:
                pass
        delay = min(delay, 60.0)
        log.info("retrying in %.1fs (attempt %d)", delay, attempt)
        time.sleep(delay)


def _lower(items: Iterable[tuple[str, str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in items:
        out[k.lower()] = v
    return out
