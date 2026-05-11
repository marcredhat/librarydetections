"""
SentinelOne Management Console API client.

Loads credentials (in priority order, highest wins):
  1. Environment variables: S1_CONSOLE_URL, S1_CONSOLE_API_TOKEN
  2. $COWORK_WORKSPACE/.sentinelone/credentials.json
  3. Auto-discovered <workspace>/.sentinelone/credentials.json
  4. $CLAUDE_CONFIG_DIR/sentinelone/credentials.json
  5. ~/.claude/sentinelone/credentials.json
  6. ~/.config/sentinelone/credentials.json
  7. <skill>/config.json

Usage:
    from s1_client import S1Client
    c = S1Client()
    r = c.get("/web/api/v2.1/agents", params={"limit": 50})
"""

from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter


SKILL_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = SKILL_DIR / "config.json"
HOME_CREDS_PATH = Path.home() / ".config" / "sentinelone" / "credentials.json"
DOTCLAUDE_CREDS_PATH = Path.home() / ".claude" / "sentinelone" / "credentials.json"
_CLAUDE_CONFIG_DIR = os.environ.get("CLAUDE_CONFIG_DIR", "")
PLUGIN_CREDS_PATH = (Path(_CLAUDE_CONFIG_DIR) / "sentinelone" / "credentials.json"
                     if _CLAUDE_CONFIG_DIR else None)

_WORKSPACE_CREDS_RELS = (
    Path(".sentinelone") / "credentials.json",
    Path(".claude") / "sentinelone" / "credentials.json",
)
_MNT_SKIP = frozenset({".claude", ".auto-memory", ".remote-plugins", "outputs", "uploads"})

_CACHEABLE_PATHS = (
    "/web/api/v2.1/accounts",
    "/web/api/v2.1/sites",
    "/web/api/v2.1/groups",
    "/web/api/v2.1/system/info",
    "/web/api/v2.1/system/status",
    "/web/api/v2.1/users",
    "/web/api/v2.1/rbac/roles",
    "/web/api/v2.1/filters",
    "/web/api/v2.1/service-users",
    "/web/api/v2.1/tags",
)

_warned_legacy_url = False
_warned_legacy_token = False


def _walk_up_for_workspace_creds() -> Optional[Path]:
    explicit = os.environ.get("COWORK_WORKSPACE", "").strip()
    if explicit:
        explicit_path = Path(explicit)
        for rel in _WORKSPACE_CREDS_RELS:
            candidate = explicit_path / rel
            if candidate.is_file():
                return candidate

    try:
        cwd = Path.cwd().resolve()
    except (OSError, RuntimeError):
        cwd = None
    if cwd is not None:
        for i, parent in enumerate([cwd, *cwd.parents]):
            if i >= 20:
                break
            for rel in _WORKSPACE_CREDS_RELS:
                candidate = parent / rel
                if candidate.is_file():
                    return candidate

    home_mnt = Path.home() / "mnt"
    if home_mnt.is_dir():
        try:
            entries = sorted(home_mnt.iterdir())
        except OSError:
            entries = []
        for entry in entries:
            if not entry.is_dir() or entry.name in _MNT_SKIP:
                continue
            for rel in _WORKSPACE_CREDS_RELS:
                candidate = entry / rel
                if candidate.is_file():
                    return candidate
    return None


def _apply_s1_keys(creds: Dict[str, Any], cfg: Dict[str, Any], source: str) -> None:
    global _warned_legacy_url, _warned_legacy_token
    url = creds.get("S1_CONSOLE_URL") or creds.get("S1_BASE_URL")
    if url:
        cfg["base_url"] = url
        if (not creds.get("S1_CONSOLE_URL")) and creds.get("S1_BASE_URL") and not _warned_legacy_url:
            import warnings as _w
            _w.warn(f"{source}: S1_BASE_URL is deprecated, rename to S1_CONSOLE_URL",
                    DeprecationWarning, stacklevel=2)
            _warned_legacy_url = True
    token = (creds.get("S1_CONSOLE_API_TOKEN") or creds.get("S1_API_TOKEN")
             or creds.get("SDL_CONSOLE_API_TOKEN"))
    if token:
        cfg["api_token"] = token
        if not creds.get("S1_CONSOLE_API_TOKEN") and not _warned_legacy_token:
            legacy_name = "S1_API_TOKEN" if creds.get("S1_API_TOKEN") else "SDL_CONSOLE_API_TOKEN"
            import warnings as _w
            _w.warn(f"{source}: {legacy_name} is deprecated, rename to S1_CONSOLE_API_TOKEN",
                    DeprecationWarning, stacklevel=2)
            _warned_legacy_token = True
    sscope = creds.get("S1_CONSOLE_API_TOKEN_SINGLE_SCOPE") or creds.get("S1_API_TOKEN_SINGLE_SCOPE")
    if sscope:
        cfg["api_token_single_scope"] = sscope
    hec_url = (creds.get("S1_HEC_INGEST_URL") or creds.get("S1_UAM_ALERT_INTERFACE_URL")
               or creds.get("uam_alert_interface_url"))
    if hec_url:
        cfg["hec_ingest_url"] = hec_url
        cfg["uam_alert_interface_url"] = hec_url


class S1APIError(RuntimeError):
    def __init__(self, status: int, message: str, body: Any = None):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.body = body


def _load_config() -> Dict[str, Any]:
    cfg: Dict[str, Any] = {}
    if CONFIG_PATH.exists():
        try:
            cfg = json.loads(CONFIG_PATH.read_text())
        except json.JSONDecodeError as e:
            raise RuntimeError(f"config.json is not valid JSON: {e}")

    file_layers: List[Tuple[Path, str]] = []
    if HOME_CREDS_PATH.exists():
        file_layers.append((HOME_CREDS_PATH, "~/.config/sentinelone/credentials.json"))
    if DOTCLAUDE_CREDS_PATH.exists():
        file_layers.append((DOTCLAUDE_CREDS_PATH, "~/.claude/sentinelone/credentials.json"))
    if PLUGIN_CREDS_PATH and PLUGIN_CREDS_PATH.exists():
        file_layers.append((PLUGIN_CREDS_PATH, "$CLAUDE_CONFIG_DIR/sentinelone/credentials.json"))
    workspace_creds = _walk_up_for_workspace_creds()
    if workspace_creds is not None:
        file_layers.append((workspace_creds, str(workspace_creds)))

    for path, label in file_layers:
        try:
            creds = json.loads(path.read_text())
        except json.JSONDecodeError as e:
            raise RuntimeError(f"{path} is not valid JSON: {e}")
        _apply_s1_keys(creds, cfg, label)

    env_url = os.environ.get("S1_CONSOLE_URL") or os.environ.get("S1_BASE_URL")
    if env_url:
        cfg["base_url"] = env_url
    env_token = (os.environ.get("S1_CONSOLE_API_TOKEN") or os.environ.get("S1_API_TOKEN")
                 or os.environ.get("SDL_CONSOLE_API_TOKEN"))
    if env_token:
        cfg["api_token"] = env_token
    env_sscope = (os.environ.get("S1_CONSOLE_API_TOKEN_SINGLE_SCOPE")
                  or os.environ.get("S1_API_TOKEN_SINGLE_SCOPE"))
    if env_sscope:
        cfg["api_token_single_scope"] = env_sscope
    env_hec_url = os.environ.get("S1_HEC_INGEST_URL") or os.environ.get("S1_UAM_ALERT_INTERFACE_URL")
    if env_hec_url:
        cfg["hec_ingest_url"] = env_hec_url
        cfg["uam_alert_interface_url"] = env_hec_url
    if os.environ.get("S1_VERIFY_TLS"):
        cfg["verify_tls"] = os.environ["S1_VERIFY_TLS"].lower() not in ("0", "false", "no")
    if os.environ.get("S1_CACHE_TTL"):
        try:
            cfg["cache_ttl"] = float(os.environ["S1_CACHE_TTL"])
        except ValueError:
            pass
    return cfg


class S1Client:
    def __init__(
        self,
        base_url: Optional[str] = None,
        api_token: Optional[str] = None,
        verify_tls: Optional[bool] = None,
        timeout: Optional[float] = None,
        pool_maxsize: int = 32,
        cache_ttl: Optional[float] = None,
        token_kind: str = "default",
    ):
        cfg = _load_config()
        self.base_url = (base_url or cfg.get("base_url") or "").rstrip("/")

        cfg_default = cfg.get("api_token") or ""
        cfg_single = cfg.get("api_token_single_scope") or ""
        if token_kind == "single_scope":
            token_from_cfg = cfg_single or cfg_default
            self.token_kind_effective = (
                "single_scope" if cfg_single else
                ("default_fallback" if cfg_default else "none")
            )
        else:
            token_from_cfg = cfg_default or cfg_single
            self.token_kind_effective = (
                "default" if cfg_default else
                ("single_scope_fallback" if cfg_single else "none")
            )
        if api_token:
            self.token_kind_effective = "explicit"
        self.api_token = api_token or token_from_cfg
        self.verify_tls = cfg.get("verify_tls", True) if verify_tls is None else verify_tls
        self.timeout = timeout or cfg.get("timeout_seconds", 30)
        self.cache_ttl = cache_ttl if cache_ttl is not None else cfg.get("cache_ttl", 0)

        if not self.base_url or "REPLACE-ME" in self.base_url:
            raise RuntimeError(
                "S1 console URL is not set. Add S1_CONSOLE_URL to credentials.json "
                "or export S1_CONSOLE_URL."
            )
        if not self.api_token or "REPLACE" in self.api_token:
            raise RuntimeError(
                "S1 api_token is not set. Add S1_CONSOLE_API_TOKEN to credentials.json "
                "or export S1_CONSOLE_API_TOKEN."
            )

        self.session = requests.Session()
        adapter = HTTPAdapter(pool_connections=pool_maxsize, pool_maxsize=pool_maxsize, pool_block=False)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        self.session.headers.update({
            "Authorization": f"ApiToken {self.api_token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "s1-mgmt-api-skill/1.1",
        })
        self._cache: Dict[Tuple[str, Tuple], Tuple[float, Dict[str, Any]]] = {}
        self._cache_lock = threading.Lock()

    def _cache_key(self, path: str, params: Optional[Dict[str, Any]]):
        return (path, tuple(sorted((params or {}).items())))

    def _is_cacheable(self, method: str, path: str) -> bool:
        if self.cache_ttl <= 0 or method != "GET":
            return False
        return any(path.startswith(p) for p in _CACHEABLE_PATHS)

    def request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Any] = None,
        retries: int = 3,
    ) -> Dict[str, Any]:
        if not path.startswith("/"):
            path = "/" + path

        if self._is_cacheable(method, path):
            key = self._cache_key(path, params)
            with self._cache_lock:
                entry = self._cache.get(key)
                if entry and entry[0] > time.time():
                    return entry[1]

        url = self.base_url + path
        attempt = 0
        while True:
            attempt += 1
            resp = self.session.request(
                method.upper(), url, params=params, json=json_body,
                timeout=self.timeout, verify=self.verify_tls,
            )
            if resp.status_code < 400:
                if resp.content:
                    try:
                        body = resp.json()
                    except ValueError:
                        body = {"_raw": resp.text}
                else:
                    body = {}
                if self._is_cacheable(method, path):
                    key = self._cache_key(path, params)
                    with self._cache_lock:
                        self._cache[key] = (time.time() + self.cache_ttl, body)
                return body
            retryable = resp.status_code == 429 or 500 <= resp.status_code < 600
            if retryable and attempt <= retries:
                wait = min(2 ** attempt, 30)
                retry_after = resp.headers.get("Retry-After")
                if retry_after and retry_after.isdigit():
                    wait = int(retry_after)
                time.sleep(wait)
                continue
            try:
                body = resp.json()
                msg = ((body.get("errors") or [{}])[0].get("detail")
                       or body.get("detail") or resp.text[:500])
            except Exception:
                body = resp.text
                msg = resp.text[:500]
            raise S1APIError(resp.status_code, msg, body)

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.request("GET", path, params=params)

    def post(self, path: str, json_body: Any = None, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.request("POST", path, params=params, json_body=json_body)

    def put(self, path: str, json_body: Any = None, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.request("PUT", path, params=params, json_body=json_body)

    def delete(self, path: str, params: Optional[Dict[str, Any]] = None, json_body: Any = None) -> Dict[str, Any]:
        return self.request("DELETE", path, params=params, json_body=json_body)

    def paginate(
        self,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        max_pages: Optional[int] = None,
    ) -> Iterator[Dict[str, Any]]:
        params = dict(params or {})
        pages = 0
        while True:
            resp = self.get(path, params=params)
            yield resp
            pages += 1
            if max_pages and pages >= max_pages:
                return
            pag = resp.get("pagination") or {}
            nxt = pag.get("nextCursor")
            if not nxt:
                return
            params["cursor"] = nxt

    def iter_items(
        self,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        max_items: Optional[int] = None,
    ) -> Iterator[Dict[str, Any]]:
        count = 0
        for page in self.paginate(path, params=params):
            for item in page.get("data", []) or []:
                yield item
                count += 1
                if max_items and count >= max_items:
                    return

    def get_many(
        self,
        calls: Iterable[Tuple[str, Optional[Dict[str, Any]]]],
        max_workers: int = 8,
        on_error: Optional[Callable[[str, Dict[str, Any], Exception], None]] = None,
        retries: int = 3,
    ) -> List[Dict[str, Any]]:
        calls = list(calls)
        results: List[Optional[Dict[str, Any]]] = [None] * len(calls)

        def _one(i: int, path: str, params: Optional[Dict[str, Any]]):
            t0 = time.time()
            try:
                body = self.request("GET", path, params=params, retries=retries)
                return i, {"path": path, "params": params, "ok": True, "status": 200,
                           "data": body, "error": None, "elapsed_ms": (time.time() - t0) * 1000.0}
            except S1APIError as e:
                out = {"path": path, "params": params, "ok": False, "status": e.status,
                       "data": None, "error": str(e), "elapsed_ms": (time.time() - t0) * 1000.0}
                if on_error:
                    try:
                        on_error(path, params or {}, e)
                    except Exception:
                        pass
                return i, out
            except Exception as e:
                out = {"path": path, "params": params, "ok": False, "status": None,
                       "data": None, "error": f"{type(e).__name__}: {e}",
                       "elapsed_ms": (time.time() - t0) * 1000.0}
                if on_error:
                    try:
                        on_error(path, params or {}, e)
                    except Exception:
                        pass
                return i, out

        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futs = [ex.submit(_one, i, p, q) for i, (p, q) in enumerate(calls)]
            for f in as_completed(futs):
                i, r = f.result()
                results[i] = r
        return results


if __name__ == "__main__":
    c = S1Client(cache_ttl=60)
    r = c.get("/web/api/v2.1/accounts", params={"limit": 5})
    print("accounts page:", len(r.get("data", []) or []))
