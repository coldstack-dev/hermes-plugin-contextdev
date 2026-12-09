"""Context.dev web search + content extraction provider for Hermes Agent v1.0+.

Supports:
- Keyless access on ``POST /v1/web/search`` and ``POST /v1/web/scrape`` when
  selected as the Hermes web backend (``CONTEXT_DEV_API_KEY`` unset or empty).
- Full authenticated access when ``CONTEXT_DEV_API_KEY`` is set.
- Zero mandatory third-party dependencies (Python standard library only).
"""

from __future__ import annotations

import abc
import ipaddress
import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any, Callable

logger = logging.getLogger(__name__)

DEFAULT_BASE_URL = "https://api.context.dev/v1"
DEFAULT_TIMEOUT_SECONDS = 30.0
SEARCH_LIMIT_MIN = 1
SEARCH_LIMIT_MAX = 20
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_UNSAFE_REDIRECT_MSG = "Blocked: URL targets a private or internal network address"

try:
    from agent.web_search_provider import (  # type: ignore[import-not-found]
        WebSearchProvider as _HermesWebSearchProvider,
    )
except ImportError:

    class _HermesWebSearchProvider(abc.ABC):  # type: ignore[no-redef]
        """Minimal standalone fallback ABC matching Hermes Agent v1.0 WebSearchProvider."""

        @property
        @abc.abstractmethod
        def name(self) -> str:
            raise NotImplementedError

        @property
        def display_name(self) -> str:
            return self.name

        @abc.abstractmethod
        def is_available(self) -> bool:
            raise NotImplementedError

        def supports_search(self) -> bool:
            return True

        def is_keyless_available(self) -> bool:
            return False

        def supports_extract(self) -> bool:
            return False

        def get_setup_schema(self) -> dict[str, Any]:
            return {"name": self.display_name, "badge": "", "tag": "", "env_vars": []}

        def search(self, query: str, limit: int = 5) -> dict[str, Any]:
            raise NotImplementedError

        def extract(self, urls: list[str], **kwargs: Any) -> list[dict[str, Any]]:
            raise NotImplementedError


def _get_provider_env(env_name: str) -> str:
    """Resolve an env var safely under both multiplexed and single-profile Hermes modes.

    In multiplexed mode, delegates directly to ``agent.secret_scope.get_secret`` and
    preserves ``UnscopedSecretError`` (never failing open to process ``os.environ``).
    In single-profile mode, uses ``agent.web_search_provider.get_provider_env``,
    falling back to ``os.getenv`` only when Hermes core is not installed.
    """
    try:
        from agent.secret_scope import (  # type: ignore[import-not-found]
            get_secret,
            is_multiplex_active,
        )

        if is_multiplex_active():
            return str(get_secret(env_name) or "").strip()
    except ImportError:
        pass

    try:
        from agent.web_search_provider import (
            get_provider_env as hermes_get_provider_env,
        )

        return str(hermes_get_provider_env(env_name) or "").strip()
    except ImportError:
        return os.getenv(env_name, "").strip()


def _is_interrupted() -> bool:
    """Check Hermes tool interruption state (v1.0 ``tools.interrupt`` or ``tools.context``)."""
    try:
        from tools.interrupt import is_interrupted as interrupt_fn  # type: ignore[import-not-found]

        return bool(interrupt_fn())
    except ImportError:
        pass
    try:
        from tools.context import is_interrupted as context_interrupt_fn  # type: ignore[import-not-found]

        return bool(context_interrupt_fn())
    except ImportError:
        return False


def _check_website_policy(url: str) -> dict[str, Any] | None:
    """Delegate to Hermes ``tools.website_policy.check_website_access`` when available."""
    try:
        from tools.website_policy import check_website_access  # type: ignore[import-not-found]
    except ImportError:
        return None
    blocked = check_website_access(url)
    return blocked if isinstance(blocked, dict) else None


def _is_safe_url(url: str) -> bool:
    """Delegate to Hermes ``utils.url_safety`` or ``tools.url_safety``, with literal-IP fallback."""
    for mod_name in ("utils.url_safety", "tools.url_safety"):
        try:
            mod = __import__(mod_name, fromlist=["is_safe_url"])
            fn = getattr(mod, "is_safe_url", None)
            if callable(fn):
                return bool(fn(url))
        except ImportError:
            continue
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _has_control_or_whitespace(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_http_url(
    raw_url: str,
    *,
    label: str,
    require_https: bool = False,
    forbid_query_or_fragment: bool = False,
) -> str:
    """Validate an http(s) URL without echoing raw URLs or credentials in error messages."""
    if _has_control_chars(raw_url):
        raise ValueError(f"Invalid {label}: must be a valid http(s) URL without control characters or whitespace")
    cleaned = raw_url.strip()
    if not cleaned or _has_control_or_whitespace(cleaned):
        raise ValueError(f"Invalid {label}: must be a valid http(s) URL without control characters or whitespace")
    if forbid_query_or_fragment and ("?" in cleaned or "#" in cleaned):
        raise ValueError(f"Invalid {label}: query strings and fragments are not allowed")
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid {label}: malformed URL") from exc
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES or not parsed.hostname:
        raise ValueError(f"Invalid {label}: must be an http(s) URL with a host")
    if require_https and scheme != "https":
        raise ValueError(f"Invalid {label}: HTTPS is required when sending an API key")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Invalid {label}: embedded credentials are not allowed")
    if forbid_query_or_fragment and (parsed.query or parsed.fragment):
        raise ValueError(f"Invalid {label}: query strings and fragments are not allowed")
    return cleaned


def _safe_url_for_log(raw_url: str) -> str:
    """Strip credentials, query string, and fragment before logging a URL."""
    try:
        parsed = urllib.parse.urlsplit(raw_url.strip())
        if not parsed.scheme or not parsed.hostname:
            return "<invalid-url>"
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
        return f"{parsed.scheme.lower()}://{netloc}{parsed.path or ''}"
    except ValueError:
        return "<invalid-url>"


def _sanitize_urls_in_text(text: str) -> str:
    """Redact credentials, query strings, and fragments from any URLs embedded in log text."""
    return _URL_IN_TEXT_RE.sub(lambda m: _safe_url_for_log(m.group(0)), text)


def _normalized_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _join_api_url(base_url: str, endpoint_path: str) -> str:
    parsed = urllib.parse.urlsplit(base_url)
    base_path = parsed.path.rstrip("/")
    suffix = endpoint_path if endpoint_path.startswith("/") else f"/{endpoint_path}"
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, f"{base_path}{suffix}", "", ""))


def _origin_http_error(status: Any, reason: Any = None) -> str | None:
    """Format origin errors to match Hermes ``HTTP <code> from origin`` contract."""
    if isinstance(status, bool) or status is None:
        return None
    if isinstance(status, int):
        code = status
    elif isinstance(status, str):
        stripped = status.strip()
        if not (stripped.isascii() and stripped.isdigit()):
            return None
        try:
            code = int(stripped)
        except ValueError:
            return None
    else:
        return None
    if code < 400 or code >= 600:
        return None
    detail = str(reason or "").strip()
    return f"HTTP {code} from origin: {detail}" if detail else f"HTTP {code} from origin"


def _clamp_limit(limit: Any) -> int:
    if isinstance(limit, bool):
        return 5
    try:
        val = int(limit)
    except (TypeError, ValueError):
        return 5
    return max(SEARCH_LIMIT_MIN, min(SEARCH_LIMIT_MAX, val))


def _sanitize_error_message(message: str, api_key: str) -> str:
    if api_key and api_key in message:
        return message.replace(api_key, "[REDACTED]")
    return message


def _extract_error_detail(
    status: int,
    raw_body: bytes,
    headers: Mapping[str, str],
    *,
    api_key: str = "",
) -> str:
    text = _sanitize_error_message(raw_body.decode("utf-8", errors="replace").strip(), api_key)
    error_code = ""
    msg = ""
    if text:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                raw_code = parsed.get("error_code")
                if isinstance(raw_code, str):
                    error_code = raw_code.strip()
                raw_msg = parsed.get("message") or parsed.get("error")
                if isinstance(raw_msg, list):
                    msg = "; ".join(str(item) for item in raw_msg)
                elif isinstance(raw_msg, dict):
                    inner_code = raw_msg.get("error_code")
                    if not error_code and isinstance(inner_code, str):
                        error_code = inner_code.strip()
                    msg = str(raw_msg.get("message") or raw_msg)
                elif raw_msg is not None:
                    msg = str(raw_msg)
        except (ValueError, TypeError, RecursionError):
            msg = text

    msg = _sanitize_error_message(msg, api_key)

    retry_after = ""
    for k, v in headers.items():
        if k.lower() == "retry-after" and v.strip():
            retry_after = _sanitize_error_message(v.strip(), api_key)
            break

    if status == 429 and error_code == "KEYLESS_LIMIT_REACHED":
        hint = "Set CONTEXT_DEV_API_KEY (https://context.dev) for higher quotas."
        base = msg[:240] if msg else "Keyless rate limit reached."
        suffix = f" Retry-After: {retry_after}." if retry_after else ""
        return f"Context.dev HTTP 429 (KEYLESS_LIMIT_REACHED): {base}{suffix} {hint}"

    parts = [f"Context.dev HTTP {status}"]
    if error_code:
        parts[0] += f" ({error_code})"
    if msg:
        parts.append(msg[:240])
    if retry_after:
        parts.append(f"Retry-After: {retry_after}")
    return ": ".join(parts)


class _StrictSameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject cross-origin, scheme-downgrade, and non-http(s) API redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved_new = urllib.parse.urljoin(req.full_url, newurl)
        parsed_new = urllib.parse.urlsplit(resolved_new)
        if parsed_new.scheme.lower() not in _ALLOWED_SCHEMES or not parsed_new.hostname:
            raise urllib.error.HTTPError(
                resolved_new,
                code,
                f"Refused redirect to unsupported scheme: {parsed_new.scheme!r}",
                headers,
                fp,
            )
        old_origin = _normalized_origin(req.full_url)
        new_origin = _normalized_origin(resolved_new)
        if old_origin[0] == "https" and new_origin[0] != "https":
            raise urllib.error.HTTPError(
                resolved_new,
                code,
                "Refused HTTPS-to-HTTP downgrade redirect",
                headers,
                fp,
            )
        if old_origin != new_origin:
            raise urllib.error.HTTPError(
                resolved_new,
                code,
                "Refused cross-origin API redirect",
                headers,
                fp,
            )
        if code in (307, 308) and req.get_method() == "POST":
            return urllib.request.Request(
                resolved_new,
                data=req.data,
                headers=dict(req.header_items()),
                origin_req_host=req.origin_req_host,
                unverifiable=True,
                method="POST",
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved_new)


_DEFAULT_OPENER = urllib.request.build_opener(_StrictSameOriginRedirectHandler())

RequestFn = Callable[[str, dict[str, Any], dict[str, str], float], tuple[int, bytes, Mapping[str, str]]]


def _default_post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float,
) -> tuple[int, bytes, Mapping[str, str]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with _DEFAULT_OPENER.open(req, timeout=timeout) as resp:
            resp_headers = {k: v for k, v in resp.headers.items()}
            return int(resp.status), resp.read(), resp_headers
    except urllib.error.HTTPError as err:
        err_body = err.read() if err.fp is not None else b""
        err_headers = {k: v for k, v in err.headers.items()} if err.headers is not None else {}
        return int(err.code), err_body, err_headers


def _policy_error_entry(
    url: str,
    error: str,
    *,
    title: str = "",
    raw: bool = False,
    blocked: dict[str, Any] | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "url": url,
        "title": title,
        "content": "",
        "error": error,
    }
    if raw:
        entry["raw_content"] = ""
    if blocked:
        policy_meta = {k: blocked[k] for k in ("host", "rule", "source") if k in blocked}
        if policy_meta:
            entry["blocked_by_policy"] = policy_meta
    return entry


class ContextDevWebSearchProvider(_HermesWebSearchProvider):  # type: ignore[misc]
    """Hermes Agent v1.0 web search & extraction backend powered by Context.dev."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        request_fn: RequestFn | None = None,
    ) -> None:
        self._explicit_base_url = base_url
        self._timeout = max(1.0, float(timeout))
        self._request_fn: RequestFn = request_fn or _default_post_json

    @property
    def name(self) -> str:
        return "contextdev"

    @property
    def display_name(self) -> str:
        return "Context.dev"

    def is_available(self) -> bool:
        """True only when ``CONTEXT_DEV_API_KEY`` is configured (cheap, no network).

        Per Hermes contract, ``is_keyless_available()`` must never make
        ``is_available()`` True so keyed users on other backends are not
        rerouted onto a keyless free tier.
        """
        return bool(_get_provider_env("CONTEXT_DEV_API_KEY"))

    def is_keyless_available(self) -> bool:
        """Context.dev serves ``/web/search`` and ``/web/scrape`` without an API key."""
        return True

    def supports_search(self) -> bool:
        return True

    def supports_extract(self) -> bool:
        return True

    def get_setup_schema(self) -> dict[str, Any]:
        return {
            "name": self.display_name,
            "badge": "Keyless + API Key",
            "tag": (
                "Live web search and clean Markdown extraction powered by Context.dev. "
                "Works keyless when selected; set CONTEXT_DEV_API_KEY for higher quotas."
            ),
            "env_vars": [
                {
                    "key": "CONTEXT_DEV_API_KEY",
                    "prompt": "Context.dev API key (optional — leave blank for keyless tier)",
                    "url": "https://context.dev",
                }
            ],
        }

    def _resolve_base_url(self, *, has_api_key: bool) -> str:
        raw = self._explicit_base_url or _get_provider_env("CONTEXT_DEV_BASE_URL") or DEFAULT_BASE_URL
        return _validate_http_url(
            raw,
            label="CONTEXT_DEV_BASE_URL",
            require_https=has_api_key,
            forbid_query_or_fragment=True,
        )

    def _build_headers(self, api_key: str) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "hermes-plugin-contextdev/0.1.0",
        }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return headers

    def _post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        api_key = _get_provider_env("CONTEXT_DEV_API_KEY")
        base_url = self._resolve_base_url(has_api_key=bool(api_key))
        url = _join_api_url(base_url, path)
        headers = self._build_headers(api_key)
        try:
            status, raw_body, resp_headers = self._request_fn(url, payload, headers, self._timeout)
        except Exception as exc:
            safe_err = _sanitize_error_message(str(exc), api_key)
            raise RuntimeError(f"Context.dev request failed: {safe_err}") from None

        if status < 200 or status >= 300:
            detail = _extract_error_detail(status, raw_body, resp_headers, api_key=api_key)
            raise ValueError(detail)

        try:
            parsed = json.loads(raw_body.decode("utf-8", errors="replace"))
        except (ValueError, TypeError, RecursionError) as exc:
            raise RuntimeError(f"Context.dev returned invalid JSON: {exc}") from None

        if not isinstance(parsed, dict):
            raise RuntimeError("Context.dev returned an unexpected non-object JSON payload")
        return parsed

    def search(self, query: str, limit: int = 5) -> dict[str, Any]:
        """Execute a live web search via Context.dev ``POST /v1/web/search``."""
        if _is_interrupted():
            return {"success": False, "error": "Interrupted"}

        cleaned_query = str(query or "").strip()
        if not cleaned_query:
            return {"success": False, "error": "Search query cannot be empty"}

        clamped_limit = _clamp_limit(limit)
        try:
            data = self._post_json(
                "/web/search",
                {"query": cleaned_query, "numResults": clamped_limit},
            )
        except Exception as exc:
            logger.warning("Context.dev search error: %s", exc)
            return {"success": False, "error": str(exc)}

        raw_items: Any = None
        if "results" in data:
            raw_items = data.get("results")
        elif isinstance(data.get("data"), dict):
            nested = data["data"]
            if "results" in nested:
                raw_items = nested.get("results")
            elif "web" in nested:
                raw_items = nested.get("web")
        elif isinstance(data.get("data"), list):
            raw_items = data["data"]

        if not isinstance(raw_items, list):
            return {"success": False, "error": "Context.dev returned an unexpected search response envelope"}

        web_results: list[dict[str, Any]] = []
        for item in raw_items:
            if len(web_results) >= clamped_limit:
                break
            if not isinstance(item, dict):
                continue
            raw_item_url = item.get("url")
            if not isinstance(raw_item_url, str):
                continue
            try:
                valid_url = _validate_http_url(raw_item_url, label="result URL")
            except ValueError:
                continue
            title = str(item.get("title") or "").strip()
            description = str(
                item.get("snippet") or item.get("description") or item.get("content") or ""
            ).strip()
            web_results.append(
                {
                    "title": title,
                    "url": valid_url,
                    "description": description,
                    "position": len(web_results) + 1,
                }
            )

        return {"success": True, "data": {"web": web_results}}

    def extract(self, urls: list[str], **kwargs: Any) -> list[dict[str, Any]]:
        """Extract clean Markdown from URLs via Context.dev ``POST /v1/web/scrape``.

        Optional ``max_chars`` truncates ``content`` and ``raw_content`` when given a
        positive integer; ``None``, ``0``, or negative values disable truncation.
        """
        max_chars_raw = kwargs.get("max_chars")
        max_chars: int | None = None
        if isinstance(max_chars_raw, int) and not isinstance(max_chars_raw, bool) and max_chars_raw > 0:
            max_chars = max_chars_raw

        results: list[dict[str, Any]] = []
        for raw_url in urls:
            if not isinstance(raw_url, str):
                results.append(
                    {
                        "url": "",
                        "title": "",
                        "content": "",
                        "error": "Invalid URL: expected a string",
                    }
                )
                continue

            if _is_interrupted():
                results.append({"url": raw_url, "title": "", "content": "", "error": "Interrupted"})
                continue

            try:
                clean_url = _validate_http_url(raw_url, label="URL")
            except ValueError as exc:
                results.append({"url": "", "title": "", "content": "", "error": str(exc)})
                continue

            blocked = _check_website_policy(clean_url)
            if blocked is not None:
                logger.info("Blocked Context.dev extract for %s", _safe_url_for_log(clean_url))
                results.append(
                    _policy_error_entry(
                        clean_url,
                        str(blocked.get("message") or "Blocked by website policy"),
                        blocked=blocked,
                    )
                )
                continue

            try:
                data = self._post_json(
                    "/web/scrape",
                    {"url": clean_url, "formats": {"markdown": True}},
                )
            except Exception as exc:
                logger.warning(
                    "Context.dev extract error for %s: %s",
                    _safe_url_for_log(clean_url),
                    _sanitize_urls_in_text(str(exc)),
                )
                results.append({"url": clean_url, "title": "", "content": "", "error": str(exc)})
                continue

            raw_meta = data.get("metadata")
            meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
            title = str(data.get("title") or meta.get("title") or "").strip()
            # Prefer Context.dev's documented top-level `url` (resolved final URL), then metadata fallbacks.
            candidate_urls: list[str] = []
            for raw_cand in (data.get("url"), meta.get("sourceURL"), meta.get("url")):
                if isinstance(raw_cand, str) and raw_cand.strip():
                    cand = raw_cand.strip()
                    if cand not in candidate_urls:
                        candidate_urls.append(cand)
            final_url = candidate_urls[0] if candidate_urls else clean_url

            unsafe_url = next((u for u in candidate_urls if not _is_safe_url(u)), None)
            if unsafe_url is not None:
                logger.info("Blocked redirected Context.dev extract for unsafe URL: %s", _safe_url_for_log(unsafe_url))
                results.append(_policy_error_entry(unsafe_url, _UNSAFE_REDIRECT_MSG, title=title, raw=True))
                continue

            final_blocked: dict[str, Any] | None = None
            blocked_url = final_url
            for u in candidate_urls:
                maybe_blocked = _check_website_policy(u)
                if maybe_blocked is not None:
                    final_blocked = maybe_blocked
                    blocked_url = u
                    break
            if final_blocked is not None:
                logger.info("Blocked redirected Context.dev extract for %s", _safe_url_for_log(blocked_url))
                results.append(
                    _policy_error_entry(
                        blocked_url,
                        str(final_blocked.get("message") or "Blocked by website policy"),
                        title=title,
                        raw=True,
                        blocked=final_blocked,
                    )
                )
                continue

            md_field = data.get("markdown")
            status_code = meta.get("statusCode") or meta.get("status_code") or data.get("statusCode")
            origin_err = _origin_http_error(status_code)

            if isinstance(md_field, dict) and md_field.get("success") is False:
                api_key = _get_provider_env("CONTEXT_DEV_API_KEY")
                err_code = _sanitize_error_message(str(md_field.get("error_code") or "").strip(), api_key)
                err_msg = _sanitize_error_message(str(md_field.get("message") or "").strip(), api_key)
                if origin_err is not None:
                    failure_text = origin_err
                elif err_code and err_msg:
                    failure_text = f"Context.dev scrape failed ({err_code}): {err_msg[:240]}"
                elif err_code or err_msg:
                    failure_text = f"Context.dev scrape failed: {(err_code or err_msg)[:240]}"
                else:
                    failure_text = "Context.dev scrape failed"
                results.append(
                    {
                        "url": clean_url,
                        "title": title,
                        "content": "",
                        "raw_content": "",
                        "metadata": {"sourceURL": final_url, "title": title},
                        "error": failure_text,
                    }
                )
                continue

            if isinstance(md_field, dict):
                content = str(md_field.get("data") or md_field.get("content") or "")
            elif isinstance(md_field, str):
                content = md_field
            else:
                content = str(data.get("content") or "")

            if max_chars is not None and len(content) > max_chars:
                content = content[:max_chars]

            entry: dict[str, Any] = {
                "url": clean_url,
                "title": title,
                "content": content,
                "raw_content": content,
                "metadata": {"sourceURL": final_url, "title": title},
            }
            if origin_err is not None:
                entry["error"] = origin_err

            results.append(entry)

        return results
