from __future__ import annotations

import importlib.util
import io
import json
import logging
import sys
import types
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent


def _load_plugin_package() -> Any:
    """Load the plugin directory as a real package matching Hermes Agent plugin loading."""
    pkg_name = "web_contextdev_pkg"
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        PLUGIN_ROOT / "__init__.py",
        submodule_search_locations=[str(PLUGIN_ROOT)],
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = mod
    spec.loader.exec_module(mod)
    return mod


pkg = _load_plugin_package()
provider_mod = sys.modules["web_contextdev_pkg.provider"]
ContextDevWebSearchProvider = pkg.ContextDevWebSearchProvider


class _FakePluginContext:
    def __init__(self) -> None:
        self.providers: list[Any] = []

    def register_web_search_provider(self, provider: Any) -> None:
        self.providers.append(provider)


def _parse_simple_yaml(path: Path) -> dict[str, Any]:
    """Parse simple key/value + list YAML manifests without external dependencies."""
    data: dict[str, Any] = {}
    current_list_key: str | None = None
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("- ") and current_list_key is not None:
            data[current_list_key].append(line[2:].strip().strip('"').strip("'"))
            continue
        current_list_key = None
        if ":" in line:
            k, v = line.split(":", 1)
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if val == "":
                data[key] = []
                current_list_key = key
            else:
                data[key] = val
    return data


class TestManifestRegistrationAndScope:
    def test_plugin_yaml_parsed_contract(self) -> None:
        manifest = _parse_simple_yaml(PLUGIN_ROOT / "plugin.yaml")
        assert manifest["name"] == "web-contextdev"
        assert manifest["kind"] == "backend"
        assert manifest["license"] == "Apache-2.0"
        assert manifest["provides_web_providers"] == ["contextdev"]

    def test_register_attaches_contextdev_provider(self) -> None:
        ctx = _FakePluginContext()
        pkg.register(ctx)
        assert len(ctx.providers) == 1
        prov = ctx.providers[0]
        assert isinstance(prov, ContextDevWebSearchProvider)
        assert prov.name == "contextdev"
        assert prov.display_name == "Context.dev"
        assert prov.supports_search() is True
        assert prov.supports_extract() is True
        assert prov.is_keyless_available() is True

    def test_is_available_reflects_api_key_not_keyless(self, monkeypatch: pytest.MonkeyPatch) -> None:
        prov = ContextDevWebSearchProvider()
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)
        assert prov.is_available() is False
        assert prov.is_keyless_available() is True

        monkeypatch.setenv("CONTEXT_DEV_API_KEY", "   ")
        assert prov.is_available() is False

        monkeypatch.setenv("CONTEXT_DEV_API_KEY", "ctxt_live_test_123")
        assert prov.is_available() is True

    def test_multiplexed_unscoped_secret_refusal_never_falls_back_to_os_env(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CONTEXT_DEV_API_KEY", "ctxt_process_secret")
        monkeypatch.setenv("CONTEXT_DEV_BASE_URL", "https://process.gateway.example/v1")

        class _UnscopedSecretError(RuntimeError):
            pass

        fake_agent = types.ModuleType("agent")
        fake_secret_scope = types.ModuleType("agent.secret_scope")
        fake_secret_scope.UnscopedSecretError = _UnscopedSecretError  # type: ignore[attr-defined]
        fake_secret_scope.is_multiplex_active = lambda: True  # type: ignore[attr-defined]

        def _refuse(name: str) -> str:
            raise _UnscopedSecretError(f"Unscoped lookup refused: {name}")

        fake_secret_scope.get_secret = _refuse  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "agent", fake_agent)
        monkeypatch.setitem(sys.modules, "agent.secret_scope", fake_secret_scope)

        prov = ContextDevWebSearchProvider()
        with pytest.raises(_UnscopedSecretError):
            prov.is_available()

        res = prov.search("test")
        assert res["success"] is False
        assert "Unscoped lookup refused" in res["error"]
        assert "ctxt_process_secret" not in res["error"]

    def test_setup_schema_has_hermes_picker_fields(self) -> None:
        schema = ContextDevWebSearchProvider().get_setup_schema()
        assert schema["name"] == "Context.dev"
        assert schema["env_vars"][0]["key"] == "CONTEXT_DEV_API_KEY"
        assert schema["env_vars"][0]["url"] == "https://context.dev"


class TestTransportSecurityAndErrors:
    def test_authenticated_request_requires_https_gateway(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("CONTEXT_DEV_API_KEY", "ctxt_secret_key")
        monkeypatch.setenv("CONTEXT_DEV_BASE_URL", "http://insecure.gateway.example/v1")
        prov = ContextDevWebSearchProvider()
        res = prov.search("hello")
        assert res["success"] is False
        assert "HTTPS is required" in res["error"]
        assert "insecure.gateway.example" not in res["error"]
        assert "ctxt_secret_key" not in res["error"]

    def test_base_url_rejects_query_fragment_and_embedded_creds(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)
        for bad in (
            "https://api.context.dev/v1?token=secret",
            "https://api.context.dev/v1#frag",
            "https://user:pass@api.context.dev/v1",
            "ftp://bad.example/v1",
        ):
            monkeypatch.setenv("CONTEXT_DEV_BASE_URL", bad)
            res = ContextDevWebSearchProvider().search("hello")
            assert res["success"] is False
            assert "secret" not in res["error"]
            assert "pass" not in res["error"]

    def test_strict_redirect_handler_rejects_cross_origin_and_downgrade_and_normalizes_ports(self) -> None:
        handler = provider_mod._StrictSameOriginRedirectHandler()
        orig_post = urllib.request.Request(
            "https://api.context.dev/v1/web/search",
            data=b'{"query":"hi"}',
            headers={"Authorization": "Bearer secret_token", "Content-Type": "application/json"},
            method="POST",
        )

        # Cross-origin rejected
        with pytest.raises(urllib.error.HTTPError, match="cross-origin"):
            handler.redirect_request(orig_post, None, 307, "Temporary Redirect", {}, "https://evil.example/steal")

        # HTTPS -> HTTP downgrade rejected
        with pytest.raises(urllib.error.HTTPError, match="downgrade"):
            handler.redirect_request(orig_post, None, 307, "Temporary Redirect", {}, "http://api.context.dev/v1/web/search")

        # Unsupported scheme rejected
        with pytest.raises(urllib.error.HTTPError, match="unsupported scheme"):
            handler.redirect_request(orig_post, None, 307, "Temporary Redirect", {}, "file:///etc/passwd")

        # Same-origin with explicit default port :443 allowed
        same_origin = handler.redirect_request(
            orig_post, None, 307, "Temporary Redirect", {}, "https://api.context.dev:443/v1/web/search"
        )
        assert same_origin is not None

    def test_default_post_json_treats_refused_3xx_redirect_as_non_2xx_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)

        def fake_open(_req: urllib.request.Request, timeout: float = 30.0) -> Any:
            raise urllib.error.HTTPError(
                "https://evil.example/steal",
                307,
                "Refused cross-origin API redirect",
                hdrs=None,  # type: ignore[arg-type]
                fp=io.BytesIO(b""),
            )

        monkeypatch.setattr(provider_mod._DEFAULT_OPENER, "open", fake_open)
        prov = ContextDevWebSearchProvider()
        res = prov.search("redirect test")
        assert res["success"] is False
        assert "HTTP 307" in res["error"]

    def test_redacts_api_key_before_clipping_long_error_body(self, monkeypatch: pytest.MonkeyPatch) -> None:
        secret = "ctxt_super_secret_token_tail_999999"
        monkeypatch.setenv("CONTEXT_DEV_API_KEY", secret)
        # Put the secret straddling the 240-char truncation boundary!
        long_msg = ("x" * 225) + secret + ("y" * 50)

        def fake_req(*_args: Any) -> tuple[int, bytes, Mapping[str, str]]:
            return 500, json.dumps({"message": long_msg}).encode("utf-8"), {}

        prov = ContextDevWebSearchProvider(request_fn=fake_req)
        res = prov.search("clip check")
        assert res["success"] is False
        assert secret not in res["error"]
        assert "ctxt_super_secret" not in res["error"]
        assert "[REDACTED]" in res["error"]


class TestSearch:
    def test_keyless_search_sends_num_results_validates_urls_and_numbers_cleanly(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)
        captured: list[tuple[str, dict[str, Any], dict[str, str], float]] = []

        def fake_req(
            url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float
        ) -> tuple[int, bytes, Mapping[str, str]]:
            captured.append((url, payload, headers, timeout))
            body = {
                "results": [
                    "not-a-dict",
                    {"title": "Empty URL", "url": "", "snippet": "drop me"},
                    {"title": "Bad Scheme", "url": "javascript:alert(1)", "snippet": "drop me"},
                    {"title": "Doc 1", "url": "https://a.example", "snippet": "First snippet"},
                    {"title": "Doc 2", "url": "https://b.example", "description": "Second desc"},
                    {"title": "Doc 3", "url": "https://c.example", "content": "Third content"},
                ]
            }
            return 200, json.dumps(body).encode("utf-8"), {}

        prov = ContextDevWebSearchProvider(request_fn=fake_req)
        res = prov.search("hermes agent", limit=2)

        assert res == {
            "success": True,
            "data": {
                "web": [
                    {"title": "Doc 1", "url": "https://a.example", "description": "First snippet", "position": 1},
                    {"title": "Doc 2", "url": "https://b.example", "description": "Second desc", "position": 2},
                ]
            },
        }
        assert captured[0][0] == "https://api.context.dev/v1/web/search"
        assert captured[0][1] == {"query": "hermes agent", "numResults": 2}
        assert "Authorization" not in captured[0][2]

    def test_malformed_search_envelope_returns_error_not_empty_success(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)

        def fake_req(*_args: Any) -> tuple[int, bytes, Mapping[str, str]]:
            return 200, json.dumps({"unexpected": True}).encode("utf-8"), {}

        prov = ContextDevWebSearchProvider(request_fn=fake_req)
        res = prov.search("envelope test")
        assert res["success"] is False
        assert "unexpected search response envelope" in res["error"]

    def test_keyless_429_preserves_retry_after_and_guidance(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)

        def fake_req(*_args: Any) -> tuple[int, bytes, Mapping[str, str]]:
            body = {"error_code": "KEYLESS_LIMIT_REACHED", "message": "Daily quota exhausted."}
            return 429, json.dumps(body).encode("utf-8"), {"Retry-After": "3600"}

        prov = ContextDevWebSearchProvider(request_fn=fake_req)
        res = prov.search("test")
        assert res["success"] is False
        assert "KEYLESS_LIMIT_REACHED" in res["error"]
        assert "Retry-After: 3600" in res["error"]
        assert "CONTEXT_DEV_API_KEY" in res["error"]

    def test_deeply_nested_and_invalid_json_handled_safely(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)

        prov1 = ContextDevWebSearchProvider(
            request_fn=lambda *_a: (200, ("[" * 2000 + "]" * 2000).encode("utf-8"), {})
        )
        res1 = prov1.search("nested")
        assert res1["success"] is False

        prov2 = ContextDevWebSearchProvider(request_fn=lambda *_a: (200, b"<html>not json</html>", {}))
        res2 = prov2.search("bad json")
        assert res2["success"] is False
        assert "invalid JSON" in res2["error"]


class TestExtract:
    def test_extract_handles_markdown_success_false_origin_error_and_malformed_status(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)

        def fake_req(
            _url: str, payload: dict[str, Any], _headers: dict[str, str], _timeout: float
        ) -> tuple[int, bytes, Mapping[str, str]]:
            target = payload["url"]
            if target == "https://timeout.example":
                return (
                    200,
                    json.dumps(
                        {
                            "markdown": {
                                "requested": True,
                                "success": False,
                                "error_code": "REQUEST_TIMEOUT",
                                "message": "Page timed out before markdown was ready",
                            },
                            "metadata": {"title": "", "statusCode": "not-an-int"},
                        }
                    ).encode("utf-8"),
                    {},
                )
            if target == "https://missing.example":
                return (
                    200,
                    json.dumps(
                        {
                            "markdown": {"requested": True, "success": True, "data": "Not Found"},
                            "metadata": {"title": "404", "sourceURL": target, "statusCode": 404},
                        }
                    ).encode("utf-8"),
                    {},
                )
            return (
                200,
                json.dumps(
                    {
                        "markdown": {"requested": True, "success": True, "data": "Hello world from Context.dev"},
                        "metadata": {"title": "Good Page", "sourceURL": target, "statusCode": 200},
                    }
                ).encode("utf-8"),
                {},
            )

        prov = ContextDevWebSearchProvider(request_fn=fake_req)
        rows = prov.extract(
            ["https://timeout.example", "https://missing.example", "https://good.example"],
            max_chars=0,  # 0 disables truncation
        )
        assert len(rows) == 3
        assert "REQUEST_TIMEOUT" in rows[0]["error"]
        assert rows[0]["content"] == ""
        assert rows[1]["error"] == "HTTP 404 from origin"
        assert rows[2]["content"] == "Hello world from Context.dev"
        assert "error" not in rows[2]

        # Negative max_chars also disables truncation; positive truncates both fields
        neg = prov.extract(["https://good.example"], max_chars=-5)
        assert neg[0]["content"] == "Hello world from Context.dev"
        pos = prov.extract(["https://good.example"], max_chars=5)
        assert pos[0]["content"] == "Hello"
        assert pos[0]["raw_content"] == "Hello"

    def test_extract_enforces_hermes_website_policy_and_final_url_safety(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)
        api_calls: list[str] = []

        def fake_policy(url: str) -> dict[str, Any] | None:
            if "blocked.example" in url:
                return {
                    "host": "blocked.example",
                    "rule": "*.blocked.example",
                    "source": "policy.yaml",
                    "message": "Blocked by website policy",
                }
            return None

        def fake_safe(url: str) -> bool:
            return "169.254.169.254" not in url

        monkeypatch.setattr(provider_mod, "_check_website_policy", fake_policy)
        monkeypatch.setattr(provider_mod, "_is_safe_url", fake_safe)

        def fake_req(
            _url: str, payload: dict[str, Any], _headers: dict[str, str], _timeout: float
        ) -> tuple[int, bytes, Mapping[str, str]]:
            target = payload["url"]
            api_calls.append(target)
            if target == "https://redirect-to-internal.example":
                return (
                    200,
                    json.dumps(
                        {
                            "markdown": {"success": True, "data": "secret metadata"},
                            "metadata": {"sourceURL": "http://169.254.169.254/latest/meta-data"},
                        }
                    ).encode("utf-8"),
                    {},
                )
            return (
                200,
                json.dumps(
                    {
                        "markdown": {"success": True, "data": "blocked body"},
                        "metadata": {"sourceURL": "https://blocked.example/final"},
                    }
                ).encode("utf-8"),
                {},
            )

        prov = ContextDevWebSearchProvider(request_fn=fake_req)
        rows = prov.extract(
            [
                "https://blocked.example/start",
                "https://redirect-to-internal.example",
                "https://redirect-to-blocked.example",
            ]
        )
        # First URL blocked BEFORE calling the API
        assert "https://blocked.example/start" not in api_calls
        assert rows[0]["error"] == "Blocked by website policy"
        assert rows[0]["blocked_by_policy"]["host"] == "blocked.example"
        # Second URL blocked on unsafe final URL; body stripped
        assert rows[1]["content"] == ""
        assert "private or internal" in rows[1]["error"]
        # Third URL blocked on final URL policy; body stripped
        assert rows[2]["content"] == ""
        assert rows[2]["blocked_by_policy"]["host"] == "blocked.example"

    def test_extract_rejects_non_string_control_chars_and_sanitizes_logs(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)

        def fail_req(*_args: Any) -> tuple[int, bytes, Mapping[str, str]]:
            return 502, json.dumps({"message": "Upstream error"}).encode("utf-8"), {}

        prov = ContextDevWebSearchProvider(request_fn=fail_req)
        with caplog.at_level(logging.WARNING):
            rows = prov.extract(
                [
                    123,
                    "https://good.example/path?token=super_secret_query",
                    "https://bad.example/line\nbreak",
                    "https://bad.example/with space",
                ]
            )
        assert rows[0]["error"] == "Invalid URL: expected a string"
        assert "HTTP 502" in rows[1]["error"]
        assert "control characters or whitespace" in rows[2]["error"]
        assert "control characters or whitespace" in rows[3]["error"]
        assert "super_secret_query" not in caplog.text

    def test_interruption_uses_tools_interrupt_module(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake_tools = types.ModuleType("tools")
        fake_interrupt = types.ModuleType("tools.interrupt")
        fake_interrupt.is_interrupted = lambda: True  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "tools", fake_tools)
        monkeypatch.setitem(sys.modules, "tools.interrupt", fake_interrupt)

        called = False

        def fake_req(*_args: Any) -> tuple[int, bytes, Mapping[str, str]]:
            nonlocal called
            called = True
            return 200, b"{}", {}

        prov = ContextDevWebSearchProvider(request_fn=fake_req)
        assert prov.search("q") == {"success": False, "error": "Interrupted"}
        assert prov.extract(["https://example.com"]) == [
            {"url": "https://example.com", "title": "", "content": "", "error": "Interrupted"}
        ]
        assert called is False

    def test_round2_regressions_url_safety_import_secret_scrub_unicode_status_and_bare_delimiters(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        # 1. Real tools.url_safety import + top-level `url` checked before metadata
        fake_tools = types.ModuleType("tools")
        fake_safety = types.ModuleType("tools.url_safety")
        fake_safety.is_safe_url = lambda u: "127.0.0.1" not in u  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "tools", fake_tools)
        monkeypatch.setitem(sys.modules, "tools.url_safety", fake_safety)
        monkeypatch.delenv("CONTEXT_DEV_API_KEY", raising=False)

        def loopback_req(*_args: Any) -> tuple[int, bytes, Mapping[str, str]]:
            return (
                200,
                json.dumps(
                    {
                        "url": "http://127.0.0.1/admin",
                        "markdown": {"success": True, "data": "secret internal page"},
                        "metadata": {"sourceURL": "https://public.example", "statusCode": "²"},
                    }
                ).encode("utf-8"),
                {},
            )

        rows_loopback = ContextDevWebSearchProvider(request_fn=loopback_req).extract(["https://public.example"])
        assert rows_loopback[0]["content"] == ""
        assert "private or internal" in rows_loopback[0]["error"]

        # 2. Unicode superscript status "²" must not crash; markdown.success: false must scrub API key
        secret = "ctxt_round2_secret_777"
        monkeypatch.setenv("CONTEXT_DEV_API_KEY", secret)

        def scrape_err_req(*_args: Any) -> tuple[int, bytes, Mapping[str, str]]:
            return (
                200,
                json.dumps(
                    {
                        "url": "https://ok.example",
                        "markdown": {
                            "success": False,
                            "error_code": "UPSTREAM_ERR",
                            "message": f"Failed with key {secret}",
                        },
                        "metadata": {"statusCode": "²"},
                    }
                ).encode("utf-8"),
                {},
            )

        rows_err = ContextDevWebSearchProvider(request_fn=scrape_err_req).extract(["https://ok.example"])
        assert "UPSTREAM_ERR" in rows_err[0]["error"]
        assert secret not in rows_err[0]["error"]
        assert "[REDACTED]" in rows_err[0]["error"]

        # 3. Upstream 502 echoing URL query token must not appear in plugin warning log
        def echo_502(*_args: Any) -> tuple[int, bytes, Mapping[str, str]]:
            return (
                502,
                json.dumps({"message": "Failed fetching https://ok.example/a?token=leak_me_99"}).encode("utf-8"),
                {},
            )

        with caplog.at_level(logging.WARNING):
            ContextDevWebSearchProvider(request_fn=echo_502).extract(["https://ok.example/a?token=leak_me_99"])
        assert "leak_me_99" not in caplog.text

        # 4. Bare ?/# on base URL and leading newline on extract URL rejected
        for bad_base in ("https://api.context.dev/v1?", "https://api.context.dev/v1#"):
            monkeypatch.setenv("CONTEXT_DEV_BASE_URL", bad_base)
            res = ContextDevWebSearchProvider().search("test")
            assert res["success"] is False
            assert "query strings and fragments" in res["error"]

        monkeypatch.delenv("CONTEXT_DEV_BASE_URL", raising=False)
        nl_rows = ContextDevWebSearchProvider().extract(["\nhttps://example.com"])
        assert "control characters" in nl_rows[0]["error"]
