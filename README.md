# hermes-plugin-contextdev

**Context.dev** web search and clean Markdown extraction backend plugin for **Hermes Agent `v1.0.0+`**.

- **Zero mandatory dependencies** — uses Python's standard library only (no extra pip packages required).
- **Works keyless once selected** — supports Context.dev's keyless `POST /v1/web/search` and `POST /v1/web/scrape` endpoints with zero API key once `contextdev` is selected as your web backend.
- **Full API key support** — set `CONTEXT_DEV_API_KEY` for higher quotas and production reliability.
- **Drop-in Hermes `v1.0.0` backend** — implements `WebSearchProvider` (`search` + `extract`), respects Hermes' website policy, URL safety checks, interruption signals, and multi-profile secret scoping.

---

## Install in Hermes Agent `v1.0.0+`

Install via Git (published repo or local Git checkout):

```bash
# Install from GitHub once published:
hermes plugins install https://github.com/ColdStack-dev/hermes-plugin-contextdev

# Or install from a local Git checkout (must use a file:// URL):
hermes plugins install file:///absolute/path/to/hermes-plugin-contextdev

# Enable the plugin:
hermes plugins enable web-contextdev
```

Select `contextdev` in `hermes tools` or in `~/.hermes/config.yaml`:

```yaml
web:
  search_backend: contextdev
  extract_backend: contextdev
```

*(Note: Hermes Agent `v1.0.0`'s automatic keyless fallback ring only checks built-in providers. Selecting `contextdev` in `web.search_backend` / `web.extract_backend` enables keyless Context.dev search and extraction immediately without setting an API key.)*

### Optional API Key & Gateway

For higher quotas, get a key at [context.dev](https://context.dev) and add it to `~/.hermes/.env`:

```bash
CONTEXT_DEV_API_KEY=ctxt_your_key_here
```

Optional: set `CONTEXT_DEV_BASE_URL` to route through an HTTPS Context.dev gateway (HTTPS is required whenever `CONTEXT_DEV_API_KEY` is set; query strings, fragments, and cross-origin API redirects are rejected).

---

## Privacy & Data Disclosure

- This is a web search and scraping backend connector.
- Search queries, target URLs to scrape, and your `CONTEXT_DEV_API_KEY` (when configured) are sent to `https://api.context.dev/v1` (or `CONTEXT_DEV_BASE_URL` if set).
- The plugin does not read arbitrary user files or chat history (Hermes' config layer may read `~/.hermes/.env` during standard credential lookup, and multi-profile secret scoping is preserved).
- Cross-origin and HTTPS-to-HTTP downgrade API redirects are rejected, URL query strings/credentials are omitted from logs, and API keys are redacted from error messages before truncation.

---

## Development & Tests

```bash
pytest -q tests/test_provider.py
ruff check .
mypy --strict --python-version 3.9 --namespace-packages --explicit-package-bases provider.py tests/test_provider.py
```

## License

Apache-2.0 — Copyright 2026 Coldstack LLC. See [LICENSE](LICENSE).
