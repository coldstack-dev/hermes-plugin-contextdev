"""Context.dev web search + content extraction plugin for Hermes Agent v1.0+."""

from __future__ import annotations

from typing import Any

if __package__:
    from .provider import ContextDevWebSearchProvider  # type: ignore[import-not-found]
else:
    from provider import ContextDevWebSearchProvider  # type: ignore[import-not-found,no-redef]

__all__ = ["ContextDevWebSearchProvider", "register"]


def register(ctx: Any) -> None:
    """Register the Context.dev web search/extract backend with Hermes Agent."""
    ctx.register_web_search_provider(ContextDevWebSearchProvider())
