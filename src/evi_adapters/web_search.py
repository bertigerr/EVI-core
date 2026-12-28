"""Bounded public search and opt-in Tavily extraction. Never follow provider redirects."""

import json
import os
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from typing import Any
from urllib.parse import urlencode, urlsplit
from xml.etree import ElementTree

HOST = "www.bing.com"
SEARXNG_ENV = "EVI_SEARXNG_URL"
EXA_ENV = "EVI_EXA_API_KEY"
TAVILY_ENV = "EVI_TAVILY_API_KEY"


def providers() -> str:
    if os.environ.get(SEARXNG_ENV, "").strip():
        return "SearXNG"
    names = [name for name, env in (("Exa", EXA_ENV), ("Tavily", TAVILY_ENV)) if os.environ.get(env, "").strip()]
    return " or ".join(names) or HOST


def _post(host: str, path: str, payload: dict[str, Any], auth: dict[str, str]) -> list[Any]:
    conn = HTTPSConnection(host, timeout=12)
    limit = 2_000_000 if path == "/extract" else 512_000
    try:
        if any(not value.isascii() or not value.isprintable() for value in auth.values()):
            raise ValueError(f"Invalid credentials for {host}")
        conn.request("POST", path, json.dumps(payload).encode(), {"Content-Type": "application/json", **auth})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"{host} unavailable (HTTP {response.status})")
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("Web provider response too large")
        data = json.loads(raw)
    except (HTTPException, OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError(f"Unable to read {host} response") from None
    finally:
        conn.close()
    if not isinstance(data, dict) or data.get("error"):
        raise ValueError(f"Invalid {host} response")
    results = data.get("results")
    if not isinstance(results, list):
        raise ValueError(f"Invalid {host} response")
    return results


def tavily_extract(url: str) -> str:
    key = os.environ.get(TAVILY_ENV, "").strip()
    if not key:
        raise ValueError("Tavily extraction is not configured")
    results = _post("api.tavily.com", "/extract", {"urls": [url], "extract_depth": "basic", "format": "markdown"},
                    {"Authorization": f"Bearer {key}"})
    if len(results) == 1 and isinstance(results[0], dict) and results[0].get("url") == url:
        text = results[0].get("raw_content")
        if isinstance(text, str) and text.strip():
            return text.strip()
    raise ValueError("Tavily returned no matching page")


def _results(items: list[Any], provider: str) -> str:
    rows = []
    for item in items:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None or len(url) > 1024:
            continue
        highlights = item.get("highlights")
        snippet = " ".join(str(h) for h in highlights) if isinstance(highlights, list) else ""
        rows.append({"title": str(item.get("title") or "")[:200], "url": url,
                     "snippet": str(snippet or item.get("content") or item.get("snippet") or "")[:500]})
        if len(rows) == (8 if provider == "SearXNG" else 5):
            break
    return json.dumps({"provider": provider, "untrusted_web_results": rows}, ensure_ascii=False)


class _RSSBuilder(ElementTree.TreeBuilder):
    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ValueError("Unexpected DTD in Bing RSS")


def _search_searxng(base_url: str, query: str) -> str:
    parsed = urlsplit(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid EVI_SEARXNG_URL")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Non-loopback SearXNG endpoint requires HTTPS")
    base_path = parsed.path.rstrip("/")
    req_path = (base_path if base_path.endswith("/search") else f"{base_path}/search") + "?" + urlencode(
        {"format": "json", "q": query}
    )
    conn: HTTPConnection = (
        HTTPSConnection(parsed.hostname, port=parsed.port or 443, timeout=8)
        if parsed.scheme == "https"
        else HTTPConnection(parsed.hostname, port=parsed.port or 80, timeout=8)
    )
    try:
        conn.request("GET", req_path, headers={"User-Agent": "EVI/1.0", "Accept": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"SearXNG search unavailable (HTTP {response.status})")
        data = json.loads(response.read(256_000).decode("utf-8", errors="replace"))
    except (HTTPException, OSError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("SearXNG"):
            raise
        raise ValueError("Invalid SearXNG search response") from exc
    finally:
        conn.close()
    raw_results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(raw_results, list):
        raise ValueError("Expected SearXNG JSON results list")
    return _results(raw_results, "SearXNG")


def search(query: str) -> str:
    clean = query.strip()
    if not 1 <= len(clean) <= 500:
        raise ValueError("web_search requires a public query (1-500 characters)")
    if searx_url := os.environ.get(SEARXNG_ENV, "").strip():
        return _search_searxng(searx_url, clean)
    tavily = os.environ.get(TAVILY_ENV, "").strip()
    if exa := os.environ.get(EXA_ENV, "").strip():
        try:
            results = _post("api.exa.ai", "/search", {
                "query": clean, "type": "lite", "numResults": 5, "contents": {"highlights": True},
            }, {"x-api-key": exa})
            return _results(results, "Exa")
        except ValueError:
            if not tavily:
                raise
    if tavily:
        results = _post("api.tavily.com", "/search", {
            "query": clean, "max_results": 5, "search_depth": "basic",
        }, {"Authorization": f"Bearer {tavily}"})
        return _results(results, "Tavily")
    conn = HTTPSConnection(HOST, timeout=8)
    try:
        path = "/search?" + urlencode({"format": "rss", "q": clean})
        conn.request("GET", path, headers={"User-Agent": "EVI/1.0"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"Bing search unavailable (HTTP {response.status})")
        # The stdlib-only adapter rejects DTDs before entity expansion and caps input below.
        parser = ElementTree.XMLParser(target=_RSSBuilder())  # noqa: S314
        parser.feed(response.read(256_000))
        feed = parser.close()
    except (HTTPException, ElementTree.ParseError, LookupError) as exc:
        raise ValueError("Invalid Bing search response") from exc
    finally:
        conn.close()
    if feed.tag != "rss" or feed.find("channel") is None:
        raise ValueError("Expected Bing search RSS")
    return _results([{"url": item.findtext("link"), "title": item.findtext("title"),
                      "snippet": item.findtext("description")} for item in feed.findall("channel/item")], "Bing")
