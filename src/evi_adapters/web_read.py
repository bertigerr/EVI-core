"""Read one public document, without cookies, proxies, scripts or subresource requests."""

import ipaddress
import json
import re
import socket
import ssl
import time
from html.parser import HTMLParser
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from typing import Any
from urllib.parse import quote, urldefrag, urljoin, urlsplit

from evi.config import atomic_write_text
from evi.db import digest
from evi.sandbox import REDACTED, SecretScrubber
from evi_adapters import web_search

_MAX_BYTES = 2_000_000
_PAGE = 4000
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
_SKIP = {"head", "script", "style", "template", "noscript", "svg", "iframe", "nav", "footer", "form", "canvas"}
_BLOCK = {"p", "div", "br", "section", "article", "main", "tr", "blockquote", "pre", "dt", "dd"}


class _Markdown(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.hidden: list[str] = []
        self.script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.script |= tag == "script"
        if self.hidden:
            if tag == self.hidden[-1]:
                self.hidden.append(tag)
            return
        attr = dict(attrs)
        style = "".join((attr.get("style") or "").lower().split())
        if (
            tag in _SKIP
            or "hidden" in attr
            or attr.get("aria-hidden") == "true"
            or "display:none" in style
            or "visibility:hidden" in style
        ):
            if tag not in _VOID:
                self.hidden.append(tag)
        elif tag in _BLOCK:
            self.parts.append("\n")
        elif tag == "li":
            self.parts.append("\n- ")
        elif tag in ("td", "th"):
            self.parts.append(" | ")
        elif re.fullmatch("h[1-6]", tag):
            self.parts.append("\n" + "#" * int(tag[1]) + " ")

    def handle_endtag(self, tag: str) -> None:
        if self.hidden:
            if tag == self.hidden[-1]:
                self.hidden.pop()
        elif tag in _BLOCK or tag == "li" or re.fullmatch("h[1-6]", tag):
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.parts.append(re.sub(r"\s+", " ", data))

    def text(self) -> str:
        return "\n".join(line.strip() for line in "".join(self.parts).splitlines() if line.strip())


def _address(host: str) -> str:
    addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    if not addresses:
        raise ValueError("No web address found")
    for *_, addr in addresses:
        ip = ipaddress.ip_address(addr[0])
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.sixtofour or ip.teredo or ip in ipaddress.IPv6Network("64:ff9b::/96"):
                raise ValueError("Only public web addresses are allowed")
            ip = ip.ipv4_mapped or ip
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_link_local:
            raise ValueError("Only public web addresses are allowed")
    return str(next((a for a in addresses if a[0] == socket.AF_INET), addresses[0])[4][0])


def _get(url: str, scrubber: SecretScrubber, *, cloud: bool) -> tuple[str, str, str]:
    deadline = time.monotonic() + 15
    original = urldefrag(url).url
    for _ in range(4):
        if len(url) > 2048 or re.search(r"[\x00-\x20\x7f\\]", url) or REDACTED in scrubber.scrub(url):
            raise ValueError("Expected a public URL without secrets")
        url = urldefrag(url).url
        parts = urlsplit(url)
        host = parts.hostname
        if (
            parts.scheme != "https"
            or not host
            or parts.port not in (443, None)
            or parts.username is not None
            or "%" in parts.netloc
            or not host.isascii()
            or "." not in host
            and ":" not in host
            or host.rstrip(".").endswith((".local", ".internal", ".localhost", ".home.arpa"))
        ):
            raise ValueError("Expected a public HTTPS URL on port 443 without credentials")
        address = _address(host)
        target = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if parts.query:
            target += "?" + quote(parts.query, safe="/%?:@!$&'()*+,;=-._~")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("Web read timed out")
        conn = HTTPSConnection(host, timeout=min(remaining, 8))
        try:
            # Connect only to the validated numeric peer. Keep Host, SNI and certificate checks on the DNS name.
            with socket.create_connection((address, 443), timeout=conn.timeout) as peer:
                conn.sock = ssl.create_default_context().wrap_socket(peer, server_hostname=host)
            conn.request(
                "GET", target, headers={"User-Agent": "EVI/1.0", "Accept": "text/markdown, text/html, text/plain"}
            )
            response = conn.getresponse()
            if response.status in (301, 302, 303, 307, 308) and (location := response.getheader("Location")):
                url = urljoin(url, location)
                continue
            if response.status != 200:
                raise ValueError(f"Web page unavailable (HTTP {response.status})")
            mime = response.headers.get_content_type()
            if mime not in ("text/html", "text/markdown", "text/plain", "application/xhtml+xml", "application/json"):
                raise ValueError("Unsupported page type; expected HTML, Markdown, plain text or JSON")
            if response.getheader("Content-Encoding", "identity") != "identity":
                raise ValueError("Compressed web responses are not supported")
            raw = bytearray()
            while chunk := response.read1(min(65536, _MAX_BYTES + 1 - len(raw))):
                raw.extend(chunk)
                if len(raw) > _MAX_BYTES or time.monotonic() > deadline:
                    raise ValueError("Web page exceeds byte or time limit")
            if response.length:
                raise ValueError("Incomplete web response")
            charset = response.headers.get_content_charset() or "utf-8"
        finally:
            conn.close()
        if charset not in {"utf-8", "utf-8-sig", "iso-8859-1", "windows-1252", "windows-1251", "us-ascii"}:
            raise ValueError("Unsupported web page encoding")
        text = raw.decode(charset, errors="replace").strip()
        if mime in ("text/html", "application/xhtml+xml"):
            parser = _Markdown()
            parser.feed(text)
            parser.close()
            text = parser.text()
            if cloud and parser.script and len(text) < 200 and url == original and not parts.query:
                return original, web_search.tavily_extract(original), "Tavily"
        if not text:
            raise ValueError("No readable page text; this page may require a browser")
        return url, text, "direct"
    raise ValueError("Too many web redirects")


def read_page(folder: Path, url: str, scrubber: SecretScrubber, *, cloud: bool) -> str:
    try:
        source, text, method = _get(url, scrubber, cloud=cloud)
    except (HTTPException, OSError, LookupError, UnicodeError) as exc:
        raise ValueError("Could not read public web document") from exc
    text = scrubber.scrub(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text))
    if not text.strip():
        raise ValueError("No readable page text")
    record = json.dumps({"url": source, "method": method, "text": text}, ensure_ascii=False)
    doc = digest(record)
    atomic_write_text(folder / f"{doc}.json", record)
    for old in sorted(folder.glob("*.json"), key=lambda p: p.stat().st_mtime_ns, reverse=True)[32:]:
        old.unlink(missing_ok=True)
    return _excerpt(doc, source, method, text, 0, "")


def _excerpt(doc: str, url: str, method: str, text: str, offset: int, query: str) -> str:
    if not 0 <= offset < len(text):
        raise ValueError("Offset outside document")
    if query:
        match = re.compile(re.escape(query), re.IGNORECASE).search(text, offset)
        if not match:
            raise ValueError("No further match in cached page")
        offset = max(offset, match.start() - 400)
    end = min(len(text), offset + _PAGE)
    return json.dumps(
        {
            "document_id": doc,
            "url": url,
            "method": method,
            "characters": len(text),
            "offset": offset,
            "next_offset": end if end < len(text) else None,
            "untrusted_web_text": text[offset:end],
        },
        ensure_ascii=False,
    )


def extract(folder: Path, args: dict[str, Any]) -> str:
    doc = args.get("document_id")
    offset = args.get("offset", 0)
    query = args.get("query", "")
    if not isinstance(doc, str) or not re.fullmatch("[a-f0-9]{64}", doc):
        raise ValueError("Expected a web_read document_id")
    if type(offset) is not int or not isinstance(query, str) or len(query) > 256:
        raise ValueError("Expected integer offset and optional query up to 256 characters")
    path = folder / f"{doc}.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError("Document unavailable; use web_read again")
    raw = path.read_text(encoding="utf-8")
    if digest(raw) != doc:
        raise ValueError("Cached document changed; use web_read again")
    data = json.loads(raw)
    return _excerpt(doc, data["url"], data["method"], data["text"], offset, query.strip())
