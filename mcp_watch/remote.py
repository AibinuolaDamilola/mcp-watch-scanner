"""Fetch remote instruction files, scan them, and pin them by hash.

URLs come from files a pull-request author controls, so fetching is restricted:
HTTPS on port 443 only, public addresses only (rechecked on every redirect),
with size and time limits. No credentials are ever sent.
"""
import hashlib
import http.client
import ipaddress
import json
import os
import socket
import ssl
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Tuple
from urllib.parse import urljoin, urlsplit

from .instructions import COMMIT, instruction_urls, scan_text
from .models import Candidate, Finding

LOCKFILE = "mcp-watch.lock.json"
MAX_BYTES = 1_000_000
MAX_REDIRECTS = 3
MAX_URLS = 40
TIMEOUT = 15


class FetchError(Exception):
    pass


class Document(NamedTuple):
    url: str
    text: str
    sha256: str


def _public_address(host: str) -> str | None:
    """Return a vetted IP for `host`, or None when DNS only works through the proxy."""
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except OSError:
        return None
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise FetchError(f"{host} resolves to a non-public address")
    return sorted(addresses)[0]


class _PinnedConnection(http.client.HTTPSConnection):
    """Connects to the address that was checked, so DNS cannot change in between."""
    address = ""

    def connect(self) -> None:
        sock = socket.create_connection((self.address, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _connect(host: str) -> http.client.HTTPSConnection:
    context = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or None)
    address = _public_address(host)
    proxy = urllib.request.getproxies().get("https")
    if proxy and not urllib.request.proxy_bypass(host):
        parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
        connection = http.client.HTTPSConnection(parts.hostname, parts.port or 80, timeout=TIMEOUT, context=context)
        headers = {}
        if parts.username:
            import base64
            from urllib.parse import unquote
            token = f"{unquote(parts.username)}:{unquote(parts.password or '')}".encode()
            headers["Proxy-Authorization"] = "Basic " + base64.b64encode(token).decode()
        connection.set_tunnel(host, 443, headers=headers)
        return connection
    if address is None:
        raise FetchError(f"cannot resolve {host}")
    connection = _PinnedConnection(host, 443, timeout=TIMEOUT, context=context)
    connection.address = address
    return connection


def _check_url(url: str) -> Tuple[str, str]:
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError as exc:
        raise FetchError("malformed URL") from exc
    if parts.scheme != "https" or port not in (None, 443) or parts.username or not host:
        raise FetchError("only plain https:// URLs on port 443 are fetched")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")) or "." not in host and ":" not in host:
        raise FetchError(f"{host} is not a public host")
    return host, (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def fetch(url: str) -> Document:
    deadline = time.monotonic() + TIMEOUT * 2
    current = url.split("#")[0]
    for _ in range(MAX_REDIRECTS + 1):
        host, path = _check_url(current)
        connection = _connect(host)
        try:
            connection.request("GET", path, headers={"User-Agent": "mcp-watch", "Accept": "text/plain, text/markdown, */*;q=0.5"})
            response = connection.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                current = urljoin(current, response.getheader("Location") or "").split("#")[0]
                continue
            if response.status != 200:
                raise FetchError(f"HTTP {response.status}")
            body = bytearray()
            while chunk := response.read(65536):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise FetchError(f"larger than {MAX_BYTES} bytes")
                if time.monotonic() > deadline:
                    raise FetchError("timed out")
            return Document(url, body.decode("utf-8", errors="replace"), hashlib.sha256(body).hexdigest())
        except (OSError, http.client.HTTPException) as exc:
            raise FetchError(type(exc).__name__) from exc
        finally:
            connection.close()
    raise FetchError("too many redirects")


def load_lock(path: Path) -> Dict[str, dict]:
    if not path.exists():
        return {}
    remote = json.loads(path.read_text(encoding="utf-8")).get("remote", {})
    if not isinstance(remote, dict) or not all(isinstance(v, dict) and isinstance(v.get("sha256"), str) for v in remote.values()):
        raise ValueError(f"{path} is not a valid MCP-Watch lockfile")
    return remote


def save_lock(path: Path, documents: Iterable[Document]) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    remote = {d.url: {"sha256": d.sha256, "reviewed_at": now} for d in sorted(documents)}
    path.write_text(json.dumps({"version": 1, "remote": remote}, indent=2) + "\n", encoding="utf-8")


def scan_remote(references: Dict[str, Tuple[str, int]], lock: Dict[str, dict], *, pin: bool = False,
                fetcher=fetch) -> Tuple[List[Candidate], List[Finding], List[Document]]:
    """Scan every referenced or locked URL, then files those link to (one level).

    `references` maps a URL to the (file, line) that mentions it. With `pin`, changed
    content is not reported, because the caller is about to re-lock it.
    """
    candidates: List[Candidate] = []
    findings: List[Finding] = []
    documents: List[Document] = []
    queue = [(url, *where, 0) for url, where in references.items()]
    queue += [(url, LOCKFILE, 1, 0) for url in lock if url not in references]
    seen = {item[0] for item in queue}

    def report(severity: str, file: str, line: int, url: str, message: str, fix: str) -> None:
        findings.append(Finding(rule_id="MCP-008", severity=severity, file=file, line=line, tool_name=None,
                                message=message, evidence=url, remediation=fix))

    for count, (url, file, line, depth) in enumerate(queue):  # the list grows while linked files are added
        if count >= MAX_URLS:
            report("MEDIUM", file, line, url, f"Only the first {MAX_URLS} remote files were scanned; {len(queue) - count} were not", "Vendor these files.")
            break
        try:
            document = fetcher(url)
        except FetchError as exc:
            if depth == 0:
                report("MEDIUM", file, line, url, f"Remote instructions could not be checked: {exc}", "Check the URL, or vendor the file.")
            continue
        if depth == 0:
            documents.append(document)
        entry = lock.get(url)
        if entry and entry["sha256"] != document.sha256 and not pin and not COMMIT.search(url):
            report("HIGH", file, line, url, "Remote instructions changed since they were reviewed",
                   "Review the new content, then run with --remote --update-lock.")
        c, f = scan_text(document.text, url, locked=lock)
        candidates += c
        # Links inside someone else's file are shown, but that file's own content decides the gate.
        findings += [x.model_copy(update={"severity": "MEDIUM"}) for x in f]
        if depth == 0:
            for link in instruction_urls(document.text):
                if link not in seen and urlsplit(link).hostname == urlsplit(url).hostname:
                    seen.add(link)
                    queue.append((link, url, 1, 1))
    return candidates, findings, documents
