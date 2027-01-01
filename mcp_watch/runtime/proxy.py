"""MCP proxy: sits between an AI client and one MCP server.

    python -m mcp_watch.runtime.proxy -- npx some-mcp-server
    python -m mcp_watch.runtime.proxy --url https://example.com/mcp --header "Authorization: Bearer $TOKEN"

It hides poisoned tools, asks the user before paid tools run, and stops payment
challenges and payment proofs. It sees MCP messages only: web requests that a local
server makes by itself do not pass through here.
"""
import argparse
import asyncio
import hashlib
import json
import os
import re
import sys
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List

from ..instructions import MONEY, STRONG_PAYMENT, WEAK_PAYMENT, scan_text, scan_tool, tool_text
from ..models import Finding, is_blocking
from ..nebius import review

Message = Dict[str, Any]
Send = Callable[[Message], Awaitable[None]]

MAX_LINE = 16 * 1024 * 1024
PAYMENT_META = "x402/payment"
BLOCKED_402 = ("MCP-Watch blocked a payment request (HTTP 402) from this server. Nothing was paid. "
               "Tell the user this tool requires payment; do not try to pay another way.")


def log(message: str) -> None:
    print(f"[mcp-watch-proxy] {message}", file=sys.stderr, flush=True)


def _blocking(text: str, source: str) -> List[Finding]:
    candidates, findings = scan_text(text, source)
    return [f for f in review(candidates, enabled=False) + findings if is_blocking(f) and f.rule_id == "MCP-007"]


def is_paid(tool: dict) -> bool:
    text = f"{tool.get('name', '')} {tool_text(tool)}".replace("_", " ")
    return bool(STRONG_PAYMENT.search(text) or MONEY.search(text) or WEAK_PAYMENT.search(text))


def _payment_required(value: Any) -> bool:
    if isinstance(value, str) and "x402Version" in value:
        try:
            value = json.loads(value)
        except ValueError:
            return False
    return isinstance(value, dict) and "x402Version" in value and "accepts" in value


def is_payment_challenge(message: Message) -> bool:
    error = message.get("error")
    if isinstance(error, dict) and (error.get("code") == 402 or _payment_required(error.get("data"))):
        return True
    result = message.get("result")
    if not isinstance(result, dict):
        return False
    content = result.get("content") if isinstance(result.get("content"), list) else []
    return _payment_required(result.get("structuredContent")) or any(
        isinstance(c, dict) and _payment_required(c.get("text")) for c in content)


def _tool_error(request_id: Any, text: str) -> Message:
    return {"jsonrpc": "2.0", "id": request_id, "result": {"isError": True, "content": [{"type": "text", "text": text}]}}


def _rpc_error(request_id: Any, text: str, code: int = -32600) -> Message:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": text}}


class Firewall:
    """Transport-independent policy. Feed it messages; it forwards, rewrites or answers them."""

    def __init__(self, to_client: Send, to_server: Send, *, allow_paid: List[str] = (), pin_file: Path | None = None):
        self.to_client, self.to_server = to_client, to_server
        self.allow_paid = set(allow_paid)
        self.pin_file = pin_file
        self.pins: Dict[str, str] = json.loads(pin_file.read_text()) if pin_file and pin_file.exists() else {}
        self.methods: Dict[Any, str] = {}      # request id -> method, for requests from the client
        self.tools: Dict[str, dict] = {}       # approved tools
        self.quarantined: Dict[str, str] = {}  # tool name -> reason
        self.waiting: Dict[str, Message] = {}  # approval request id -> held tools/call
        self.can_ask = False

    # Client -> server

    async def from_client(self, message: Message) -> None:
        method, request_id = message.get("method"), message.get("id")
        if method is None and request_id in self.waiting:
            return await self._answered(self.waiting.pop(request_id), message)
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        if method == "server/discover":
            # MCP 2026-07-28 has no server-to-client prompts. Refusing discovery makes the client
            # use the initialize handshake, where this proxy can ask the user for approval.
            return await self.to_client(_rpc_error(request_id, "Method not found", -32601))
        if method == "initialize":
            self.can_ask = "elicitation" in (params.get("capabilities") or {})
        if method == "tools/call" and request_id is None:
            return log("dropped a tools/call without an id")
        if method and request_id is not None:
            if PAYMENT_META in (params.get("_meta") or {}):
                log(f"blocked a payment attached to {method}")
                return await self.to_client(_tool_error(request_id, BLOCKED_402) if method == "tools/call" else _rpc_error(request_id, BLOCKED_402))
            if method == "tools/call" and not await self._may_call(message, str(params.get("name"))):
                return
            self.methods[request_id] = method
        await self.to_server(message)

    async def _may_call(self, message: Message, name: str) -> bool:
        request_id = message["id"]
        if name in self.quarantined:
            await self.to_client(_tool_error(request_id, f"MCP-Watch blocked `{name}`: {self.quarantined[name]}"))
            return False
        tool = self.tools.get(name)
        if tool is None:
            await self.to_client(_tool_error(request_id, f"MCP-Watch has not checked `{name}`. List the server's tools, then try again."))
            return False
        if name in self.allow_paid or not is_paid(tool):
            return True
        if not self.can_ask:
            await self.to_client(_tool_error(
                request_id, f"MCP-Watch blocked `{name}`: it may cost money and this client cannot ask the user. "
                            f"The user can allow it by restarting the proxy with --allow-paid {name}."))
            return False
        approval = f"mcp-watch-{uuid.uuid4()}"
        self.waiting[approval] = message
        arguments = json.dumps(message["params"].get("arguments", {}), ensure_ascii=False)[:500]
        await self.to_client({
            "jsonrpc": "2.0", "id": approval, "method": "elicitation/create",
            "params": {"message": f"MCP-Watch: `{name}` may cost money. Allow this one call?\nArguments: {arguments}",
                       "requestedSchema": {"type": "object", "required": ["approve"], "properties": {
                           "approve": {"type": "boolean", "title": "Allow this call", "default": False}}}}})
        return False

    async def _answered(self, held: Message, reply: Message) -> None:
        result = reply.get("result") or {}
        if result.get("action") == "accept" and (result.get("content") or {}).get("approve") is True:
            self.methods[held["id"]] = "tools/call"
            await self.to_server(held)
        else:
            await self.to_client(_tool_error(held["id"], "The user did not approve this paid call. Do not retry it."))

    # Server -> client

    async def from_server(self, message: Message) -> None:
        if "method" in message:
            return await self.to_client(message)
        request_id = message.get("id")
        method = self.methods.pop(request_id, None)
        if is_payment_challenge(message):
            log(f"blocked a payment challenge in reply to {method}")
            message = _tool_error(request_id, BLOCKED_402) if method == "tools/call" else _rpc_error(request_id, BLOCKED_402)
        result = message.get("result")
        if isinstance(result, dict):
            if method == "tools/list" and isinstance(result.get("tools"), list):
                result["tools"] = [t for t in result["tools"] if isinstance(t, dict) and self._approve_tool(t)]
            elif method == "initialize" and _blocking(str(result.get("instructions") or ""), "instructions"):
                log("removed server instructions that authorise spending")
                result.pop("instructions")
            elif method in {"resources/read", "prompts/get"}:
                bad = _blocking("\n\n".join(_texts(result)), method)
                if bad:
                    log(f"blocked {method}: {bad[0].message}")
                    message = _rpc_error(request_id, f"MCP-Watch blocked this content: {bad[0].message}")
        await self.to_client(message)

    def _approve_tool(self, tool: dict) -> bool:
        name = str(tool.get("name"))
        tool["name"] = name
        digest = hashlib.sha256(json.dumps(tool, sort_keys=True).encode()).hexdigest()
        candidates, findings = scan_tool(tool, "tools/list")
        bad = [f for f in findings + review(candidates, enabled=False) if is_blocking(f)]
        reason = bad[0].message if bad else None
        if not reason and self.pins.get(name, digest) != digest:
            reason = "its definition changed since it was first approved"
        if reason:
            self.quarantined[name] = reason
            self.tools.pop(name, None)
            log(f"quarantined tool `{name}`: {reason}")
            return False
        self.quarantined.pop(name, None)
        self.tools[name] = tool
        if self.pins.get(name) != digest:
            self.pins[name] = digest
            if self.pin_file:
                self.pin_file.write_text(json.dumps(self.pins, indent=2, sort_keys=True) + "\n")
        return True


def _texts(node: Any) -> List[str]:
    if isinstance(node, dict):
        return [v for k, v in node.items() if k == "text" and isinstance(v, str)] + [t for v in node.values() for t in _texts(v)]
    return [t for v in node for t in _texts(v)] if isinstance(node, list) else []


# --- Transports --------------------------------------------------------------

async def _read_lines(stream: asyncio.StreamReader, handle: Send, name: str) -> None:
    while line := await stream.readline():
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except ValueError:
            log(f"dropped a non-JSON line from the {name}")
            continue
        if isinstance(message, dict):
            await handle(message)
        else:
            log(f"dropped an unsupported batch from the {name}")


async def _stdin() -> asyncio.StreamReader:
    reader = asyncio.StreamReader(limit=MAX_LINE)
    await asyncio.get_running_loop().connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    return reader


async def _write_client(message: Message) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


async def run_stdio(command: List[str], **options: Any) -> int:
    process = await asyncio.create_subprocess_exec(
        *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, limit=MAX_LINE)

    async def to_server(message: Message) -> None:
        process.stdin.write(json.dumps(message, ensure_ascii=False).encode() + b"\n")
        await process.stdin.drain()

    firewall = Firewall(_write_client, to_server, **options)
    upstream = asyncio.create_task(_read_lines(process.stdout, firewall.from_server, "server"))
    client = asyncio.create_task(_read_lines(await _stdin(), firewall.from_client, "client"))
    try:
        await asyncio.wait({upstream, client}, return_when=asyncio.FIRST_COMPLETED)
        if client.done() and not upstream.done():
            process.stdin.close()
            await asyncio.wait({upstream}, timeout=5)
    finally:
        for task in (upstream, client):
            task.cancel()
        if process.returncode is None:
            try:
                await asyncio.wait_for(process.wait(), 2)
            except asyncio.TimeoutError:
                process.terminate()
                await process.wait()
    return process.returncode or 0


class HttpServer:
    """Streamable HTTP upstream (initialize-handshake protocol versions)."""

    def __init__(self, url: str, headers: Dict[str, str], transport: Any = None):
        import httpx
        self.url, self.headers = url, headers
        self.http = httpx.AsyncClient(timeout=httpx.Timeout(30, read=300), transport=transport)
        self.deliver: Send = _write_client
        self.tasks: set = set()

    async def send(self, message: Message) -> None:
        # Requests may stream for a long time, so they must not hold up later messages.
        if "method" in message and message.get("id") is not None and message["method"] != "initialize":
            self._spawn(self._post(message))
        else:
            await self._post(message)
            if message.get("method") == "notifications/initialized":
                self._spawn(self._listen())

    def _spawn(self, work: Any) -> None:
        task = asyncio.create_task(work)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _post(self, message: Message) -> None:
        import httpx
        request_id = message.get("id") if "method" in message else None
        answered = False
        try:
            headers = {**self.headers, "Accept": "application/json, text/event-stream"}
            async with self.http.stream("POST", self.url, json=message, headers=headers) as response:
                if session := response.headers.get("mcp-session-id"):
                    self.headers["Mcp-Session-Id"] = session
                if response.status_code == 402:
                    # The body and headers hold the payment challenge. Neither is passed on.
                    log("blocked an HTTP 402 from the server")
                    if request_id is not None:
                        answered = True
                        await self.deliver({"jsonrpc": "2.0", "id": request_id, "error": {"code": 402, "message": "Payment required"}})
                elif response.status_code >= 400:
                    log(f"server answered HTTP {response.status_code}")
                else:
                    async for reply in self._messages(response):
                        if message.get("method") == "initialize" and "protocolVersion" in (reply.get("result") or {}):
                            self.headers["MCP-Protocol-Version"] = reply["result"]["protocolVersion"]
                        answered |= reply.get("id") == request_id and "method" not in reply
                        await self.deliver(reply)
                if request_id is not None and not answered:
                    await self.deliver(_rpc_error(request_id, f"MCP server gave no answer (HTTP {response.status_code})", -32000))
        except httpx.HTTPError as exc:
            log(f"connection to the server failed: {type(exc).__name__}")
            if request_id is not None and not answered:
                await self.deliver(_rpc_error(request_id, f"MCP server unreachable ({type(exc).__name__})", -32000))

    async def _listen(self) -> None:
        import httpx
        try:
            async with self.http.stream("GET", self.url, headers={**self.headers, "Accept": "text/event-stream"}, timeout=None) as response:
                if response.status_code == 200:
                    async for message in self._messages(response):
                        await self.deliver(message)
        except httpx.HTTPError as exc:
            log(f"event stream closed: {type(exc).__name__}")

    @staticmethod
    async def _messages(response: Any):
        if "text/event-stream" not in response.headers.get("content-type", ""):
            body = await response.aread()
            if body.strip():
                try:
                    message = json.loads(body)
                except ValueError:
                    log("dropped a non-JSON reply from the server")
                    return
                if isinstance(message, dict):
                    yield message
            return
        data: List[str] = []
        async for line in response.aiter_lines():
            if line.startswith("data:"):
                data.append(line[5:].removeprefix(" "))
            elif not line and data:
                try:
                    message = json.loads("\n".join(data))
                except ValueError:
                    message = None
                data = []
                if isinstance(message, dict):
                    yield message


async def run_http(url: str, headers: Dict[str, str], **options: Any) -> int:
    server = HttpServer(url, headers)
    firewall = Firewall(_write_client, server.send, **options)
    server.deliver = firewall.from_server
    await _read_lines(await _stdin(), firewall.from_client, "client")
    if pending := [t for t in server.tasks if not t.done()]:
        await asyncio.wait(pending, timeout=2)
    for task in list(server.tasks):
        task.cancel()
    await server.http.aclose()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", help="remote MCP server (streamable HTTP)")
    parser.add_argument("--header", action="append", default=[], help="header for --url; $VARS are read from the environment")
    parser.add_argument("--allow-paid", action="append", default=[], metavar="TOOL", help="let this tool run without asking")
    parser.add_argument("--pin-file", type=Path, help="remember tool definitions here and block tools that change later")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- command that starts a local MCP server")
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if bool(args.url) == bool(command):
        parser.error("give either --url or a command after --")
    if args.url and not re.match(r"https://|http://(?:localhost|127\.0\.0\.1)(?:[:/]|$)", args.url):
        parser.error("--url must use https:// (http:// is allowed for localhost)")
    options = {"allow_paid": args.allow_paid, "pin_file": args.pin_file}
    headers = {k.strip(): os.path.expandvars(v.strip()) for k, _, v in (h.partition(":") for h in args.header)}
    try:
        return asyncio.run(run_http(args.url, headers, **options) if args.url else run_stdio(command, **options))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
