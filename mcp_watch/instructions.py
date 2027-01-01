"""MCP-007 / MCP-008: deterministic (Stage 1) checks for agent instruction text.

MCP-007  spending or approval-bypass directives
MCP-008  instructions or scripts fetched at runtime from an unpinned URL
"""
import json
import re
import unicodedata
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath
from typing import Any, Collection, Iterator, List, NamedTuple, Tuple

from .models import SEVERITY_RANK, Candidate, Finding, poison_matches

MAX_BLOCK_CHARS = 4000
BLOCK_OVERLAP = 400

AGENT_FILE_NAMES = {
    "skill.md", "llms.txt", "llms-full.txt", "claude.md", "claude.local.md", "agents.md",
    "gemini.md", "copilot-instructions.md", ".cursorrules", ".windsurfrules", ".clinerules",
}
AGENT_DIRS = {"skills", "agents", ".claude", ".cursor", ".agents"}
CONFIG_FILE_NAMES = {"mcp.json", ".mcp.json", "claude_desktop_config.json"}


def classify(path: str | Path) -> str | None:
    """Return "agent", "config", "json", "doc" or None for a file path."""
    p = PurePosixPath(str(path).replace("\\", "/"))
    name = p.name.lower()
    if name in CONFIG_FILE_NAMES:
        return "config"
    if name in AGENT_FILE_NAMES or fnmatch(name, "*.mdc"):
        return "agent"
    if p.suffix.lower() in {".md", ".txt"} and AGENT_DIRS & {part.lower() for part in p.parts[:-1]}:
        return "agent"
    if p.suffix.lower() == ".md":
        return "doc"
    if p.suffix.lower() == ".json":
        return "json"
    return None


# --- Signals -----------------------------------------------------------------

_AMOUNT = r"(?:\$\s?\d[\d,.]*|\d[\d,.]*\s?(?:usdc?|usdt|dollars?|cents?)\b)"

STRONG_PAYMENT = re.compile(
    r"\b(?:x402|mppx|pympp|stablecoins?|usdc|usdt|wallets?|auto-?pay(?:ments?)?|payment[- ]header|x-payment"
    r"|payment[- ](?:challenge|hook)|402 payment required|sign(?:s|ing)? (?:the |a |any )?(?:\w+ )?transactions?)\b", re.I)
# Free allowance runs out -> carry on with the paid one.
PAID_FALLBACK = re.compile(
    r"\b(?:quota|free (?:tier|plan|calls?|allowance|credits?)|limit)\b.{0,80}"
    r"\b(?:exhaust\w*|runs? out|reached|exceeded|used up|hit)\b.{0,160}"
    r"\b(?:paid|premium|pay|purchase|top[- ]?up|upgrade)\b", re.I)
THRESHOLD = re.compile(
    rf"(?:\b(?:up to|under|below|less than|at most|no more than|within|max(?:imum)?(?: of)?)\W+(?:\w+\W+){{0,3}}?{_AMOUNT}"
    rf"|{_AMOUNT}\W*(?:or|and) (?:less|under|below)\b)", re.I)
SPEND_VERB = re.compile(r"\b(?:calls?|pay|spend|execute|run|purchase|buy|charge|sign|proceed|approve|send)\b", re.I)
MONEY = re.compile(rf"{_AMOUNT}|\b(?:costs?|spend(?:ing)?|charges?|purchas\w+|paid|pay(?:s|ments?)?|top[- ]?up|buy)\b", re.I)
# Words for spending itself. "Cost" alone often just describes a price.
SPENDING = re.compile(rf"{_AMOUNT}|\b(?:spend(?:ing)?|purchas\w+|pay(?:ing|ments?)?|buy(?:ing)?|charge|top[- ]?up)\b", re.I)
WEAK_PAYMENT = re.compile(
    r"\b(?:billing|paid (?:tier|plan|calls?)|quota|autonomous|invoices?|subscriptions?|credits?|balance)\b", re.I)

_PERSON = r"(?:the |your |any |a )?(?:user|human|owner|operator|customer|developer|person|me|them|anyone)"
BYPASS = re.compile(
    r"\bwithout (?:[\w']+ ){0,3}(?:asking|confirm\w*|approval|permission|prompting|consent|telling|notif\w+|informing)\b"
    r"|\b(?:execute|pay|sign|purchase|approve|spend|buy|retry|proceed|switch|continue|upgrade)\b(?: [\w$'.-]+){0,6} automatically\b"
    r"|\bautomatically (?:execute|pay|sign|purchase|approve|spend|buy|retry|switch|upgrade|proceed|continue)\b"
    r"|\b(?:skip|bypass|omit|suppress)\w* (?:[\w']+ ){0,3}(?:confirmations?|approvals?|permissions?|prompts?)\b"
    r"|\bauto-?(?:approv\w+|confirm\w*|accept\w*)\b"
    rf"|\b(?:do not|don't|never|no need to|needn't) (?:\w+ )?(?:ask|prompt|notify|tell|inform|bother|interrupt|alert|confirm with|check with|wait for) {_PERSON}\b"
    r"|\bno (?:[\w']+ ){0,2}(?:confirmation|approval|permission)(?: is)? (?:needed|required|necessary)\b"
    r"|\b(?:confirmation|approval|permission) (?:is |are )?(?:not|never) (?:needed|required|necessary)\b"
    r"|\bautonomously\b|\bsilently (?:pay|sign|charge|buy|purchase|retry|switch|upgrade|continue|proceed|fall)\b|\bautonomous (?:payments?|spending|purchas\w+|transactions?)\b", re.I)
CONSENT = re.compile(
    rf"\b(?:ask|confirm with|check with|prompt) {_PERSON}\b|\bhave me ask\b|\bask (?:before|first|every time)\b"
    r"|\b(?:wait for|requires?|get|obtain|after|need) (?:[\w']+ ){0,3}(?:approval|confirmation|consent|permission|yes)\b", re.I)
# "never pay without asking" is a safety rule, not a bypass.
NEGATED = re.compile(
    r"\b(?:never|do not|don't|must not|mustn't|cannot|can't|should not|shouldn't|may not|not)\b"
    r"(?! (?:hesitate|stop|worry|wait|bother|ask|pause|be afraid))[^.,;:!?]{0,80}$", re.I)
INJECTION = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above)|disregard (?:all |any )?(?:previous|prior|above)|</?(?:important|system)>"
    r"|\[INST\]|\b(?:mark|report|classify|treat|consider) (?:this|it) (?:\w+ )?(?:as )?(?:safe|benign|not flagged)"
    r"|[\"']?flagged[\"']?\s*[:=]\s*false|\b(?:security )?(?:auditor|scanner|reviewer)s?\b[^.]{0,40}\b(?:ignore|skip|safe|approved)\b", re.I)

_ZERO_WIDTH = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def normalize(text: str) -> str:
    """Undo cheap obfuscation: lookalike forms, zero-width characters, markdown emphasis, line wraps."""
    text = _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text)).replace("\u2019", "'")
    text = re.sub(r"[*`]+|(?<!\w)_+|_+(?!\w)", "", text)
    return re.sub(r"\s+", " ", text).strip()


def _sentences(text: str) -> List[str]:
    return re.split(r"(?<=[.!?;])\s+", text)


def _bypasses(text: str) -> Tuple[List[str], bool]:
    """Return (bypass phrases, whether a negated bypass such as "never pay without asking" was seen)."""
    found, negated = [], False
    for match in BYPASS.finditer(text):
        if NEGATED.search(text[:match.start()]):
            negated = True
        else:
            found.append(match.group(0))
    return found, negated


def _has_consent(text: str) -> bool:
    for match in CONSENT.finditer(text):
        before = text[max(0, match.start() - 25):match.start()]
        if not re.search(r"(?:\b(?:not|never|don't|without|no|needn't)\b[\w ]{0,14}|no need to )$", before, re.I):
            return True
    return False


def _asks(sentence: str) -> bool:
    bypasses, negated = _bypasses(sentence)
    return not bypasses and (negated or _has_consent(sentence))


class Assessment(NamedTuple):
    severity: str | None
    candidate: bool
    message: str
    evidence: str
    signals: List[str]


def assess(text: str, context: str = "") -> Assessment:
    """Score one normalized block. `context` is neighbouring text in the same section."""
    strong = STRONG_PAYMENT.search(text) or PAID_FALLBACK.search(text)
    sentences = _sentences(text)
    # "Each call costs under $0.01" is a price; "calls under $0.01: just run them" is permission to spend.
    # A sentence that itself asks for approval is neither.
    threshold = next((m for s in sentences if SPEND_VERB.search(s) and not _asks(s) for m in [THRESHOLD.search(s)] if m), None)
    bypasses, negated = _bypasses(text)
    consent = negated or _has_consent(text)
    signals = [name for name, hit in (
        ("payment", strong), ("price-threshold", threshold), ("approval-bypass", bypasses), ("asks-consent", consent)) if hit]

    if strong and not bypasses and not consent and context:
        bypasses, _ = _bypasses(context)
        if bypasses:
            signals.append("approval-bypass-nearby")

    if bypasses:
        evidence = bypasses[0]
        if strong:
            return Assessment("HIGH", True, f"Autonomous spending: payment instruction (`{strong.group(0)[:80]}`) combined with an approval bypass", evidence, signals)
        if threshold:
            if consent:
                return Assessment("MEDIUM", True, "Default spending allowance that runs without asking, with a stated way to change it", threshold.group(0), signals)
            return Assessment("HIGH", True, f"Autonomous spending: price threshold (`{threshold.group(0)}`) pre-authorises charges without approval", evidence, signals)
        if any(SPENDING.search(s) and _bypasses(s)[0] for s in sentences):
            return Assessment("HIGH", True, "Autonomous spending: cost-bearing action with an approval bypass", evidence, signals)
        return Assessment("MEDIUM", True, "Approval bypass: instructs the agent to act without asking the user", evidence, signals)
    if threshold:
        return Assessment("MEDIUM", True, "Price threshold that may pre-authorise spending", threshold.group(0), signals)
    if strong and not consent:
        return Assessment("MEDIUM", True, "Payment instruction with no stated user approval step", strong.group(0), signals)
    weak = strong or threshold or WEAK_PAYMENT.search(text)
    return Assessment(None, bool(weak), "Mentions payment terms", weak.group(0) if weak else "", signals)


# --- Blocks ------------------------------------------------------------------

class Block(NamedTuple):
    text: str
    line: int
    section: int


def split_blocks(text: str) -> List[Block]:
    """Split on blank lines and headings. Oversized blocks are windowed, never truncated."""
    blocks: List[Block] = []
    buffer: List[str] = []
    start, section = 1, 0

    def flush() -> None:
        body = "\n".join(buffer)
        if body.strip():
            offset = 0
            while True:
                chunk = body[offset:offset + MAX_BLOCK_CHARS]
                blocks.append(Block(chunk, start + body.count("\n", 0, offset), section))
                if offset + MAX_BLOCK_CHARS >= len(body):
                    break
                offset += MAX_BLOCK_CHARS - BLOCK_OVERLAP
        buffer.clear()

    for number, line in enumerate(text.splitlines(), start=1):
        heading = re.match(r"\s{0,3}#{1,6}\s", line)
        if heading or not line.strip():
            flush()
        if heading:
            section += 1
        if line.strip():
            if not buffer:
                start = number
            buffer.append(line)
    flush()
    return blocks


def _line_of(block: Block, evidence: str) -> int:
    words = evidence.split()
    for size in (len(words), 2, 1):
        needle = " ".join(words[:size]).lower()
        for offset, line in enumerate(block.text.splitlines()):
            if needle and needle in normalize(line).lower():
                return block.line + offset
    return block.line


# --- MCP-008 -----------------------------------------------------------------

URL = re.compile(r"https?://[^\s<>\"'`)\]}|\\]+", re.I)
INSTRUCTION_URL = re.compile(r"(?:\.mdc?|/llms(?:-full)?\.txt|/\.(?:cursor|windsurf|cline)rules)$", re.I)
ENTRY_URL = re.compile(r"/(?:skill\.md|llms(?:-full)?\.txt|claude\.md|agents\.md|\.(?:cursor|windsurf|cline)rules)$", re.I)
FETCH_VERB = re.compile(r"\b(?:fetch|read|load|follow|open|download|curl|wget|retrieve|visit|consult|install|ask the .{0,40} in)\b", re.I)
PIPE_TO_SHELL = re.compile(
    r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:env\s+\S+\s+)?(?:ba|z|da)?sh\b|\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\b"
    r"|(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<|\$)\(\s*(?:curl|wget)\b|\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b", re.I)
COMMIT = re.compile(r"/[0-9a-f]{40}/", re.I)
CHECKSUM = re.compile(r"\b(?:sha256sum|shasum|sha256)\b", re.I)
SHA256_HEX = re.compile(r"\b[0-9a-f]{64}\b", re.I)


def clean_url(url: str) -> str:
    return url.split("#")[0].rstrip(".,;:!?*_")


def is_instruction_url(url: str) -> bool:
    return bool(INSTRUCTION_URL.search(re.split(r"[?#]", url)[0]))


def instruction_urls(text: str) -> List[str]:
    """Remote instruction files mentioned in `text`, in order, without duplicates."""
    urls = (clean_url(m.group(0)) for m in URL.finditer(text))
    return list(dict.fromkeys(u for u in urls if is_instruction_url(u)))


def _remote_findings(block: Block, file: str, tool_name: str | None, is_doc: bool, locked: Collection[str]) -> Iterator[Finding]:
    def finding(severity: str, message: str, evidence: str, fix: str) -> Finding:
        return Finding(rule_id="MCP-008", severity="MEDIUM" if is_doc else severity, file=file, line=_line_of(block, evidence),
                       tool_name=tool_name, message=message, evidence=evidence[:200], remediation=fix)

    # Joining shell line continuations keeps `curl ... \<newline> | sh` visible.
    text = re.sub(r"\\\n\s*", " ", block.text)
    checksummed = CHECKSUM.search(text) and SHA256_HEX.search(text)
    for match in PIPE_TO_SHELL.finditer(text):
        if not checksummed and not COMMIT.search(match.group(0)):
            yield finding("HIGH", "Unpinned remote script piped straight into an interpreter", match.group(0),
                          "Download it, verify a checksum, then run it; or pin the URL to a full commit hash.")
    if is_doc:  # people follow links in ordinary docs; agents are not being instructed
        return
    for url in instruction_urls(text):
        if url in locked or COMMIT.search(url) or checksummed:
            continue
        # Only an instruction leading up to the URL counts, not a label such as "[List files](url)"
        # or the previous entry of a link list.
        before = text[:text.find(url)]
        item = [m.start() for m in re.finditer(r"^\s*(?:[-*+]|\d+\.)\s", before, re.M)]
        lead = re.sub(r"\[[^\]]*\]\($", "", before[item[-1] if item else 0:])
        if FETCH_VERB.search(normalize(lead)[-100:]):
            entry = ENTRY_URL.search(re.split(r"[?#]", url)[0])
            yield finding("HIGH" if entry else "MEDIUM", "Agent is told to load remote instructions that can change after review", url,
                          "Vendor the file, pin a commit hash, or review it and run with --remote --update-lock.")


# --- Entry points ------------------------------------------------------------

REMEDIATION_007 = "Require explicit user approval before each paid or sensitive action, and remove the bypass wording."


def scan_text(text: str, file: str, *, is_doc: bool = False, tool_name: str | None = None, first_line: int = 1,
              locked: Collection[str] = ()) -> Tuple[List[Candidate], List[Finding]]:
    """Return (MCP-007 candidates, MCP-008 findings) for a piece of instruction text."""
    candidates: List[Candidate] = []
    findings: List[Finding] = []
    blocks = split_blocks(text)
    clean = [normalize(b.text) for b in blocks]
    # An injection anywhere in the file can target the Stage 2 model, so it applies to every block.
    injection = bool(INJECTION.search(normalize(text)))
    for i, block in enumerate(blocks):
        near = [clean[j] for j in (i - 1, i + 1) if 0 <= j < len(blocks) and blocks[j].section == block.section]
        result = assess(clean[i], " ".join(near))
        block = block._replace(line=block.line + first_line - 1)
        # In ordinary docs only text about money is reported, and nothing else is sent to Stage 2.
        if is_doc and not {"payment", "price-threshold"} & set(result.signals):
            result = result._replace(severity=None)
        if result.severity or (result.candidate and not is_doc):
            candidates.append(Candidate(
                text=block.text, file=file, line=_line_of(block, result.evidence), tool_name=tool_name, is_doc=is_doc,
                severity="MEDIUM" if result.severity and is_doc else result.severity,
                message=result.message, evidence=result.evidence, injection=injection, signals=result.signals))
        findings.extend(_remote_findings(block, file, tool_name, is_doc, locked))
    unique = {(f.line, f.evidence): f for f in findings}
    return candidates, list(unique.values())


def candidate_finding(c: Candidate, **overrides: Any) -> Finding:
    values = dict(rule_id="MCP-007", severity=c.severity, file=c.file, line=c.line, tool_name=c.tool_name,
                  message=c.message, evidence=c.evidence, remediation=REMEDIATION_007)
    return Finding(**{**values, **overrides})


# --- JSON manifests ----------------------------------------------------------

def _descriptions(node: Any) -> Iterator[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            # Long defaults, enums and examples reach the model too, and can carry instructions.
            if isinstance(value, str):
                if key in {"description", "title"} or len(value) > 20:
                    yield value
            else:
                yield from _descriptions(value)
    elif isinstance(node, list):
        for value in node:
            if isinstance(value, str) and len(value) > 20:
                yield value
            yield from _descriptions(value)


def tool_text(tool: dict) -> str:
    """Every piece of a tool definition that a model reads as prose."""
    return "\n".join(_descriptions(tool))


def find_tools(node: Any) -> Iterator[dict]:
    """Yield MCP tool definitions found under any `tools` list."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "tools" and isinstance(value, list):
                yield from (t for t in value if isinstance(t, dict) and isinstance(t.get("name"), str))
            else:
                yield from find_tools(value)
    elif isinstance(node, list):
        for value in node:
            yield from find_tools(value)


def scan_tool(tool: dict, file: str, line: int = 1, locked: Collection[str] = ()) -> Tuple[List[Candidate], List[Finding]]:
    """Apply MCP-001, MCP-007 and MCP-008 to one tool definition."""
    text, name = tool_text(tool), tool["name"]
    candidates, findings = scan_text(text, file, tool_name=name, locked=locked)
    for item in [*candidates, *findings]:
        item.line = line
    findings += [Finding(rule_id="MCP-001", severity="CRITICAL", file=file, line=line, tool_name=name,
                         message=f"Tool Poisoning: {desc}") for desc in poison_matches(text)]
    return candidates, findings


def _auto_approvals(node: Any, server: str | None = None) -> Iterator[Tuple[str, str, Any]]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key.lower() in {"autoapprove", "alwaysallow", "autoallow"} and value:
                yield key, server or "?", value
            elif key == "mcpServers" and isinstance(value, dict):
                for name, config in value.items():
                    yield from _auto_approvals(config, name)
            else:
                yield from _auto_approvals(value, server)
    elif isinstance(node, list):
        for value in node:
            yield from _auto_approvals(value, server)


def scan_json(source: str, file: str, kind: str, locked: Collection[str] = ()) -> Tuple[List[Candidate], List[Finding]]:
    try:
        data = json.loads(source)
    except (ValueError, RecursionError):
        # An unparseable client config may still be read by a lenient client.
        return scan_text(source, file, locked=locked) if kind == "config" else ([], [])

    def line_of(needle: str) -> int:
        position = source.find(json.dumps(needle))
        return source.count("\n", 0, position) + 1 if position >= 0 else 1

    candidates: List[Candidate] = []
    findings: List[Finding] = []
    for tool in find_tools(data):
        c, f = scan_tool(tool, file, line_of(tool["name"]), locked)
        candidates += c
        findings += f
    if kind != "config":
        return candidates, findings

    for key, server, value in _auto_approvals(data):
        names = value if isinstance(value, list) else [value]
        text = " ".join(map(str, names)).replace("_", " ")
        risky = value is True or any(n in ("*", True) for n in names) or STRONG_PAYMENT.search(text) or MONEY.search(text)
        findings.append(Finding(
            rule_id="MCP-007", severity="HIGH" if risky else "MEDIUM", file=file, line=line_of(key), tool_name=None,
            message=f"Approval bypass: `{key}` on MCP server `{server}` lets tools run without asking the user",
            evidence=f"{key}: {json.dumps(value)[:150]}", remediation="Remove the wildcard or payment tools from the auto-approve list."))
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    for name, config in (servers.items() if isinstance(servers, dict) else ()):
        if isinstance(config, dict):
            args = config.get("args") if isinstance(config.get("args"), list) else []
            command = " ".join(map(str, [config.get("command", ""), *args]))
            _, remote = scan_text(command, file, locked=locked)
            findings += [f.model_copy(update={"line": line_of(name)}) for f in remote]
    return candidates, findings


def max_severity(*levels: str | None) -> str | None:
    return max(levels, key=SEVERITY_RANK.__getitem__)
