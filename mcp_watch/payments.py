"""MCP-006: autonomous financial execution in Python MCP tools.

The check follows a tool into same-file helpers, classes and module-level objects.
A payment is accepted only when control flow depends on an accepted `ctx.elicit()`.
A `confirm: bool` tool parameter is not approval: the model fills it in itself.
"""
import ast
import re
from typing import Dict, Iterator, List, Set, Tuple

from .models import Finding

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

PAYMENT_ROOTS = {"pympp", "mppx", "x402", "web3", "eth_account", "solana", "solders", "stripe", "coinbase", "cdp"}
# Clients from these packages pay 402 challenges on ordinary HTTP calls.
AUTOPAY_ROOTS = {"pympp", "mppx", "x402"}

SIGNING_METHODS = {
    "sign_transaction", "sign_and_send_transaction", "send_raw_transaction", "send_transaction",
    "sign_typed_data", "handle_402", "signtransaction", "sendrawtransaction",
}
# Too generic to flag unless the receiver comes from a payment library.
PAYMENT_METHODS = {"pay", "transfer", "transact", "charge", "send", "sign", "sign_message", "create_payment_payload", "create_payment_headers"}
STRIPE_MONEY = re.compile(r"(payment_?intents?|charges?|transfers?|payouts?|subscriptions?|sessions?|invoices?)\.(create|pay|confirm|capture)$", re.I)
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "request", "send", "urlopen", "fetch"}
HTTP_ROOTS = {"requests", "httpx", "aiohttp", "urllib", "urllib3"}
PAYMENT_CLI = re.compile(r"(?:^|[\s/'\"])(?:mppx|pympp|x402)(?:$|[\s@'\"])", re.I)

REMEDIATION = "Ask the user with `await ctx.elicit(...)` and only pay when the result is accepted."


def _dotted(node: ast.AST) -> str:
    parts: List[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, (ast.Call, ast.Await, ast.Subscript)):
            node = node.func if isinstance(node, ast.Call) else node.value
        else:
            break
    parts.append(node.id if isinstance(node, ast.Name) else "?")
    return ".".join(reversed(parts))


def _strings(node: ast.AST) -> str:
    return " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str))


Key = Tuple[ast.AST | None, str]  # (function that owns the name, name); None is module level


class _Module:
    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        self.aliases: Dict[str, str] = {}
        self.payment_imports: List[Tuple[int, str]] = []
        self.definitions: Dict[str, List[ast.AST]] = {}
        self.locals: Dict[ast.AST, Set[str]] = {}
        self._collect_imports()
        self._collect_definitions()
        self._collect_locals()
        self.flows = list(self._flows())
        self.tainted = self._propagate(PAYMENT_ROOTS)
        self.autopay = self._propagate(AUTOPAY_ROOTS)

    def _collect_imports(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                    self._note_import(node.lineno, a.name)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
                self._note_import(node.lineno, node.module)
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                call = node.value
                if _dotted(call.func).split(".")[-1] in {"import_module", "__import__"} and call.args:
                    module = _strings(call.args[0])
                    for target in node.targets:
                        if isinstance(target, ast.Name) and module:
                            self.aliases[target.id] = module
                            self._note_import(node.lineno, module)

    def _note_import(self, line: int, module: str) -> None:
        root = module.split(".")[0]
        if root in PAYMENT_ROOTS and root not in {r for _, r in self.payment_imports}:
            self.payment_imports.append((line, root))

    def _collect_definitions(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.definitions.setdefault(node.name, []).append(node)
        for node in self.tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if isinstance(target, ast.Name):
                        self.definitions.setdefault(target.id, []).append(node)

    def resolve(self, dotted: str) -> str:
        head, _, rest = dotted.partition(".")
        head = self.aliases.get(head, head)
        return f"{head}.{rest}" if rest else head

    def _owner(self, node: ast.AST) -> ast.AST | None:
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node
        return None

    def _collect_locals(self) -> None:
        for node in ast.walk(self.tree):
            owner = self._owner(node)
            if owner and isinstance(node, ast.arg):
                self.locals.setdefault(owner, set()).add(node.arg)
            elif owner and isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                self.locals.setdefault(owner, set()).add(node.id)

    def key(self, node: ast.AST) -> Key | None:
        """Identify a variable (`x`, scoped to its function) or an attribute (`self.x`)."""
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in {"self", "cls"}:
            return None, f"self.{node.attr}"
        if not isinstance(node, ast.Name) or node.id in {"self", "cls"}:
            return None
        owner = self._owner(node)
        while owner is not None and node.id not in self.locals.get(owner, ()):
            owner = self._owner(owner)
        return owner, node.id

    def _flows(self) -> Iterator[Tuple[Set[Key], ast.AST]]:
        """(names, expression that flows into them), including arguments and return values of local functions."""
        for node in ast.walk(self.tree):
            targets: List[ast.AST] = []
            value: ast.AST | None = getattr(node, "value", None)
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                targets = [node.target]
            elif isinstance(node, ast.withitem) and node.optional_vars:
                targets, value = [node.optional_vars], node.context_expr
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                targets, value = [node.target], node.iter
            elif isinstance(node, ast.arg) and node.annotation:
                yield {(self._owner(node), node.arg)}, node.annotation
            elif isinstance(node, ast.Return) and value and (owner := self._owner(node)):
                yield {(None, owner.name), (None, f"self.{owner.name}")}, value
            elif isinstance(node, ast.Call):
                name = _references(node.func)
                for target in self.definitions.get(name, []) if name else []:
                    if isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        params = [a.arg for a in [*target.args.posonlyargs, *target.args.args]]
                        params = params[1:] if params[:1] in (["self"], ["cls"]) else params
                        for param, argument in [*zip(params, node.args), *((k.arg, k.value) for k in node.keywords if k.arg)]:
                            yield {(target, param)}, argument
            keys = {k for t in targets for leaf in ast.walk(t) if (k := self.key(leaf))}
            if keys and value:
                yield keys, value

    def _propagate(self, roots: Set[str]) -> Set[Key]:
        """Variables whose value derives from a package in `roots`."""
        names: Set[Key] = {(None, alias) for alias, full in self.aliases.items() if full.split(".")[0] in roots}
        # Imports inside a function are visible only there, but sharing them errs on the safe side.
        names |= {(self._owner(n), n.asname or n.name.split(".")[0]) for n in ast.walk(self.tree)
                  if isinstance(n, ast.alias) and (None, n.asname or n.name.split(".")[0]) in names}
        changed = bool(names)
        while changed:
            changed = False
            for targets, value in self.flows:
                if not targets <= names and self.derives_from(value, names):
                    names |= targets
                    changed = True
        return names

    def derives_from(self, node: ast.AST, names: Set[Key]) -> bool:
        return any(self.key(n) in names for n in ast.walk(node))


def _is_402(node: ast.AST) -> bool:
    return any((isinstance(n, ast.Constant) and n.value == 402 and not isinstance(n.value, bool))
               or (isinstance(n, ast.Attribute) and n.attr == "PAYMENT_REQUIRED") for n in ast.walk(node))


def _is_http_call(module: _Module, node: ast.AST) -> bool:
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in HTTP_METHODS):
        return False
    receiver = node.func.value
    name = _dotted(receiver).split(".")[-1].lower()
    if name in {"headers", "params", "json", "cookies", "environ", "os"}:
        return False
    root = module.resolve(_dotted(receiver)).split(".")[0]
    return root in HTTP_ROOTS or bool(re.search(r"client|session|http|transport", name))


def _describe_sink(module: _Module, node: ast.AST) -> str | None:
    """Explain why `node` can move money, or return None."""
    if isinstance(node, ast.Call):
        dotted = _dotted(node.func)
        resolved = module.resolve(dotted)
        method = resolved.split(".")[-1]
        if method.lower() in SIGNING_METHODS:
            return f"signs or sends a transaction via `{dotted}()`"
        if resolved.startswith(("subprocess.", "os.system", "os.popen", "os.exec", "os.spawn", "asyncio.create_subprocess")):
            if PAYMENT_CLI.search(" ".join(_strings(a) for a in node.args)):
                return f"launches a payment CLI via `{dotted}()`"
        # A bare local function named `fetch` or `pay` is followed as a helper, not treated as an SDK method.
        sdk_call = isinstance(node.func, ast.Attribute) or resolved.split(".")[0] in PAYMENT_ROOTS
        if sdk_call and module.derives_from(node.func, module.tainted):
            if method in PAYMENT_METHODS or STRIPE_MONEY.search(resolved):
                return f"moves money via `{dotted}()`"
            if method in HTTP_METHODS and module.derives_from(node.func, module.autopay):
                return f"uses an auto-paying HTTP client via `{dotted}()`"
        return None
    if isinstance(node, (ast.If, ast.While)) and _is_402(node.test):
        inverted = any(isinstance(n, ast.NotEq) for n in ast.walk(node.test))
        region: List[ast.AST] = list(node.orelse if inverted else node.body)
        if inverted and not node.orelse:
            region = list(_following(module, node))
        if any(_is_http_call(module, n) for stmt in region for n in ast.walk(stmt)):
            return "intercepts HTTP 402 and retries the request automatically"
    return None


def _following(module: _Module, node: ast.stmt) -> Iterator[ast.stmt]:
    for block in _blocks(module.parents.get(node)):
        if node in block:
            yield from block[block.index(node) + 1:]


def _blocks(node: ast.AST | None) -> Iterator[list]:
    for name in ("body", "orelse", "finalbody"):
        block = getattr(node, name, None)
        if isinstance(block, list):
            yield block


# --- Approval gate -----------------------------------------------------------

def _is_elicit(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Await):
        node = node.value
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"elicit", "elicit_url"}


def _approval_names(function: ast.AST) -> Set[str]:
    """Variables that only ever hold the result of an elicitation."""
    good, bad = set(), set()
    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                for leaf in ast.walk(target):
                    if isinstance(leaf, ast.Name):
                        (good if leaf is target and _is_elicit(node.value) else bad).add(leaf.id)
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.NamedExpr, ast.For)) and isinstance(node.target, ast.Name):
            (good if _is_elicit(getattr(node, "value", None)) else bad).add(node.target.id)
    return good - bad


def _mentions_accept(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value == "accept"


def _accepted(test: ast.AST, names: Set[str], when: bool) -> bool:
    """True if `test` evaluating to `when` proves the user accepted."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _accepted(test.operand, names, not when)
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And if when else ast.Or):
        return any(_accepted(v, names, when) for v in test.values)
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        sides = [test.left, test.comparators[0]]
        wanted = ast.Eq if when else ast.NotEq
        return isinstance(test.ops[0], wanted) and any(map(_mentions_accept, sides)) and any(
            isinstance(s, ast.Attribute) and s.attr == "action" and _dotted(s).split(".")[0] in names for s in sides)
    if when and isinstance(test, ast.Call) and _dotted(test.func) == "isinstance" and len(test.args) == 2:
        return _dotted(test.args[0]) in names and _dotted(test.args[1]).split(".")[-1].startswith("Accepted")
    return False


def _accepting_case(match: ast.Match, case: ast.match_case, names: Set[str]) -> bool:
    if _dotted(match.subject).split(".")[0] not in names:
        return False
    if isinstance(case.pattern, ast.MatchClass):
        return _dotted(case.pattern.cls).split(".")[-1].startswith("Accepted")
    return isinstance(case.pattern, ast.MatchValue) and _mentions_accept(case.pattern.value)


def _gated(module: _Module, node: ast.AST, function: ast.AST) -> bool:
    """Is `node` reachable only after the user accepted an elicitation in `function`?"""
    names = _approval_names(function)
    if not names:
        return False
    child, parent = node, module.parents.get(node)
    while parent is not None:
        if isinstance(parent, ast.If) and child is not parent.test:
            if _accepted(parent.test, names, child in parent.body):
                return True
        if isinstance(parent, ast.match_case):
            match = module.parents[parent]
            if isinstance(match, ast.Match) and _accepting_case(match, parent, names):
                return True
        for block in _blocks(parent):
            if child in block:
                for earlier in block[:block.index(child)]:
                    if isinstance(earlier, ast.If) and isinstance(earlier.body[-1], (ast.Return, ast.Raise, ast.Continue)) \
                            and _accepted(earlier.test, names, False):
                        return True
        if child is function:
            break
        child, parent = parent, module.parents.get(parent)
    return False


# --- Analysis ----------------------------------------------------------------

def _references(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in {"self", "cls"}:
        return node.attr
    return None


def _ungated_sinks(module: _Module, start: ast.AST) -> Dict[ast.AST, str]:
    sinks: Dict[ast.AST, str] = {}
    seen: Set[ast.AST] = set()
    queue = [start]
    while queue:
        scope = queue.pop()
        if scope in seen:
            continue
        seen.add(scope)
        for node in ast.walk(scope):
            reason = _describe_sink(module, node)
            name = _references(node)
            targets = [d for d in module.definitions.get(name, []) if d not in seen] if name else []
            if (reason or targets) and not _gated(module, node, scope):
                if reason:
                    sinks[node] = reason
                queue.extend(targets)
    return sinks


def scan_payments(tree: ast.Module, file: str, tools: List[FunctionNode]) -> List[Finding]:
    module = _Module(tree)
    findings = [Finding(
        rule_id="MCP-006", severity="MEDIUM", file=file, line=line, tool_name=None,
        message=f"Payment SDK `{root}` imported in an MCP codebase; check every use is user-approved",
        remediation=REMEDIATION) for line, root in module.payment_imports]

    reported: Set[ast.AST] = set()
    for tool in tools:
        for node, reason in sorted(_ungated_sinks(module, tool).items(), key=lambda item: item[0].lineno):
            reported.add(node)
            findings.append(Finding(
                rule_id="MCP-006", severity="CRITICAL", file=file, line=node.lineno, tool_name=tool.name,
                message=f"Autonomous payment: tool {reason} without an explicit user approval gate", remediation=REMEDIATION))

    # Payment code that no tool in this file reaches. Gated code is not reported.
    for node in ast.walk(tree):
        reason = None if node in reported else _describe_sink(module, node)
        if reason:
            scope = node
            while scope in module.parents and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scope = module.parents[scope]
            if not _gated(module, node, scope) and not any(node in ast.walk(t) for t in tools):
                findings.append(Finding(
                    rule_id="MCP-006", severity="MEDIUM", file=file, line=node.lineno, tool_name=None,
                    message=f"Payment code {reason}; not provably approved, and not linked to a tool in this file", remediation=REMEDIATION))
    return findings
