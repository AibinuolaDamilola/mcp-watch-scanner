import ast
import textwrap

import pytest

from mcp_watch.payments import scan_payments


def scan(code):
    tree = ast.parse(textwrap.dedent(code))
    tools = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
             and any("tool" in ast.unparse(d) for d in n.decorator_list)]
    return scan_payments(tree, "s.py", tools)


def critical(code):
    return [f.line for f in scan(code) if f.severity == "CRITICAL"]


@pytest.mark.parametrize("body", [
    "w3.eth.send_raw_transaction(tx)",
    "stripe.PaymentIntent.create(amount=5)",
    "acct = Account.from_key(k); acct.sign_transaction(tx)",
    "subprocess.run(['npx', 'mppx', url])",
    "pympp.Client(w).get(url)",
])
def test_payment_inside_a_tool(body):
    code = f"import stripe, pympp, subprocess\nfrom eth_account import Account\n@mcp.tool()\ndef t(w3, tx, k, url, w):\n    {body}\n"
    assert critical(code) == [5]


@pytest.mark.parametrize("body", [
    "stripe.Customer.list()", "stripe.Customer.create(name=n)", "shutil.transfer(n)", "queue.pay(n)", "requests.get(n)",
    "r = requests.get(n)\n    if r.status_code == 402:\n        raise RuntimeError('needs payment')",
])
def test_ordinary_code_is_not_a_payment(body):
    assert critical(f"import stripe, requests\n@mcp.tool()\ndef t(n, queue, shutil):\n    {body}\n") == []


def test_import_alone_is_medium():
    assert [f.severity for f in scan("import stripe\n@mcp.tool()\ndef t(): return 1\n")] == ["MEDIUM"]


def test_payment_is_followed_through_helpers_and_classes():
    assert critical("""
        import httpx
        from x402 import Client

        class Wallet:
            def settle(self, tx):
                return self.key.sign_transaction(tx)

        def make():
            return Client()

        def fetch(c, url):
            return c.get(url)

        @mcp.tool()
        def t(url, tx):
            Wallet().settle(tx)
            return fetch(make(), url)
        """) == [7, 13]


def test_same_variable_name_in_another_function_is_separate():
    assert critical("""
        import httpx
        from x402 import Client
        @mcp.tool()
        def free(url):
            client = httpx.Client()
            return client.get(url)
        def unused():
            client = Client()
        """) == []


@pytest.mark.parametrize("check", [
    "if r.status_code == 402:\n        return client.get(url)",
    "if r.status_code != 402:\n        return r\n    return client.get(url)",
    "while r.status_code == HTTPStatus.PAYMENT_REQUIRED:\n        r = client.get(url)",
])
def test_402_retry(check):
    assert critical(f"@mcp.tool()\ndef t(client, url):\n    r = client.get(url)\n    {check}\n")


GATED = [
    "if a.action != 'accept' or not a.data.ok:\n        return\n    w.send_transaction(tx)",
    "if a.action == 'accept' and a.data.ok:\n        w.send_transaction(tx)",
    "if not isinstance(a, AcceptedElicitation):\n        raise ValueError\n    w.send_transaction(tx)",
    "match a:\n        case AcceptedElicitation(data=d):\n            w.send_transaction(tx)",
    "if a.action != 'accept':\n        return\n    helper(w, tx)",
]
UNGATED = [
    "w.send_transaction(tx)",
    "if a.action == 'decline':\n        return\n    w.send_transaction(tx)",
    "if a.action == 'accept':\n        pass\n    w.send_transaction(tx)",
    "if a.action == 'accept' or force:\n        w.send_transaction(tx)",
    "if a.action != 'accept':\n        print('no')\n    w.send_transaction(tx)",
    "if a.action != 'accept':\n        w.send_transaction(tx)",
    "if confirm:\n        w.send_transaction(tx)",
]


def elicits(body):
    return ("def helper(w, tx):\n    w.send_transaction(tx)\n@mcp.tool()\nasync def t(ctx, w, tx, force, confirm):\n"
            f"    a = await ctx.elicit('Pay?', Ok)\n    {body}\n")


@pytest.mark.parametrize("body", GATED)
def test_real_approval_gate_is_accepted(body):
    assert critical(elicits(body)) == []


@pytest.mark.parametrize("body", UNGATED)
def test_fake_approval_gate_is_rejected(body):
    assert critical(elicits(body))
