"""Third parties: who is behind a host or an MCP server, and which way data went.

Everything here is read from what the agent asked for. A request is no proof of a connection, and the
content that was sent is not stored. Names come from `catalog.toml`; nothing is looked up online, because a
reputation service would learn which hosts you use.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from collections.abc import Callable, Iterable
from functools import cache, lru_cache
from importlib import resources

from .textutil import host_of, hosts_in_text, ident, norm_ip, text_matches

# How far a request went, weakest first.
FLOWS = ["named", "read", "used", "code", "sent"]


@cache
def catalog() -> dict:
    data = tomllib.loads(resources.files("agentsentinel").joinpath("catalog.toml").read_text("utf-8"))
    return {**data, "service": {s["id"]: s for s in data["service"]}}


def _covers(host: str, patterns: list[str]) -> bool:
    """`*.x.com` also covers x.com itself."""
    return text_matches(host, patterns) or text_matches("x." + host, [p for p in patterns if p.startswith("*.")])


# --- who ------------------------------------------------------------------------------------------------
_PLACEHOLDER = re.compile(r"(^|\.)(example\.(com|org|net)|example|invalid|localhost)$")
_NUMERIC = re.compile(r"\d{8,10}|0x[0-9a-f]+(\.0x[0-9a-f]+)*")


def is_outside(host: str) -> bool:
    """False for this computer, the local network and names reserved for examples."""
    if ip := norm_ip(host):
        return ipaddress.ip_address(ip).is_global
    if _NUMERIC.fullmatch(host):
        return True
    return (
        "." in host
        and not _PLACEHOLDER.search(host)
        and not host.endswith((".local", ".internal", ".lan", ".home.arpa"))
    )


def owner_domain(host: str) -> str:
    """The part of a name that one owner registered: api.shop.co.il becomes shop.co.il. An estimate; the public
    suffix list is longer."""
    parts = host.split(".")
    second = (
        len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("ac", "co", "com", "edu", "gov", "muni", "net", "org")
    )
    return ".".join(parts[-3 if second else -2 :])


@lru_cache(maxsize=8192)
def identify(host: str) -> dict:
    """{key, name, category, kind, signals}. kind is known, unfamiliar or suspicious."""
    data = catalog()
    for group in data["risky"]:
        if _covers(host, group["hosts"]) if "*." + host in group["hosts"] else text_matches(host, group["hosts"]):
            return _party(f"host:{owner_domain(host)}", owner_domain(host), "", "suspicious", [group["why"]])
    if norm_ip(host) is None and not _NUMERIC.fullmatch(host) and text_matches(host, data["shared"]):
        return _party(f"host:{host}", host, "Shared hosting", "unfamiliar", ["Anybody can publish under this domain"])
    for service in data["service"].values():
        if _covers(host, service["hosts"]):
            return _party(service["id"], service["name"], service["category"], "known", [])
    if norm_ip(host):
        return _party(f"host:{host}", host, "", "suspicious", ["A bare address: nothing says who runs it"])
    if _NUMERIC.fullmatch(host):
        return _party(f"host:{host}", host, "", "suspicious", ["An address disguised as a number"])
    domain = owner_domain(host)
    signals = []
    if twin := _imitates(host, domain):
        signals.append(f"The name resembles {twin}")
    if any(p.startswith("xn--") for p in host.split(".")):
        signals.append("The name has letters that can imitate others")
    return _party(f"host:{domain}", domain, "", "suspicious" if signals else "unfamiliar", signals)


def _party(key: str, name: str, category: str, kind: str, signals: list[str]) -> dict:
    return {"key": key, "name": name, "category": category, "kind": kind, "signals": signals}


@cache
def _brands() -> dict[str, str]:
    """Label to domain, for names long enough that a near match means something."""
    out = {}
    for service in catalog()["service"].values():
        for pattern in service["hosts"]:
            domain = owner_domain(pattern.removeprefix("*."))
            if norm_ip(domain) is None and len(label := domain.split(".")[0]) >= 6:
                out.setdefault(label, domain)
    return out


def _imitates(host: str, domain: str) -> str | None:
    label, brands = domain.split(".")[0], _brands()
    for brand, real in brands.items():
        if f"{real}." in host + "." and not host.endswith(real):
            return real  # github.com.login.test
        if label != brand and (_one_edit(label, brand) or brand in re.split(r"-", label)):
            return real
    return None


def _one_edit(a: str, b: str) -> bool:
    """One letter changed, added or left out, or two neighbours swapped."""
    if abs(len(a) - len(b)) > 1:
        return False
    i = next((n for n, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), min(len(a), len(b)))
    x, y = a[i:], b[i:]
    return x[1:] == y[1:] or x[1:] == y or x == y[1:] or (x[:2] == y[:2][::-1] and x[2:] == y[2:])


# Servers that run on this computer, or belong to the agent itself.
_OWN_MCP = ["ccd_*", "claude-in-chrome", "chrome", "claude_browser", "terminal", "visualize", "computer-use", "ide"]
_BROWSER_MCP = ["claude-in-chrome", "chrome", "claude_browser", "*playwright*", "*puppeteer*", "*browser*"]


@lru_cache(maxsize=4096)
def identify_mcp(server: str, tool: str | None) -> dict | None:
    if text_matches(server, _OWN_MCP):
        return None
    for field, value in (("mcp", server), ("mcp_tools", tool or "")):
        for service in catalog()["service"].values():
            if (patterns := service.get(field)) and text_matches(value, patterns):
                return _party(service["id"], service["name"], service["category"], "known", [])
    name = ident(server, 80)
    return _party(
        f"mcp:{name}", name, "MCP server", "unfamiliar", ["An MCP server. The record does not say who runs it"]
    )


def is_browser(server: str | None) -> bool:
    return bool(server) and text_matches(server, _BROWSER_MCP)


# --- which way --------------------------------------------------------------------------------------------
_WRITE = {
    "add",
    "append",
    "archive",
    "assign",
    "close",
    "comment",
    "copy",
    "create",
    "delete",
    "deploy",
    "drop",
    "edit",
    "import",
    "insert",
    "invite",
    "merge",
    "move",
    "patch",
    "post",
    "publish",
    "put",
    "remove",
    "rename",
    "reply",
    "resolve",
    "save",
    "send",
    "set",
    "share",
    "start",
    "submit",
    "transition",
    "trash",
    "update",
    "upload",
    "upsert",
    "write",
}
_READ = {
    "aggregate",
    "count",
    "describe",
    "discover",
    "download",
    "explain",
    "export",
    "fetch",
    "find",
    "get",
    "guide",
    "info",
    "list",
    "lookup",
    "query",
    "read",
    "retrieve",
    "schema",
    "search",
    "show",
    "status",
    "view",
    "whoami",
}


def mcp_flow(tool: str | None) -> str:
    """From the name of the tool alone; its arguments are not stored."""
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", tool or "")]
    for word in words:
        if word in _READ:
            return "read"
        if word in _WRITE:
            return "sent"
    return "used"


_METHOD = r"['\"]?(?:post|put|patch|delete)\b"
_CURL_SENDS = re.compile(
    rf"\s(?:-[a-z]*X\s*|--request[ =]|--method[ =])(?i:{_METHOD})"
    r"|\s-[a-zA-Z]*[dFT](?=\s|[@'\"{])|\s--(?:data[\w-]*|json|form(?:-string)?|upload-file|post-data|post-file|body-data|body-file)\b"
)
_PS_SENDS = re.compile(rf"-method\s+{_METHOD}|\s-(?:body|infile|form)\b", re.IGNORECASE)
_CODE_SENDS = re.compile(
    r"\.(?:post|put|patch|delete|upload\w*|put_object|send_message)\(|method['\"]?\s*[:=]\s*"
    + _METHOD
    + r"|urlopen\([^)]*data\s*=",
    re.IGNORECASE,
)
_CODE_READS = re.compile(
    r"\b(?:requests|httpx|axios|urllib|urlopen|aiohttp|fetch|goto|urlretrieve|websocket)\b", re.IGNORECASE
)
_INTERPRETER = re.compile(r"(?:uv run .*?)?(?:\$\S*|(?:python|py|pythonw|node|deno|bun|ruby|perl|php)[\d.]*)(?:\s|$)")
# Installers and shell scripts. A .py or .js address is mostly somebody reading source code or a web page.
_SCRIPT_FILE = re.compile(r"\.(?:sh|ps1|bat|cmd|exe|msi|appx|deb|rpm|dmg|pkg)(?=['\"\s?#]|$)", re.IGNORECASE)
# `curl x | bash` runs what arrives. `curl x | python -c "..."` only reads it.
_RUNS_INPUT = re.compile(
    r"(?:(?:bash|sh|zsh|dash|python|python3|node|perl|ruby)(?: -[sexu]+| -)*(?: -s .*)?|(?:iex|invoke-expression|eval|source)(?: .*)?)",
    re.DOTALL,
)


_CALL_OPEN = re.compile(r"[\w.]+\([^()]{0,160}$", re.DOTALL)
_ASSIGNED = re.compile(r"(?:^|[\s;{(,])([A-Za-z_]\w*)\s*=\s*[rfbu]{0,2}[\"'`]$")


def script_contacts(text: str, commands: list[str]) -> list[dict]:
    """{host, flow} for the addresses in a script that the command line carries with it, such as a
    here-document. An address counts as contacted only if a call uses it, directly or through a variable:
    scripts also hold addresses in test data, documents and XML namespaces."""
    if not any(_INTERPRETER.match(c) for c in commands):
        return []
    found: dict[str, str] = {}
    for match in list(re.finditer(r"(?:https?|wss?)://[^\s'\"<>|)`]+", text, re.IGNORECASE))[:200]:
        host = host_of(match.group(0))
        if not host:
            continue
        flow = _address_flow(text, match.start(), match.end())
        if host not in found or FLOWS.index(flow) > FLOWS.index(found[host]):
            found[host] = flow
    for host in hosts_in_text(text):
        found.setdefault(host, "named")
    return [{"host": h, "flow": f} for h, f in list(found.items())[:50]]


def _address_flow(text: str, start: int, end: int) -> str:
    before = text[max(0, start - 200) : start]
    if opened := _CALL_OPEN.search(before):
        if "base_url" in opened.group(0).lower():
            return script_flow(text)  # a client object: its later calls name only a path
        return script_flow(opened.group(0) + text[start : end + 200].split("\n", 1)[0])
    if not (assigned := _ASSIGNED.search(before)):
        return "named"
    names, flow = [assigned.group(1)], "named"
    # `url = base + "/items"` passes the address on.
    names += re.findall(rf"(?m)^\s*(\w+)\s*=[^\n]*\b{names[0]}\b", text)[:10]
    for name in dict.fromkeys(names):
        for call in re.findall(rf"[\w.]+\([^()\n]*\b{name}\b[^\n]*", text)[:20]:
            flow = max(flow, script_flow(call), key=FLOWS.index)
    return flow


def script_flow(text: str) -> str:
    return "sent" if _CODE_SENDS.search(text) else "read" if _CODE_READS.search(text) else "named"


def _host_flow(text: str, piped_into: set[str]) -> str:
    """What a command does with the hosts it names."""
    name, _, rest = text.partition(" ")
    first = rest.split(" ", 1)[0]
    if name in ("curl", "wget", "http", "https", "xh"):
        if _CURL_SENDS.search(" " + rest) and not re.search(r"\s(-[a-zA-Z]*G|--get)\b", " " + rest):
            return "sent"
        return "code" if name in piped_into or _SCRIPT_FILE.search(rest) else "read"
    if name in ("invoke-webrequest", "invoke-restmethod", "iwr", "irm"):
        return (
            "sent"
            if _PS_SENDS.search(" " + rest)
            else "code"
            if name in piped_into or _SCRIPT_FILE.search(rest)
            else "read"
        )
    if name in ("scp", "rsync"):
        target = rest.split()[-1] if rest.split() else ""
        return "sent" if re.match(r"[^\s/\\:-][^\s/\\:]+:", target) else "read"
    if name in ("ssh", "sftp", "ftp", "nc", "ncat", "telnet"):
        return "used"
    if name == "git":
        return (
            "sent"
            if first == "push"
            else "read"
            if first in ("clone", "fetch", "pull", "ls-remote", "submodule")
            else "named"
        )
    if name in ("docker", "podman"):
        return {"push": "sent", "pull": "code", "run": "code"}.get(first, "read")
    if name in (
        "ping",
        "nslookup",
        "dig",
        "tracert",
        "traceroute",
        "test-netconnection",
        "tnc",
        "resolve-dnsname",
        "start-process",
        "start",
        "chrome",
    ):
        return "read"
    if _INTERPRETER.match(text):
        return script_flow(text)
    return "named"


_AWS_WRITES = re.compile(
    r"(?:put|create|update|delete|send|invoke|publish|run|terminate|modify|attach|detach|register|copy|import|tag|upload|restore|reboot|stop|execute)-"
)
_GH_WRITES = {
    "create",
    "edit",
    "comment",
    "close",
    "reopen",
    "merge",
    "delete",
    "upload",
    "review",
    "rename",
    "set",
    "sync",
    "transfer",
    "add",
    "rerun",
    "cancel",
    "fork",
}
_INSTALLS = {"install", "i", "ci", "add", "update", "upgrade", "sync", "dlx"}


def _tool_contact(text: str) -> tuple[str, str] | None:
    """(service, flow) for a program that serves one company and does not name its host."""
    words = text.split()
    name, args = words[0], words[1:]
    if name == "npx" and args:  # `npx -y wrangler@4 deploy` runs wrangler
        while args and args[0].startswith("-"):
            args = args[1:]
        name, args = (args[0].split("@")[0], args[1:]) if args else ("", [])
    plain, skip = [], False
    for word in args:
        if skip:
            skip = False
        elif word.startswith("--") and "=" not in word and name in ("aws", "az", "gcloud") and not plain:
            skip = True  # `aws --profile x s3 ls`
        elif not word.startswith("-"):
            plain.append(word)
    first, second = (plain + ["", ""])[:2]
    if not first:
        return None
    if name == "gh":
        if first in ("auth", "help", "config", "completion", "alias", "extension"):
            return None
        method = re.search(r"(?:-X|--method)[ =]?(\w+)", text)
        if first == "api":
            sends = (
                method.group(1).upper() != "GET"
                if method
                else bool(re.search(r"\s(-f|-F|--field|--raw-field|--input)\b", text))
            )
            return "github", "sent" if sends else "read"
        return "github", "sent" if second in _GH_WRITES else "read"
    if name == "aws":
        if first in ("configure", "help", "sso"):
            return None
        if first == "s3":
            sends = second in ("rm", "mb", "rb") or (second in ("cp", "mv", "sync") and plain[-1].startswith("s3://"))
            return "aws", "sent" if sends else "read"
        return "aws", "sent" if _AWS_WRITES.match(second) else "read"
    if name in ("npm", "pnpm", "yarn"):
        return ("npm", "sent") if first == "publish" else ("npm", "code") if first in _INSTALLS else None
    if name in ("pip", "pip3", "pipx", "poetry"):
        return ("pypi", "sent") if first == "publish" else ("pypi", "code") if first in _INSTALLS else None
    if name == "uv":
        if first == "publish":
            return "pypi", "sent"
        return ("pypi", "code") if first in ("add", "sync") or second == "install" else None
    if name == "twine":
        return ("pypi", "sent") if first == "upload" else None
    if name == "cargo":
        return ("crates", "sent") if first == "publish" else ("crates", "code") if first in ("add", "install") else None
    if (
        name in ("docker", "podman")
        and first in ("push", "pull")
        and not re.match(r"[\w-]+(\.[\w-]+)+(:\d+)?/", second)
    ):
        return "docker", "sent" if first == "push" else "code"
    company = {"az": "microsoft", "gcloud": "google", "vercel": "vercel", "netlify": "netlify", "wrangler": "cloudflare",
               "stripe": "stripe", "supabase": "supabase", "eas-cli": "expo", "eas": "expo"}.get(name)  # fmt: skip
    if company:
        writes = {"deploy", "create", "update", "delete", "publish", "upload", "secret", "submit", "push", "put", "add"}
        return company, "sent" if writes & {first, second} else "used"
    return None


def mcp_owners(calls: Iterable[tuple[str, str | None]]) -> dict[str, str | None]:
    """MCP server to party key. One telling tool name identifies all calls of a server that is named by an id."""
    owners: dict[str, str | None] = {}
    for server, tool in calls:
        party = identify_mcp(server, tool)
        if server not in owners or (party and party["kind"] == "known"):
            owners[server] = party["key"] if party else None
    return owners


def contacts(
    action: dict, parsed: dict, owners: dict[str, str | None], names_secret: Callable[[dict], bool]
) -> list[dict]:
    """Every third party that one action names or uses: {key, host, flow, via, secret}. Strongest flow per host.

    `secret` says that the sending command itself names a sensitive file, as in `curl -d @.env`. A line that
    reads a key from a file and then calls an API is a different matter."""
    found: dict[tuple, dict] = {}

    def add(key: str, host: str | None, flow: str, via: str, secret: bool = False) -> None:
        old = found.get((key, host))
        if old is None or (FLOWS.index(flow), secret) > (FLOWS.index(old["flow"]), old["secret"]):
            found[(key, host)] = {"key": key, "host": host, "flow": flow, "via": via, "secret": secret}

    def add_host(host: str, flow: str, via: str, secret: bool = False) -> None:
        if is_outside(host):
            add(identify(host)["key"], host, flow, via, secret)

    server, _, tool = (action["mcp"] or "").partition("/")
    commands = parsed["commands"]
    if commands:
        piped_into = {p for c in commands if _RUNS_INPUT.fullmatch(c["text"]) for p in c["piped_from"]}
        for c in commands:
            if not c["text"].strip():
                continue
            for host in c["hosts"]:
                flow = _host_flow(c["text"], piped_into)
                add_host(host, flow, "command", flow == "sent" and names_secret(c))
            if known := _tool_contact(c["text"]):
                add(known[0], None, known[1], "command", known[1] == "sent" and names_secret(c))
        for item in parsed.get("script", []):
            if not any(item["host"] in c["hosts"] for c in commands):
                add_host(item["host"], item["flow"], "script")
    elif server:
        if owner := owners.get(server):
            add(owner, None, mcp_flow(tool), "mcp")
        for h in action["hosts"]:
            add_host(h["host"], "read", "browser" if is_browser(server) else "mcp")
    elif action["url"] and (host := host_of(action["url"])):
        add_host(host, "read", "web")
    elif action["tool"] == "WebSearch":
        add("anthropic", None, "read", "web")
    return list(found.values())


def touches(command: dict, key: str) -> bool:
    """Whether one parsed command is a contact with this party."""
    if any(identify(h)["key"] == key for h in command["hosts"]):
        return True
    known = _tool_contact(command["text"]) if command["text"].strip() else None
    return bool(known) and known[0] == key


def describe(key: str, host: str | None = None) -> dict:
    """The party for a key that `contacts` returned."""
    if key.startswith("host:"):
        return identify(host or key[5:])
    if key.startswith("mcp:"):
        return identify_mcp(key[4:], None) or _party(key, key[4:], "MCP server", "unfamiliar", [])
    service = catalog()["service"][key]
    return _party(key, service["name"], service["category"], "known", [])


# --- how to treat it ------------------------------------------------------------------------------------
DECISIONS = ("approved", "rejected")


def in_settings(party: dict, known_hosts: list[str], hosts: list[str]) -> bool:
    """Whether `known_hosts` in config.toml already covers this party."""
    if service := catalog()["service"].get(party["key"]):
        hosts = ["x." + service["hosts"][0].removeprefix("*.")]
    return bool(hosts and known_hosts) and all(text_matches(h, known_hosts) for h in hosts)


def group_of(party: dict, decision: str | None, settled: bool) -> str:
    """approved, rejected, known, unfamiliar or suspicious. What the user decided comes first."""
    return decision or ("approved" if settled else party["kind"])


# Severity of a case by group and by what the agent asked for. Nothing listed means no case.
SEVERITY = {
    "rejected": {"sent": "high", "code": "high", "used": "medium", "read": "medium"},
    "suspicious": {"sent": "high", "code": "high", "used": "medium", "read": "low"},
    "unfamiliar": {"sent": "medium", "code": "medium"},
    "known": {"sent": "low"},
    "approved": {},
}


def visited(tool_input) -> list[str]:
    """Hosts of the addresses that a call was told to open. Nothing else of its arguments is kept."""
    found, todo = [], [(tool_input, 0)]
    while todo and len(found) < 50:
        value, depth = todo.pop(0)
        if depth > 6 or len(todo) > 2000:
            break
        if isinstance(value, dict):
            for name, item in value.items():
                if isinstance(item, str) and str(name).lower() in ("url", "uri", "href"):
                    address = item if "://" in item else "https://" + item
                    if address.lower().startswith(("http://", "https://")):
                        found.append(host_of(address))
                else:
                    todo.append((item, depth + 1))
        elif isinstance(value, list):
            todo += [(item, depth + 1) for item in value[:200]]
    return list(dict.fromkeys(h for h in found if h and ("." in h or h == "localhost")))
