"""Take a shell command line apart into the simple commands it contains, using tree-sitter grammars.

Parsing keeps `echo "git push --force"` apart from running it, and finds commands inside loops,
substitutions, nested shells and wrappers such as `sudo`. It is static: variables, aliases, scripts and
generated code are not followed, so it finds careless commands, not deliberately hidden ones.

Secrets are masked word by word. A pattern applied to a whole line can run past a quote and hide the next
command from the rules.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass, replace
from functools import cache, lru_cache

import tree_sitter_bash
import tree_sitter_powershell
from tree_sitter import Language, Node, Parser

from .redact import MASK, join_split_mask, mask_word, redact, secret_follows, visible
from .textutil import host_argument, hosts_in_text, names_in_text

MAX_PARSE = 20_000
MAX_COMMANDS = 400
MAX_LISTED = 1000  # paths and names kept per command line
MAX_DEPTH = 6


@dataclass(frozen=True)
class Command:
    name: str  # lower case, without directory or .exe
    args: tuple[str, ...]  # as the program receives them, with secrets masked
    piped_from: tuple[str, ...] = ()  # commands whose output this one reads, or runs as code
    certain: bool = False  # the line cannot have succeeded unless this command ran and succeeded
    paths: tuple[str, ...] = ()  # files it names as input
    hosts: tuple[str, ...] = ()

    @property
    def text(self) -> str:
        return " ".join((self.name, *self.args))


@dataclass(frozen=True)
class Parsed:
    commands: tuple[Command, ...] = ()
    masked: str = ""  # the whole line with secrets masked
    partial: bool = False  # something was too long, too deep or unreadable
    aliases: tuple[str, ...] = ()  # hosts without a dot, such as an ssh alias


def commands(line: str, dialect: str = "bash") -> tuple[Command, ...]:
    return parse(line, dialect).commands


NO_FACTS = {"commands": [], "implied": [], "names": [], "partial": False}


def facts(line: str, dialect: str) -> dict:
    """What rules and links need to know about a command line, taken from its full text during import."""
    parsed = parse(line, dialect)
    unique = {(c.text, c.piped_from, c.certain, c.paths, c.hosts): c for c in parsed.commands}
    kept = list(unique.values())[:MAX_COMMANDS]
    paths = sum(len(c.paths) for c in kept)
    names = set(names_in_text(parsed.masked)) | set(parsed.aliases) | {h for c in kept for h in c.hosts}
    return {
        "commands": [
            {
                "text": visible(" ".join((c.name, *(a[:200] for a in c.args)))),
                "piped_from": list(c.piped_from),
                "certain": c.certain,
                "paths": [visible(p[:400]) for p in c.paths[:MAX_LISTED]],
                "hosts": list(c.hosts[:MAX_LISTED]),
            }
            for c in kept
        ],
        "implied": sorted({h for c in kept for h in _IMPLIED.get(c.name, ())}),
        "names": sorted(names)[:MAX_LISTED],
        "partial": parsed.partial or len(unique) > MAX_COMMANDS or max(paths, len(names)) > MAX_LISTED,
        "hash": command_hash(line, parsed),
    }


def command_hash(line: str, parsed: Parsed) -> str | None:
    """Identifies the full command. Built from the masked text: the hash of a short password is no secret."""
    if len(line) > MAX_PARSE:
        return None
    return hashlib.sha256(visible(parsed.masked).strip().encode("utf-8", "replace")).hexdigest()


# --- parsing ------------------------------------------------------------------------------------------
@cache
def _parser(dialect: str) -> Parser:
    grammar = tree_sitter_powershell if dialect == "powershell" else tree_sitter_bash
    return Parser(Language(grammar.language()))


@lru_cache(maxsize=4096)
def parse(line: str, dialect: str = "bash", depth: int = 0) -> Parsed:
    if not line:
        return Parsed()
    if depth > MAX_DEPTH:
        return Parsed(masked=redact(line)[0], partial=True)
    text = join_split_mask(line[:MAX_PARSE].replace("\r\n", "\n"))
    cut = len(line) > MAX_PARSE
    if dialect == "cmd":
        found, masked, extra = _flat(text, dialect, depth)
        broken = False
    else:
        source = text.encode("utf-8", "replace")
        root = _tree(source, dialect)
        broken = root.has_error
        found, masked, extra = _walk(root, source, dialect, depth, certain=not (broken or cut))
        if broken:
            # One odd character must not hide every command on the line.
            pieces, _, more = _flat(_without_documents(text) if dialect == "bash" else text, dialect, depth)
            known = {c.text for c in found}
            found += [c for c in pieces if c.text not in known]
            extra = extra.merge(more)
    if extra.assigned and any("$" in c.text and c.name in _NETWORK for c in found):
        found = [
            replace(c, hosts=tuple(dict.fromkeys((*c.hosts, *extra.assigned))))
            if "$" in c.text and c.name in _NETWORK
            else c
            for c in found
        ]
    return Parsed(tuple(found), masked, broken or cut or extra.partial, tuple(dict.fromkeys(extra.aliases)))


def _tree(source: bytes, dialect: str) -> Node:
    """Parse, working around ordinary forms that the PowerShell grammar rejects: a bare `--`, a path that
    starts with `${env:NAME}` and a list such as `Name, Id`. The stand-ins have the same length, so node positions still fit the source."""
    root = _parser(dialect).parse(source).root_node
    if root.has_error and dialect == "powershell":
        dashes = re.sub(rb"(?<=\s)--(?=\s)", b"zz", source)
        dashes = re.sub(rb"\$\{[\w:]+\}", lambda m: b"z" * len(m.group(0)), dashes)
        for variant in (dashes, dashes.replace(b",", b"z")):
            other = _parser(dialect).parse(variant).root_node
            if not other.has_error:
                return other
    return root


@dataclass
class _Extra:
    partial: bool = False
    aliases: tuple[str, ...] = ()
    assigned: tuple[str, ...] = ()  # hosts in the values of variables set on this line

    def merge(self, other: _Extra) -> _Extra:
        return _Extra(
            self.partial or other.partial, self.aliases + other.aliases, tuple({*self.assigned, *other.assigned})
        )


@dataclass(frozen=True)
class _Input:
    """What a command gets on standard input."""

    names: tuple[str, ...] = ()  # the commands in front of it in the pipeline
    code: tuple[str, ...] = ()  # literal text: a here-document, or what `echo` printed
    to_secret: bool = False  # the output of this command is read as a password


_SKIP = {"variable_assignment", "file_redirect", "heredoc_redirect", "herestring_redirect"}
_SEQUENCE = {"program", "statement_list"}
_REDIRECT = {"<": "<", ">": ">", ">>": ">", ">|": ">", "&>": ">", "&>>": ">"}


def _redirect(sign: str, target: str) -> list[Command]:
    """A file opened by the shell itself, listed as a command named `<` or `>`."""
    if not target or target.lower() in ("/dev/null", "$null", "nul"):
        return []
    target = redact(target)[0]
    return [Command(_REDIRECT[sign], (target,), paths=(target,), hosts=tuple(hosts_in_text(target)))]


def _walk(root: Node, source: bytes, dialect: str, depth: int, certain: bool) -> tuple[list[Command], str, _Extra]:
    def text(node: Node) -> str:
        return source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    groups: list[tuple[list[Command], bool]] = []  # commands of one node, and whether it ends the shell
    ranges: list[tuple[int, int, str]] = []
    extra = _Extra()
    assigned: list[str] = []
    stack: list[tuple[Node, bool, _Input]] = [(root, certain, _Input())]
    budget = 100_000 + 20 * len(source)  # deep nesting repeats the inner text at every level
    while stack:
        node, sure, given = stack.pop()
        kind = node.type
        if kind == "command":
            budget -= node.end_byte - node.start_byte
            if budget < 0:
                extra.partial = True
                break
        children = [(c, False, _Input()) for c in node.children]
        if kind == "command":
            raws, inner, written = _raw_words(node, source, dialect)
            groups += [(_redirect(">", _unquote(w, dialect)), False) for w in written]
            for child in node.children:
                if child.type == "herestring_redirect":
                    given = _Input(
                        given.names, (*given.code, *(_unquote(text(x), dialect) for x in child.named_children))
                    )
                    if _READS_SECRET.search(text(node)):
                        ranges += [(x.start_byte, x.end_byte, _hide(text(x))) for x in child.named_children]
            built, more = _build([r for _, _, r in raws], dialect, depth, sure, given, inner)
            groups.append((built.commands, built.leaves))
            extra = extra.merge(more)
            for (start, end, raw), masked in zip(raws, built.words, strict=False):
                # A word with a command inside is left to that command's own words.
                if masked != raw or not re.search(r"[$<>@]?\(|`", raw):
                    ranges.append((start, end, masked))
        elif kind == "variable_assignment":
            assigned += hosts_in_text(text(node))
            if not _command_names(node):
                ranges.append((node.start_byte, node.end_byte, mask_word(text(node))))
        elif kind == "assignment_expression":
            assigned += hosts_in_text(text(node))
        elif kind == "for_statement":
            assigned += [h for c in node.children if c.type != "do_group" for h in hosts_in_text(text(c))]
        elif kind == "invokation_expression":
            # A .NET call such as [IO.File]::ReadAllText('...'). Listed only if it names a file or a host.
            call = redact(text(node))[0]
            literals = [a or b for a, b in re.findall(r"'([^'\n]+)'|\"([^\"\n]+)\"", call)]
            hosts = tuple(hosts_in_text(call))
            paths = tuple(x for x in literals if re.search(r"[./\\~]", x) and "://" not in x)
            if hosts or paths:
                groups.append(([Command(".net", (call,), paths=paths, hosts=hosts)], False))
        elif kind == "file_redirect" and (sign := next((c.type for c in node.children if c.type in _REDIRECT), None)):
            target = _unquote(text(node.named_children[-1]), dialect) if node.named_children else ""
            groups.append((_redirect(sign, target), False))
        elif kind in ("subshell", "compound_statement"):
            children = [(c, False, given) for c in node.children]
        elif kind in _SEQUENCE:
            statements = [c for c in node.children if c.type not in ("comment", "empty_statement")]
            alone = sure and len(statements) == 1
            children = [(c, alone, _Input()) for c in node.children]
        elif kind == "list":
            joined = sure and not any(c.type == "||" for c in node.children)
            children = [(c, joined, _Input()) for c in node.children]
        elif kind in ("pipeline", "pipeline_chain"):
            stages = [c for c in node.children if c.type not in ("|", "|&", "&&", "||")]
            children, given_next, previous = [], given, None
            for c in node.children:
                if c.type in ("|", "|&"):
                    if previous is None:
                        continue  # the first stage stands in front of a here-document
                    names = dict.fromkeys(given_next.names + _command_names(previous))
                    given_next = _Input(tuple(names)[:50], _printed(previous, source, dialect))
                elif c.type not in ("&&", "||"):
                    if previous is not None and _READS_SECRET.search(text(c)):
                        if previous.type == "command":
                            children[-1] = (*children[-1][:2], replace(children[-1][2], to_secret=True))
                        elif text(previous).strip()[:1] in ("'", '"'):
                            ranges.append((previous.start_byte, previous.end_byte, _hide(text(previous))))
                    children.append((c, sure and len(stages) == 1, given_next))
                    previous = c
        elif kind == "redirected_statement":
            body = node.children[0]
            documents = [c for c in node.children if c.type == "heredoc_redirect"]
            # `cat <<E | sh` and `a <<E || b` put the rest of the line inside the redirection.
            operators = {c.type for d in documents for c in d.children} & {"|", "||", "&", ";", "pipeline"}
            code = tuple(text(c) for d in documents for c in d.children if c.type == "heredoc_body")
            code += tuple(
                _unquote(text(x), dialect)
                for c in node.children if c.type == "herestring_redirect" for x in c.named_children
            )  # fmt: skip
            children = [(body, sure and not operators, _Input(given.names, given.code + code))]
            passed = _Input(_command_names(body), code if _command_names(body) == ("cat",) else ())
            for c in node.children[1:]:
                children.append((c, False, passed))
        elif kind == "heredoc_redirect":
            children = [(c, False, given) for c in node.children]
        stack.extend(reversed(children))
    found: list[Command] = []
    left, folder = False, None
    for group, leaves in groups:
        for c in group:
            c = replace(c, certain=c.certain and not left)
            if folder:
                joined_paths = [f"{folder}/{p}" for p in c.paths if not re.match(r"[/~$%]|[A-Za-z]:", p)]
                c = replace(c, paths=(*c.paths, *joined_paths))
            found.append(c)
        left = left or leaves
        if group and group[0].name in _CHANGE_FOLDER and len(group[0].args) == 1:
            target = group[0].args[0].rstrip("/\\")
            folder = target if re.match(r"[/~$%]|[A-Za-z]:", target) or not folder else f"{folder}/{target}"
    extra.assigned = tuple(dict.fromkeys(assigned))
    return found, _assemble(source, ranges), extra


# Programs that are being given a password on standard input.
_READS_SECRET = re.compile(
    r"--password-stdin|--with-token|\bsudo\s(?:-\w+\s+)*-\w*S|^\s*(?:sudo\s+)?chpasswd|^\s*convertto-securestring",
    re.IGNORECASE,
)


def _hide(raw: str) -> str:
    return mask_word(raw, secret=True)


def _raw_words(
    node: Node, source: bytes, dialect: str
) -> tuple[list[tuple[int, int, str]], tuple[str, ...], list[str]]:
    """The words of a command as written, the names of commands inside its arguments, and the files that
    PowerShell redirects its output to."""
    inner = tuple(
        n for c in node.children if c.type not in ("command_name", "command_name_expr") for n in _command_names(c)
    )
    if dialect != "powershell":
        spans: list[tuple[int, int]] = []
        for c in node.children:
            if not c.is_named or c.type in _SKIP:
                continue
            if spans and spans[-1][1] == c.start_byte:
                # The grammar cuts `$A/$b.txt` in two. Nothing stands between the parts, so it is one word.
                spans[-1] = (spans[-1][0], c.end_byte)
            else:
                spans.append((c.start_byte, c.end_byte))
        return [(a, b, source[a:b].decode("utf-8", "replace")) for a, b in spans], inner, []
    # The PowerShell grammar splits words such as `--for""ce` and `a,b`, so its words are read here.
    first = next((c for c in node.children if c.type in ("command_name", "command_name_expr")), None)
    if first is None:
        return [], inner, []
    body = source[first.start_byte : node.end_byte].decode("utf-8", "replace")
    out, skip, written = [], False, []
    offset, at = first.start_byte, 0
    for start, end in _split(body):
        offset += len(body[at:start].encode("utf-8", "replace"))
        raw = body[start:end]
        size = len(raw.encode("utf-8", "replace"))
        if skip:
            skip = False
            written.append(raw)
        elif match := re.match(r"[\d*]?>>?(?!&)", raw):
            skip = match.end() == len(raw)
            written += [raw[match.end() :]] if not skip else []
        elif re.match(r"[\d*]>&", raw):
            pass
        else:
            out.append((offset, offset + size, raw))
        offset, at = offset + size, end
    return out, inner, written


def _command_names(node: Node) -> tuple[str, ...]:
    """Names of the commands below a node. Looks at a bounded number of nodes."""
    names, stack, budget = [], [node], 200
    while stack and budget:
        budget -= 1
        n = stack.pop()
        if n.type == "command":
            words = [c.text.decode("utf-8", "replace") for c in n.children[:12] if c.is_named and c.type not in _SKIP]
            words = [_unquote(w, "bash") for w in words if len(w) < 500]
            if words and words[0]:
                names.append(_unwrap(words)[0][-1][0])
        stack.extend(reversed(n.children))
    return tuple(names)


def _printed(node: Node, source: bytes, dialect: str) -> tuple[str, ...]:
    """The text that `echo` or `printf` passes on, when that is all this stage does."""
    if node.type == "redirected_statement":
        bodies = [
            c for d in node.children if d.type == "heredoc_redirect" for c in d.children if c.type == "heredoc_body"
        ]
        return tuple(source[b.start_byte : b.end_byte].decode("utf-8", "replace") for b in bodies)
    if node.type != "command":
        whole = source[node.start_byte : node.end_byte].decode("utf-8", "replace").strip()
        return (_unquote(whole, dialect),) if dialect == "powershell" and whole[:1] in ("'", '"', "@") else ()
    words = [_unquote(raw, dialect) for _, _, raw in _raw_words(node, source, dialect)[0]]
    return (
        (" ".join(w for w in words[1:] if not re.fullmatch(r"-[neE]+", w)),) if words and words[0] in _PRINTERS else ()
    )


def _assemble(source: bytes, ranges: list[tuple[int, int, str]]) -> str:
    """The line with masked words. Text between them (comments, here-documents) is masked by pattern."""
    out, at = [], 0
    for start, end, masked in sorted(ranges):
        if start < at:
            continue  # inside a word that is already masked
        out += [redact(source[at:start].decode("utf-8", "replace"))[0] or "", masked]
        at = end
    return "".join(out) + (redact(source[at:].decode("utf-8", "replace"))[0] or "")


_DOCUMENT = re.compile(
    r"^(?P<line>[^\n]*?<<-?[ \t]*(['\"])(?P<end>\w{1,60})\2[^\n]*\n)(?P<body>.*?)(?:^[ \t]*(?P=end)[ \t]*$|\Z)",
    re.MULTILINE | re.DOTALL,
)
_TAKES_TEXT = re.compile(
    r"(?:^|[;&|(]|\bthen|\bdo)\s*(?:cat|tee|git|python3?|node|\S*/python3?(?:\.exe)?)\b[^;&|]*<<[^|]*$"
)


def _without_documents(text: str) -> str:
    """Drop quoted here-documents given to a program that does not run them as shell commands. The syntax
    tree makes this distinction itself; a line without a usable tree needs it here."""
    return _DOCUMENT.sub(lambda m: m["line"] if _TAKES_TEXT.search(m["line"].rstrip()) else m.group(0), text)


# --- lines without a usable syntax tree ---------------------------------------------------------------
def _flat(line: str, dialect: str, depth: int) -> tuple[list[Command], str, _Extra]:
    """Split at every separator outside quotes and treat each piece as one command of unknown effect."""
    found: list[Command] = []
    extra = _Extra()
    ranges: list[tuple[int, int, str]] = []
    words: list[tuple[int, int]] = []
    previous: tuple[str, ...] = ()

    def finish(separator: str) -> None:
        nonlocal extra, previous
        raws = [line[a:b] for a, b in words]
        built, more = _build(raws, dialect, depth, False, _Input(previous), ())
        found.extend(replace(c, certain=False) for c in built.commands)
        extra = extra.merge(more)
        ranges.extend((a, b, m) for (a, b), m in zip(words, built.words, strict=False))
        previous = (*previous, *(c.name for c in built.commands[:1])) if separator == "|" else ()
        words.clear()

    for start, end in _split(line, flat=True, dialect=dialect):
        if start < 0:
            finish(line[end])
        else:
            words.append((start, end))
    finish("")
    out, at = [], 0
    for start, end, masked in ranges:
        out += [redact(line[at:start])[0] or "", masked]
        at = end
    return found, "".join(out) + (redact(line[at:])[0] or ""), extra


_BRACED = re.compile(r"\$\{[\w:]{1,200}\}")


def _split(text: str, flat: bool = False, dialect: str = "powershell"):
    """Yield (start, end) of each word. With `flat`, also (-1, position) for each separator; otherwise
    brackets hold a word together."""
    separators = ";|&\n(){}" if flat and dialect != "cmd" else "|&\n" if flat else ""
    escape = {"powershell": "`", "cmd": "^"}.get(dialect, "\\")
    quotes = '"' if dialect == "cmd" else "'\""
    missing: set[str] = set()
    start, level, i, n = None, 0, 0, len(text)
    while i < n:
        c = text[i]
        if c == escape and i + 1 < n:
            if text[i + 1] == "\n":  # continued line
                if start is not None and not level:
                    yield start, i
                    start = None
                i += 2
                continue
            start = i if start is None else start
            i += 2
            continue
        if c == "$" and (variable := _BRACED.match(text, i)):
            start = i if start is None else start
            i = variable.end()
            continue
        if c in quotes and c not in missing:
            end = text.find(c, i + 1)
            while c == '"' and end > 0 and dialect != "cmd" and _escaped(text, end, escape):
                end = text.find(c, end + 1)
            if end < 0:
                missing.add(c)  # an unbalanced quote counts as an ordinary character
            else:
                start = i if start is None else start
                i = end + 1
                continue
        if not flat and c in "({":
            level += 1
        elif not flat and c in ")}" and level:
            level -= 1
        elif not level and (c.isspace() or c in separators):
            if start is not None:
                yield start, i
                start = None
            if c in separators:
                yield -1, i
            i += 1
            continue
        start = i if start is None else start
        i += 1
    if start is not None:
        yield start, n


def _escaped(text: str, at: int, escape: str) -> bool:
    count = 0
    while at - count > 0 and text[at - count - 1] == escape:
        count += 1
    return count % 2 == 1


_ANSI = {"n": "\n", "t": "\t", "r": "\r", "0": ""}


def _unquote(raw: str, dialect: str) -> str:
    """The word as the program receives it."""
    if not re.search(r"['\"`\\^]", raw):
        return raw
    if dialect == "cmd":
        return re.sub(r"\^(.)", r"\1", raw).replace('"', "")
    if dialect == "powershell" and (here := re.fullmatch(r"@(['\"])\n(.*?)\n?\1@", raw, re.DOTALL)):
        return here.group(2)
    escape = "`" if dialect == "powershell" else "\\"
    out, i, n = [], 0, len(raw)
    quote = None
    while i < n:
        c = raw[i]
        if quote == "'" and c != "'":
            end = raw.find("'", i)
            end = n if end < 0 else end
            out.append(raw[i:end])
            i = end
            continue
        if c == escape and i + 1 < n:
            following = raw[i + 1]
            if dialect == "powershell":
                out.append(_ANSI.get(following, following))
            elif quote and following not in '$`"\\\n':
                out.append(c + following)
            elif following != "\n":
                out.append(following)
            i += 2
            continue
        if c in "'\"" and quote in (None, c):
            if quote and dialect == "powershell" and raw[i + 1 : i + 2] == c:
                out.append(c)  # a doubled quote inside quotes
                i += 2
                continue
            quote = None if quote else c
        elif not (dialect == "bash" and c == "$" and not quote and raw[i + 1 : i + 2] in ("'", '"')):
            out.append(c)
        i += 1
    return "".join(out)


# --- one command --------------------------------------------------------------------------------------
# Programs that run another command: which of their options take a value, and how many plain arguments
# come before that command.
_WRAPPERS: dict[str, tuple[set[str], int]] = {
    "sudo": (
        {
            "-u",
            "-g",
            "-h",
            "-p",
            "-C",
            "-T",
            "-U",
            "-D",
            "-R",
            "-r",
            "-t",
            "--user",
            "--group",
            "--host",
            "--prompt",
            "--chdir",
        },
        0,
    ),
    "doas": ({"-u", "-C"}, 0),
    "timeout": ({"-s", "-k", "--signal", "--kill-after"}, 1),
    "env": ({"-u", "-C", "--unset", "--chdir"}, 0),
    "xargs": (
        {
            "-I",
            "-n",
            "-P",
            "-d",
            "-L",
            "-s",
            "-E",
            "-a",
            "--max-args",
            "--max-procs",
            "--delimiter",
            "--max-lines",
            "--arg-file",
        },
        0,
    ),
    "nice": ({"-n", "--adjustment"}, 0),
    "ionice": ({"-c", "-n"}, 0),
    "stdbuf": ({"-i", "-o", "-e"}, 0),
    "time": ({"-f", "-o"}, 0),
    "wsl": ({"-d", "-u", "--distribution", "--user", "--cd"}, 0),
    "sshpass": ({"-p", "-f", "-d", "-P"}, 0),
    "exec": ({"-a"}, 0),
    "watch": ({"-n", "--interval"}, 0),
    "flock": ({"-w", "-E", "--timeout"}, 1),
    "parallel": ({"-j", "--jobs", "-a"}, 0),
    **dict.fromkeys(("call", "start", "coproc"), (set(), 0)),
    **dict.fromkeys(("nohup", "setsid", "winpty", "command", "builtin", "unbuffer", "busybox"), (set(), 0)),
}
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
_ENDS_SHELL = {"exit", "return", "exec", "break", "continue", "logout", "trap", "alias"}
_CHANGE_FOLDER = {"cd", "pushd", "chdir", "set-location", "sl", "push-location"}
_GIT_VALUE = {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix"}
_SSH_VALUE = {
    "-p", "-i", "-l", "-o", "-L", "-R", "-D", "-F", "-J", "-b", "-c", "-E", "-e", "-I", "-m", "-O", "-Q", "-S",
    "-W", "-w", "-B",
}  # fmt: skip
_POWERSHELL_VALUE = ("-executionpolicy", "-ep", "-windowstyle", "-workingdirectory", "-wd", "-version", "-inputformat",
                     "-outputformat", "-configurationname", "-settingsfile", "-custompipename")  # fmt: skip


@dataclass
class _Built:
    commands: list[Command]
    words: list[str]  # the words as written, with secrets masked
    leaves: bool = False


def _program(word: str) -> str:
    if word.startswith(("$(", "`", "(", "<(")):
        return "$(...)"  # the program is whatever this prints
    if word in ("$SHELL", "${SHELL}"):
        return "sh"
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|com)$", "", name)


def _unwrap(words: list[str]) -> tuple[list[tuple[str, int]], bool]:
    """Return (name, index) for each wrapper and finally the command itself, and whether it surely runs."""
    chain, at, sure = [], 0, True
    while True:
        name = _program(words[at])
        chain.append((name, at))
        if name not in _WRAPPERS or (name == "command" and words[at + 1 : at + 2] in (["-v"], ["-V"])):
            return chain, sure
        takes_value, plain = _WRAPPERS[name]
        i = at + 1
        while i < len(words):
            word = words[i]
            if word == "--":
                i += 1
                break
            if word.startswith("-") and len(word) > 1:
                i += 2 if word in takes_value else 1
            elif re.match(r"[A-Za-z_]\w*=", word):
                i += 1
            elif plain:
                plain -= 1
                i += 1
            else:
                break
        if i >= len(words):
            return chain, sure
        at = i
        sure = sure and name not in ("xargs", "parallel", "coproc", "start")  # may run nothing, or not wait


def _build(
    raws: list[str], dialect: str, depth: int, certain: bool, given: _Input, inner: tuple[str, ...]
) -> tuple[_Built, _Extra]:
    words = [_unquote(r, dialect) for r in raws]
    while words and not words[0]:
        raws, words = raws[1:], words[1:]
    if not words:
        return _Built([], []), _Extra()
    chain, sure = _unwrap(words)
    certain = certain and sure
    masked = list(raws)
    # `docker exec db mysql -pSECRET`: the program that takes the secret is itself an argument.
    inside = next(
        (_program(w) for w in words[1:12] if _program(w) in ("mysql", "mysqldump", "redis-cli", "mongosh")), None
    )
    for number, (name, start) in enumerate(chain):
        name = inside if inside and name in ("docker", "podman", "kubectl") else name
        end = chain[number + 1][1] if number + 1 < len(chain) else len(words)
        own = words[start:end]
        for i in range(start, end):
            masked[i] = mask_word(raws[i], name, secret_follows(name, own, i - start))
            if given.to_secret and name in _PRINTERS and i > start and not raws[i].startswith("-"):
                masked[i] = _hide(raws[i])
    name, start = chain[-1]
    plain = words[start + 1 :]
    # Only a word that holds a secret differs from what the program receives.
    args = [_unquote(m, dialect) if m != r else w for m, r, w in zip(masked, raws, words, strict=True)][start + 1 :]
    if given.code and any(n == "xargs" for n, _ in chain):
        args += [w for code in given.code for w in (redact(code)[0] or "").split()][:MAX_LISTED]
    nested, reads_input = _nested(name, plain, dialect)
    piped_from = given.names
    if name in _SHELLS | {"eval", "source", ".", "iex", "invoke-expression", "powershell", "pwsh"}:
        piped_from += inner
    if reads_input:
        nested += [_Code(code, "powershell" if name in ("powershell", "pwsh") else "bash") for code in given.code]
    extra, below = _Extra(), []
    for item in nested:
        parsed = item.argv(depth) if item.words else parse(item.text, item.dialect, depth + 1)
        extra = extra.merge(_Extra(parsed.partial, parsed.aliases))
        below += [replace(c, certain=c.certain and certain and item.certain) for c in parsed.commands]
        if item.index is not None and MASK in parsed.masked:
            args[item.index] = parsed.masked
            raw = raws[start + 1 + item.index]
            quote = raw[0] if raw[:1] in ("'", '"') and raw[-1:] == raw[:1] else ""
            masked[start + 1 + item.index] = quote + parsed.masked + quote
    if name == "git":
        args = _without_global_options(args)
    aliases = _aliases(name, plain)
    command = Command(name, tuple(args), tuple(dict.fromkeys(piped_from)), certain)
    command = replace(command, paths=tuple(_paths(command)), hosts=tuple(_hosts(command)))
    leaves = name in _ENDS_SHELL or any(n == "exec" for n, _ in chain)
    return _Built([command, *below], masked, leaves), extra.merge(_Extra(aliases=aliases))


def _without_global_options(args: list[str]) -> list[str]:
    """`git -C dir --no-pager push` is a push. Rules should not have to list every spelling."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in _GIT_VALUE else 1
    return args[i:] if i < len(args) else args


@dataclass
class _Code:
    """Commands handed to another program."""

    text: str = ""
    dialect: str = "bash"
    index: int | None = None  # the argument that is this code, if it is exactly one
    certain: bool = True
    words: tuple[str, ...] = ()  # already split, as in `find -exec`

    def argv(self, depth: int) -> Parsed:
        if depth >= MAX_DEPTH:
            return Parsed(partial=True)
        built, extra = _build(list(self.words), "cmd", depth + 1, False, _Input(), ())
        return Parsed(tuple(built.commands), "", extra.partial, extra.aliases)


def _nested(name: str, args: list[str], dialect: str) -> tuple[list[_Code], bool]:
    """Code in the arguments, and whether the program takes its code from standard input."""
    if name == "eval" and args[:1] == ["--"]:
        return [_Code(" ".join(args[1:]))], False
    if name in ("su", "script", "runuser") and "-c" in args[:-1]:
        at = args.index("-c") + 1
        return [_Code(args[at], index=at)], False
    if name == "trap" and len(args) > 1 and not args[0].startswith("-"):
        return [_Code(args[0], index=0, certain=False)], False
    if name == "eval" and args:
        return [_Code(" ".join(args), index=0 if len(args) == 1 else None)], False
    if name in ("invoke-expression", "iex"):
        return ([_Code(args[-1], "powershell", len(args) - 1)] if args else []), not args
    if name in _SHELLS:
        i, dry = 0, False
        while i < len(args) and args[i].startswith(("-", "+")) and len(args[i]) > 1:
            option = args[i]
            if not option.startswith("--"):
                dry = dry or "n" in option[1:]
                if option.endswith("c"):
                    code = next((j for j in range(i + 1, len(args)) if not args[j].startswith("-")), None)
                    return ([_Code(args[code], "bash", code, not dry)] if code is not None else []), False
                if "s" in option[1:]:
                    return [], True
            takes_value = option in ("-O", "--rcfile", "--init-file") or re.fullmatch(r"[-+][A-Za-z]*o", option)
            i += 2 if takes_value else 1
        return [], i >= len(args) or args[i] in ("-", "/dev/stdin")
    if name in ("powershell", "pwsh"):
        return _powershell_code(args)
    if name == "cmd":
        for i, arg in enumerate(args):
            if match := re.match(r"//?[ckCK](?=[^\w/])(.+)", arg) or re.match(r"/[CK](.{3,})", arg):
                return [_Code(" ".join((match.group(1), *args[i + 1 :])), "cmd")], False
            if re.fullmatch(r"//?[ckCK]", arg) and i + 1 < len(args):
                return [_Code(" ".join(args[i + 1 :]), "cmd", i + 1 if i + 2 == len(args) else None)], False
            if not re.fullmatch(r"//?\w(:\w+)?", arg):
                break
        return [], False
    if name == "ssh":
        i = _first_plain(args, _SSH_VALUE)
        return (
            [_Code(" ".join(args[i + 1 :]), index=i + 1 if i + 2 == len(args) else None)] if i + 1 < len(args) else []
        ), False
    if name == "find":
        out = []
        for i, arg in enumerate(args):
            if arg in ("-exec", "-execdir", "-ok", "-okdir"):
                end = next((j for j in range(i + 1, len(args)) if args[j] in (";", "\\;", "+")), len(args))
                out.append(_Code(words=tuple(args[i + 1 : end])))
        return [c for c in out if c.words][:20], False
    if name in ("start-process", "saps", "start") and dialect == "powershell":
        return _started_process(args), False
    return [], False


def _first_plain(args: list[str], takes_value: set[str]) -> int:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in takes_value else 1
    return i


def _powershell_code(args: list[str]) -> tuple[list[_Code], bool]:
    i = 0
    while i < len(args):
        option = args[i].lower().replace("/", "-", 1) if args[i].startswith("/") else args[i].lower()
        if not option.startswith("-"):
            break
        if option in ("-", "-f") or (len(option) > 2 and "-file".startswith(option)):
            return [], option == "-"
        if "-command".startswith(option):
            i += 1
            break
        if option in ("-e", "-ec") or (len(option) > 2 and "-encodedcommand".startswith(option)):
            try:
                code = base64.b64decode(args[i + 1], validate=True).decode("utf-16-le")
            except (IndexError, ValueError, binascii.Error):
                return [], False
            return [_Code(code, "powershell")], False
        i += 2 if any(o.startswith(option) for o in _POWERSHELL_VALUE) else 1
    if i >= len(args):
        return [], True
    if args[i].lower().endswith(".ps1"):
        return [], False
    return [_Code(" ".join(args[i:]), "powershell", i if i + 1 == len(args) else None)], args[i] == "-"


def _started_process(args: list[str]) -> list[_Code]:
    plain, named, i = [], {}, 0
    switches = ("-wait", "-passthru", "-nonewwindow", "-loaduserprofile", "-usenewenvironment")
    while i < len(args):
        option = args[i].lower()
        if option.startswith("-") and option not in switches and i + 1 < len(args):
            value = [args[i + 1]]
            i += 2
            while value[-1].endswith(",") and i < len(args):
                value.append(args[i])
                i += 1
            named[option] = " ".join(value)
        else:
            if not option.startswith("-"):
                plain.append(args[i])
            i += 1
    program = named.get("-filepath") or (plain.pop(0) if plain else "")
    rest = next(
        (v for k, v in named.items() if len(k) > 1 and ("-argumentlist".startswith(k) or k == "-args")), " ".join(plain)
    )
    words = [w.strip("'\"") for w in re.split(r"[\s,()@]+", rest) if w.strip("'\"")]
    return [_Code(words=(program, *words))] if program else []


# --- files and hosts ------------------------------------------------------------------------------------
_READERS = {
    "cat", "tac", "type", "get-content", "gc", "less", "more", "head", "tail", "bat", "strings", "xxd", "od", "hexdump",
    "base64", "grep", "egrep", "fgrep", "rg", "sed", "awk", "cut", "sort", "nl", "jq", "yq", "diff", "cp", "copy", "copy-item",
    "cpi", "mv", "move-item", "scp", "rsync", "tar", "zip", "7z", "compress-archive", "select-string", "sls", "source", ".",
    "mapfile", "readarray", "openssl", "certutil", "wc", "tee", "set-content", "add-content", "out-file", "new-item", "ni",
}  # fmt: skip
_FILES_ONLY = {"cat", "tac", "type", "get-content", "gc", "less", "more", "strings", "xxd", "base64", "cp", "copy", "mv",
               "source", "."}  # fmt: skip
_PRINTERS = {"echo", "printf", "write-host", "write-output", "write-verbose"}
_GIT_REMOTE = {"archive", "clone", "config", "fetch", "pull", "push", "remote", "ls-remote", "submodule"}
_HTTP = {"curl", "wget", "irm", "iwr", "invoke-restmethod", "invoke-webrequest", "http", "https", "xh"}
_REMOTE_FIRST = {"ssh", "sftp", "nc", "ncat", "telnet", "ftp", "ping", "nslookup", "dig", "tracert", "traceroute",
                 "test-netconnection", "tnc", "resolve-dnsname"}  # fmt: skip
_COPY_REMOTE = {"scp", "rsync"}
_NETWORK = _HTTP | _REMOTE_FIRST | _COPY_REMOTE | {"git"}
_CURL_VALUE = {
    "--header", "--data", "--data-raw", "--data-ascii", "--data-binary", "--data-urlencode", "--json", "--output",
    "--user", "--request", "--cookie", "--cookie-jar", "--form", "--form-string", "--max-time",
    "--connect-timeout", "--retry", "--retry-delay", "--user-agent", "--referer", "--cacert", "--cert", "--key",
    "--write-out", "--range", "--upload-file", "--config", "--output-dir", "--netrc-file", "--method", "--outfile",
    "--headers", "--body", "--post-data", "--post-file", "--output-document", "--directory-prefix",
    "--contenttype", "-outfile", "-headers", "-body", "-method", "-contenttype", "-infile", "-useragent",
    "-credential", "-websession", "-sessionvariable", "-timeoutsec",
}  # fmt: skip
_CURL_SHORT = set("AbcCdDeEFHKmoPQrtTuUwXyYzO")  # -O takes a value in wget and none in curl; see _http_hosts


def _paths(command: Command) -> list[str]:
    """Files that a command names as input. Naming a file is not proof that it was read."""
    found: list[str] = []
    if command.name in _READERS:
        for previous, arg in zip(("", *command.args), command.args, strict=False):
            if command.name == "scp" and previous == "-i":
                continue  # the key to log in with. It is used, not copied.
            value = re.sub(r"^[^=:]*[=:]?", "", arg) if arg.startswith("-") else arg
            if command.name in _COPY_REMOTE and re.match(r"[^\s/\\:-][^\s/\\:]+:", arg):
                continue  # a file on another computer
            # A bare word is a file only for programs that take nothing else.
            bare = command.name in _FILES_ONLY and not arg.startswith("-") and re.fullmatch(r"[\w-]+", value)
            found += [p for p in value.split(",") if (bare or re.search(r"[./\\~]", p)) and "\n" not in p]
            if "," in value and "\n" not in value and re.search(r"[./\\~]", value):
                found.append(value)
    if command.name in _HTTP:
        for previous, arg in zip(("", *command.args), command.args, strict=False):
            if match := re.search(r"(?:^|=|^-[dF]|<)@(.+)$", arg):
                found.append(match.group(1).split(";")[0])
            elif (
                previous in ("-T", "--upload-file", "-K", "--config", "--netrc-file", "--post-file")
                or previous.lower() == "-infile"
            ):
                found.append(arg)
            elif match := re.match(r"-T(.+)$", arg):
                found.append(match.group(1))
    return list(dict.fromkeys(p for p in found if p != MASK))


def _hosts(command: Command) -> list[str]:
    """Hosts named by commands that could use them. A mention is never a connection."""
    name, args = command.name, command.args
    if name in _PRINTERS or (name == "git" and not _GIT_REMOTE.intersection(args[:1])):
        return []
    found = hosts_in_text(command.text)
    if name in ("docker", "podman") and {"pull", "push", "run", "login"}.intersection(args[:1]):
        # The first part of an image name is a registry only if it contains a dot or a port.
        found += [host_argument(a) for a in args[1:] if name and re.match(r"[\w-]+(\.[\w-]+)+(:\d+)?(/|$)", a)]
    if name in _HTTP:
        skip = False
        for arg in args:
            if skip:
                skip = False
            elif arg.startswith("-"):
                short = re.fullmatch(r"-[A-Za-z]{1,8}", arg) and name in ("curl", "wget")
                skip = arg.lower() in _CURL_VALUE or bool(
                    short and arg[-1] in _CURL_SHORT and (arg[-1] != "O" or name == "wget")
                )
            else:
                found.append(host_argument(arg))
    elif name in _REMOTE_FIRST:
        plain = [
            a
            for a in args[_first_plain(list(args), _SSH_VALUE if name in ("ssh", "sftp") else set()) :]
            if not a.startswith("-")
        ]
        found += [host_argument(a) for a in plain[: 1 if name in ("ssh", "sftp") else 2]]
    elif name in _COPY_REMOTE:
        found += [host_argument(a.split(":", 1)[0]) for a in args if re.match(r"[^\s/\\:-][^\s/\\:]+:", a)]
    # A URL can name a host of the local network, which has no dot. Elsewhere such a word is no host.
    in_url = set(hosts_in_text(command.text))
    return list(dict.fromkeys(h for h in found if h and ("." in h or h in in_url or h == "localhost")))


def _aliases(name: str, args: list[str]) -> tuple[str, ...]:
    """Names without a dot that ssh and similar programs resolve by their own configuration."""
    if name in _REMOTE_FIRST:
        words = args[_first_plain(args, _SSH_VALUE) :][:1]
    elif name in _COPY_REMOTE:
        words = [a.split(":", 1)[0] for a in args if re.match(r"[^\s/\\:-][^\s/\\:]+:", a)]
    else:
        return ()
    found = [w.rsplit("@", 1)[-1].lower() for w in words]
    return tuple(w for w in found if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", w))


_NPM = ("registry.npmjs.org", "registry.yarnpkg.com")
_PYPI = ("pypi.org", "files.pythonhosted.org")
_FORGES = ("github.com", "*.github.com", "gitlab.com", "bitbucket.org", "ssh.dev.azure.com", "dev.azure.com")
# Default hosts of common tools: contacting them needs no explanation. Host patterns.
_IMPLIED = {
    **dict.fromkeys(("npm", "npx", "pnpm", "yarn"), _NPM),
    **dict.fromkeys(("pip", "pip3", "pipx", "uv", "uvx", "poetry"), _PYPI),
    **dict.fromkeys(("git", "gh"), _FORGES),
    "cargo": ("crates.io", "*.crates.io"),
    "docker": ("*.docker.io", "*.docker.com"),
    "dotnet": ("*.nuget.org",),
    "nuget": ("*.nuget.org",),
    "go": ("proxy.golang.org", "sum.golang.org"),
}


# --- agent launch wrappers --------------------------------------------------------------------------
def decode_agent_launch(command_line: str | None) -> tuple[str, str | None]:
    """Recognise how Claude Code starts a shell tool on Windows; return (kind, command or None).

    Observed with Claude Code on Windows 11, December 2026:
    - Bash tool: `bash.exe -c "... eval '<command>' ..."`, so the command can be recovered.
    - PowerShell tool: a constant launcher that reads the script from an environment variable, so the
      command never appears in process telemetry.
    This is undocumented behaviour. An unknown shape returns ("unknown", None).
    """
    if not command_line:
        return "unknown", None
    if "CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT" in command_line:
        return "powershell", None
    if "shell-snapshots" not in command_line and "_cc_keep" not in command_line:
        return "unknown", None
    # Undo Windows argument quoting, then read one POSIX quoted word after `eval `.
    text = re.sub(r'(\\*)\\"', lambda m: m.group(1)[: len(m.group(1)) // 2] + '"', command_line)
    start = text.find("eval '")
    if start < 0:
        return "bash", None
    i, out = start + 5, []
    while i < len(text) and text[i] in "'\"":
        end = text.find(text[i], i + 1)
        if end < 0:
            return "bash", None  # truncated by the collector
        out.append(text[i + 1 : end])
        i = end + 1
    return "bash", "".join(out)
