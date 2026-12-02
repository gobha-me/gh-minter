"""Statically check the REST surface, capability boundaries and pinned policy."""

import ast
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
ENDPOINTS = frozenset({
    ("GET", "/repos/{}/{}"),
    ("GET", "/repos/{}/{}/git/ref/heads/{}"),
    ("GET", "/repos/{}/{}/git/matching-refs/heads/agent/claude-{}-{}-"),
    ("POST", "/repos/{}/{}/git/blobs"),
    ("POST", "/repos/{}/{}/git/trees"),
    ("POST", "/repos/{}/{}/git/commits"),
    ("POST", "/repos/{}/{}/git/refs"),
    ("POST", "/repos/{}/{}/pulls"),
    ("POST", "/app/installations/{}/access_tokens"),
    ("GET", "/app/installations/{}"),
    ("DELETE", "/installation/token"),
    ("GET", "/installation/repositories?per_page=1"),
    ("GET", "/zen"),
})
PINS = {
    "constants.py": {
        "OWNER": '"gobha-me"',
        "TOKEN_PERMISSIONS": 'MappingProxyType({"contents": "write", "pull_requests": "write"})',
        "ECHO_OK_EXTRA": 'frozenset({("metadata", "read")})',
        "API_URL": '"https://api.github.com"',
        "GIT_BASE": '"https://github.com"',
        "ATTRIBUTION_PREFIX": '"Agent: Claude ("',
        "ATTRIBUTION_SUFFIX": '", Argus lane)"',
        "FORGE_ACTION_PREFIX": '"Forge-Action: gh-minter "',
    },
    "appauth.py": {
        "_EXPECT_OWNER": '"gobha-me"',
        "_EXPECT_PERMS": '(("contents", "write"), ("pull_requests", "write"))',
        "SMOKE_PERMISSIONS": '(("contents", "read"), ("metadata", "read"))',
    },
}
# New dependency roots require an explicit review of their capabilities.
COMMON_IMPORTS = frozenset({
    "__future__", "argparse", "base64", "binascii", "datetime", "hashlib", "hmac", "json",
    "pathlib", "re", "stat", "sys", "threading", "time", "types", "unicodedata", "uuid",
})
SCOPED_IMPORTS = {
    "github.py": {"urllib.error", "urllib.request"},
    "server.py": {"http.server", "socketserver", "ssl"},
    "handoff.py": {"os", "shutil"},
    "unpacker.py": {"os", "shutil", "subprocess", "tempfile"},
}
RESTRICTED = re.compile(r"merge|graphql|review|workflow|dispatch|ruleset|protection|hooks|keys", re.I)
TERM_EXCEPTIONS = {
    "config.py": {"forbidden_keys", "allowed_config_keys", "unknown config keys: %s"},
    "constants.py": {"allowed_config_keys", "forbidden_keys"},
    "unpacker.py": {"core.hookspath=/dev/null"},
    "validate.py": {"meta_keys"},
}
DYNAMIC = {
    "eval", "exec", "compile", "__import__", "import_module", "__getattribute__", "__builtins__", "__globals__",
}
EXEC = re.compile(r"^(system|popen|fork|forkpty|startfile|dup2|exec.*|spawn.*|posix_spawn.*)$")
REQUEST = {"req", "raw"}


def same_expression(node, expression):
    return ast.dump(node) == ast.dump(ast.parse(expression, mode="eval").body)


def stringify(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value if isinstance(node.value, str) else node.value.decode("utf-8", "replace")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = stringify(node.left), stringify(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def route(node, bindings, seen=frozenset()):
    if isinstance(node, ast.Name) and node.id not in seen:
        values = bindings.get(node.id, [])
        if len(values) == 1:
            return route(values[0], bindings, seen | {node.id})
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value if "{" not in node.value and "}" not in node.value else None
    if isinstance(node, ast.BinOp):
        left = route(node.left, bindings, seen)
        if left is not None and isinstance(node.op, ast.Add):
            right = route(node.right, bindings, seen)
            return left + right if right is not None else None
        if isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant):
            template = node.left.value
            arguments = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
            if (isinstance(template, str) and "%" not in template.replace("%s", "")
                    and "{" not in template and "}" not in template
                    and template.count("%s") == len(arguments)
                    and not any(isinstance(arg, ast.Starred) for arg in arguments)):
                return template.replace("%s", "{}")
    return None


class Audit(ast.NodeVisitor):
    def __init__(self, path, tree, endpoints, local_modules):
        self.path, self.tree = path, tree
        self.endpoints, self.local_modules = endpoints, local_modules
        self.errors = []
        self.scope = []
        self.inside_request_attribute = False
        self.docstrings = {
            node.body[0].value for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str)
        }

    def error(self, node, message):
        self.errors.append(f"{self.path}:{getattr(node, 'lineno', 1)}: {message}")

    def term(self, node, word):
        dictionary_keys = self.path == "appauth.py" and type(node) is ast.Attribute and word == "keys"
        if RESTRICTED.search(word) and not dictionary_keys and word.casefold() not in TERM_EXCEPTIONS.get(self.path, ()):
            self.error(node, f"restricted name or literal {word!r}")
        if word == "startup_readonly_smoke" and self.path != "appauth.py":
            if self.path != "__main__.py" or [scope.name for scope in self.scope] != ["main"]:
                self.error(node, "startup-only smoke call or import")

    def visit_Import(self, node):
        for alias in node.names:
            self.term(node, alias.name)
            if alias.asname:
                self.term(node, alias.asname)
            if alias.name not in COMMON_IMPORTS | SCOPED_IMPORTS.get(self.path, set()):
                self.error(node, f"unapproved dependency {alias.name}")

    def visit_ImportFrom(self, node):
        module = node.module or ""
        self.term(node, module)
        if node.level:
            names = {module} if module else {a.name for a in node.names}
            allowed = node.level == 1 and names <= self.local_modules
            if "unpacker" in names:
                allowed = allowed and self.path == "__main__.py" and [scope.name for scope in self.scope] == ["main"]
        else:
            allowed = module in COMMON_IMPORTS | SCOPED_IMPORTS.get(self.path, set())
        if not allowed:
            self.error(node, f"unapproved dependency {'.' * node.level + module}")
        for alias in node.names:
            self.term(node, alias.name)
            if alias.asname:
                self.term(node, alias.asname)
            if alias.name == "*" or alias.name in DYNAMIC or EXEC.fullmatch(alias.name.casefold()):
                self.error(node, f"unapproved import {alias.name}")

    def visit_ClassDef(self, node):
        self.term(node, node.name)
        self.scope.append(node)
        self.generic_visit(node)
        self.scope.pop()

    visit_FunctionDef = visit_ClassDef
    visit_AsyncFunctionDef = visit_ClassDef

    def visit_arg(self, node):
        self.term(node, node.arg)
        self.generic_visit(node)

    def visit_keyword(self, node):
        if node.arg is not None:
            self.term(node, node.arg)
        self.generic_visit(node)

    def visit_Name(self, node):
        self.term(node, node.id)
        if node.id in DYNAMIC:
            self.error(node, f"dynamic code name {node.id}")

    def visit_Constant(self, node):
        value = stringify(node)
        if value is not None and node not in self.docstrings:
            self.term(node, value)

    def visit_BinOp(self, node):
        value = stringify(node)
        if value is not None:
            self.term(node, value)
        self.generic_visit(node)

    def visit_Attribute(self, node):
        self.term(node, node.attr)
        if node.attr in REQUEST and not self.inside_request_attribute:
            self.error(node, f"indirect endpoint access .{node.attr}")
        dynamic = node.attr in DYNAMIC and not (
            node.attr == "compile" and isinstance(node.value, ast.Name) and node.value.id == "re")
        if dynamic or (self.path != "unpacker.py" and EXEC.fullmatch(node.attr.casefold())):
            self.error(node, f"unapproved capability .{node.attr}")
        # The exemption for a direct call applies only to its outermost attribute.
        previous = self.inside_request_attribute
        self.inside_request_attribute = False
        self.visit(node.value)
        self.inside_request_attribute = previous

    def bindings(self, call):
        if not self.scope or not isinstance(self.scope[-1], (ast.FunctionDef, ast.AsyncFunctionDef)):
            return {}
        function = self.scope[-1]
        writes = {}
        pending = list(function.body)
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                writes[node.id] = writes.get(node.id, 0) + 1
            pending.extend(ast.iter_child_nodes(node))
        return {
            node.targets[0].id: [node.value]
            for node in function.body
            if isinstance(node, ast.Assign) and node.end_lineno < call.lineno and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name) and writes[node.targets[0].id] == 1
        }

    def is_req_forwarder(self, node):
        return (
            self.path == "github.py"
            and [scope.name for scope in self.scope] == ["Client", "req"]
            and same_expression(node, "self.raw(method, path, body)")
        )

    def visit_Call(self, node):
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in {"getattr", "setattr", "delattr", "vars", "globals", "locals"}:
            self.error(node, f"unapproved reflection {name}")
        if name in {"urlopen", "transport"}:
            allowed = {"urlopen": ["urllib_transport"], "transport": ["Client", "raw"]}
            if self.path != "github.py" or [scope.name for scope in self.scope] != allowed[name]:
                self.error(node, f"outbound transport outside its approved function: {name}")
        if isinstance(func, ast.Attribute) and name in REQUEST:
            if not self.is_req_forwarder(node):
                method = stringify(node.args[0]) if node.args and isinstance(node.args[0], ast.Constant) else None
                path = route(node.args[1], self.bindings(node)) if len(node.args) >= 2 else None
                if (method, path) not in self.endpoints:
                    self.error(node, f"unapproved endpoint ({method!r}, {path!r})")
            self.inside_request_attribute = True
            self.visit(func)
            self.inside_request_attribute = False
            for arg in [*node.args, *node.keywords]:
                self.visit(arg)
        else:
            self.generic_visit(node)


def assignments(tree, name):
    return [node.value for node in tree.body if isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]


def audit_sources(sources):
    errors = []
    trees = {}
    for path, source in sorted(sources.items()):
        try:
            trees[path] = ast.parse(source, filename=path)
        except SyntaxError as error:
            errors.append(f"{path}:{error.lineno}: {error.msg}")
    github = trees.get("github.py", ast.Module(body=[]))
    endpoints = frozenset()
    values = assignments(github, "ALLOWED_TEMPLATES")
    if len(values) == 1:
        try:
            literal = ast.literal_eval(values[0])
            if type(literal) is tuple and all(type(row) is tuple and len(row) == 2 for row in literal):
                endpoints = frozenset(literal)
                if len(endpoints) != len(literal):
                    errors.append("github.py: duplicate endpoint in ALLOWED_TEMPLATES")
        except (ValueError, TypeError, SyntaxError):
            pass
    if endpoints != ENDPOINTS:
        errors.append("github.py: ALLOWED_TEMPLATES differs from the approved literal table")

    for path, pins in PINS.items():
        tree = trees.get(path, ast.Module(body=[]))
        for name, expression in pins.items():
            values = assignments(tree, name)
            writes = [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == name
                      and isinstance(n.ctx, (ast.Store, ast.Del))]
            if len(values) != 1 or len(writes) != 1 or not same_expression(values[0], expression):
                errors.append(f"{path}: changed policy constant {name}")

    modules = {Path(path).stem for path in trees if "/" not in path}
    for path, tree in trees.items():
        audit = Audit(path, tree, endpoints & ENDPOINTS, modules)
        audit.visit(tree)
        errors.extend(audit.errors)
    return errors


def read_sources(package):
    return {path.relative_to(package).as_posix(): path.read_text(encoding="utf-8")
            for path in package.rglob("*.py")}


def main():
    errors = audit_sources(read_sources(ROOT / "ghminter"))
    for error in errors:
        print(f"RED {error}")
    if not errors:
        print(f"GREEN {len(ENDPOINTS)} approved endpoint templates")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
