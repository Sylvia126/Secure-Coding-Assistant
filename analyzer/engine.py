"""Static analysis: AST + taint tracking for Python, pattern rules for JavaScript and C/C++.
Uploaded code is only read, never executed."""
import ast, io, re, zipfile
from .guide import GUIDE
from .rules import RULES

LANGUAGES = {"python": (".py",), "javascript": (".js", ".jsx", ".ts"),
             "c": (".c", ".h", ".cpp", ".cc", ".hpp")}
SECRET_NAME = r"(password|passwd|pwd|secret|api_?key|token)"
SANITIZERS = {"shlex.quote", "escape", "markupsafe.escape", "html.escape",
              "secure_filename", "os.path.basename", "int", "float"}

def finding(rule, filename, line, code):
    name, sev, cwe, owasp, why, fix = RULES[rule]
    return dict(rule=rule, name=name, severity=sev, cwe=cwe, owasp=owasp,
                why=why, fix=fix, file=filename, line=line, code=code.strip()[:160])

def call_name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))

class PythonScanner(ast.NodeVisitor):
    def __init__(self):
        self.hits, self.tainted, self.dynamic, self.in_try = set(), set(), set(), 0
        self.paths, self.traces = {}, {}

    def path(self, node):
        """Line numbers the data in this expression travelled through."""
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and n.id in self.paths:
                return self.paths[n.id]
        return []

    def hit(self, rule, node):
        self.hits.add((rule, node.lineno))
        if rule in ("SQLI", "XSS", "CMDI", "CODEI", "PATH", "SSRF", "DESER", "INPUT"):
            steps = self.path(node.value if isinstance(node, ast.Return) else
                              node.args[0] if node.args else node)
            if steps:
                self.traces[(rule, node.lineno)] = steps + [node.lineno]

    def is_tainted(self, n):
        """Does this expression carry user-controlled data?"""
        if isinstance(n, ast.Name):
            return n.id in self.tainted
        if isinstance(n, ast.Call):
            name = call_name(n.func)
            if name in SANITIZERS:
                return False
            if name in ("input", "raw_input"):
                return True
        if isinstance(n, (ast.Attribute, ast.Subscript)):
            if call_name(n if isinstance(n, ast.Attribute) else n.value).startswith(("request.", "sys.argv")):
                return True
        return any(self.is_tainted(c) for c in ast.iter_child_nodes(n))

    def is_dynamic(self, n):
        """Is this a string assembled at run time?"""
        if isinstance(n, ast.Name):
            return n.id in self.dynamic or n.id in self.tainted
        if isinstance(n, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in n.values)
        if isinstance(n, ast.BinOp):
            return not (isinstance(n.left, ast.Constant) and isinstance(n.right, ast.Constant))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format":
            return True
        return self.is_tainted(n)

    def visit_FunctionDef(self, node):
        saved = set(self.tainted), set(self.dynamic), dict(self.paths)
        # Parameters of web route handlers come from the URL
        if any(isinstance(d, ast.Call) and call_name(d.func).endswith((".route", ".get", ".post"))
               for d in node.decorator_list):
            self.tainted |= {a.arg for a in node.args.args}
            self.paths.update({a.arg: [node.lineno] for a in node.args.args})
        self.generic_visit(node)
        self.tainted, self.dynamic, self.paths = saved
    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Try(self, node):
        self.in_try += 1
        self.generic_visit(node)
        self.in_try -= 1

    def visit_Assign(self, node):
        value = node.value
        for target in node.targets:
            if isinstance(target, ast.Name):
                for bag, test in ((self.tainted, self.is_tainted), (self.dynamic, self.is_dynamic)):
                    bag.add(target.id) if test(value) else bag.discard(target.id)
                if self.is_tainted(value):
                    self.paths[target.id] = self.path(value) + [node.lineno]
                else:
                    self.paths.pop(target.id, None)
                if (re.search(SECRET_NAME, target.id, re.I) and isinstance(value, ast.Constant)
                        and isinstance(value.value, str) and len(value.value) >= 4):
                    self.hit("SECRET", node)
        self.generic_visit(node)

    def visit_Return(self, node):
        v = node.value
        if v is not None and self.is_tainted(v) and isinstance(v, (ast.JoinedStr, ast.BinOp)):
            if "<" in ast.unparse(v):
                self.hit("XSS", node)
        self.generic_visit(node)

    def visit_Call(self, node):
        name = call_name(node.func)
        last = name.split(".")[-1]
        arg = node.args[0] if node.args else None
        kw = {k.arg: k.value for k in node.keywords}
        is_const = lambda key, val: isinstance(kw.get(key), ast.Constant) and kw[key].value is val
        dyn = arg is not None and self.is_dynamic(arg)
        bad = arg is not None and self.is_tainted(arg)

        if last in ("execute", "executemany", "executescript") and dyn:
            self.hit("SQLI", node)
        if (name in ("os.system", "os.popen") and dyn) or (
                name.startswith("subprocess.") and is_const("shell", True) and dyn):
            self.hit("CMDI", node)
        if name in ("eval", "exec") and arg is not None and not isinstance(arg, ast.Constant):
            self.hit("CODEI", node)
        if name in ("pickle.load", "pickle.loads", "marshal.loads") or (
                name == "yaml.load" and "SafeLoader" not in ast.unparse(node)):
            self.hit("DESER", node)
        if name in ("hashlib.md5", "hashlib.sha1"):
            self.hit("HASH", node)
        if name in ("random.random", "random.randint", "random.choice"):
            self.hit("RAND", node)
        if name in ("open", "send_file") and bad:
            self.hit("PATH", node)
        if name in ("requests.get", "requests.post", "urllib.request.urlopen") and bad:
            self.hit("SSRF", node)
        if last in ("render_template_string", "Markup") and dyn:
            self.hit("XSS", node)
        if is_const("verify", False):
            self.hit("TLS", node)
        if last == "run" and is_const("debug", True):
            self.hit("DEBUG", node)
        if name in ("int", "float") and bad and not self.in_try:
            self.hit("INPUT", node)
        self.generic_visit(node)

USER = r"(req\.(query|body|params)|location\.(hash|search))"
PATTERNS = {
 "javascript": [
  ("SQLI", r"\.(query|execute)\(\s*(`[^`]*\$\{|['\"].*['\"]\s*\+)"),
  ("XSS", r"(\.(inner|outer)HTML\s*\+?=(?!\s*['\"][^'\"+]*['\"]\s*;?\s*$)|document\.write\(|res\.send\(.*" + USER + ")"),
  ("CMDI", r"\bexec(Sync)?\(\s*(`[^`]*\$\{|['\"].*['\"]\s*\+|" + USER + ")"),
  ("CODEI", r"(\beval\(|new Function\()"),
  ("PATH", r"(readFile(Sync)?|sendFile|createReadStream)\(.*" + USER),
  ("SSRF", r"(fetch|axios\.get|http\.get)\(\s*" + USER),
  ("HASH", r"createHash\(\s*['\"](md5|sha1)['\"]"),
  ("RAND", r"Math\.random\(\)"),
  ("TLS", r"rejectUnauthorized\s*:\s*false"),
 ],
 "c": [
  ("BOF", r"\b(gets|strcpy|strcat|sprintf|vsprintf)\s*\("),
  ("BOF", r"\bscanf\s*\([^;]*%s"),
  ("FMT", r"\bprintf\s*\(\s*[A-Za-z_]\w*\s*\)"),
  ("CMDI", r"\b(system|popen)\s*\(\s*[A-Za-z_]"),
  ("RAND", r"\brand\s*\(\s*\)"),
 ],
}
SECRET_LINE = SECRET_NAME + r"\w*(\[\d*\])?\s*[:=]\s*['\"`][^'\"`]{4,}['\"`]"

AUTOFIX = [  # (rule, language, pattern, replacement): safe one-line corrections
 ("HASH", "python", r"hashlib\.(md5|sha1)", "hashlib.sha256"),
 ("HASH", "javascript", r"createHash\(\s*['\"](md5|sha1)['\"]", "createHash('sha256'"),
 ("TLS", "python", r",\s*verify\s*=\s*False", ""),
 ("TLS", "javascript", r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true"),
 ("DEBUG", "python", r"debug\s*=\s*True", "debug=False"),
 ("CODEI", "python", r"(?<![\w.])eval\(", "ast.literal_eval("),
 ("DESER", "python", r"yaml\.load\(", "yaml.safe_load("),
 ("DESER", "python", r"pickle\.loads\(", "json.loads("),
 ("BOF", "c", r"\bgets\(\s*(\w+)\s*\)", r"fgets(\1, sizeof \1, stdin)"),
 ("XSS", "javascript", r"\.innerHTML\b", ".textContent"),
]

def autofix(rule, line, language):
    for r, lang, pattern, repl in AUTOFIX:
        if r == rule and lang == language:
            new, count = re.subn(pattern, repl, line)
            if count and new != line:
                return new
    return None

def detect_language(filename):
    return next((l for l, ext in LANGUAGES.items() if filename.lower().endswith(ext)), None)

def analyze(code, filename, language=None):
    """Return (findings, error_message_or_None)."""
    language = language or detect_language(filename)
    if language not in LANGUAGES:
        return [], f"{filename}: unsupported file type"
    lines = code.split("\n")
    if language == "python":
        try:
            tree = ast.parse(code)
            scanner = PythonScanner()
            scanner.visit(tree)
        except (SyntaxError, ValueError, RecursionError) as e:
            return [], f"{filename}: could not parse (line {getattr(e, 'lineno', '?')})"
        hits, traces = scanner.hits, scanner.traces
    else:
        hits, traces, in_block = set(), {}, False
        for number, line in enumerate(lines, 1):
            text = line.strip()
            if in_block or text.startswith("/*"):
                in_block = "*/" not in text
                continue
            if text.startswith("//") or len(text) > 1000:
                continue
            for rule, pattern in PATTERNS[language]:
                if re.search(pattern, line):
                    hits.add((rule, number))
            if re.search(SECRET_LINE, line, re.I):
                hits.add(("SECRET", number))
    found = []
    for r, n in hits:
        item = finding(r, filename, n, lines[n - 1])
        attack, examples = GUIDE[r]
        item["attack"], item["example"] = attack, examples.get(language)
        item["fixed_line"] = autofix(r, lines[n - 1], language)
        item["trace"] = [{"line": i, "code": lines[i - 1].strip()[:160]} for i in traces.get((r, n), [])]
        found.append(item)
    return sorted(found, key=lambda f: f["line"]), None

def analyze_zip(data, language=None, max_files=200, max_size=1_000_000):
    """Scan a zipped project in memory. Returns (findings, errors, files_scanned)."""
    findings, errors, count = [], [], 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            lang = detect_language(info.filename)
            if not lang or (language and lang != language) or info.is_dir():
                continue
            if count >= max_files or info.file_size > max_size:
                errors.append(f"{info.filename}: skipped (limit reached)")
                continue
            found, error = analyze(z.read(info).decode("utf-8", "replace"), info.filename, lang)
            findings += found
            errors += [error] if error else []
            count += 1
    return findings, errors, count
