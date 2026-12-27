import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer import analyze

EXPECTED = {"sqli.py": "SQLI", "cmdi.py": "CMDI", "xss.js": "XSS", "bof.c": "BOF",
            "secret.py": "SECRET", "path.py": "PATH", "deser.py": "DESER", "hash.py": "HASH",
            "codei.py": "CODEI", "ssrf.py": "SSRF", "input.py": "INPUT"}

def rules(folder, name):
    found, error = analyze((ROOT / "samples" / folder / name).read_text(), name)
    assert error is None, error
    return {f["rule"] for f in found}

class Samples(unittest.TestCase):
    def test_autofix_removes_finding(self):
        item = analyze("h = hashlib.md5(b'x')\n", "a.py")[0][0]
        self.assertEqual("h = hashlib.sha256(b'x')", item["fixed_line"])
        self.assertEqual([], analyze(item["fixed_line"] + "\n", "a.py")[0])

    def test_samples_api(self):
        from app import app
        data = app.test_client().get("/api/samples").get_json()["samples"]
        self.assertGreaterEqual(len(data), 10)

    def test_trace_and_guide(self):
        code = "name = input()\nq = 'SELECT ' + name\ndb.execute(q)\n"
        item = analyze(code, "a.py")[0][0]
        self.assertEqual([1, 2, 3], [s["line"] for s in item["trace"]])
        self.assertTrue(item["attack"] and item["example"])

    def test_vulnerable_is_detected(self):
        for name, rule in EXPECTED.items():
            with self.subTest(name):
                self.assertIn(rule, rules("vulnerable", name))

    def test_fixed_is_clean(self):
        for name in EXPECTED:
            with self.subTest(name):
                self.assertEqual(set(), rules("fixed", name))

if __name__ == "__main__":
    unittest.main()
