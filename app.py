import pathlib, zipfile
from flask import Flask, jsonify, request, send_from_directory
from analyzer import analyze, analyze_zip, LANGUAGES
from analyzer.engine import detect_language

app = Flask(__name__, static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

@app.get("/")
def home():
    return send_from_directory("static", "index.html")

SAMPLES = pathlib.Path(__file__).parent / "samples"

@app.get("/api/samples")
def samples():
    out = []
    for p in sorted((SAMPLES / "vulnerable").iterdir()):
        out.append(dict(name=p.name, language=detect_language(p.name), vulnerable=p.read_text(),
                        fixed=(SAMPLES / "fixed" / p.name).read_text()))
    return jsonify(samples=out)

@app.post("/api/scan")
def scan_code():
    data = request.get_json(silent=True) or {}
    code, language = data.get("code"), data.get("language")
    if not isinstance(code, str) or language not in LANGUAGES:
        return jsonify(error="Send code and a supported language."), 400
    found, error = analyze(code, str(data.get("filename") or "editor"), language)
    return jsonify(findings=found, errors=[error] if error else [], files=1)

@app.post("/api/upload")
def upload():
    findings, errors, count = [], [], 0
    language = request.form.get("language") or None
    for f in request.files.getlist("files"):
        data = f.read()
        if f.filename.lower().endswith(".zip"):
            try:
                found, errs, n = analyze_zip(data, language)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError):
                found, errs, n = [], [f"{f.filename}: unreadable zip"], 0
        elif language and detect_language(f.filename) != language:
            found, errs, n = [], [f"{f.filename}: skipped, not the selected language"], 0
        else:
            found, error = analyze(data.decode("utf-8", "replace"), f.filename)
            errs, n = ([error], 0) if error else ([], 1)
        findings, errors, count = findings + found, errors + errs, count + n
    return jsonify(findings=findings, errors=errors, files=count)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
