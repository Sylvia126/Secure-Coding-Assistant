# Secure Coding Assistant

## Run (Python 3.9+)
Windows:

    py -m venv venv
    venv\Scripts\python -m pip install -r requirements.txt
    venv\Scripts\python app.py

macOS / Linux:

    python3 -m venv venv
    venv/bin/python -m pip install -r requirements.txt
    venv/bin/python app.py

Open http://127.0.0.1:5000

## Test
    python -m unittest discover tests

## Demo
1. Upload a file from samples/vulnerable and show the findings.
2. Upload the same file from samples/fixed and show it is clean.
3. Type code in the editor to show real-time detection (bonus).
4. Download the report.

## Features
- Live scanning while you type (500 ms after you stop), with findings marked in the line gutter.
- Security score and grade, severity filters, downloadable report.
- Each finding: why it is dangerous, pentester view, data flow (Python), before/after example, one-click quick fix.
- Demo samples with a Vulnerable / Fixed switch.
- Upload single files, a .zip, or a whole project folder.
