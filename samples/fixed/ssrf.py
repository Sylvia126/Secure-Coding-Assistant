import requests
ALLOWED = {"status": "https://example.com/status"}
requests.get(ALLOWED["status"], timeout=5)
