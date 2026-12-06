import hashlib
import os

import requests

file_url = os.environ.get("EVIDENCE_FILE_URL", "").strip()
if not file_url:
    raise RuntimeError(
        "EVIDENCE_FILE_URL must be supplied at runtime. "
        "Do not commit SAS URLs or other signed access URLs to source control."
    )

expected_hash = "80bff7e8b91dd16ed305a77867a777b67aadb977a70de067e91b9b20f521b257"

response = requests.get(file_url, timeout=30)
response.raise_for_status()
current_hash = hashlib.sha256(response.content).hexdigest()

print("Expected Hash:", expected_hash)
print("Current  Hash:", current_hash)

if current_hash == expected_hash:
    print("VERIFIED: File has NOT been tampered with")
else:
    print("ALERT: File has been modified (TAMPER DETECTED)")
