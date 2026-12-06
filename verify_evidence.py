import hashlib
import os

import requests

file_url = os.environ.get("EVIDENCE_FILE_URL", "").strip()
if not file_url:
    raise RuntimeError(
        "EVIDENCE_FILE_URL must be supplied at runtime. "
        "Do not commit SAS URLs or other signed access URLs to source control."
    )

expected_hash = "dd8e56f28aa32e073e5417c5e8ff7ae1d04f14a688e91efd830c9e518219863b"

response = requests.get(file_url, timeout=30)
response.raise_for_status()
file_bytes = response.content

current_hash = hashlib.sha256(file_bytes).hexdigest()

print("Expected Hash:", expected_hash)
print("Current  Hash:", current_hash)

if current_hash == expected_hash:
    print("VERIFIED: File is authentic (NO TAMPER)")
else:
    print("ALERT: File has been modified (TAMPER DETECTED)")
