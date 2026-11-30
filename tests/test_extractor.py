
import sys
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.extractor import extract_request


request = (
    "Phat hien PowerShell thuc thi lenh "
    "ma hoa Base64 bang EncodedCommand, "
    "ky thuat T1059.001, "
    "su dung Sysmon Event ID 1 tren Windows, "
    "sinh Sigma Rule cho Wazuh."
)

print("KIEM THU PHAN TICH YEU CAU")

print("\nYeu cau:")
print(request)

start = time.perf_counter()

result = extract_request(request)

elapsed = time.perf_counter() - start

print("\nKET QUA PHAN TICH")

print(json.dumps(
    result,
    indent=4,
    ensure_ascii=False
))

checks = {
    "behavior": bool(result["behavior"].strip()),
    "technique_id": result["technique_id"] == "T1059.001",
    "product": result["product"].lower() == "windows",
    "category": result["category"] == "process_creation",
    "service": result["service"].lower() == "sysmon",
    "event_id": result["event_id"] == 1,
    "target": result["target"].lower() == "wazuh"
}

passed = all(checks.values())

print("\nKET QUA KIEM TRA")

for field, valid in checks.items():
    status = "PASS" if valid else "FAIL"
    print(f"{field}: {status}")

print(f"\nThoi gian xu ly: {elapsed:.2f} giay")

print(
    "Trang thai:",
    "THANH CONG" if passed else "CHUA DAT"
)

report = {
    "request": request,
    "extracted_data": result,
    "checks": checks,
    "elapsed_seconds": round(elapsed, 2),
    "passed": passed
}

log_path = ROOT / "logs" / "extractor_test.json"
log_path.parent.mkdir(parents=True, exist_ok=True)

log_path.write_text(
    json.dumps(report, indent=4, ensure_ascii=False),
    encoding="utf-8"
)

print("\nDa luu ket qua:", log_path)

if not passed:
    sys.exit(1)
