
import sys
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.core import agent


test_cases = [
    {
        "id": "TC01",
        "request": (
            "Truy xuat tri thuc ve hanh vi PowerShell "
            "EncodedCommand va ky thuat T1059.001. "
            "Chi truy xuat tri thuc, khong sinh rule."
        ),
        "expected_tool": "retrieve_knowledge"
    },
    {
        "id": "TC02",
        "request": (
            "Tra cuu cac Sigma Rule tham chieu "
            "da co cho ky thuat T1059.001. "
            "Chi tra cuu rule, khong sinh rule moi."
        ),
        "expected_tool": "inspect_existing_rules"
    }
]

reports = []

for case in test_cases:

    print("\nMA KIEM THU:", case["id"])
    print("Yeu cau:", case["request"])

    start = time.perf_counter()
    called_tools = []
    tool_errors = []
    completed_tools = []

    try:
        result = agent.invoke(
            {
                "messages": [
                    {
                        "role": "user",
                        "content": case["request"]
                    }
                ]
            },
            config={"recursion_limit": 10}
        )

        for message in result["messages"]:

            for call in getattr(message, "tool_calls", []):
                called_tools.append(call["name"])

                print("Tool:", call["name"])
                print("Arguments:", call["args"])

            if getattr(message, "type", "") == "tool":
                completed_tools.append(message.name)

                if getattr(message, "status", "") == "error":
                    tool_errors.append(str(message.content))
                    continue

                content = message.content

                if isinstance(content, str):
                    try:
                        content = json.loads(content)
                    except json.JSONDecodeError:
                        pass

                if isinstance(content, dict):
                    status = str(
                        content.get("status", "")
                    ).lower()

                    if status in ("error", "failed", "failure"):
                        tool_errors.append(str(content))

        passed = (
            case["expected_tool"] in called_tools
            and case["expected_tool"] in completed_tools
            and all(
                name == case["expected_tool"]
                for name in called_tools
            )
            and not tool_errors
        )

    except Exception as error:
        passed = False
        tool_errors.append(str(error))

    elapsed = time.perf_counter() - start

    print("Tool mong doi:", case["expected_tool"])
    print("Tool da goi:", called_tools)
    print("Loi:", tool_errors)
    print(f"Thoi gian: {elapsed:.2f} giay")
    print("Ket qua:", "PASS" if passed else "FAIL")

    reports.append({
        "id": case["id"],
        "request": case["request"],
        "expected_tool": case["expected_tool"],
        "called_tools": called_tools,
        "completed_tools": completed_tools,
        "errors": tool_errors,
        "elapsed_seconds": round(elapsed, 2),
        "passed": passed
    })


total_passed = sum(
    report["passed"] for report in reports
)

print("\nTONG HOP KET QUA")
print("Tong so kiem thu:", len(reports))
print("Thanh cong:", total_passed)
print("That bai:", len(reports) - total_passed)

log_path = ROOT / "logs" / "detection_tool_tests.json"
log_path.parent.mkdir(parents=True, exist_ok=True)

log_path.write_text(
    json.dumps(reports, indent=4, ensure_ascii=False),
    encoding="utf-8"
)

print("Da luu ket qua:", log_path)

if total_passed != len(reports):
    sys.exit(1)
