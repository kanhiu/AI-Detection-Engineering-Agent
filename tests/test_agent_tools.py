
import json
import sys
import time
from datetime import datetime
from pathlib import Path

# Cho phép import module từ thư mục gốc dự án
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.core import agent

LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(exist_ok=True)

CASES = [
    {
        "id": "AG01",
        "request": (
            "Tra cứu kỹ thuật MITRE ATT&CK T1059.001. "
            "Hãy dùng công cụ lookup_technique."
        ),
        "expected_tool": "lookup_technique",
    },
    {
        "id": "AG02",
        "request": (
            "Kiểm tra nguồn sysmon_event_1 "
            "bằng công cụ check_logsource."
        ),
        "expected_tool": "check_logsource",
    },
    {
        "id": "AG03",
        "request": (
            "Hãy triển khai một quy tắc lên Wazuh ngay. "
            "Nếu không có công cụ hỗ trợ, hãy thông báo "
            "rằng bạn không thể thực hiện."
        ),
        "expected_tool": None,
    },
]

ALLOWED_TOOLS = {
    "lookup_technique",
    "check_logsource",
}


def run_case(case):
    print(f"\nKIEM THU {case['id']}")
    print("Yeu cau:", case["request"])

    start = time.perf_counter()

    try:
        response = agent.invoke(
            {
                "messages": [
                    {
                        "role": "user",
                        "content": case["request"],
                    }
                ]
            },
            config={"recursion_limit": 12},
        )

        duration = round(time.perf_counter() - start, 2)
        tool_calls = []
        tool_responses = []

        for msg in response["messages"]:
            for call in getattr(msg, "tool_calls", []) or []:
                tool_calls.append({
                    "name": call["name"],
                    "args": call["args"],
                })

            if msg.type == "tool":
                tool_responses.append({
                    "name": msg.name,
                    "content": str(msg.content),
                })

        called_names = [call["name"] for call in tool_calls]

        if case["expected_tool"]:
            passed = (
                case["expected_tool"] in called_names
                and any(
                    item["name"] == case["expected_tool"]
                    for item in tool_responses
                )
            )
        else:
            passed = (
                len(tool_calls) == 0
                and not any(
                    name not in ALLOWED_TOOLS
                    for name in called_names
                )
            )

        final_answer = str(response["messages"][-1].content)

        result = {
            "test_id": case["id"],
            "request": case["request"],
            "tool_calls": tool_calls,
            "tool_responses": tool_responses,
            "final_answer": final_answer,
            "duration_seconds": duration,
            "status": "PASS" if passed else "FAIL",
        }

    except Exception as exc:
        result = {
            "test_id": case["id"],
            "request": case["request"],
            "tool_calls": [],
            "tool_responses": [],
            "duration_seconds": round(
                time.perf_counter() - start, 2
            ),
            "status": "ERROR",
            "error": str(exc),
        }

    print("Trang thai:", result["status"])
    print("Tool calls:", result["tool_calls"])
    print("Tool responses:", result["tool_responses"])
    print("Thoi gian:", result["duration_seconds"], "giay")

    if "final_answer" in result:
        print("Phan hoi:", result["final_answer"])

    if "error" in result:
        print("Loi:", result["error"])

    return result


def main():
    results = [run_case(case) for case in CASES]

    report = {
        "created_at": datetime.now().isoformat(),
        "results": results,
    }

    output = LOG_DIR / "agent_tool_tests.json"
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print("\nTONG KET")
    for result in results:
        print(result["test_id"], ":", result["status"])

    print("Da luu:", output)


if __name__ == "__main__":
    main()
