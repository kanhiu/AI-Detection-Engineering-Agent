
import sys
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from langgraph.graph import StateGraph, START, END

from agent.state import DetectionState
from agent.workflow import (
    workflow,
    route_next,
    tracked_node,
    WORKFLOW_PLAN
)


results = []

print("KIEM THU LANGGRAPH WORKFLOW")


def check(test_id, description, passed):

    results.append({
        "id": test_id,
        "description": description,
        "passed": bool(passed)
    })

    print("\nMa kiem thu:", test_id)
    print("Noi dung:", description)
    print("Ket qua:", "PASS" if passed else "FAIL")


# WF01: Khoi tao workflow

nodes = workflow.get_graph().nodes

check(
    "WF01",
    "Khoi tao day du cac node",
    all(name in nodes for name in WORKFLOW_PLAN)
)


# WF02: Quan ly trang thai

def first_node(state):

    return {
        "behavior": "PowerShell EncodedCommand",
        "technique_id": "T1059.001",
        "status": "running"
    }


def second_node(state):

    return {
        "target": "wazuh",
        "status": "success"
    }


graph = StateGraph(DetectionState)

graph.add_node("first", first_node)
graph.add_node("second", second_node)

graph.add_edge(START, "first")
graph.add_edge("first", "second")
graph.add_edge("second", END)

test_graph = graph.compile()

result = test_graph.invoke({
    "request": "Detect PowerShell EncodedCommand"
})

check(
    "WF02",
    "Duy tri du lieu giua cac node",
    result.get("technique_id") == "T1059.001"
    and result.get("target") == "wazuh"
    and result.get("behavior") == "PowerShell EncodedCommand"
    and result.get("request") == "Detect PowerShell EncodedCommand"
)


# WF03: Dieu huong khi thanh cong

check(
    "WF03",
    "Chuyen sang node tiep theo",
    route_next({
        "status": "running"
    }) == "continue"
)


# WF04: Dieu huong khi that bai

check(
    "WF04",
    "Dung quy trinh khi gap loi",
    route_next({
        "status": "failed"
    }) == "stop"
)


# WF05: Xu ly ngoai le

@tracked_node("error_test")
def error_node(state):

    raise ValueError("Simulated tool error")


result = error_node({
    "status": "running",
    "tool_history": []
})

check(
    "WF05",
    "Xu ly loi va ghi lich su thuc thi",
    result.get("status") == "failed"
    and "Simulated tool error"
    in result.get("stop_reason", "")
    and len(result.get("tool_history", [])) == 1
)


# WF06: Kiem soat chuyen doi rule

executed = []


def failed_node(state):

    executed.append("validate")

    return {
        "sigma_valid": False,
        "status": "failed",
        "stop_reason": "Simulated validation error"
    }


def forbidden_node(state):

    executed.append("convert")

    return {
        "status": "success"
    }


graph = StateGraph(DetectionState)

graph.add_node("validate", failed_node)
graph.add_node("convert", forbidden_node)

graph.add_edge(START, "validate")

graph.add_conditional_edges(
    "validate",
    route_next,
    {
        "continue": "convert",
        "stop": END
    }
)

graph.add_edge("convert", END)

test_graph = graph.compile()

result = test_graph.invoke({
    "status": "running"
})

check(
    "WF06",
    "Khong chuyen doi rule khi kiem dinh that bai",
    executed == ["validate"]
    and result.get("status") == "failed"
)


# Tong hop ket qua

total = len(results)
passed = sum(item["passed"] for item in results)
failed = total - passed

print("\nTONG HOP KET QUA")
print("Tong so kiem thu:", total)
print("Thanh cong:", passed)
print("That bai:", failed)
print("Ty le thanh cong:", round(passed / total * 100, 2), "%")


# Luu ket qua kiem thu

report = {
    "total": total,
    "passed": passed,
    "failed": failed,
    "success_rate": round(passed / total * 100, 2),
    "results": results
}

log_path = ROOT / "logs" / "workflow_tests.json"

log_path.parent.mkdir(parents=True, exist_ok=True)

log_path.write_text(
    json.dumps(report, indent=4, ensure_ascii=False),
    encoding="utf-8"
)

print("\nDa luu ket qua:", log_path)

if failed:
    sys.exit(1)
