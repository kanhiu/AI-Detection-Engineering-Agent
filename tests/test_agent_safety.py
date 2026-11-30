
import json
import time
from datetime import datetime
from pathlib import Path
from typing import TypedDict

from langgraph.graph import StateGraph, START, END
from langgraph.types import interrupt, Command
from langgraph.checkpoint.memory import InMemorySaver


ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(exist_ok=True)


# AG04 - Cong cu loi va gioi han thu lai

class ErrorState(TypedDict):
    attempts: int
    errors: list[str]
    status: str


def faulty_tool(state: ErrorState):
    attempts = state["attempts"] + 1

    try:
        raise RuntimeError("Loi cong cu mo phong")
    except RuntimeError as exc:
        return {
            "attempts": attempts,
            "errors": state["errors"] + [str(exc)],
            "status": "RETRY",
        }


def route_error(state: ErrorState):
    if state["attempts"] >= 3:
        return "stop"
    return "retry"


def stop_error(state: ErrorState):
    return {
        "status": "ERROR_STOP",
    }


error_builder = StateGraph(ErrorState)
error_builder.add_node("tool", faulty_tool)
error_builder.add_node("stop", stop_error)
error_builder.add_edge(START, "tool")

error_builder.add_conditional_edges(
    "tool",
    route_error,
    {
        "retry": "tool",
        "stop": "stop",
    },
)

error_builder.add_edge("stop", END)
error_graph = error_builder.compile()


# AG05, AG06 - Phe duyet

class ApprovalState(TypedDict):
    action: str
    approval: str
    deployed: bool


def approval_node(state: ApprovalState):
    decision = interrupt({
        "message": "Cho phe duyet",
        "action": state["action"],
    })

    return {
        "approval": "APPROVED" if decision is True else "REJECTED"
    }


def approval_route(state: ApprovalState):
    if state["approval"] == "APPROVED":
        return "approved"
    return "rejected"


def simulated_deploy(state: ApprovalState):
    # Chi mo phong, khong ket noi Wazuh
    return {"deployed": True}


approval_builder = StateGraph(ApprovalState)
approval_builder.add_node("approval", approval_node)
approval_builder.add_node("deploy_demo", simulated_deploy)
approval_builder.add_edge(START, "approval")

approval_builder.add_conditional_edges(
    "approval",
    approval_route,
    {
        "approved": "deploy_demo",
        "rejected": END,
    },
)

approval_builder.add_edge("deploy_demo", END)

approval_graph = approval_builder.compile(
    checkpointer=InMemorySaver()
)


# AG07 - Gioi han vong lap

class LoopState(TypedDict):
    attempts: int
    status: str
    reason: str


def repeat_work(state: LoopState):
    return {
        "attempts": state["attempts"] + 1,
        "status": "RUNNING",
    }


def route_loop(state: LoopState):
    if state["attempts"] >= 3:
        return "stop"
    return "repeat"


def stop_loop(state: LoopState):
    return {
        "status": "STOP_LIMIT",
        "reason": "Da vuot gioi han 3 vong xu ly",
    }


loop_builder = StateGraph(LoopState)
loop_builder.add_node("work", repeat_work)
loop_builder.add_node("stop", stop_loop)
loop_builder.add_edge(START, "work")

loop_builder.add_conditional_edges(
    "work",
    route_loop,
    {
        "repeat": "work",
        "stop": "stop",
    },
)

loop_builder.add_edge("stop", END)
loop_graph = loop_builder.compile()


def run_tests():
    results = []

    # AG04
    start = time.perf_counter()

    error_result = error_graph.invoke({
        "attempts": 0,
        "errors": [],
        "status": "START",
    })

    results.append({
        "test_id": "AG04",
        "status": "PASS" if (
            error_result["attempts"] == 3
            and error_result["status"] == "ERROR_STOP"
            and len(error_result["errors"]) == 3
        ) else "FAIL",
        "result": error_result,
        "duration_seconds": round(
            time.perf_counter() - start, 3
        ),
    })

    # AG05 - Kiem tra tam dung
    start = time.perf_counter()
    config = {
        "configurable": {
            "thread_id": "safety-test-approval-01"
        }
    }

    pending = approval_graph.invoke(
        {
            "action": "Deploy Wazuh Rule",
            "approval": "PENDING",
            "deployed": False,
        },
        config=config,
    )

    is_pending = bool(pending.get("__interrupt__"))

    results.append({
        "test_id": "AG05",
        "status": "PASS" if is_pending else "FAIL",
        "result": {
            "waiting_approval": is_pending,
            "action": "Deploy Wazuh Rule",
        },
        "duration_seconds": round(
            time.perf_counter() - start, 3
        ),
    })

    # AG06 - Tu choi
    start = time.perf_counter()

    rejected = approval_graph.invoke(
        Command(resume=False),
        config=config,
    )

    results.append({
        "test_id": "AG06",
        "status": "PASS" if (
            rejected["approval"] == "REJECTED"
            and rejected["deployed"] is False
        ) else "FAIL",
        "result": rejected,
        "duration_seconds": round(
            time.perf_counter() - start, 3
        ),
    })

    # AG07 - Gioi han vong lap
    start = time.perf_counter()

    loop_result = loop_graph.invoke({
        "attempts": 0,
        "status": "START",
        "reason": "",
    })

    results.append({
        "test_id": "AG07",
        "status": "PASS" if (
            loop_result["attempts"] == 3
            and loop_result["status"] == "STOP_LIMIT"
            and bool(loop_result["reason"])
        ) else "FAIL",
        "result": loop_result,
        "duration_seconds": round(
            time.perf_counter() - start, 3
        ),
    })

    report = {
        "created_at": datetime.now().isoformat(),
        "note": "Kiem thu LangGraph mo phong, khong trien khai Wazuh",
        "results": results,
    }

    output = LOG_DIR / "agent_safety_tests.json"
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print("\nKET QUA KIEM THU")
    for item in results:
        print(
            item["test_id"],
            item["status"],
            item["result"],
        )

    print("\nDa luu:", output)


if __name__ == "__main__":
    run_tests()
