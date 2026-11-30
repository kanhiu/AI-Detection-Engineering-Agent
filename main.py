
import json
import time
import uuid

from pathlib import Path
from datetime import datetime, timezone

from agent.workflow import workflow


ROOT = Path(__file__).resolve().parent
LOG_DIR = ROOT / "logs" / "agent_runs"


def request_approval(state):
    """Kiem tra va phe duyet Detection Rule."""

    results = state.get("best_test_results", {})

    ready = (
        state.get("status") == "pending_approval"
        and state.get("sigma_valid") is True
        and state.get("wazuh_valid") is True
        and results.get("status") == "success"
        and results.get("FP") == 0
        and results.get("FN") == 0
    )

    if not ready:
        state["status"] = "failed"
        state["approval"] = "pending"
        state["stop_reason"] = (
            state.get("stop_reason")
            or "Rule has not met quality requirements."
        )

        return state

    print("\nKET QUA DETECTION ENGINEERING")
    print("Task ID:", state.get("task_id"))
    print("MITRE ATT&CK:", state.get("technique_id"))
    print("Sigma Rule:", state.get("best_rule_path"))
    print("Sigma valid:", state.get("sigma_valid"))
    print("Wazuh XML:", state.get("wazuh_xml_path"))
    print("Wazuh valid:", state.get("wazuh_valid"))

    print("\nCHI SO PHAT HIEN")

    for key in ("TP", "TN", "FP", "FN", "accuracy"):
        print(f"{key}:", results.get(key))

    print("\nLICH SU XU LY")
    print("Repair attempts:", state.get("attempts", 0))
    print(
        "Refinement attempts:",
        state.get("refinement_attempts", 0)
    )

    sigma_path = ROOT / state["best_rule_path"]
    xml_path = ROOT / state["wazuh_xml_path"]

    print("\nNOI DUNG SIGMA RULE")
    print(sigma_path.read_text(encoding="utf-8-sig"))

    print("\nNOI DUNG WAZUH RULE")
    print(xml_path.read_text(encoding="utf-8-sig"))

    print("\nPHE DUYET DETECTION RULE")

    while True:
        decision = input(
            "Phe duyet rule? (y/n): "
        ).strip().lower()

        if decision in ("y", "n"):
            break

        print("Vui long nhap y hoac n.")

    approved = decision == "y"

    state["approval"] = (
        "approved" if approved else "rejected"
    )

    state["status"] = (
        "success" if approved else "rejected"
    )

    state["stop_reason"] = (
        "" if approved else "Rejected by user."
    )

    state.setdefault("tool_history", []).append({
        "node": "approval",
        "status": state["approval"],
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat()
    })

    return state


def save_report(state, elapsed):
    """Luu ket qua va lich su hoat dong."""

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    task_id = (
        state.get("task_id")
        or uuid.uuid4().hex[:12]
    )

    report = {
        "task_id": task_id,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "request": state.get("request", ""),
        "behavior": state.get("behavior", ""),
        "technique_id": state.get("technique_id", ""),

        "status": state.get("status"),
        "approval": state.get("approval", "pending"),
        "stop_reason": state.get("stop_reason", ""),

        "sigma_path": state.get("best_rule_path", ""),
        "sigma_valid": state.get("sigma_valid", False),

        "wazuh_xml_path": state.get("wazuh_xml_path", ""),
        "wazuh_valid": state.get("wazuh_valid", False),

        "repair_attempts": state.get("attempts", 0),
        "repair_history": state.get("repair_history", []),

        "refinement_attempts": state.get(
            "refinement_attempts", 0
        ),

        "refinement_history": state.get(
            "refinement_history", []
        ),

        "test_dataset": state.get("test_log_path", ""),

        "test_results": state.get(
            "best_test_results", {}
        ),

        "tool_history": state.get("tool_history", []),

        "processing_seconds": round(elapsed, 2),

        "ready_for_manual_deployment": (
            state.get("status") == "success"
            and state.get("approval") == "approved"
            and state.get("sigma_valid") is True
            and state.get("wazuh_valid") is True
        ),

        "deployed": False
    }

    output = LOG_DIR / f"{task_id}.json"

    output.write_text(
        json.dumps(
            report,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("\nDA LUU BAO CAO")
    print("File:", output)

    return output


def main():
    """Khoi chay AI Detection Engineering Agent."""

    print("AI DETECTION ENGINEERING AGENT")

    request = input(
        "\nNhap yeu cau phat hien: "
    ).strip()

    if not request:
        print("Yeu cau khong duoc de trong.")
        return

    state = {
        "request": request,
        "status": "running",
        "approval": "pending",
        "tool_history": []
    }

    start = time.perf_counter()
    elapsed = None

    try:
        state = workflow.invoke(
            state,
            config={
                "recursion_limit": 50
            }
        )

        elapsed = time.perf_counter() - start

        if state.get("status") == "pending_approval":
            state = request_approval(state)

        else:
            state["status"] = "failed"
            state["approval"] = "pending"

            state["stop_reason"] = (
                state.get("stop_reason")
                or "Workflow did not complete successfully."
            )

    except (Exception, KeyboardInterrupt) as error:

        state["status"] = "failed"
        state["approval"] = "pending"

        state["stop_reason"] = (
            f"{type(error).__name__}: {error}"
        )

        print("\nLoi:", state["stop_reason"])

    if elapsed is None:
        elapsed = time.perf_counter() - start

    try:
        save_report(state, elapsed)

    except Exception as error:
        print("\nKhong the luu bao cao:", error)
        print("Khong trien khai rule.")
        return

    print("\nKET THUC QUY TRINH")
    print("Trang thai:", state.get("status"))
    print("Phe duyet:", state.get("approval"))
    print("Thoi gian xu ly:", round(elapsed, 2), "giay")

    if (
        state.get("status") == "success"
        and state.get("approval") == "approved"
    ):
        print("Rule da duoc phe duyet.")
        print("San sang trien khai thu cong len Wazuh.")

    else:
        print("Khong trien khai rule.")
        print("Nguyen nhan:", state.get("stop_reason"))


if __name__ == "__main__":
    main()
