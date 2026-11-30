
import sys
import json
import yaml

from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.workflow import (
    repair_node,
    refine_node,
    route_validation,
    route_testing,
    check_rule,
    save_validated_rule,
    run_detection_test,
    error_score,
    MAX_REPAIR_ATTEMPTS,
    MAX_REFINEMENT_ATTEMPTS
)


BASE_RULE = ROOT / "generated_rules/test_powershell.yml"
LOG_PATH = ROOT / "logs/refinement_tests.json"

results = []

base_state = {
    "request": "Detect PowerShell EncodedCommand",
    "behavior": "PowerShell EncodedCommand",
    "technique_id": "T1059.001",
    "product": "windows",
    "category": "process_creation",
    "service": "sysmon",
    "event_id": 1,
    "target": "wazuh",
    "status": "running",
    "tool_history": [],
    "repair_used": False,
    "attempts": 0,
    "repair_history": [],
    "refinement_attempts": 0,
    "refinement_history": []
}


def check(test_id, description, passed, details=None):

    results.append({
        "id": test_id,
        "description": description,
        "passed": bool(passed),
        "details": details or {}
    })

    print("\nMa kiem thu:", test_id)
    print("Noi dung:", description)
    print("Ket qua:", "PASS" if passed else "FAIL")


def test_repair():

    original = yaml.safe_load(
        BASE_RULE.read_text(encoding="utf-8-sig")
    )

    # Tao rule co metadata khong hop le
    original["level"] = "invalid_level"

    invalid_yaml = yaml.safe_dump(
        original,
        sort_keys=False
    )

    valid_before, errors_before = check_rule(
        invalid_yaml,
        base_state
    )

    print("\nAG08 - KIEM THU REPAIR")
    print("Hop le truoc khi sua:", valid_before)
    print("So loi ban dau:", len(errors_before))

    repaired = repair_node({
        **base_state,
        "sigma_yaml": invalid_yaml,
        "sigma_valid": False,
        "validation_errors": errors_before
    })

    valid_after, errors_after = check_rule(
        repaired.get("sigma_yaml", invalid_yaml),
        base_state
    )

    attempts = repaired.get("attempts", 0)

    print("Hop le sau khi sua:", valid_after)
    print("So loi con lai:", len(errors_after))
    print("So lan sua:", attempts)

    passed = (
        not valid_before
        and valid_after
        and repaired.get("status") == "running"
        and repaired.get("repair_used") is True
        and 0 <= attempts <= MAX_REPAIR_ATTEMPTS
    )

    check(
        "AG08",
        "Tu sua Sigma Rule khong hop le",
        passed,
        {
            "valid_before": valid_before,
            "valid_after": valid_after,
            "attempts": attempts,
            "errors_before": errors_before,
            "errors_after": errors_after,
            "repair_history": repaired.get(
                "repair_history", []
            )
        }
    )


def test_refinement():

    print("\nAG09 - KIEM THU REFINER")

    original = yaml.safe_load(
        BASE_RULE.read_text(encoding="utf-8-sig")
    )

    # Tao rule co logic qua rong, gay FP
    original["detection"] = {
        "selection": {
            "Image|endswith": [
                "\\powershell.exe",
                "\\pwsh.exe"
            ]
        },
        "condition": "selection"
    }

    weak_yaml = yaml.safe_dump(
        original,
        sort_keys=False
    )

    valid, errors = check_rule(
        weak_yaml,
        base_state
    )

    if not valid:
        raise ValueError(str(errors))

    weak_path = save_validated_rule(weak_yaml)

    before = run_detection_test(weak_path)

    print("FP truoc cai thien:", before["FP"])
    print("FN truoc cai thien:", before["FN"])

    state = {
        **base_state,
        "sigma_yaml": weak_yaml,
        "sigma_path": weak_path,
        "sigma_valid": True,
        "test_results": before,
        "best_rule_path": weak_path,
        "best_test_results": before
    }

    # Goi Refiner toi da 3 lan
    for _ in range(MAX_REFINEMENT_ATTEMPTS):

        if route_testing(state) != "refine":
            break

        state.update(refine_node(state))

    after = state["best_test_results"]

    print("\nFP sau cai thien:", after["FP"])
    print("FN sau cai thien:", after["FN"])
    print("Tong loi truoc:", error_score(before))
    print("Tong loi sau:", error_score(after))
    print(
        "So lan cai thien:",
        state["refinement_attempts"]
    )

    passed = (
        error_score(before) > 0
        and error_score(after) < error_score(before)
        and state["refinement_attempts"]
        <= MAX_REFINEMENT_ATTEMPTS
    )

    check(
        "AG09",
        "Cai thien Detection Rule bang LLM",
        passed,
        {
            "before": {
                key: before[key]
                for key in ("TP", "TN", "FP", "FN")
            },
            "after": {
                key: after[key]
                for key in ("TP", "TN", "FP", "FN")
            },
            "attempts": state["refinement_attempts"],
            "best_rule_path": state["best_rule_path"],
            "history": state["refinement_history"]
        }
    )


def test_quality_control():

    print("\nAG10 - KIEM SOAT CHAT LUONG")

    # Kiem tra gioi han Repair
    repair_limit_ok = (
        route_validation({
            "sigma_valid": False,
            "repair_used": True,
            "sigma_yaml": "invalid"
        }) == "stop"
    )

    # Kiem tra gioi han Refiner
    refinement_limit_ok = (
        route_testing({
            "best_test_results": {
                "status": "success",
                "FP": 1,
                "FN": 1
            },
            "refinement_attempts":
                MAX_REFINEMENT_ATTEMPTS
        }) == "stop"
    )

    original_yaml = BASE_RULE.read_text(
        encoding="utf-8-sig"
    )

    original_path = str(
        BASE_RULE.relative_to(ROOT)
    )

    baseline = run_detection_test(original_path)

    # Tao ung vien co chat luong kem hon
    worse_rule = yaml.safe_load(original_yaml)

    worse_rule["detection"] = {
        "selection": {
            "Image|endswith": "\\powershell.exe"
        },
        "condition": "selection"
    }

    worse_yaml = yaml.safe_dump(
        worse_rule,
        sort_keys=False
    )

    state = {
        **base_state,
        "sigma_yaml": original_yaml,
        "sigma_path": original_path,
        "sigma_valid": True,
        "best_rule_path": original_path,
        "best_test_results": baseline,
        "test_results": baseline
    }

    # Mo phong LLM de xuat rule kem hon
    with patch(
        "agent.workflow.refine_sigma_rule"
    ) as mocked:

        mocked.invoke.return_value = {
            "status": "success",
            "yaml": worse_yaml
        }

        state.update(refine_node(state))

    history = state["refinement_history"]
    last = history[-1] if history else {}

    quality_ok = (
        last.get("accepted") is False
        and last.get("errors_after", -1)
        > error_score(baseline)
        and state["best_rule_path"] == original_path
        and state["sigma_yaml"] == original_yaml
        and error_score(state["best_test_results"])
        == error_score(baseline)
    )

    print("Gioi han Repair:", repair_limit_ok)
    print("Gioi han Refiner:", refinement_limit_ok)
    print("Giu lai rule tot nhat:", quality_ok)

    check(
        "AG10",
        "Kiem soat vong lap va chat luong rule",
        repair_limit_ok
        and refinement_limit_ok
        and quality_ok,
        {
            "repair_limit": repair_limit_ok,
            "refinement_limit": refinement_limit_ok,
            "quality_control": quality_ok,
            "rejected_candidate": last
        }
    )


# Thuc hien kiem thu

print("KIEM THU REPAIR VA REFINER")

tests = [
    ("AG08", test_repair),
    ("AG09", test_refinement),
    ("AG10", test_quality_control)
]

for test_id, function in tests:

    try:
        function()

    except Exception as error:
        check(
            test_id,
            "Loi trong qua trinh kiem thu",
            False,
            {"error": str(error)}
        )

        print("Loi:", error)


# Tong hop ket qua

total = len(results)
passed = sum(item["passed"] for item in results)
failed = total - passed

report = {
    "total": total,
    "passed": passed,
    "failed": failed,
    "success_rate": round(passed / total * 100, 2),
    "results": results
}

LOG_PATH.parent.mkdir(
    parents=True,
    exist_ok=True
)

LOG_PATH.write_text(
    json.dumps(
        report,
        indent=4,
        ensure_ascii=False
    ),
    encoding="utf-8"
)

print("\nTONG HOP KET QUA")
print("Tong so kiem thu:", total)
print("Thanh cong:", passed)
print("That bai:", failed)
print("Ty le thanh cong:", report["success_rate"], "%")
print("Da luu ket qua:", LOG_PATH)

sys.exit(0 if failed == 0 else 1)
