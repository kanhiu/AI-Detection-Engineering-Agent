
import copy
import json
import sys
import time
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.repair import repair_rule, validate_rule


# CAU HINH

SAMPLE_FILE = ROOT / "generated_rules" / "test_powershell.yml"
OUTPUT_FILE = ROOT / "logs" / "sigma_error_tests.json"

MAX_ATTEMPTS = 3

CONTEXT = (
    "Windows Sysmon Event ID 1 Process Creation. "
    "Detect PowerShell EncodedCommand using "
    "Image and CommandLine."
)


def prepare_test_cases(reference_yaml):
    """Tao ba truong hop Sigma Rule loi."""

    original = yaml.safe_load(reference_yaml)

    # TC01: YAML sai cu phap
    tc01 = "title: Invalid Rule\ndetection: [\n"

    # TC02: Thieu detection
    tc02_rule = copy.deepcopy(original)
    tc02_rule.pop("detection", None)

    tc02 = yaml.safe_dump(
        tc02_rule,
        allow_unicode=True,
        sort_keys=False
    )

    # TC03: Sai logsource
    tc03_rule = copy.deepcopy(original)
    tc03_rule["logsource"]["product"] = "linux"

    tc03 = yaml.safe_dump(
        tc03_rule,
        allow_unicode=True,
        sort_keys=False
    )

    return [
        ("TC01", "YAML sai cu phap", tc01),
        ("TC02", "Thieu detection", tc02),
        ("TC03", "Sai logsource", tc03)
    ]


def print_result(result):
    """Hien thi ket qua kiem thu."""

    initial = result["initial_validation"]
    final = result["validation"]

    print("So loi ban dau:", initial["error_count"])
    print("Danh sach loi ban dau:")

    for error in initial["errors"]:
        print(" -", error)

    print("Phuong phap sua:", result["repair_method"])
    print("So lan goi Qwen:", result["attempts"])
    print("So loi cuoi:", final["error_count"])

    print("Trang thai:", result["status"])
    print("Ly do dung:", result["stop_reason"])
    print(
        "Thoi gian:",
        result["elapsed_seconds"],
        "giay"
    )

    if final["errors"]:
        print("Loi con lai:")

        for error in final["errors"]:
            print(" -", error)


def run_test(case_id, description, invalid_yaml, reference_yaml):
    """Thuc hien mot truong hop kiem thu."""

    print()
    print("KIEM THU:", case_id)
    print("Noi dung:", description)

    start = time.perf_counter()

    try:
        result = repair_rule(
            yaml_text=invalid_yaml,
            context=CONTEXT,
            max_attempts=MAX_ATTEMPTS,
            reference_yaml=reference_yaml
        )

        elapsed = round(
            time.perf_counter() - start,
            2
        )

        result["elapsed_seconds"] = elapsed

        print_result(result)

        return {
            "test_case": case_id,
            "description": description,
            **result
        }

    except Exception as error:
        print("LOI KIEM THU:", error)

        return {
            "test_case": case_id,
            "description": description,
            "status": "error",
            "stop_reason": "test_exception",
            "message": str(error),
            "attempts": 0,
            "elapsed_seconds": round(
                time.perf_counter() - start,
                2
            )
        }


def main():
    print("KIEM THU SIGMA SELF-CORRECTION")

    if not SAMPLE_FILE.is_file():
        print("Khong tim thay Sigma Rule mau:")
        print(SAMPLE_FILE)
        return

    reference_yaml = SAMPLE_FILE.read_text(
        encoding="utf-8-sig"
    )

    reference_validation = validate_rule(
        reference_yaml,
        CONTEXT
    )

    if not reference_validation["valid"]:
        print("SIGMA RULE THAM CHIEU KHONG HOP LE")

        for error in reference_validation["errors"]:
            print(" -", error)

        return

    print("Sigma Rule tham chieu: HOP LE")

    test_cases = prepare_test_cases(
        reference_yaml
    )

    results = []

    for case_id, description, invalid_yaml in test_cases:
        result = run_test(
            case_id,
            description,
            invalid_yaml,
            reference_yaml
        )

        results.append(result)

    # Tong hop ket qua
    success = sum(
        item.get("status") == "success"
        for item in results
    )

    failed = len(results) - success

    print()
    print("TONG KET KIEM THU")
    print("Tong so:", len(results))
    print("Thanh cong:", success)
    print("That bai:", failed)

    # Luu bao cao JSON
    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    OUTPUT_FILE.write_text(
        json.dumps(
            results,
            ensure_ascii=False,
            indent=2
        ),
        encoding="utf-8"
    )

    print("Da luu ket qua:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
