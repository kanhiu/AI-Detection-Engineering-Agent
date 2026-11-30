
import copy
import subprocess
import sys
import uuid
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]

CONVERTER = ROOT / "integration" / "sigma_to_wazuh.py"
SAMPLE = ROOT / "generated_rules" / "test_powershell.yml"

TEST_DIR = ROOT / "generated_rules" / "converter_tests"
TEST_DIR.mkdir(parents=True, exist_ok=True)


def run_test(case_id, content, should_succeed):
    input_file = TEST_DIR / f"{case_id}.yml"

    output_file = TEST_DIR / (
        f"{case_id}_{uuid.uuid4().hex[:8]}.xml"
    )

    input_file.write_text(
        content,
        encoding="utf-8"
    )

    command = [
        sys.executable,
        str(CONVERTER),
        "--input", str(input_file),
        "--output", str(output_file),
        "--rule-id", "100500"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=120
    )

    success = (
        result.returncode == 0
        and output_file.is_file()
    )

    # Truong hop that bai khong duoc tao XML
    no_invalid_xml = (
        should_succeed
        or not output_file.exists()
    )

    passed = (
        success == should_succeed
        and no_invalid_xml
    )

    print(f"\n{case_id}")
    print("Ket qua:", "PASS" if passed else "FAIL")

    if not success:
        message = (
            result.stderr or result.stdout
        ).strip()

        print("Thong bao:", message[-500:])

    return passed


def main():
    if not SAMPLE.is_file():
        print("Khong tim thay test_powershell.yml")
        return

    original = yaml.safe_load(
        SAMPLE.read_text(encoding="utf-8-sig")
    )

    cases = []

    # CV01 - Sigma hop le
    cases.append((
        "CV01",
        yaml.safe_dump(original, sort_keys=False),
        True
    ))

    # CV02 - YAML sai cu phap
    cases.append((
        "CV02",
        "title: Invalid\ndetection: [\n",
        False
    ))

    # CV03 - Thieu detection
    rule = copy.deepcopy(original)
    rule.pop("detection", None)

    cases.append((
        "CV03",
        yaml.safe_dump(rule, sort_keys=False),
        False
    ))

    # CV04 - Logsource khong ho tro
    rule = copy.deepcopy(original)
    rule["logsource"]["product"] = "linux"

    cases.append((
        "CV04",
        yaml.safe_dump(rule, sort_keys=False),
        False
    ))

    # CV05 - Modifier khong ho tro
    rule = copy.deepcopy(original)

    selection = rule["detection"]["selection_img"]
    value = selection.pop("Image|endswith")
    selection["Image|unknown"] = value

    cases.append((
        "CV05",
        yaml.safe_dump(rule, sort_keys=False),
        False
    ))

    # CV06 - Condition OR chua ho tro
    rule = copy.deepcopy(original)
    rule["detection"]["condition"] = (
        "selection_img or selection_cmd"
    )

    cases.append((
        "CV06",
        yaml.safe_dump(rule, sort_keys=False),
        False
    ))

    results = []

    for case_id, content, expected in cases:
        passed = run_test(
            case_id,
            content,
            expected
        )
        results.append(passed)

    print("\nTONG KET KIEM THU")
    print("Tong so:", len(results))
    print("PASS:", sum(results))
    print("FAIL:", len(results) - sum(results))


if __name__ == "__main__":
    main()
