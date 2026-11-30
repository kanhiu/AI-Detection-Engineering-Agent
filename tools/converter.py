
import json
import subprocess
import sys
from pathlib import Path

from langchain_core.tools import tool

from tools.validator import check_sigma


ROOT = Path(__file__).resolve().parents[1]

OUTPUT_DIR = (
    ROOT / "generated_rules"
).resolve()

CONVERTER_FILE = (
    ROOT / "integration" / "sigma_to_wazuh.py"
)


def resolve_rule_path(path_text):
    path = (ROOT / path_text).resolve()

    if not path.is_relative_to(OUTPUT_DIR):
        raise ValueError(
            "Duong dan phai nam trong generated_rules."
        )

    return path


def convert_rule(input_path, output_path, rule_id):
    try:
        source = resolve_rule_path(input_path)
        target = resolve_rule_path(output_path)

        if source.suffix.lower() not in {
            ".yml", ".yaml"
        }:
            raise ValueError(
                "File dau vao phai la YAML."
            )

        if target.suffix.lower() != ".xml":
            raise ValueError(
                "File dau ra phai la XML."
            )

        if not source.is_file():
            raise FileNotFoundError(
                f"Khong tim thay file: {source}"
            )

        if not CONVERTER_FILE.is_file():
            return {
                "status": "not_ready",
                "message": (
                    "Chua tich hop bo chuyen doi "
                    "integration/sigma_to_wazuh.py"
                )
            }

        if not isinstance(rule_id, int):
            raise ValueError(
                "Rule ID phai la so nguyen."
            )

        if not 100000 <= rule_id <= 120000:
            raise ValueError(
                "Rule ID ngoai dai cau hinh du kien."
            )

        if target.exists():
            raise FileExistsError(
                "File dau ra da ton tai. "
                "Khong tu dong ghi de."
            )

        yaml_text = source.read_text(
            encoding="utf-8-sig"
        )

        validation = check_sigma(yaml_text)

        if not validation["valid"]:
            return {
                "status": "invalid_sigma",
                "errors": validation["errors"]
            }

        target.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        command = [
            sys.executable,
            str(CONVERTER_FILE),
            "--input", str(source),
            "--output", str(target),
            "--rule-id", str(rule_id)
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(ROOT)
        )

        success = (
            result.returncode == 0
            and target.is_file()
        )

        return {
            "status": (
                "success"
                if success
                else "failed"
            ),
            "rule_id": rule_id,
            "output": (
                str(target)
                if success
                else None
            ),
            "stdout": result.stdout[-3000:],
            "stderr": result.stderr[-3000:]
        }

    except Exception as error:
        return {
            "status": "error",
            "message": str(error)
        }


@tool
def convert_sigma_to_wazuh(
    input_path: str,
    output_path: str,
    rule_id: int
) -> str:
    """Chuyen Sigma YAML sang Wazuh XML bang bo chuyen doi da tich hop."""

    result = convert_rule(
        input_path=input_path,
        output_path=output_path,
        rule_id=rule_id
    )

    return json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    )


if __name__ == "__main__":
    result = convert_rule(
        input_path="generated_rules/rag_01.yml",
        output_path="generated_rules/wazuh/rag_01.xml",
        rule_id=100301
    )

    print(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        )
    )
