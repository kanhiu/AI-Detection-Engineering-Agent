
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from langchain_core.tools import tool


ROOT = Path(__file__).resolve().parents[1]

RULES_DIR = (
    ROOT / "generated_rules"
).resolve()


def validate_xml(xml_path):
    errors = []
    rule_ids = set()

    try:
        path = (ROOT / xml_path).resolve()

        if not path.is_relative_to(RULES_DIR):
            raise ValueError(
                "File phai nam trong generated_rules."
            )

        if path.suffix.lower() != ".xml":
            raise ValueError(
                "File dau vao phai la XML."
            )

        if not path.is_file():
            raise FileNotFoundError(
                f"Khong tim thay: {path}"
            )

        tree = ET.parse(path)
        root = tree.getroot()

        if root.tag == "group":
            rules = root.findall(".//rule")

        elif root.tag == "rule":
            rules = [root]

        else:
            rules = []
            errors.append(
                "Root phai la group hoac rule."
            )

        if not rules:
            errors.append(
                "Khong tim thay phan tu rule."
            )

        for rule in rules:
            rule_id = rule.get("id")
            level_text = rule.get("level")

            if not rule_id or not rule_id.isdigit():
                errors.append(
                    "Rule ID khong hop le."
                )
            elif rule_id in rule_ids:
                errors.append(
                    f"Rule ID trung: {rule_id}"
                )
            else:
                rule_ids.add(rule_id)

            try:
                level = int(level_text)

                if not 0 <= level <= 16:
                    errors.append(
                        f"Level ngoai pham vi: {level}"
                    )

            except (ValueError, TypeError):
                errors.append(
                    f"Level khong hop le: {level_text}"
                )

            description = rule.find("description")

            if description is None:
                errors.append(
                    f"Rule {rule_id} thieu description."
                )
            elif not (
                description.text or ""
            ).strip():
                errors.append(
                    f"Rule {rule_id} co description rong."
                )

        return {
            "status": (
                "valid"
                if not errors
                else "invalid"
            ),
            "valid": len(errors) == 0,
            "validation_type": "static",
            "rule_count": len(rules),
            "rule_ids": sorted(rule_ids),
            "error_count": len(errors),
            "errors": errors
        }

    except Exception as error:
        return {
            "status": "error",
            "valid": False,
            "validation_type": "static",
            "rule_count": 0,
            "error_count": 1,
            "errors": [str(error)]
        }


@tool
def validate_wazuh_xml(
    xml_path: str
) -> str:
    """Kiem dinh cu phap va cau truc co ban cua Wazuh XML."""

    result = validate_xml(xml_path)

    return json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    )


if __name__ == "__main__":
    result = validate_xml(
        "generated_rules/wazuh/rag_01.xml"
    )

    print(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        )
    )
