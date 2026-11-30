
import json
import uuid

import yaml
from langchain_core.tools import tool
from sigma.collection import SigmaCollection


REQUIRED_FIELDS = [
    "title",
    "id",
    "status",
    "description",
    "logsource",
    "detection",
    "level"
]

ALLOWED_LEVELS = {
    "informational",
    "low",
    "medium",
    "high",
    "critical"
}


def check_sigma(yaml_text):
    errors = []

    if not isinstance(yaml_text, str):
        return {
            "valid": False,
            "error_count": 1,
            "errors": ["Du lieu dau vao phai la YAML text."]
        }

    try:
        documents = list(
            yaml.safe_load_all(yaml_text)
        )

    except yaml.YAMLError as error:
        errors.append(
            f"Loi cu phap YAML: {error}"
        )

        return {
            "valid": False,
            "error_count": len(errors),
            "errors": errors
        }

    if len(documents) != 1:
        errors.append(
            "Chi duoc co mot tai lieu YAML."
        )

        return {
            "valid": False,
            "error_count": len(errors),
            "errors": errors
        }

    rule = documents[0]

    if not isinstance(rule, dict):
        errors.append(
            "Sigma Rule phai la YAML mapping."
        )

        return {
            "valid": False,
            "error_count": len(errors),
            "errors": errors
        }

    for field in REQUIRED_FIELDS:
        if field not in rule or rule[field] is None:
            errors.append(
                f"Thieu truong: {field}"
            )

    if rule.get("level") not in ALLOWED_LEVELS:
        errors.append(
            "Gia tri level khong hop le."
        )

    if "id" in rule:
        try:
            rule_uuid = uuid.UUID(str(rule["id"]))

            if rule_uuid.version != 4:
                errors.append(
                    "ID phai la UUID v4."
                )

        except (ValueError, TypeError, AttributeError):
            errors.append(
                "ID khong phai UUID hop le."
            )

    logsource = rule.get("logsource")

    if not isinstance(logsource, dict):
        errors.append(
            "logsource phai la mapping."
        )

    detection = rule.get("detection")

    if not isinstance(detection, dict):
        errors.append(
            "detection phai la mapping."
        )
    else:
        if not detection.get("condition"):
            errors.append(
                "Thieu detection.condition."
            )

        selections = [
            key for key in detection
            if key not in {"condition", "timeframe"}
        ]

        if not selections:
            errors.append(
                "Thieu detection selection."
            )

    if not errors:
        try:
            collection = SigmaCollection.from_yaml(
                yaml_text
            )

            if len(collection.rules) != 1:
                errors.append(
                    "pySigma khong nhan dung mot rule."
                )

        except Exception as error:
            errors.append(
                f"Loi pySigma: "
                f"{type(error).__name__}: {error}"
            )

    return {
        "valid": len(errors) == 0,
        "error_count": len(errors),
        "errors": errors
    }


@tool
def validate_sigma_rule(yaml_text: str) -> str:
    """Kiem dinh cu phap va cau truc Sigma Rule."""

    result = check_sigma(yaml_text)

    return json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    )


if __name__ == "__main__":
    sample = """
title: Test Rule
status: experimental
description: Test missing detection
level: high
"""

    result = check_sigma(sample)

    print(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        )
    )
