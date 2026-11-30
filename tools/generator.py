
import json
import re
import time
import uuid
from datetime import datetime
from pathlib import Path

import yaml
from langchain_core.tools import tool
from langchain_ollama import ChatOllama
from sigma.collection import SigmaCollection


# CAU HINH

ROOT = Path(__file__).resolve().parents[1]

OUTPUT_DIR = ROOT / "generated_rules"

MODEL_NAME = "qwen3.5:4b"
OLLAMA_URL = "http://localhost:11434"

MAX_ATTEMPTS = 3
MAX_OUTPUT_TOKENS = 3072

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


# XU LY NOI DUNG YAML

def clean_yaml(text):
    """Loai bo Markdown bao quanh YAML."""

    if not isinstance(text, str):
        return ""

    text = text.strip()

    match = re.search(
        r"```(?:yaml|yml)?\s*(.*?)```",
        text,
        flags=re.IGNORECASE | re.DOTALL
    )

    if match:
        text = match.group(1).strip()

    return text


# KIEM DINH SIGMA RULE

def check_rule(yaml_text, context=""):
    errors = []

    if not isinstance(yaml_text, str) or not yaml_text.strip():
        return {
            "valid": False,
            "errors": ["YAML rong hoac khong hop le."]
        }

    try:
        documents = list(yaml.safe_load_all(yaml_text))

    except yaml.YAMLError as error:
        return {
            "valid": False,
            "errors": [f"Loi YAML: {error}"]
        }

    if len(documents) != 1:
        return {
            "valid": False,
            "errors": ["Phai co dung mot tai lieu YAML."]
        }

    rule = documents[0]

    if not isinstance(rule, dict):
        return {
            "valid": False,
            "errors": ["Sigma Rule phai la YAML mapping."]
        }

    # Kiem tra truong bat buoc

    for field in REQUIRED_FIELDS:
        value = rule.get(field)

        if value is None or value == "":
            errors.append(f"Thieu truong: {field}")

    # Kiem tra UUID v4

    if rule.get("id"):
        try:
            rule_id = uuid.UUID(str(rule["id"]))

            if rule_id.version != 4:
                errors.append("ID phai la UUID v4.")

        except (ValueError, TypeError, AttributeError):
            errors.append("ID khong phai UUID hop le.")

    # Kiem tra status va level

    if rule.get("status") != "experimental":
        errors.append(
            "Status phai la experimental."
        )

    if rule.get("level") not in ALLOWED_LEVELS:
        errors.append(
            "Level khong hop le."
        )

    # Kiem tra logsource

    source = rule.get("logsource")

    if not isinstance(source, dict):
        errors.append(
            "logsource phai la mapping."
        )

    else:
        context_lower = context.lower()

        if "windows" in context_lower:
            if source.get("product") != "windows":
                errors.append(
                    "Sai logsource.product: phai la windows."
                )

        if "sysmon" in context_lower:
            if source.get("service") != "sysmon":
                errors.append(
                    "Sai logsource.service: phai la sysmon."
                )

        if (
            "process creation" in context_lower
            or "event id 1" in context_lower
        ):
            if source.get("category") != "process_creation":
                errors.append(
                    "Sai logsource.category: "
                    "phai la process_creation."
                )

    # Kiem tra detection

    detection = rule.get("detection")

    if not isinstance(detection, dict):
        errors.append(
            "detection phai la mapping."
        )

    else:
        condition = detection.get("condition")

        if not isinstance(condition, str) or not condition.strip():
            errors.append(
                "Thieu detection.condition."
            )

        selections = {
            name: value
            for name, value in detection.items()
            if name not in {"condition", "timeframe"}
        }

        if not selections:
            errors.append(
                "Detection khong co selection."
            )

        for name, selection in selections.items():
            if not isinstance(selection, (dict, list)):
                errors.append(
                    f"Selection khong hop le: {name}"
                )
                continue

            if not selection:
                errors.append(
                    f"Selection rong: {name}"
                )
                continue

            if isinstance(selection, dict):
                for field, value in selection.items():
                    if isinstance(value, dict):
                        errors.append(
                            f"Gia tri field khong hop le: {field}. "
                            "Modifier phai nam tren ten field."
                        )

    # Kiem tra bang pySigma

    if not errors:
        try:
            collection = SigmaCollection.from_yaml(
                yaml_text
            )

            if len(collection.rules) != 1:
                errors.append(
                    "pySigma khong phan tich dung mot rule."
                )

        except Exception as error:
            errors.append(
                f"Loi pySigma: "
                f"{type(error).__name__}: {error}"
            )

    return {
        "valid": len(errors) == 0,
        "errors": errors
    }


# KHOI TAO MO HINH

def create_model():
    return ChatOllama(
        model=MODEL_NAME,
        base_url=OLLAMA_URL,
        temperature=0,
        reasoning=False,
        num_predict=MAX_OUTPUT_TOKENS
    )


# SINH SIGMA RULE

def generate_rule(behavior, context=""):
    start_time = time.perf_counter()
    history = []

    if not isinstance(behavior, str) or not behavior.strip():
        return {
            "status": "error",
            "message": "Thieu mo ta hanh vi.",
            "yaml": "",
            "attempts": 0
        }

    try:
        model = create_model()

    except Exception as error:
        return {
            "status": "error",
            "message": str(error),
            "yaml": "",
            "attempts": 0
        }

    instructions = f"""
You are an expert Sigma Detection Engineer.

Generate exactly ONE valid Sigma YAML rule.

STRICT REQUIREMENTS:

1. Return YAML only, without Markdown.
2. Include all required fields:
   title, id, status, description,
   logsource, detection, level.
3. Use a valid UUID version 4.
4. Use status: experimental.
5. Use correct Sigma field modifiers.
6. Never nest regex or contains under a field.
7. Use meaningful detection selections.
8. Use valid detection.condition syntax.
9. Do not confuse product and service.
10. Do not invent unsupported log fields.
11. Use correct YAML indentation.
12. Do not include any explanation.

For Windows Sysmon Process Creation, use:

logsource:
  category: process_creation
  product: windows
  service: sysmon

Example detection structure:

detection:
  selection_img:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_cmd:
    CommandLine|contains:
      - '-EncodedCommand'
  condition: selection_img and selection_cmd

Use this example only when relevant to the request.

BEHAVIOR:
{behavior}

CONTEXT:
{context}

Output Sigma YAML only.
"""

    prompt = instructions
    last_yaml = ""

    for attempt in range(1, MAX_ATTEMPTS + 1):

        try:
            response = model.invoke(prompt)

            yaml_text = clean_yaml(
                response.content
            )

            last_yaml = yaml_text

            validation = check_rule(
                yaml_text,
                context
            )

            history.append({
                "attempt": attempt,
                "valid": validation["valid"],
                "errors": validation["errors"]
            })

            if validation["valid"]:
                elapsed = round(
                    time.perf_counter() - start_time,
                    2
                )

                return {
                    "status": "generated",
                    "model": MODEL_NAME,
                    "yaml": yaml_text,
                    "validation": validation,
                    "attempts": attempt,
                    "elapsed_seconds": elapsed,
                    "history": history
                }

            prompt = f"""
{instructions}

PREVIOUS INVALID YAML:
{yaml_text}

VALIDATION ERRORS:
{json.dumps(validation["errors"], ensure_ascii=False)}

Fix all errors.
Return exactly one valid Sigma YAML document.
Do not include Markdown or explanations.
"""

        except Exception as error:
            return {
                "status": "error",
                "message": (
                    f"{type(error).__name__}: {error}"
                ),
                "yaml": last_yaml,
                "attempts": attempt,
                "history": history,
                "elapsed_seconds": round(
                    time.perf_counter() - start_time,
                    2
                )
            }

    return {
        "status": "failed",
        "message": (
            "Khong sinh duoc Sigma Rule hop le "
            "sau so lan thu cho phep."
        ),
        "yaml": last_yaml,
        "validation": check_rule(
            last_yaml,
            context
        ),
        "attempts": MAX_ATTEMPTS,
        "history": history,
        "elapsed_seconds": round(
            time.perf_counter() - start_time,
            2
        )
    }


# LUU SIGMA RULE

def save_rule(yaml_text):
    """Luu Sigma Rule thanh file YML, khong ghi de."""

    validation = check_rule(yaml_text)

    if not validation["valid"]:
        return {
            "status": "error",
            "message": "Sigma Rule chua hop le.",
            "errors": validation["errors"]
        }

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    # UUID rut gon giup tranh trung ten
    unique_id = uuid.uuid4().hex[:8]

    filename = f"sigma_{timestamp}_{unique_id}.yml"

    output_file = OUTPUT_DIR / filename

    try:
        with output_file.open(
            "x",
            encoding="utf-8"
        ) as file:
            file.write(
                yaml_text.rstrip() + "\n"
            )

        return {
            "status": "saved",
            "path": str(output_file),
            "filename": filename
        }

    except OSError as error:
        return {
            "status": "error",
            "message": str(error)
        }


# CONG CU DANH CHO AI AGENT

@tool
def generate_sigma_rule(
    behavior: str,
    context: str = ""
) -> str:
    """
    Sinh Sigma Rule YAML tu hanh vi va ngu canh.

    Cong cu chi sinh va kiem tra quy tac.
    Khong tu dong trien khai Wazuh.
    """

    result = generate_rule(
        behavior=behavior,
        context=context
    )

    return json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    )


# CHAY KIEM THU DOC LAP

if __name__ == "__main__":

    print("\nKIEM THU SIGMA RULE GENERATOR")

    behavior = (
        "Detect suspicious PowerShell execution "
        "using EncodedCommand parameters"
    )

    context = (
        "Windows Sysmon Event ID 1 "
        "Process Creation"
    )

    result = generate_rule(
        behavior=behavior,
        context=context
    )

    print("\nKET QUA SINH RULE")
    print("Trang thai:", result["status"])
    print("So lan thu:", result.get("attempts", 0))
    print(
        "Thoi gian:",
        result.get("elapsed_seconds", 0),
        "giay"
    )

    if result["status"] == "generated":

        print("\nSIGMA RULE:\n")
        print(result["yaml"])

        print("\nKIEM DINH:")
        print(
            "Hop le:",
            result["validation"]["valid"]
        )
        print(
            "So loi:",
            len(result["validation"]["errors"])
        )

        # Luu file neu rule hop le
        save_result = save_rule(
            result["yaml"]
        )

        if save_result["status"] == "saved":
            print("\nLUU SIGMA RULE THANH CONG")
            print(
                "File:",
                save_result["filename"]
            )
            print(
                "Duong dan:",
                save_result["path"]
            )

        else:
            print("\nLUU FILE THAT BAI")
            print(save_result)

    else:
        print("\nSINH RULE THAT BAI")

        if result.get("message"):
            print(result["message"])

        for item in result.get("history", []):
            print(item)
