
import json
import time
import yaml

from langchain_core.tools import tool
from langchain_ollama import ChatOllama

from tools.generator import clean_yaml, check_rule
from tools.validator import check_sigma


MODEL_NAME = "qwen3.5:4b"
MAX_ATTEMPTS = 3


def validate_rule(text, context=""):
    """Kiem dinh Sigma va ngu canh log."""
    basic = check_sigma(text)
    contextual = check_rule(text, context)

    errors = list(dict.fromkeys(
        basic["errors"] + contextual["errors"]
    ))

    return {
        "valid": not errors,
        "error_count": len(errors),
        "errors": errors
    }


def parse_rule(text):
    """Doc YAML an toan."""
    try:
        docs = list(yaml.safe_load_all(text))

        if len(docs) != 1:
            return None

        if not isinstance(docs[0], dict):
            return None

        return docs[0]

    except yaml.YAMLError:
        return None


def to_yaml(rule):
    return yaml.safe_dump(
        rule,
        allow_unicode=True,
        sort_keys=False
    )


def result_data(
    status,
    reason,
    initial,
    final,
    text,
    attempts,
    start,
    history,
    method
):
    return {
        "status": status,
        "stop_reason": reason,
        "repair_method": method,
        "initial_validation": initial,
        "validation": final,
        "attempts": attempts,
        "elapsed_seconds": round(
            time.perf_counter() - start, 2
        ),
        "yaml": text,
        "history": history
    }


def repair_rule(
    yaml_text,
    max_attempts=3,
    context="",
    reference_yaml=None
):
    """
    Sua Sigma Rule co kiem soat.

    reference_yaml:
        Sigma Rule goc da kiem dinh va tin cay.
        Dung de khoi phuc thong tin bi mat.

    attempts:
        So lan goi Qwen thuc te.
    """

    start = time.perf_counter()
    max_attempts = max(
        0, min(int(max_attempts), MAX_ATTEMPTS)
    )

    history = []
    attempts = 0
    method = "none"

    initial = validate_rule(yaml_text, context)
    current = yaml_text
    final = initial

    if initial["valid"]:
        return result_data(
            "success", "already_valid",
            initial, final, current,
            0, start, history, method
        )

    original = parse_rule(yaml_text)

    # Chi chap nhan reference neu reference hop le
    reference = None

    if reference_yaml:
        reference_check = validate_rule(
            reference_yaml, context
        )

        if not reference_check["valid"]:
            return result_data(
                "failed", "invalid_reference",
                initial, final, current,
                0, start, history, method
            )

        reference = parse_rule(reference_yaml)

    # 1. YAML hong: khong the doan noi dung bi mat
    if original is None:
        if reference is None:
            return result_data(
                "needs_context",
                "missing_valid_reference",
                initial, final, current,
                0, start, history, method
            )

        current = to_yaml(reference)
        final = validate_rule(current, context)
        method = "reference_restore"

        history.append({
            "method": method,
            "action": "Restore malformed YAML",
            "valid": final["valid"]
        })

        return result_data(
            "success" if final["valid"] else "failed",
            "restored_from_reference",
            initial, final, current,
            0, start, history, method
        )

    # 2. Thieu detection: chi khoi phuc tu ban goc
    if not isinstance(original.get("detection"), dict):
        if reference is None:
            return result_data(
                "needs_context",
                "missing_detection_reference",
                initial, final, current,
                0, start, history, method
            )

        # Khong thay the rule khac.
        # Cac truong da co phai khop voi reference.
        for key, value in original.items():
            if key == "detection":
                continue

            if reference.get(key) != value:
                return result_data(
                    "needs_context",
                    "reference_mismatch",
                    initial, final, current,
                    0, start, history, method
                )

        original["detection"] = reference["detection"]

        current = to_yaml(original)
        final = validate_rule(current, context)
        method = "reference_restore"

        history.append({
            "method": method,
            "action": "Restore detection",
            "valid": final["valid"]
        })

        return result_data(
            "success" if final["valid"] else "failed",
            "restored_from_reference",
            initial, final, current,
            0, start, history, method
        )

    # 3. Sua logsource neu ngu canh xac dinh ro
    source = original.get("logsource")
    lower_context = context.lower()

    if isinstance(source, dict):
        changes = {}

        if "windows" in lower_context:
            if source.get("product") != "windows":
                changes["product"] = "windows"

        if "sysmon" in lower_context:
            if source.get("service") != "sysmon":
                changes["service"] = "sysmon"

        if changes:
            # Chi sua khi reference xac nhan,
            # hoac ngu canh duoc cung cap ro rang.
            old_source = dict(source)
            source.update(changes)

            candidate = to_yaml(original)
            check = validate_rule(candidate, context)

            if check["valid"]:
                current = candidate
                final = check
                method = "deterministic"

                history.append({
                    "method": method,
                    "old_source": old_source,
                    "new_source": dict(source),
                    "valid": True
                })

                return result_data(
                    "success", "validated",
                    initial, final, current,
                    0, start, history, method
                )

            # Neu chua hop le thi tiep tuc
            # xu ly voi candidate da sua
            current = candidate
            final = check

            history.append({
                "method": "deterministic",
                "changes": changes,
                "errors_after": check["errors"]
            })

    # 4. Qwen chi xu ly loi con lai
    # Bao ve noi dung phat hien goc
    baseline = parse_rule(current)

    protected = [
        "title",
        "id",
        "description",
        "detection",
        "tags"
    ]

    try:
        model = ChatOllama(
            model=MODEL_NAME,
            base_url="http://localhost:11434",
            temperature=0,
            reasoning=False,
            num_predict=3072
        )

        for attempt in range(1, max_attempts + 1):
            attempts = attempt

            prompt = f"""
You are a Sigma Rule repair assistant.

Return exactly one YAML document.
No Markdown or explanations.

Repair ONLY structural or metadata errors.
Do not change detection conditions.
Do not change title, id, description or tags.
Do not invent event fields.

Required top-level fields:
title, id, status, description,
logsource, detection, level.

Use valid Sigma syntax and indentation.
Use the provided context for logsource.

Context:
{context}

Current YAML:
{current}

Validation errors:
{json.dumps(final["errors"], ensure_ascii=False)}

Return corrected YAML only.
"""

            response = model.invoke(prompt)
            candidate = clean_yaml(response.content)
            parsed = parse_rule(candidate)

            if parsed is None:
                history.append({
                    "attempt": attempt,
                    "method": "llm",
                    "errors_after": [
                        "LLM returned invalid YAML"
                    ]
                })
                continue

            # Khong cho LLM thay doi detection
            changed = [
                key for key in protected
                if parsed.get(key) != baseline.get(key)
            ]

            if changed:
                history.append({
                    "attempt": attempt,
                    "method": "llm",
                    "rejected_changes": changed
                })
                continue

            checked = validate_rule(candidate, context)

            history.append({
                "attempt": attempt,
                "method": "llm",
                "errors_after": checked["errors"],
                "valid": checked["valid"]
            })

            if checked["valid"]:
                current = candidate
                final = checked
                method = "llm"

                return result_data(
                    "success", "validated",
                    initial, final, current,
                    attempts, start, history, method
                )

            current = candidate
            final = checked

        return result_data(
            "failed", "max_attempts_reached",
            initial, final, current,
            attempts, start, history, method
        )

    except Exception as error:
        history.append({
            "method": "llm",
            "runtime_error": str(error)
        })

        return result_data(
            "error", "runtime_error",
            initial, final, current,
            attempts, start, history, method
        )


@tool
def repair_sigma_rule(
    yaml_text: str,
    context: str = "",
    max_attempts: int = 3,
    reference_yaml: str = ""
) -> str:
    """Sua Sigma Rule co kiem soat, khong tu suy dien detection bi mat."""

    result = repair_rule(
        yaml_text=yaml_text,
        context=context,
        max_attempts=max_attempts,
        reference_yaml=reference_yaml or None
    )

    return json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    )
