
import json
import re
from pathlib import Path

import yaml
from langchain_core.tools import tool


ROOT = Path(__file__).resolve().parents[1]
SIGMA_DIR = ROOT / "knowledge_base" / "sigma"


def find_rules(technique_id="", logsource="", limit=5):
    technique_id = technique_id.strip().lower()
    logsource = logsource.strip().lower()
    limit = max(1, min(int(limit), 20))

    if not technique_id and not logsource:
        return {
            "status": "error",
            "message": "Can technique_id hoac logsource.",
            "rules": []
        }

    if not SIGMA_DIR.exists():
        return {
            "status": "error",
            "message": "Khong tim thay thu muc SigmaHQ.",
            "rules": []
        }

    files = sorted(
        list(SIGMA_DIR.rglob("*.yml"))
        + list(SIGMA_DIR.rglob("*.yaml"))
    )

    results = []

    for file in files:
        try:
            data = yaml.safe_load(
                file.read_text(
                    encoding="utf-8-sig",
                    errors="replace"
                )
            )

            if not isinstance(data, dict):
                continue

            tags = data.get("tags") or []
            source = data.get("logsource") or {}

            if not isinstance(tags, list):
                tags = []

            if not isinstance(source, dict):
                source = {}

            normalized_tags = [
                str(tag).lower()
                for tag in tags
            ]

            # T1059.001 -> attack.t1059.001
            technique_tag = (
                f"attack.{technique_id}"
                if technique_id
                else ""
            )

            if technique_id:
                if technique_tag not in normalized_tags:
                    continue

            if logsource:
                source_values = " ".join(
                    str(value).lower()
                    for value in source.values()
                )

                terms = [
                    term
                    for term in re.split(
                        r"[\s,]+", logsource
                    )
                    if term
                ]

                if not all(
                    term in source_values
                    for term in terms
                ):
                    continue

            results.append({
                "title": data.get("title", ""),
                "id": str(data.get("id", "")),
                "status": data.get("status", ""),
                "logsource": source,
                "tags": normalized_tags,
                "path": str(file.relative_to(ROOT))
            })

            if len(results) >= limit:
                break

        except (OSError, yaml.YAMLError):
            continue

    return {
        "status": "success",
        "count": len(results),
        "rules": results
    }


@tool
def inspect_existing_rules(
    technique_id: str = "",
    logsource: str = "",
    limit: int = 5
) -> str:
    """Tim Sigma Rule co san theo MITRE Technique ID va logsource."""

    result = find_rules(
        technique_id=technique_id,
        logsource=logsource,
        limit=limit
    )

    return json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    )


if __name__ == "__main__":
    result = find_rules(
        technique_id="T1059.001",
        limit=5
    )

    print(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        )
    )
