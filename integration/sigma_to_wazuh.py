
import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml


# CAU HINH

LEVEL_MAP = {
    "informational": 3,
    "low": 5,
    "medium": 7,
    "high": 10,
    "critical": 12
}

FIELD_MAP = {
    "Image": "win.eventdata.image",
    "CommandLine": "win.eventdata.commandLine"
}

SUPPORTED_MODIFIERS = {
    "exact",
    "contains",
    "startswith",
    "endswith"
}

RULE_ID_MIN = 100000
RULE_ID_MAX = 120000


class ConversionError(Exception):
    """Loi chuyen doi Sigma sang Wazuh."""
    pass


# DOC SIGMA YAML

def read_sigma(input_path):
    path = Path(input_path)

    if not path.is_file():
        raise ConversionError(
            f"Khong tim thay file: {path}"
        )

    if path.suffix.lower() not in {".yml", ".yaml"}:
        raise ConversionError(
            "File dau vao phai la YAML."
        )

    try:
        content = path.read_text(
            encoding="utf-8-sig"
        )

        documents = list(
            yaml.safe_load_all(content)
        )

    except (OSError, yaml.YAMLError) as error:
        raise ConversionError(
            f"Khong doc duoc Sigma YAML: {error}"
        ) from error

    if len(documents) != 1:
        raise ConversionError(
            "Sigma phai chua dung mot tai lieu YAML."
        )

    rule = documents[0]

    if not isinstance(rule, dict):
        raise ConversionError(
            "Sigma Rule phai la YAML mapping."
        )

    required = [
        "title",
        "id",
        "status",
        "description",
        "logsource",
        "detection",
        "level"
    ]

    for field in required:
        if field not in rule or rule[field] is None:
            raise ConversionError(
                f"Thieu truong Sigma: {field}"
            )

    return rule


# KIEM TRA LOGSOURCE

def validate_logsource(rule):
    source = rule.get("logsource")

    if not isinstance(source, dict):
        raise ConversionError(
            "logsource khong hop le."
        )

    if source.get("product") != "windows":
        raise ConversionError(
            "Chi ho tro product: windows."
        )

    if source.get("category") != "process_creation":
        raise ConversionError(
            "Chi ho tro category: process_creation."
        )

    if source.get("service") not in (None, "sysmon"):
        raise ConversionError(
            "Chi ho tro service: sysmon."
        )

    extra = set(source) - {
        "product", "category", "service"
    }

    if extra:
        raise ConversionError(
            f"Logsource chua ho tro: {sorted(extra)}"
        )


# PHAN TICH DETECTION

def parse_detection(rule):
    detection = rule.get("detection")

    if not isinstance(detection, dict):
        raise ConversionError(
            "detection phai la mapping."
        )

    condition = detection.get("condition")

    if not isinstance(condition, str):
        raise ConversionError(
            "detection.condition khong hop le."
        )

    selections = {
        name: value
        for name, value in detection.items()
        if name not in {"condition", "timeframe"}
    }

    if not selections:
        raise ConversionError(
            "Khong tim thay selection."
        )

    if "timeframe" in detection:
        raise ConversionError(
            "Chua ho tro detection.timeframe."
        )

    # Ho tro:
    # condition: selection
    # condition: selection_img and selection_cmd
    #
    # Khong ho tro OR giua cac selection,
    # NOT hoac bieu thuc phuc tap.

    names = [
        part.strip()
        for part in re.split(
            r"\s+and\s+",
            condition.strip(),
            flags=re.IGNORECASE
        )
    ]

    if not names or any(not name for name in names):
        raise ConversionError(
            "Condition khong hop le."
        )

    if len(set(names)) != len(names):
        raise ConversionError(
            "Condition lap lai selection."
        )

    if any(name not in selections for name in names):
        raise ConversionError(
            "Condition chua selection khong ton tai "
            "hoac cu phap khong duoc ho tro."
        )

    if set(names) != set(selections):
        raise ConversionError(
            "Co selection khong duoc su dung "
            "trong condition."
        )

    return [
        selections[name]
        for name in names
    ]


# TAO PCRE2 PATTERN

def make_pattern(value, modifier):
    if isinstance(value, str):
        values = [value]

    elif isinstance(value, list):
        values = value

    else:
        raise ConversionError(
            "Gia tri detection phai la string hoac list."
        )

    if not values:
        raise ConversionError(
            "Danh sach detection rong."
        )

    if any(
        not isinstance(item, str) or not item
        for item in values
    ):
        raise ConversionError(
            "Gia tri detection khong hop le."
        )

    patterns = []

    for item in values:
        escaped = re.escape(item)

        if modifier == "exact":
            pattern = f"^{escaped}$"

        elif modifier == "contains":
            pattern = escaped

        elif modifier == "startswith":
            pattern = f"^{escaped}"

        elif modifier == "endswith":
            pattern = f"{escaped}$"

        else:
            raise ConversionError(
                f"Modifier khong ho tro: {modifier}"
            )

        patterns.append(pattern)

    return "(?i)(?:" + "|".join(patterns) + ")"


# CHUYEN CAC TRUONG DETECTION

def convert_selection(selection):
    if not isinstance(selection, dict) or not selection:
        raise ConversionError(
            "Selection phai la mapping khong rong."
        )

    converted = []

    for key, value in selection.items():
        if key == "EventID":
            if type(value) is not int or value != 1:
                raise ConversionError(
                    "Chi ho tro Sysmon Event ID 1."
                )
            continue

        parts = key.split("|")

        if len(parts) == 1:
            field_name = parts[0]
            modifier = "exact"

        elif len(parts) == 2:
            field_name, modifier = parts

        else:
            raise ConversionError(
                f"Modifier phuc tap chua ho tro: {key}"
            )

        if field_name not in FIELD_MAP:
            raise ConversionError(
                f"Truong Sigma chua ho tro: {field_name}"
            )

        if modifier not in SUPPORTED_MODIFIERS:
            raise ConversionError(
                f"Modifier chua ho tro: {modifier}"
            )

        pattern = make_pattern(
            value,
            modifier
        )

        converted.append({
            "field": FIELD_MAP[field_name],
            "pattern": pattern
        })

    return converted


# CHUYEN LEVEL

def convert_level(level):
    if level not in LEVEL_MAP:
        raise ConversionError(
            f"Sigma level khong hop le: {level}"
        )

    return LEVEL_MAP[level]


# TRICH XUAT MITRE TECHNIQUE

def get_mitre_ids(rule):
    tags = rule.get("tags", [])

    if tags is None:
        return []

    if not isinstance(tags, list):
        raise ConversionError(
            "Sigma tags phai la list."
        )

    technique_ids = []

    for tag in tags:
        match = re.fullmatch(
            r"attack\.t(\d{4}(?:\.\d{3})?)",
            str(tag),
            flags=re.IGNORECASE
        )

        if match:
            technique_id = (
                "T" + match.group(1)
            )

            if technique_id not in technique_ids:
                technique_ids.append(technique_id)

    return technique_ids


# SINH WAZUH XML

def sigma_to_wazuh(rule, rule_id):
    validate_logsource(rule)

    if type(rule_id) is not int:
        raise ConversionError(
            "Rule ID phai la so nguyen."
        )

    if not RULE_ID_MIN <= rule_id <= RULE_ID_MAX:
        raise ConversionError(
            "Rule ID ngoai dai custom rules."
        )

    selections = parse_detection(rule)

    conditions = []

    for selection in selections:
        conditions.extend(
            convert_selection(selection)
        )

    if not conditions:
        raise ConversionError(
            "Khong co dieu kien phat hien duoc ho tro."
        )

    # Moi truong Wazuh:
    # Cac field khac nhau ket hop AND.
    # Danh sach gia tri trong mot field ket hop OR.

    field_names = [
        item["field"]
        for item in conditions
    ]

    if len(field_names) != len(set(field_names)):
        raise ConversionError(
            "Nhieu dieu kien tren cung mot truong "
            "chua duoc ho tro an toan."
        )

    level = convert_level(
        rule["level"]
    )

    root = ET.Element(
        "group",
        {
            "name": "ai_detection,windows,sysmon,"
        }
    )

    xml_rule = ET.SubElement(
        root,
        "rule",
        {
            "id": str(rule_id),
            "level": str(level)
        }
    )

    # Chi xu ly Sysmon Process Creation.
    ET.SubElement(
        xml_rule,
        "if_group"
    ).text = "sysmon_event1"

    ET.SubElement(
        xml_rule,
        "field",
        {
            "name": "win.system.eventID",
            "type": "pcre2"
        }
    ).text = "^1$"

    for item in conditions:
        ET.SubElement(
            xml_rule,
            "field",
            {
                "name": item["field"],
                "type": "pcre2"
            }
        ).text = item["pattern"]

    ET.SubElement(
        xml_rule,
        "description"
    ).text = str(rule["title"])

    technique_ids = get_mitre_ids(rule)

    if technique_ids:
        mitre = ET.SubElement(
            xml_rule,
            "mitre"
        )

        for technique_id in technique_ids:
            ET.SubElement(
                mitre,
                "id"
            ).text = technique_id

    return root


# LUU XML

def convert_file(input_path, output_path, rule_id):
    input_path = Path(input_path).resolve()
    output_path = Path(output_path).resolve()

    if output_path.suffix.lower() != ".xml":
        raise ConversionError(
            "File dau ra phai co duoi .xml."
        )

    if output_path.exists():
        raise ConversionError(
            "File XML da ton tai, khong ghi de."
        )

    rule = read_sigma(input_path)

    xml_root = sigma_to_wazuh(
        rule,
        rule_id
    )

    tree = ET.ElementTree(xml_root)

    ET.indent(
        tree,
        space="  "
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    try:
        with output_path.open(
            "x",
            encoding="utf-8"
        ) as file:
            tree.write(
                file,
                encoding="unicode",
                xml_declaration=True
            )

    except OSError as error:
        raise ConversionError(
            f"Khong luu duoc XML: {error}"
        ) from error

    return output_path


# GIAO DIEN DONG LENH

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Convert Sigma Rule to Wazuh XML "
            "for Windows Sysmon Process Creation."
        )
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Sigma YAML input file"
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Wazuh XML output file"
    )

    parser.add_argument(
        "--rule-id",
        required=True,
        type=int,
        help="Custom Wazuh Rule ID"
    )

    args = parser.parse_args()

    print("\nSIGMA TO WAZUH CONVERTER")

    try:
        output = convert_file(
            input_path=args.input,
            output_path=args.output,
            rule_id=args.rule_id
        )

        print("\nCHUYEN DOI THANH CONG")
        print("Rule ID:", args.rule_id)
        print("File XML:", output)

    except (
        ConversionError,
        ValueError,
        TypeError,
        KeyError
    ) as error:
        print(
            "\nCHUYEN DOI THAT BAI"
        )
        print("Loi:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
