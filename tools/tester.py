
import json
import re
import yaml
from pathlib import Path
from langchain_core.tools import tool
from sigma.collection import SigmaCollection


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SUPPORTED_FIELDS = {
    "EventID",
    "Image",
    "CommandLine",
    "ParentImage"
}

SUPPORTED_MODIFIERS = {
    "equals",
    "contains",
    "endswith",
    "startswith"
}


def resolve_path(file_path: str, folder: str) -> Path:

    allowed_dir = (PROJECT_ROOT / folder).resolve()
    path = (PROJECT_ROOT / file_path).resolve()

    if not path.is_relative_to(allowed_dir):
        raise ValueError(
            f"Duong dan phai nam trong thu muc {folder}"
        )

    if not path.is_file():
        raise FileNotFoundError(
            f"Khong tim thay file: {file_path}"
        )

    return path


def load_sigma_rule(rule_path: str) -> dict:

    path = resolve_path(rule_path, "generated_rules")
    content = path.read_text(encoding="utf-8-sig")

    rule = yaml.safe_load(content)

    if not isinstance(rule, dict):
        raise ValueError("Sigma Rule khong hop le")

    SigmaCollection.from_yaml(content)

    logsource = rule.get("logsource", {})

    if logsource.get("product") != "windows":
        raise ValueError("Chi ho tro nguon log Windows")

    if logsource.get("category") != "process_creation":
        raise ValueError(
            "Chi ho tro category process_creation"
        )

    if logsource.get("service") not in (None, "sysmon"):
        raise ValueError("Chi ho tro log Sysmon")

    return rule


def load_test_logs(log_path: str) -> list:

    path = resolve_path(log_path, "test_logs")

    logs = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    if not isinstance(logs, list) or not logs:
        raise ValueError(
            "Du lieu log phai la danh sach khong rong"
        )

    for index, event in enumerate(logs, start=1):

        if not isinstance(event, dict):
            raise ValueError(
                f"Log thu {index} khong hop le"
            )

        if (
            type(event.get("label")) is not int
            or event["label"] not in (0, 1)
        ):
            raise ValueError(
                f"Label cua log {index} phai la 0 hoac 1"
            )

        for field in ("EventID", "Image", "CommandLine"):

            if field not in event:
                raise ValueError(
                    f"Log {index} thieu truong {field}"
                )

        if str(event["EventID"]) != "1":
            raise ValueError(
                f"Log {index} khong phai Sysmon Event ID 1"
            )

        for field in ("Image", "CommandLine", "ParentImage"):

            if field in event and not isinstance(
                event[field], str
            ):
                raise ValueError(
                    f"Truong {field} cua log {index} "
                    "phai la chuoi"
                )

    return logs


def prepare_selection(selection: dict) -> list:

    if not isinstance(selection, dict) or not selection:
        raise ValueError(
            "Selection phai la dictionary khong rong"
        )

    prepared = []

    for key, expected in selection.items():

        if not isinstance(key, str):
            raise ValueError(
                "Ten truong Sigma khong hop le"
            )

        parts = key.split("|")

        if len(parts) > 2:
            raise ValueError(
                f"Modifier ket hop chua ho tro: {key}"
            )

        field = parts[0]

        modifier = (
            parts[1] if len(parts) == 2 else "equals"
        )

        if field not in SUPPORTED_FIELDS:
            raise ValueError(
                f"Truong chua duoc ho tro: {field}"
            )

        if modifier not in SUPPORTED_MODIFIERS:
            raise ValueError(
                f"Modifier chua duoc ho tro: {modifier}"
            )

        if field == "EventID" and modifier != "equals":
            raise ValueError(
                "EventID chi ho tro so sanh chinh xac"
            )

        values = (
            expected
            if isinstance(expected, list)
            else [expected]
        )

        if not values:
            raise ValueError(
                f"Gia tri rong tai truong {key}"
            )

        for value in values:

            if type(value) not in (str, int):
                raise ValueError(
                    f"Gia tri khong duoc ho tro: {value}"
                )

            if field != "EventID" and not isinstance(
                value, str
            ):
                raise ValueError(
                    f"Truong {field} yeu cau gia tri chuoi"
                )

            if isinstance(value, str):

                if not value:
                    raise ValueError(
                        f"Gia tri rong tai truong {key}"
                    )

                if "*" in value or "?" in value:
                    raise ValueError(
                        "Chua ho tro Sigma wildcard"
                    )

                if "\\\\" in value:
                    raise ValueError(
                        "Chua ho tro Sigma escape phuc tap"
                    )

        prepared.append({
            "field": field,
            "modifier": modifier,
            "values": values
        })

    return prepared


class ConditionParser:

    def __init__(self, condition, selection_names):

        if not isinstance(condition, str):
            raise ValueError(
                "Condition phai la chuoi"
            )

        condition = condition.strip()

        if not condition:
            raise ValueError("Condition rong")

        self.tokens = []
        self.position = 0
        self.selection_names = set(selection_names)

        pattern = re.compile(
            r"\s*([A-Za-z_][A-Za-z0-9_]*|[()])"
        )

        offset = 0

        while offset < len(condition):

            match = pattern.match(condition, offset)

            if not match:
                raise ValueError(
                    f"Condition chua duoc ho tro: {condition}"
                )

            self.tokens.append(match.group(1))
            offset = match.end()

        if len(self.tokens) > 256:
            raise ValueError("Condition qua phuc tap")

    def peek(self):

        if self.position < len(self.tokens):
            return self.tokens[self.position]

        return None

    def consume(self):

        token = self.peek()

        if token is None:
            raise ValueError(
                "Condition ket thuc khong hop le"
            )

        self.position += 1
        return token

    def parse(self):

        node = self.parse_or()

        if self.peek() is not None:
            raise ValueError(
                f"Condition khong hop le: {self.peek()}"
            )

        return node

    def parse_or(self):

        node = self.parse_and()

        while self.peek() == "or":
            self.consume()
            node = (
                "or",
                node,
                self.parse_and()
            )

        return node

    def parse_and(self):

        node = self.parse_not()

        while self.peek() == "and":
            self.consume()
            node = (
                "and",
                node,
                self.parse_not()
            )

        return node

    def parse_not(self):

        if self.peek() == "not":
            self.consume()
            return ("not", self.parse_not())

        return self.parse_primary()

    def parse_primary(self):

        token = self.consume()

        if token == "(":

            node = self.parse_or()

            if self.consume() != ")":
                raise ValueError(
                    "Condition thieu dau ngoac dong"
                )

            return node

        if token in {"and", "or", "not", ")"}:
            raise ValueError(
                f"Toan tu khong hop le: {token}"
            )

        if token not in self.selection_names:
            raise ValueError(
                f"Selection khong ton tai: {token}"
            )

        return ("selection", token)


def prepare_detection(rule: dict) -> dict:

    detection = rule.get("detection")

    if not isinstance(detection, dict):
        raise ValueError("Thieu truong detection")

    condition = detection.get("condition")

    selections = {}

    for name, selection in detection.items():

        if name == "condition":
            continue

        if not isinstance(name, str):
            raise ValueError(
                "Ten selection khong hop le"
            )

        if (
            not re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*", name
            )
            or name in {"and", "or", "not"}
        ):
            raise ValueError(
                f"Ten selection chua ho tro: {name}"
            )

        selections[name] = prepare_selection(selection)

    if not selections:
        raise ValueError(
            "Detection khong co selection"
        )

    parser = ConditionParser(
        condition,
        selections.keys()
    )

    condition_tree = parser.parse()

    required_fields = {
        item["field"]
        for selection in selections.values()
        for item in selection
    }

    return {
        "selections": selections,
        "condition": condition_tree,
        "required_fields": required_fields
    }


def match_value(actual, expected, modifier: str) -> bool:

    if actual is None:
        return False

    actual = str(actual).casefold()
    expected = str(expected).casefold()

    if modifier == "equals":
        return actual == expected

    if modifier == "contains":
        return expected in actual

    if modifier == "endswith":
        return actual.endswith(expected)

    if modifier == "startswith":
        return actual.startswith(expected)

    raise ValueError(
        f"Modifier khong duoc ho tro: {modifier}"
    )


def match_selection(event: dict, selection: list) -> bool:

    for item in selection:

        field = item["field"]
        modifier = item["modifier"]
        values = item["values"]

        if field not in event:
            raise ValueError(
                f"Log thieu truong can kiem thu: {field}"
            )

        actual = event[field]

        matched = any(
            match_value(actual, value, modifier)
            for value in values
        )

        if not matched:
            return False

    return True


def evaluate_condition(node, selection_results):

    operator = node[0]

    if operator == "selection":
        return selection_results[node[1]]

    if operator == "and":
        return (
            evaluate_condition(
                node[1], selection_results
            )
            and evaluate_condition(
                node[2], selection_results
            )
        )

    if operator == "or":
        return (
            evaluate_condition(
                node[1], selection_results
            )
            or evaluate_condition(
                node[2], selection_results
            )
        )

    if operator == "not":
        return not evaluate_condition(
            node[1], selection_results
        )

    raise ValueError(
        f"Toan tu khong duoc ho tro: {operator}"
    )


def match_event(event: dict, detection: dict) -> bool:

    missing = detection["required_fields"] - event.keys()

    if missing:
        raise ValueError(
            f"Log thieu truong can kiem thu: {sorted(missing)}"
        )

    selection_results = {}

    for name, selection in detection["selections"].items():

        selection_results[name] = match_selection(
            event,
            selection
        )

    return evaluate_condition(
        detection["condition"],
        selection_results
    )


def calculate_rate(numerator: int, denominator: int):

    if denominator == 0:
        return None

    return round(
        numerator / denominator * 100,
        2
    )


def evaluate_rule(rule: dict, logs: list) -> dict:

    detection = prepare_detection(rule)

    tp = 0
    tn = 0
    fp = 0
    fn = 0

    results = []
    misclassified_logs = []

    for index, event in enumerate(logs, start=1):

        expected = event["label"]

        predicted = int(
            match_event(event, detection)
        )

        if expected == 1 and predicted == 1:
            tp += 1
            result_type = "TP"

        elif expected == 0 and predicted == 0:
            tn += 1
            result_type = "TN"

        elif expected == 0 and predicted == 1:
            fp += 1
            result_type = "FP"

        else:
            fn += 1
            result_type = "FN"

        result = {
            "log_id": event.get(
                "id", f"LOG{index:03d}"
            ),
            "expected": expected,
            "predicted": predicted,
            "result": result_type
        }

        results.append(result)

        if result_type in ("FP", "FN"):

            misclassified_logs.append({
                **result,
                "EventID": event.get("EventID"),
                "Image": event.get("Image"),
                "CommandLine": event.get("CommandLine"),
                "ParentImage": event.get("ParentImage")
            })

    return {
        "status": "success",
        "rule_title": rule.get("title", "Unknown"),
        "total_logs": len(logs),
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "total_errors": fp + fn,
        "detection_rate": calculate_rate(
            tp, tp + fn
        ),
        "false_positive_rate": calculate_rate(
            fp, fp + tn
        ),
        "false_negative_rate": calculate_rate(
            fn, fn + tp
        ),
        "accuracy": calculate_rate(
            tp + tn, tp + tn + fp + fn
        ),
        "precision": calculate_rate(
            tp, tp + fp
        ),
        "misclassified_logs": misclassified_logs,
        "results": results
    }


@tool
def test_sigma_rule(rule_path: str, log_path: str) -> dict:
    """
    Test a Sigma detection rule against labeled Sysmon
    Event ID 1 logs.

    Supports named selections, and, or, not,
    parentheses, and basic field modifiers.

    Args:
        rule_path: Path to a Sigma YAML file inside
                   generated_rules.
        log_path: Path to a labeled JSON log dataset
                  inside test_logs.

    Returns:
        Detection metrics including TP, TN, FP, FN,
        detection rate, false positive rate, accuracy,
        and misclassified events.

    Use this tool to evaluate detection effectiveness
    and provide feedback for rule refinement.
    """

    try:

        rule = load_sigma_rule(rule_path)
        logs = load_test_logs(log_path)

        result = evaluate_rule(rule, logs)

        result["rule_path"] = rule_path
        result["log_path"] = log_path

        return result

    except Exception as error:

        return {
            "status": "error",
            "rule_path": rule_path,
            "log_path": log_path,
            "error_type": type(error).__name__,
            "error": str(error)
        }
