
import json
import random
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = ROOT / "test_logs"

SOURCE = LOG_DIR / "sysmon_logs.json"
DEVELOPMENT = LOG_DIR / "development.json"
EVALUATION = LOG_DIR / "evaluation.json"

POSITIVE_IDS = {
    f"SYSMON-{record_id}"
    for record_id in [
        36759, 36761, 36763, 36765, 36767,
        36769, 36771, 36773, 36775, 36777
    ]
}

NEGATIVE_COMMANDS = {
    "Get-Date",
    "Get-Location",
    "Get-Host",
    "Get-Culture",
    "Get-TimeZone",
    "Get-Process",
    "Get-Service",
    "Get-ChildItem",
    "Write-Output 'Normal Activity Test'",
    "Get-Variable PSVersionTable"
}

REQUIRED_FIELDS = {
    "id",
    "EventID",
    "TimeCreated",
    "Image",
    "CommandLine",
    "ParentImage"
}


def save_json(path, data):
    path.write_text(
        json.dumps(
            data,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )


def main():

    print("XAY DUNG BO DU LIEU KIEM THU")

    if not SOURCE.exists():
        raise SystemExit(
            "Khong tim thay sysmon_logs.json"
        )

    logs = json.loads(
        SOURCE.read_text(encoding="utf-8-sig")
    )

    if not isinstance(logs, list):
        raise SystemExit(
            "Du lieu dau vao khong hop le"
        )

    if len(logs) != 20:
        raise SystemExit(
            "Du lieu dau vao phai co dung 20 log"
        )

    positive = []
    negative = []
    seen_ids = set()
    seen_commands = set()

    print("\n[1] KIEM TRA VA CHUAN HOA DU LIEU")

    for log in logs:

        if not isinstance(log, dict):
            raise SystemExit("Log khong hop le")

        missing = REQUIRED_FIELDS - log.keys()

        if missing:
            raise SystemExit(
                f"Thieu truong du lieu: {missing}"
            )

        log_id = log["id"]

        if not isinstance(log_id, str) or not log_id:
            raise SystemExit("ID khong hop le")

        if log_id in seen_ids:
            raise SystemExit(
                f"Log trung lap: {log_id}"
            )

        seen_ids.add(log_id)

        if str(log["EventID"]) != "1":
            raise SystemExit(
                f"EventID khong hop le: {log_id}"
            )

        for field in [
            "TimeCreated",
            "Image",
            "CommandLine",
            "ParentImage"
        ]:
            if not isinstance(log[field], str):
                raise SystemExit(
                    f"Truong {field} khong hop le"
                )

        log["EventID"] = 1
        log["Image"] = log["Image"].strip()
        log["CommandLine"] = log["CommandLine"].strip()
        log["ParentImage"] = log["ParentImage"].strip()

        if not log["Image"].lower().endswith(
            "\\powershell.exe"
        ):
            raise SystemExit(
                f"Image khong hop le: {log_id}"
            )

        command = log["CommandLine"]

        if log_id in POSITIVE_IDS:

            if not re.search(
                r"\s-EncodedCommand\s+\S+",
                command,
                re.IGNORECASE
            ):
                raise SystemExit(
                    f"Positive khong hop le: {log_id}"
                )

            log["label"] = 1
            positive.append(log)

        else:

            match = re.search(
                r"\s-NoProfile\s+-Command\s+(.+)$",
                command,
                re.IGNORECASE
            )

            if not match:
                raise SystemExit(
                    f"Negative khong hop le: {log_id}"
                )

            actual = match.group(1).strip().strip('"')

            if actual not in NEGATIVE_COMMANDS:
                raise SystemExit(
                    f"Lenh Negative khong xac dinh: {actual}"
                )

            if actual in seen_commands:
                raise SystemExit(
                    f"Lenh Negative trung lap: {actual}"
                )

            seen_commands.add(actual)

            log["label"] = 0
            negative.append(log)

    print("Tong so log hop le:", len(logs))
    print("So log trung lap: 0")

    print("\n[2] KET QUA GAN NHAN")
    print("Positive:", len(positive))
    print("Negative:", len(negative))

    if len(positive) != 10 or len(negative) != 10:
        raise SystemExit(
            "Khong du 10 Positive va 10 Negative"
        )

    if {x["id"] for x in positive} != POSITIVE_IDS:
        raise SystemExit("Thieu RecordId Positive")

    if seen_commands != NEGATIVE_COMMANDS:
        raise SystemExit("Thieu kich ban Negative")

    print("\n[3] PHAN CHIA BO DU LIEU")

    rng = random.Random(42)

    rng.shuffle(positive)
    rng.shuffle(negative)

    development = positive[:5] + negative[:5]
    evaluation = positive[5:] + negative[5:]

    rng.shuffle(development)
    rng.shuffle(evaluation)

    dev_ids = {log["id"] for log in development}
    eval_ids = {log["id"] for log in evaluation}

    if dev_ids & eval_ids:
        raise SystemExit(
            "Hai bo du lieu bi trung lap"
        )

    save_json(DEVELOPMENT, development)
    save_json(EVALUATION, evaluation)

    print("Development:", len(development))
    print("  Positive: 5")
    print("  Negative: 5")

    print("Evaluation:", len(evaluation))
    print("  Positive: 5")
    print("  Negative: 5")

    print("So log trung giua hai tap: 0")

    print("\n[4] LUU BO DU LIEU")

    print("Da luu:", DEVELOPMENT)
    print("Da luu:", EVALUATION)

    print("\nTRANG THAI: THANH CONG")


if __name__ == "__main__":
    main()
