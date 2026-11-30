
from typing import TypedDict, Literal


class DetectionState(TypedDict, total=False):

    # Task information
    task_id: str
    request: str
    behavior: str
    technique_id: str
    product: str
    category: str
    service: str
    event_id: int | None
    target: str

    # Execution management
    plan: list[str]
    current_step: str
    tool_history: list[dict]
    telemetry_ok: bool

    # Knowledge retrieval
    rag_context: str
    reference_rules: str

    # Sigma rule
    sigma_yaml: str
    sigma_path: str
    sigma_valid: bool
    validation_errors: list[str]

    # Repair
    attempts: int
    repair_used: bool
    repair_history: list[dict]

    # Detection testing
    test_log_path: str
    test_results: dict

    # Refiner
    refinement_attempts: int
    refinement_history: list[dict]
    best_rule_path: str
    best_test_results: dict

    # Wazuh conversion
    wazuh_xml_path: str
    wazuh_valid: bool

    # Human-in-the-Loop
    approval: Literal[
        "pending",
        "approved",
        "rejected"
    ]

    # Final result
    status: Literal[
        "running",
        "success",
        "failed",
        "pending_approval",
        "rejected"
    ]

    stop_reason: str
    final_report: str
