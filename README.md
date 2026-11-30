# AI-Detection-Engineering-Agent
AI-powered Detection Engineering Agent using LangChain, LangGraph, RAG, Sigma and Wazuh SIEM for Blue Team automation.
# AI Detection Engineering Agent

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![LangChain](https://img.shields.io/badge/LangChain-Agent-green)
![LangGraph](https://img.shields.io/badge/LangGraph-Workflow-blue)
![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-blue)
![Status](https://img.shields.io/badge/Status-MVP_Completed-success)

## 1. Overview

An AI Agent that automates detection rule development for SOC and Blue Team operations using LLMs, RAG, LangChain, and LangGraph.

The system generates, validates, tests, and refines Sigma rules before converting them into Wazuh XML for human-approved manual deployment.

**Detection scenario:** PowerShell EncodedCommand — MITRE ATT&CK T1059.001, using Windows Sysmon Event ID 1.

## 2. Key Features

- Detection requirement extraction and RAG-based knowledge retrieval.
- Automated Sigma rule generation and validation.
- Self-Repair and Self-Refinement based on testing feedback.
- Detection testing with labeled Sysmon events.
- Sigma-to-Wazuh XML conversion and validation.
- Human-in-the-Loop approval and execution logging.

## 3. Architecture

```mermaid
flowchart TD
    A[Detection Request] --> B[Extractor]
    B --> C[RAG Retrieval]
    K[(Knowledge Base)] --> C
    C --> D[Rule Generator]
    D --> E[Validator]
    E -->|Invalid| F[Self-Repair]
    F --> E
    E -->|Valid| G[Detection Tester]
    G -->|Improvement Required| H[Self-Refinement]
    H --> E
    G -->|Passed| I[Wazuh Converter]
    I --> J[XML Validator]
    J --> L[Human Approval]
    L -->|Approved| M[Manual Wazuh Deployment]
```

*Simplified workflow; failure and rejection paths are omitted.*

**Technology Stack:** Python, LangChain, LangGraph, Qwen3.5:4b, Ollama, ChromaDB, nomic-embed-text, pySigma, Wazuh, Sysmon, Atomic Red Team.

## 4. Project Structure

```text
AI_Detection_Engineering_Agent/
├── agent/                   # Agent and workflow
├── tools/                   # Detection Engineering tools
├── integration/             # Sigma-to-Wazuh converter
├── scripts/                 # Dataset preparation
├── tests/                   # System tests
├── test_logs/               # Sysmon datasets
├── generated_rules/         # Sigma and Wazuh rules
├── logs/                    # Execution reports
├── build_knowledge_base.py
├── main.py
├── requirements.txt
└── README.md
```

## 5. Installation & Usage

**Prerequisites:** Windows, Python, Git, and Ollama.

### Install dependencies

```powershell
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### Download AI models

```powershell
ollama pull qwen3.5:4b
ollama pull nomic-embed-text
```

### Build the knowledge base

Prepare data from SigmaHQ, MITRE ATT&CK, and Microsoft Sysmon:

```text
knowledge_base/
├── sigma/sigma/rules/windows/
├── mitre/enterprise-attack.json
└── sysmon/
```

```powershell
python build_knowledge_base.py
```

External knowledge sources and the vector database are excluded from version control. See the project portfolio for detailed preparation instructions.

### Run the Agent

```powershell
python main.py
```

Example input:

```text
Generate a Sigma rule to detect PowerShell EncodedCommand
execution (T1059.001) using Windows Sysmon Event ID 1,
and convert it to Wazuh XML.
```

Generated rules and execution reports are saved in `generated_rules/` and `logs/`.

## 6. Experimental Results

| Metric | Development | Evaluation |
|---|---:|---:|
| Total Events | 10 | 10 |
| True Positives | 5 | 5 |
| True Negatives | 5 | 5 |
| False Positives | 0 | 0 |
| False Negatives | 0 | 0 |
| Accuracy | 100% | 100% |

Additional results:

- Workflow testing: 6/6 passed.
- Self-Repair: successfully repaired an invalid rule.
- Self-Refinement: improved accuracy from 50% to 100% on the development dataset.
- End-to-end processing time: 129.07 seconds in one recorded run.
- Wazuh integration: custom Rule ID 100600 deployed and alert generation observed.

**Limitations:** The MVP covers one detection scenario with a small controlled dataset and limited Sigma syntax support. Live Wazuh testing revealed substring-matching limitations and overlapping detections. The intended child-process detection requires further verification.

## 7. Documentation & References

**Project Portfolio:** [AI Detection Engineering Agent — Notion](https://app.notion.com/p/420b16a8bf6580c393a4c0a55f5f41e6)

Detailed implementation steps, architecture, testing procedures, screenshots, and experimental analysis are available in the portfolio.

**References:**

- [LangChain](https://docs.langchain.com/)
- [LangGraph](https://docs.langchain.com/oss/python/langgraph/overview)
- [SigmaHQ](https://github.com/SigmaHQ/sigma)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Wazuh](https://documentation.wazuh.com/)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)

---

Developed for educational purposes and defensive cybersecurity research, focusing on SOC, Blue Team, and Detection Engineering.
