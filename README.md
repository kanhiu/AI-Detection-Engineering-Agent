# AI Detection Engineering Agent

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![LangChain](https://img.shields.io/badge/LangChain-1C3C3C)
![LangGraph](https://img.shields.io/badge/LangGraph-0052CC)
![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-blue)
![Status](https://img.shields.io/badge/Status-MVP_Completed-brightgreen)

## 1. Overview

AI Detection Engineering Agent is an AI-powered system designed to automate detection rule development for SOC and Blue Team operations.

The system combines Large Language Models (LLMs), Retrieval-Augmented Generation (RAG), LangChain, and LangGraph to generate, validate, test, and refine Sigma detection rules before converting them into Wazuh XML rules for human-approved manual deployment.

**Detection scenario:**

- Technique: PowerShell EncodedCommand
- MITRE ATT&CK: T1059.001
- Log source: Windows Sysmon Event ID 1
- Target SIEM: Wazuh

## 2. Key Features

- Automated detection requirement extraction.
- RAG-based cybersecurity knowledge retrieval.
- AI-powered Sigma rule generation.
- Sigma rule validation and Self-Repair.
- Detection testing and Self-Refinement.
- Sigma-to-Wazuh XML conversion and validation.
- Human-in-the-Loop approval.
- Execution logging and evaluation reporting.

## 3. System Architecture

```mermaid
flowchart TD
    A[Detection Request] --> B

    subgraph Agent["AI Detection Engineering Agent"]
        B[Extractor] --> C[RAG Retrieval]
        K[(Knowledge Base)] --> C
        C --> D[Rule Generator]
        D --> E[Rule Validator]
        E -->|Invalid| F[Self-Repair]
        F --> E
        E -->|Valid| G[Detection Tester]
        T[(Sysmon Test Logs)] --> G
        G -->|Needs Improvement| H[Self-Refinement]
        H --> E
        G -->|Passed| I[Wazuh Converter and Validator]
    end

    I --> J[Human Approval]
    J -->|Approved| L[Manual Wazuh Deployment]
    J --> M[Execution Report]
```

The workflow is orchestrated using LangGraph, with state management, conditional routing, iterative refinement, and human approval.

## 4. Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| AI Agent Framework | LangChain |
| Workflow Orchestration | LangGraph |
| Large Language Model | Qwen3.5 4B |
| Local LLM Runtime | Ollama |
| Embedding Model | nomic-embed-text |
| Vector Database | ChromaDB |
| Knowledge Base | SigmaHQ, MITRE ATT&CK, Sysmon |
| Detection Rule | Sigma |
| Rule Validation | pySigma |
| SIEM | Wazuh |
| Endpoint Telemetry | Sysmon |
| Attack Simulation | Atomic Red Team |

## 5. Project Structure

```text
AI-Detection-Engineering-Agent/
├── agent/
│   ├── core.py
│   ├── extractor.py
│   ├── state.py
│   └── workflow.py
├── tools/
│   ├── rag.py
│   ├── rules.py
│   ├── generator.py
│   ├── validator.py
│   ├── repair.py
│   ├── tester.py
│   ├── refiner.py
│   ├── converter.py
│   └── wazuh_validator.py
├── integration/
├── generated_rules/
├── logs/
├── scripts/
├── test_logs/
├── tests/
├── build_knowledge_base.py
├── main.py
├── requirements.txt
├── .gitignore
└── README.md
```

## 6. Installation and Usage

### Prerequisites

- Windows
- Python
- Git
- Ollama

### Step 1: Clone the Repository

```powershell
git clone https://github.com/kanhiu/AI-Detection-Engineering-Agent.git

cd AI-Detection-Engineering-Agent
```

### Step 2: Set Up the Python Environment

```powershell
python -m venv venv

Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

.\venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt
```

### Step 3: Download AI Models

```powershell
ollama pull qwen3.5:4b

ollama pull nomic-embed-text
```

### Step 4: Prepare the Knowledge Base

Collect cybersecurity knowledge from SigmaHQ, MITRE ATT&CK, and Microsoft Sysmon documentation.

Organize the data as follows:

```text
knowledge_base/
├── sigma/
│   └── sigma/
│       └── rules/
│           └── windows/
├── mitre/
│   └── enterprise-attack.json
└── sysmon/
```

Build the vector database:

```powershell
python build_knowledge_base.py
```

The external knowledge base and vector database are excluded from this repository. Refer to the project documentation for detailed preparation instructions.

### Step 5: Run the AI Agent

```powershell
python main.py
```

Example detection request:

> Generate a Sigma rule to detect PowerShell execution using the EncodedCommand parameter, corresponding to MITRE ATT&CK T1059.001, using Windows Sysmon Event ID 1, and convert it to Wazuh XML.

Generated detection rules and execution reports are stored in:

- `generated_rules/`
- `generated_rules/wazuh/`
- `logs/agent_runs/`

## 7. Experimental Results

### Detection Performance

| Metric | Development | Evaluation |
|---|---:|---:|
| Total Events | 10 | 10 |
| True Positives | 5 | 5 |
| True Negatives | 5 | 5 |
| False Positives | 0 | 0 |
| False Negatives | 0 | 0 |
| Accuracy | 100% | 100% |
| Precision | 100% | 100% |
| Recall | 100% | 100% |
| False Positive Rate | 0% | 0% |

### System Evaluation

| Evaluation | Result |
|---|---|
| Workflow Testing | 6/6 Passed |
| Sigma Error Repair | 3/3 Passed |
| Self-Refinement Testing | 3/3 Passed |
| Self-Refinement Accuracy | 50% to 100% on development data |
| Sigma Rule Validation | Passed |
| Wazuh XML Validation | Passed |
| Human Approval | Implemented |
| End-to-End Processing Time | 129.07 seconds |
| Wazuh Rule Deployment | Completed manually |
| Wazuh Alert Generation | Observed |

The generated Wazuh rule was deployed manually in a SOC Home Lab and evaluated using Atomic Red Team.

### Limitations

- The current MVP focuses on one MITRE ATT&CK technique.
- Evaluation is based on a small, controlled Sysmon dataset.
- The detection tester and converter support a limited subset of Sigma syntax.
- Substring matching may produce unintended matches.
- Overlapping Wazuh rules and detection of the intended child process require further evaluation.
- The reported accuracy does not represent production-level detection performance.
- SIEM deployment requires human approval and manual configuration.

## 8. Project Documentation

Detailed implementation, configuration, testing procedures, architecture diagrams, and experimental evidence are available in the project portfolio.

**[View Full Project Portfolio on Notion](https://app.notion.com/p/420b16a8bf6580c393a4c0a55f5f41e6)**

## 9. References

- [LangChain](https://docs.langchain.com/)
- [LangGraph](https://docs.langchain.com/oss/python/langgraph/overview)
- [Ollama](https://ollama.com/)
- [SigmaHQ](https://github.com/SigmaHQ/sigma)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Wazuh Documentation](https://documentation.wazuh.com/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)

---

This project was developed for educational purposes, defensive cybersecurity research, and Detection Engineering practice in a controlled SOC lab environment.
