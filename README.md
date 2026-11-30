AI Detection Engineering Agent















1\. Overview



An AI Agent that automates detection rule development for SOC and Blue Team operations using LLMs, RAG, LangChain, and LangGraph.



The system generates, validates, tests, and refines Sigma rules before converting them into Wazuh XML for human-approved manual deployment.



Detection scenario: PowerShell EncodedCommand — MITRE ATT\&CK T1059.001, using Windows Sysmon Event ID 1.



2\. Key Features



Detection requirement extraction and RAG-based knowledge retrieval.



Automated Sigma rule generation and validation.



Self-Repair and Self-Refinement based on testing feedback.



Detection testing with labeled Sysmon events.



Sigma-to-Wazuh XML conversion and validation.



Human-in-the-Loop approval and execution logging.



3\. Architecture



flowchart TD

&#x20;   A\[Detection Request] --> B\[Extractor]

&#x20;   B --> C\[RAG Retrieval]

&#x20;   K\[(Knowledge Base)] --> C

&#x20;   C --> D\[Rule Generator]

&#x20;   D --> E\[Validator]

&#x20;   E -->|Invalid| F\[Self-Repair]

&#x20;   F --> E

&#x20;   E -->|Valid| G\[Detection Tester]

&#x20;   G -->|Improvement Required| H\[Self-Refinement]

&#x20;   H --> E

&#x20;   G -->|Passed| I\[Wazuh Converter]

&#x20;   I --> J\[XML Validator]

&#x20;   J --> L\[Human Approval]

&#x20;   L -->|Approved| M\[Manual Wazuh Deployment]



Simplified workflow; failure and rejection paths are omitted.



Technology Stack: Python, LangChain, LangGraph, Qwen3.5:4b, Ollama, ChromaDB, nomic-embed-text, pySigma, Wazuh, Sysmon, Atomic Red Team.



4\. Project Structure



AI\_Detection\_Engineering\_Agent/

├── agent/                   # Agent and workflow

├── tools/                   # Detection Engineering tools

├── integration/             # Sigma-to-Wazuh converter

├── scripts/                 # Dataset preparation

├── tests/                   # System tests

├── test\_logs/               # Sysmon datasets

├── generated\_rules/         # Sigma and Wazuh rules

├── logs/                    # Execution reports

├── build\_knowledge\_base.py

├── main.py

├── requirements.txt

└── README.md



5\. Installation \& Usage



Prerequisites: Windows, Python, Git, and Ollama.



Install dependencies



python -m venv venv

Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

.\\venv\\Scripts\\Activate.ps1

python -m pip install -r requirements.txt



Download AI models



ollama pull qwen3.5:4b

ollama pull nomic-embed-text



Build the knowledge base



Prepare data from SigmaHQ, MITRE ATT\&CK, and Microsoft Sysmon:



knowledge\_base/

├── sigma/sigma/rules/windows/

├── mitre/enterprise-attack.json

└── sysmon/



python build\_knowledge\_base.py



External knowledge sources and the vector database are excluded from version control. See the project portfolio for detailed preparation instructions.



Run the Agent



python main.py



Example input:



Generate a Sigma rule to detect PowerShell EncodedCommand

execution (T1059.001) using Windows Sysmon Event ID 1,

and convert it to Wazuh XML.



Generated rules and execution reports are saved in generated\_rules/ and logs/.



6\. Experimental Results



Metric



Development



Evaluation



Total Events



10



10



True Positives



5



5



True Negatives



5



5



False Positives



0



0



False Negatives



0



0



Accuracy



100%



100%



Additional results:



Workflow testing: 6/6 passed.



Self-Repair: successfully repaired an invalid rule.



Self-Refinement: improved accuracy from 50% to 100% on the development dataset.



End-to-end processing time: 129.07 seconds in one recorded run.



Wazuh integration: custom Rule ID 100600 deployed and alert generation observed.



Limitations: The MVP covers one detection scenario with a small controlled dataset and limited Sigma syntax support. Live Wazuh testing revealed substring-matching limitations and overlapping detections. The intended child-process detection requires further verification.



7\. Documentation \& References



Project Portfolio: AI Detection Engineering Agent — Notion



Detailed implementation steps, architecture, testing procedures, screenshots, and experimental analysis are available in the portfolio.



References:



LangChain



LangGraph



SigmaHQ



MITRE ATT\&CK



Wazuh



Microsoft Sysmon



Atomic Red Team



Developed for educational purposes and defensive cybersecurity research, focusing on SOC, Blue Team, and Detection Engineering.

