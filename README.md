# CaseForge

CaseForge is a custom-built security analysis tool that automates the process of analyzing log files and generating a structured probable Root Cause Analysis (RCA) report. It ingests multiple log sources including Windows Event Logs, web server logs, and DNS logs, and applies a multi-layer detection pipeline to identify suspicious and anomalous activity. The output is a detailed probable RCA report that covers an executive summary, potential attack hypotheses, a reconstructed attack timeline, a list of affected systems, MITRE ATT&CK technique mappings, probable indications of attack, and recommended remediation actions.

## Problem Statement

Manual incident analysis becomes increasingly difficult when large volumes of log data need to be reviewed, correlated, and investigated within tight timelines. Windows-based environments alone generate extensive log data across multiple sources, making manual review both resource-intensive and time-consuming.

A key challenge is that evidence for a single security incident is often fragmented across different log sources such as Windows Event Logs, web server logs, and DNS logs. Reconstructing a full attack timeline requires accurate cross-source correlation, which is difficult to do consistently at scale without automation.

The absence of a standardized analysis process also increases the likelihood of inconsistencies and missed indicators. Delays in log analysis prolong investigation timelines, reduce the effectiveness of incident response, and make it harder for security teams to achieve timely threat containment and accurate root cause identification. CaseForge is built to address these gaps by automating the full analysis pipeline from log ingestion to report generation.

## Supported Log Formats

The system automatically detects the format of each uploaded file and routes it to the appropriate parser. The following formats are currently supported:

- Windows Event Logs (.evtx binary format)
- Nginx and Apache web access logs
- DNS logs (Windows DNS, Pihole, CoreDNS)

## Quick Start

**Step 1 — Run setup**
```bash
bash setup.sh
```
This creates a virtual environment, installs all dependencies, and downloads the detection engine binary.

**Step 2 — Add your API key**
```bash
nano .env
```
Add your Gemini API key to the `.env` file. A free key is available at: https://aistudio.google.com/apikey

**Step 3 — Start the server**
```bash
bash start.sh
```

**Step 4 — Open in browser**
```
http://localhost:8000
```

## Requirements

- Python 3.10 or higher
- Linux (Ubuntu, Fedora, Debian) or WSL2
- Internet connection for AI analysis
- Free Gemini API key

## System Architecture

CaseForge is built as a multi-stage backend pipeline with a REST API that handles log uploads and report generation. The pipeline runs the following stages in sequence:

**1. Ingestion and Format Detection**
Log files are uploaded through the web interface. The system inspects each file by content and automatically identifies its format. Each file is then routed to the appropriate parser without requiring the user to specify the format manually.

**2. Parsing and Normalization**
Each log file is parsed and converted into a standard event schema. Events from all sources are merged into a single chronological stream. The normalized events are then grouped into behavioral clusters and evaluated using z-score anomaly detection to identify deviations from baseline activity patterns.

**3. Detection**
The normalized event stream is evaluated against a three-layer detection pipeline:
- **Layer 1 — Detection Rules:** Over 2000 community rules matched against ingested log events to identify known attack patterns and malicious behaviors.
- **Layer 2 — Custom YAML Rules:** Context-aware detection rules written specifically for this tool. These rules capture attack techniques that require understanding of event sequences and field relationships rather than simple pattern matching.
- **Layer 3 — Behavioral State Machine:** Correlates sequences of events into attack chains. This layer identifies multi-stage attack patterns across different log sources by tracking state transitions over time.

**4. Correlation**
Detection results are processed by the correlation engine, which links related events across log sources using shared attributes such as IP addresses, usernames, hostnames, process names, and timestamps. This reconstructs attack paths and produces structured evidence connecting related activities across multiple sources.

**5. AI Report Generation**
The correlated findings, anomaly summaries, and detection metadata are consolidated into a structured prompt and passed to the AI model. The model generates a complete RCA report containing:
- Executive summary
- Attack hypotheses
- Reconstructed attack timeline
- MITRE ATT&CK technique mappings
- Probable indications of attack
- Affected systems
- Recommended remediation steps

**6. Output**
The report is displayed through an interactive dashboard. Users can also export the full report as a formatted PDF directly from the browser. A search feature allows analysts to query specific events, IP addresses, usernames, or file names without having to scroll through the full log data.

AI analysis is powered by Gemini 2.5 Flash with xAI Grok as a fallback.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core pipeline and backend logic |
| FastAPI | REST API framework for async endpoints and background tasks |
| python-evtx | Parses binary Windows Event Log (.evtx) files |
| NumPy | Z-score anomaly detection on event frequency distributions |
| PyYAML | Loads and parses custom YAML detection rule files |
| google-genai SDK | Calls the Gemini LLM for RCA report generation |
| jsPDF | PDF export of the completed report in the browser |

## API Keys

The following API keys can be configured in the `.env` file:

| Service | Purpose | Link |
|---|---|---|
| Gemini | Primary AI model for report generation | https://aistudio.google.com/apikey |
| xAI Grok | Fallback AI model | https://console.x.ai |
| VirusTotal | IOC enrichment for file hashes and IPs | https://www.virustotal.com/gui/sign-in |
| AbuseIPDB | IP reputation lookup | https://www.abuseipdb.com/register |
