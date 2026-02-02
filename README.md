# AI Purple-Team Correlator

A modular pipeline that ingests vulnerability scans and log files, normalizes them into a unified event model, correlates suspicious activity across multiple artifacts, enriches findings with Sigma rule matches (optional), and performs structured LLM-assisted analysis to generate an evidence-linked security report.

---

## Overview

This project is designed for analysts, detection engineers, and response teams who need deterministic, explainable, multi-source correlation with an LLM-based analytical layer. The system:

- Normalizes and parses heterogeneous security telemetry
- Groups related activity using user, IP, host, and CVE relationships
- Scores clusters using vulnerability severity, Sigma rule hits, high-impact signals, failed-login bursts, and cross-artifact correlation
- Produces deterministic schema-validated JSON output from the detection model
- Performs a second-pass skeptical audit to validate or downgrade findings
- Outputs a concise, evidence-linked terminal report suitable for IR workflows

The system is built to tolerate schema drift, messy logs, multi-line JSON, and limited structured fields.

---

## Features

### Artifact Parsing
- Supports `.json` vulnerability scan files
- Supports `.ndjson`, `.log`, and `.txt` logs
- Recovers multi-line JSON objects
- Handles schema drift gracefully
- Normalizes timestamps, hosts, IPs, users, and CVEs

### Correlation Engine
Clusters events based on:
- `user:<identity>`
- `ip:<source>`
- `host:<hostname>`
- Fallback grouping for uncategorizable events

Cluster scoring incorporates:
- Vulnerability severity weighting
- Optional Sigma rule match counts
- High-impact behavioral keywords
- Failed-login bursts and brute-force signals
- Correlation between vulnerability and log activity

### Sigma Rule Integration (Optional)
If provided with a `--rules-dir` containing Sigma YAML rules, Azuma will:
- Load the supplied rules
- Evaluate each log event against the rule set
- Contribute match counts to cluster anomaly scoring

### LLM-Assisted Analysis
Two-stage deterministic analysis pipeline:

1. **Detection Pass**
   - Executive summary generation  
   - Up to 2–6 evidence-linked findings  
   - Each finding includes type, confidence, impact, evidence lines, attack-to-defense chain, and next steps  

2. **Challenge/Audit Pass**
   - Skeptical reevaluation of all findings  
   - Confidence upgrades/downgrades applied deterministically  
   - Audit rationale attached to each finding  

All LLM calls:
- Use `temperature=0`
- Are validated against strict JSON schemas

### Final Output
A structured, human-readable report printed to the terminal, including:
- Executive summary  
- Evidence-linked findings  
- Confidence adjustments  
- Attack/Defense chains  
- Recommended next steps  
- Optional open questions for analyst review  

---

## Installation

Create virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install Python dependencies:

```bash
pip3 install -r requirements.txt
```

Store your OpenAI API key in a `.env` file:

```bash
echo 'OPENAI_API_KEY="your-key-here"' > .env
```

If Sigma rule evaluation is desired, you must provide your own directory of Sigma YAML rules for Azuma to use.

---

## Usage

Basic pipeline execution:

```bash
python3 main.py <artifact1> <artifact2> ...
```

### Command-Line Flags

| Flag | Description |
|------|-------------|
| `--model` | LLM model to use (default: `gpt-4.1-mini`) |
| `--topk` | Number of seed clusters to analyze (default: 5) |
| `--rules-dir` | Path to Sigma YAML rule directory |

### Example (Basic)

```bash
python3 main.py vuln_scan.json web_logs.ndjson
```

### Example (With Sigma)

```bash
python3 main.py logs.ndjson --rules-dir ./sigma_rules/
```

---

## Sample Output

```
=== AI Purple-Team Correlated Report ===
Artifacts: vuln.json, logs.ndjson
Time window: 2024-09-01T12:00:00Z → 2024-09-02T20:31:14Z

EXEC SUMMARY
  Multiple indicators of compromise were observed across api-04 and web-12.

FINDINGS (evidence-linked)

1. Unauthorized privileged access [Privilege Escalation] (HIGH)
   Audit: Evidence consistent; confidence preserved.
   Evidence: logs.ndjson:L15; logs.ndjson:L22; vuln.json:L4
   Impact: Host-level compromise and potential unauthorized persistence.
   Attack→Defense:
     - Initial access (as indicated by message text)
     - Privilege escalation
   Next steps:
     - Rotate IAM keys
     - Perform targeted host integrity validation

=== End Report ===
```

---

## Extending the Project

### Detection Logic
Modify cluster scoring in:
```
Correlator.score_cluster()
```

### Event Normalization
Adjust parsing and cleaning in:
```
EventLoader.load_*()
EventLoader.normalize_event()
```

### LLM Behavior
Update system prompts, schemas, or merging logic in:
```
LLMAnalyzer.detect()
LLMAnalyzer.challenge()
LLMAnalyzer.apply_audit()
```

### Artifact Type Support
Extend `EventLoader.load_all()` to include additional file formats or ingestion behaviors.

---