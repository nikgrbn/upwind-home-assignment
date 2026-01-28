# Upwind Home Assignment

Unified repository implementing **three security assignments**:

1. Email phishing detector
2. Malware analysis sandbox (Docker-based)
3. SQL injection demonstration (vulnerable vs secure)

**Bonuses implemented:**

* Single Flask-based web UI for all tasks
* Gmail add-on integration for phishing detection

---

## Repository Structure

```
Upwind/
├─ task1_phishing/      # Phishing detection logic, CLI, tests, datasets
├─ task2_sandbox/       # Docker sandbox driver, monitor, service, tests
├─ task3_sqli/          # Vulnerable vs secure SQL auth demo, tests
├─ ui/                  # Flask web UI (4 pages + JSON API)
├─ gmail_addon/         # Google Apps Script Gmail add-on
├─ requirements.txt
└─ README.md
```

---

## Quick Start

### 1) Installation

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

### 2) Run the Web UI

```bash
python ui/app.py
```

Open in browser:

```
http://localhost:5000
```

Available pages:

* `/phishing` – scan raw email content for phishing indicators
* `/sandbox` – upload and analyze a Python sample in a sandbox
* `/sqli` – demonstrate SQL injection vs secure login

---

## Running Each Task via CLI

### Task 1 – Phishing Detector

```bash
python task1_phishing/main.py --file path/to/email.txt
```

Output:

* Final phishing score
* Verdict (benign / suspicious)
* List of triggered indicators

---

### Task 2 – Malware Analysis Sandbox

```bash
python task2_sandbox/main.py --file path/to/sample.py
```

Behavior monitored:

* Filesystem changes
* Execution result / timeout / crash
* Suspicious keywords and activity

Output:

* Structured behavior report
* Threat score and verdict

---

### Task 3 – SQL Injection Demo

Vulnerable login:

```bash
python task3_sqli/main.py --mode vulnerable --username "admin' OR '1'='1" --password x
```

Secure login:

```bash
python task3_sqli/main.py --mode secure --username "admin' OR '1'='1" --password x
```

Demonstrates:

* Successful bypass in vulnerable backend
* Failed login in secure backend using parameterized queries

---

## Design Overview

### Shared Design Philosophy

* **Score-based evaluation** rather than binary decisions
* **Explainability**: every verdict includes the exact indicators that triggered it
* **Hard caps per category** to prevent runaway scoring

This model is used consistently in **Task 1 (phishing)** and **Task 2 (sandbox)**.

---

### Task 1 – Phishing Detection

Indicators include:

* Suspicious or malformed URLs
* Spoofed sender domains
* Urgent or coercive language

Emails are parsed and evaluated using configurable weights and thresholds.

---

### Task 2 – Malware Sandbox

* Executes untrusted Python samples inside a Docker container
* Enforces execution timeout and resource limits
* Monitor analyzes execution artifacts and generates a behavior report

Architecture:

```
DockerDriver  ->  SandboxService  ->  Monitor  ->  Report
```

---

### Task 3 – SQL Injection

Two interchangeable authentication backends:

* **Vulnerable backend** – string-concatenated SQL (demonstrates injection)
* **Secure backend** – parameterized queries (prevents injection)

The same UI and CLI are used to demonstrate both behaviors.

---

## Gmail Add-on

The Gmail add-on allows scanning emails directly from the Gmail UI.

Flow:

1. Gmail add-on extracts email content
2. Sends request to Flask API endpoint
3. Receives phishing verdict + indicators

See `gmail_addon/README.md` for setup instructions.

---

## Testing

Run ```unittests``` for task-1, task-2.

Run ```pytest``` for task-3.

Tests cover:

* Indicator detection logic
* Scoring behavior
* Sandbox execution paths
* SQL injection bypass vs mitigation

---

## Notes & Limitations

* Sandbox network/process monitoring is heuristic-based in this version
  (designed for clarity and safety; easily extendable with deeper inspection)
* Phishing detection is rule-based and configurable, not ML-based
* Phishing detection weights are fine-tuned on Nazario.csv phishing dataset.
---

## Requirements

Minimal runtime dependencies:

```
Flask
docker
```

Optional (for testing / dataset evaluation):

```
pytest
```
