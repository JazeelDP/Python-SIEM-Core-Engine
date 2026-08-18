# Lightweight Python SIEM Engine & Rule Correlation Detector

## Overview
This project is a lightweight, modular Security Information and Event Management (SIEM) engine built using Python. It ingests multi-source unstructured security logs, normalizes telemetry into standard event schemas, and evaluates events against JSON-based detection rules mapped to the MITRE ATT&CK framework.

## Architecture
1. **Log Ingestion & Normalization:** Ingests Linux authentication logs (`auth.log`) and web server access logs (`web_access.log`), extracting key IOCs via Regular Expressions (Regex).
2. **Correlation Engine:** Evaluates events against threshold limits (e.g., brute-force spikes) and signature patterns (e.g., SQL Injection, Path Traversal).
3. **MITRE ATT&CK Mapping:** Automatically tags generated alerts with corresponding Tactics and Techniques.
4. **Alert Generation:** Produces console outputs and exports structured JSON logs (`alerts.json`) for triage.

## How to Run
1. Clone this repository.
2. Execute the engine via VS Code terminal:
   ```bash
   python siem_engine.py
