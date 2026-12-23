# Local Log Analyzer (macOS + LM Studio)

A lightweight Python security tool that pulls macOS Unified Logs (`auth`, `sudo`, `sshd`, `opendirectoryd`, and `com.apple.Authorization`), sends them to a locally hosted LLM via LM Studio's OpenAI-compatible API, and outputs structured JSON triage alerts (`timestamp`, `event_summary`, `reason`, `severity`).

## Why Local?
Sending raw system logs to a public cloud API risks exposing usernames, internal identifiers, and host metadata. Running inference locally on `127.0.0.1` keeps sensitive telemetry on-device.

## Prerequisites
- macOS (uses `log show` Unified Logging)
- Python 3.10+
- [LM Studio](https://lmstudio.ai/) with the local server running on `http://127.0.0.1:1234`

## Usage
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 analyzer.py
