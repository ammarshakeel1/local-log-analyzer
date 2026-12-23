import json
import subprocess
import requests

LM_STUDIO_URL = "http://127.0.0.1:1234/v1/chat/completions"
MODEL_ID = "gemma-4-12b-it-aeon-abliterated-mlxfp4"


def fetch_logs(minutes: int = 30) -> list[str]:
    predicate = (
        '(process IN {"sshd", "sudo", "SecurityAgent", "authorizationhost", '
        '"opendirectoryd", "screensharingd"}) OR (subsystem == "com.apple.Authorization")'
    )
    cmd = [
        "log", "show",
        "--last", f"{minutes}m",
        "--style", "compact",
        "--predicate", predicate,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    lines = [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip() and not line.startswith("Timestamp")
    ]
    return lines


def analyze_logs(logs: list[str]) -> str:
    # Keep batch small for fast local inference
    sample = "\n".join(logs[-100:])

    system_prompt = (
        "You are a SOC analyst triaging macOS authentication and system logs. "
        "Ignore normal background activity. Flag only suspicious or notable events "
        "(failed logins, privilege escalation, unknown users, repeated auth errors, SSH anomalies). "
        "Respond strictly as a JSON array where each item has: "
        '"timestamp", "event_summary", "reason", and "severity" ("LOW", "MEDIUM", or "HIGH"). '
        "If nothing is suspicious, return []."
    )

    payload = {
        "model": MODEL_ID,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"Analyze these logs:\n\n{sample}"},
        ],
        "temperature": 0.1,
    }

    response = requests.post(LM_STUDIO_URL, json=payload, timeout=120)
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]


if __name__ == "__main__":
    logs = fetch_logs(30)
    print(f"Captured {len(logs)} log lines. Sending last {min(len(logs), 100)} to LM Studio...\n")
    report = analyze_logs(logs)
    print(report)
