# Semgrep
import subprocess
import json
import os
from pathlib import Path
from langchain.tools import tool

DEFAULT_CONFIGS = [
    "p/owasp-top-ten",
    "p/cwe-top-25",
    "p/jwt",
    "p/nodejsscan",
    "p/secrets",
]

@tool
def run_semgrep(source_path: str, rules_path: str = ""):
    """
    Запускает Semgrep на исходниках для поиска паттернов уязвимостей.
    Если rules_path не указан, использует встроенный набор:
    OWASP Top 10, CWE Top 25, JWT, Node.js, Secrets

    source_path - путь к коду
    rules_path - путь к файлу правил (опционально)

    Возвращает: JSON со списком находок (check_id, path, line, message, severity, snippet)
    """
    if not os.path.exists(source_path):
        raise FileNotFoundError(f"Не найден путь: {source_path}")
    configs = []
    if rules_path:
        if not os.path.exists(rules_path):
            raise FileNotFoundError(
                f"Не найден файл правил: {rules_path}"
            )
        configs = ["--config", rules_path]
    else:
        for cfg in DEFAULT_CONFIGS:
            if cfg.startswith("/") and not os.path.exists(cfg):
                continue
            configs.extend(["--config", cfg])

    cmd = [
        "semgrep",
        "scan",
        *configs,
        "--json",
        "--metrics", "off",
        "--no-git-ignore",
        source_path
    ]

    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=600
        )

        if res.returncode not in (0, 1):
            raise RuntimeError(f"Semgrep завершился с кодом {res.returncode}")

        data = json.loads(res.stdout)
        findings = data.get("results", [])

        if not findings:
            return "Semgrep ничего не нашел"

        output = []
        for f in findings[:50]:
            extra = f.get("extra", {})
            output.append({
                "check_id": f.get("check_id", ""),
                "path": f.get("path", ""),
                "line": f.get("start", {}).get("line", 0),
                "severity": extra.get("severity", "INFO"),
                "message": (extra.get("message", "") or "")[:200],
                "snippet": (extra.get("lines", "") or "")[:200]
            })

        summary = {
            "total_findings": len(findings),
            "returned": len(output),
            "findings": output
        }

        result = json.dumps(summary, ensure_ascii=False, indent=2)
        if len(result) > 20000:
            result = result[:20000] + "\n... [вывод обрезан]"
        return result

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "Semgrep превысил таймаут 600 секунд"
        ) from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "Получен некорректный JSON"
        ) from exc
