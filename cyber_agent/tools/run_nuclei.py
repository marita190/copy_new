import subprocess
import json
from langchain.tools import tool
from ._helpers import _finding


@tool
def run_nuclei(target_url: str, templates: str = "", severity: str = ""):
    """
    запускает Nuclei по заданной цели для поиска мисконфигов,
    открытых панелей и известных CVE

    target_url - адрес цели
    templates - путь к шаблонам, a если пусто - используются шаблоны по умолчанию
    severity - фильтр по критичности (например critical, high, medium, low, info), a если пусто - все уровни

    возвращает структурированный JSON с метаданными и списком находок в формате Finding
    """
    cmd = ["nuclei", "-u", target_url, "-jsonl", "-silent"]

    if templates:
        cmd += ["-t", templates]
    if severity:
        cmd += ["-severity", severity]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300
        )

        if result.returncode not in (0, 1):
            return json.dumps({
                "error": f"ошибка запуска nuclei: {result.stderr.strip()}",
                "target": target_url,
                "tool": "run_nuclei"
            }, ensure_ascii=False)

        raw_findings = []
        for line in result.stdout.strip().splitlines():
            if not line.strip():
                continue
            try:
                raw_findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue

        if not raw_findings:
            print("находок не обнаружено")
            return json.dumps({
                "target": target_url,
                "tool": "run_nuclei",
                "total_results": 0,
                "returned_findings": 0,
                "findings": [],
                "message": "находок не обнаружено"
            }, ensure_ascii=False)

        findings = []
        for raw in raw_findings[:50]: 
            info = raw.get("info", {})
            template_id = raw.get("template-id", "unknown")
            matched_at = raw.get("matched-at", target_url)
            severity_raw = info.get("severity", "info").lower()
            
            severity_map = {
                "critical": "critical",
                "high": "high",
                "medium": "medium",
                "low": "low",
                "info": "info"
            }
            severity = severity_map.get(severity_raw, "info")
            
            finding = _finding(
                title=info.get("name", f"Nuclei: {template_id}"),
                severity=severity,
                endpoint=matched_at,
                evidence=f"template-id: {template_id}",
                description=info.get("description", "")[:300],
                recommendation=info.get("recommendation", "Проверить и устранить уязвимость."),
                status="confirmed",
                tool="run_nuclei"
            )
            findings.append(finding)

        return json.dumps({
            "target": target_url,
            "tool": "run_nuclei",
            "total_results": len(raw_findings),
            "returned_findings": len(findings),
            "truncated": len(raw_findings) > 50,
            "findings": findings,
        }, ensure_ascii=False, indent=2)

    except subprocess.TimeoutExpired:
        return json.dumps({
            "error": "таймаут выполнения nuclei (300s)",
            "target": target_url,
            "tool": "run_nuclei"
        }, ensure_ascii=False)
    except FileNotFoundError:
        return json.dumps({
            "error": "nuclei не установлен или не найден в PATH",
            "target": target_url,
            "tool": "run_nuclei"
        }, ensure_ascii=False)
    except Exception as e:
        return json.dumps({
            "error": f"ошибка запроса: {e}",
            "target": target_url,
            "tool": "run_nuclei"
        }, ensure_ascii=False)