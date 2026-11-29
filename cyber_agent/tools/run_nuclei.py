import subprocess
import json
from langchain.tools import tool
from ._helpers import _finding


@tool
def run_nuclei(target_url: str, tags: str = "cve,exposure,jwt,sqli,xss,lfi,misconfiguration", severity: str = "critical,high,medium"):
    """
    Запускает Nuclei по заданной цели для поиска мисконфигов, 
    открытых панелей и известных CVE.
    
    target_url - адрес цели (например, http://juice-shop:3000)
    tags - теги шаблонов для поиска через запятую (например: cve, jwt, sqli, xss, lfi, exposure)
    severity - фильтр по критичности (например: critical, high, medium, low, info)
    
    Возвращает структурированный JSON со списком находок в формате Finding.
    """
    
    cmd = [
        "nuclei", "-u", target_url, 
        "-jsonl", "-silent", 
        "-severity", severity, 
        "-tags", tags
    ]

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
            return json.dumps({
                "target": target_url,
                "tool": "run_nuclei",
                "total_results": 0,
                "returned_findings": 0,
                "findings": [],
                "message": "находок не обнаружено по заданным тегам"
            }, ensure_ascii=False)

        findings = []
        for raw in raw_findings[:50]: 
            info = raw.get("info", {})
            template_id = raw.get("template-id", "unknown")
            matched_at = raw.get("matched-at", target_url)
            severity_raw = str(info.get("severity", "info")).lower()
            
            severity_map = {
                "critical": "critical",
                "high": "high",
                "medium": "medium",
                "low": "low",
                "info": "info"
            }
            severity_final = severity_map.get(severity_raw, "info")
            
            finding = _finding(
                title=str(info.get("name", f"Nuclei: {template_id}")),
                severity=severity_final,
                endpoint=str(matched_at),
                evidence=f"template-id: {template_id}",
                description=str(info.get("description", "Нет описания"))[:300],
                recommendation=str(info.get("recommendation", "Проверить и устранить уязвимость.")),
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
        return json.dumps({"error": "таймаут выполнения nuclei (300s)", "target": target_url, "tool": "run_nuclei"}, ensure_ascii=False)
    except FileNotFoundError:
        return json.dumps({"error": "nuclei не установлен или не найден в PATH", "target": target_url, "tool": "run_nuclei"}, ensure_ascii=False)
    except Exception as e:
        return json.dumps({"error": f"ошибка запроса: {e}", "target": target_url, "tool": "run_nuclei"}, ensure_ascii=False)