import json
import subprocess
from langchain.tools import tool
from ._helpers import _finding


@tool
def run_bandit(source_path: str, severity: str = "HIGH"):
    """
    Запускает Bandit для статического анализа безопасности Python-кода.
    Ищет специфичные для Python уязвимости (eval, exec, pickle, слабые хеши, assert и т.д.).
    
    source_path: путь к директории или файлу с Python-кодом.
    severity: минимальный уровень критичности для вывода ("LOW", "MEDIUM", "HIGH"). По умолчанию "HIGH".
    
    Возвращает структурированный JSON со списком находок в формате Finding.
    """
    
    cmd = [
        "bandit",
        "-r", source_path,
        "-f", "json",
        "-q"
    ]
    
    if severity == "HIGH":
        cmd.append("-ll") 
    elif severity == "MEDIUM":
        cmd.append("-l")  

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        
        if result.returncode not in (0, 1):
            return json.dumps({
                "error": f"Bandit завершился с ошибкой (код {result.returncode})",
                "details": result.stderr[:500],
                "target": source_path,
                "tool": "run_bandit"
            }, ensure_ascii=False)

        data = json.loads(result.stdout or "{}")
        raw_findings = data.get("results", [])
        
        findings = []
        for res in raw_findings[:50]:
            test_id = res.get("test_id", "UNKNOWN")
            test_name = res.get("test_name", "Неизвестная уязвимость")
            severity_raw = res.get("issue_severity", "LOW").upper()
            filename = res.get("filename", "unknown")
            line_num = res.get("line_number", 0)
            code_snippet = res.get("code", "").strip().replace('\n', ' ')[:150]
            issue_text = res.get("issue_text", "")
            
            finding = _finding(
                title=f"{test_id}: {test_name}",
                severity=severity_raw,
                endpoint=f"{filename}:{line_num}",
                evidence=code_snippet,
                description=issue_text,
                recommendation=f"Проверить использование в {filename}. См. документацию Bandit для теста {test_id}.",
                status="confirmed",
                tool="run_bandit"
            )
            findings.append(finding)
            
        if not findings:
            return json.dumps({
                "target": source_path,
                "tool": "run_bandit",
                "total_results": 0,
                "returned_findings": 0,
                "findings": [],
                "message": f"Уязвимостей уровня {severity} и выше в Python-коде не найдено."
            }, ensure_ascii=False)
            
        return json.dumps({
            "target": source_path,
            "tool": "run_bandit",
            "total_results": len(raw_findings),
            "returned_findings": len(findings),
            "truncated": len(raw_findings) > 50,
            "findings": findings,
        }, ensure_ascii=False, indent=2)
        
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "Bandit: превышен таймаут (300с)", "target": source_path, "tool": "run_bandit"}, ensure_ascii=False)
    except Exception as e:
        return json.dumps({"error": f"Bandit: ошибка запуска: {e}", "target": source_path, "tool": "run_bandit"}, ensure_ascii=False)