import json
import subprocess
from pathlib import Path
from langchain.tools import tool
from ._helpers import _finding


@tool
def run_trivy_config(target_path: str, severity: str = "CRITICAL,HIGH"):
    """
    Запускает Trivy для сканирования конфигурационных файлов на ошибки безопасности.
    Проверяет Dockerfile, docker-compose.yml, Kubernetes манифесты, Terraform и другие IaC.
    
    target_path - путь к директории или файлу для сканирования (например, "/app" для всего проекта, "/app/Dockerfile" для конкретного файла)
    severity - фильтр критичности (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN). По умолчанию "CRITICAL,HIGH"

    Возвращает структурированный JSON со списком находок в формате Finding.
    """

    if not Path(target_path).exists():
        return json.dumps({
            "error": f"Путь не существует: {target_path}",
            "tool": "run_trivy_config"
        }, ensure_ascii=False)

    cmd = [
        "trivy", "config",
        "--format", "json",
        "--severity", severity,
        "--no-progress",
        target_path,
    ]
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        
        if result.returncode not in (0, 1):
            return json.dumps({
                "error": f"Trivy config завершился с ошибкой (код {result.returncode})",
                "details": result.stderr[:500],
                "target": target_path,
                "tool": "run_trivy_config"
            }, ensure_ascii=False)

        data = json.loads(result.stdout or "{}")
        findings = []
        
        for res in data.get("Results", []):
            target_file = res.get("Target", "unknown")
            
            for misconfig in res.get("Misconfigurations", []):
                issue_id = misconfig.get("ID", "UNKNOWN")
                title = misconfig.get("Title", "Конфигурационная ошибка")
                severity_raw = misconfig.get("Severity", "UNKNOWN").upper()
                description = (misconfig.get("Message") or "")[:300]
                resolution = misconfig.get("Resolution", "")
                
                cause = misconfig.get("CauseMetadata", {})
                start_line = cause.get("StartLine", 0)
                end_line = cause.get("EndLine", 0)
                
                evidence = f"Файл: {target_file}"
                if start_line and end_line:
                    evidence += f", строки {start_line}-{end_line}"
                
                finding = _finding(
                    title=f"{issue_id}: {title}",
                    severity=severity_raw.lower(),
                    endpoint=f"{target_path} ({target_file})",
                    evidence=evidence,
                    description=description,
                    recommendation=resolution if resolution else f"Проверить конфигурацию в {target_file}. См. документацию Trivy для {issue_id}.",
                    status="confirmed",
                    tool="run_trivy_config",
                )
                findings.append(finding)
                
        if not findings:
            return json.dumps({
                "target": target_path,
                "tool": "run_trivy_config",
                "total_results": 0,
                "returned_findings": 0,
                "findings": [],
                "message": f"Конфигурационных ошибок уровня {severity} не найдено."
            }, ensure_ascii=False)
            
        return json.dumps({
            "target": target_path,
            "tool": "run_trivy_config",
            "total_results": len(findings),
            "returned_findings": len(findings[:50]),
            "truncated": len(findings) > 50,
            "findings": findings[:50],
        }, ensure_ascii=False, indent=2)
        
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "Trivy config: превышен таймаут (300с)", "target": target_path, "tool": "run_trivy_config"}, ensure_ascii=False)
    except Exception as e:
        return json.dumps({"error": f"Trivy config: ошибка запуска: {e}", "target": target_path, "tool": "run_trivy_config"}, ensure_ascii=False)