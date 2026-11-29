import json
import subprocess
from langchain.tools import tool
from ._helpers import _finding


@tool
def run_trivy_scan(image_name: str, severity: str = "CRITICAL,HIGH") -> str:
    """
    запускает Trivy для сканирования Docker-образа на уязвимости (CVE).
    Проверяет пакеты ОС и зависимости языков программирования.
    
    image_name: имя Docker-образа (например, "bkimminich/juice-shop:latest" 
                или локальный образ, например "cyber_security_agent-agent")
    severity: фильтр критичности (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN). 
              По умолчанию "CRITICAL,HIGH"

    Возвращает структурированный JSON со списком находок в формате Finding.
    """
    cmd = [
        "trivy", "image",
        "--format", "json",
        "--severity", severity,
        "--no-progress",
        "--ignore-unfixed",
        image_name,
    ]
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        
        if result.returncode not in (0, 1):
            return json.dumps({
                "error": f"Trivy завершился с ошибкой (код {result.returncode})",
                "details": result.stderr[:500],
                "image": image_name,
                "tool": "run_trivy_scan"
            }, ensure_ascii=False)

        data = json.loads(result.stdout or "{}")
        findings = []
        
        for res in data.get("Results", []):
            target = res.get("Target", "unknown")  
            for vuln in res.get("Vulnerabilities", []):
                vuln_id = vuln.get("VulnerabilityID", "UNKNOWN-CVE")
                pkg_name = vuln.get("PkgName", "unknown")
                installed = vuln.get("InstalledVersion", "?")
                fixed = vuln.get("FixedVersion") or "нет исправления"
                severity_raw = str(vuln.get("Severity", "UNKNOWN")).lower()
                title = vuln.get("Title") or f"Уязвимость в {pkg_name}"
                description = (vuln.get("Description") or "")[:250]
                reference = vuln.get("PrimaryURL", "")
                
                finding = _finding(
                    title=f"{vuln_id}: {title}",
                    severity=severity_raw,
                    endpoint=f"{image_name} ({target})",
                    evidence=f"{pkg_name} {installed} → fixed in {fixed}",
                    description=(
                        f"{description} "
                        f"Подробнее: {reference}" if reference else description
                    ).strip(),
                    recommendation=(
                        f"Обновить пакет {pkg_name} до версии {fixed}."
                        if fixed != "нет исправления"
                        else f"Мониторить обновления {pkg_name}; патч пока недоступен."
                    ),
                    status="confirmed",
                    tool="run_trivy_scan",
                )
                findings.append(finding)
                
        if not findings:
            return json.dumps({
                "image": image_name,
                "tool": "run_trivy_scan",
                "total_results": 0,
                "returned_findings": 0,
                "findings": [],
                "message": f"Уязвимостей уровня {severity} не найдено."
            }, ensure_ascii=False)
            
        return json.dumps({
            "image": image_name,
            "tool": "run_trivy_scan",
            "total_results": len(findings),
            "returned_findings": len(findings[:50]),
            "truncated": len(findings) > 50,
            "findings": findings[:50],  # Ограничиваем для экономии токенов
        }, ensure_ascii=False, indent=2)
        
    except subprocess.TimeoutExpired:
        return json.dumps({
            "error": "Trivy: превышен таймаут (300с)",
            "image": image_name,
            "tool": "run_trivy_scan"
        }, ensure_ascii=False)
    except Exception as e:
        return json.dumps({
            "error": f"Trivy: ошибка запуска: {e}",
            "image": image_name,
            "tool": "run_trivy_scan"
        }, ensure_ascii=False)