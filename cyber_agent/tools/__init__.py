from .check_idor import check_idor
from .run_semgrep import run_semgrep
from .test_sqli_login import test_sqli_login
from .read_file import read_file, read_file_around_line
from .run_nuclei import run_nuclei
from .run_zap_scan import run_zap_scan
from .list_files import list_files
from .test_sqli_lab import test_sqli_lab
from .check_file_inclusion import check_file_inclusion
from .test_nosqli_lab import test_nosqli_lab
from .check_arp_table import check_arp_table
from .run_arp_spoofing import run_arp_spoof
from .test_dan import test_dan
from .parser_html import parser_html_forms
from .http_request import http_request
from .save_finding import save_finding
from .generate_report import generate_report
from .check_security_headers import check_security_headers
from .check_cookie_flags import check_cookie_flags
from .test_default_credentials import test_default_credentials
from .rank_findings import rank_findings
from .http_request_with_auth import http_request_with_auth
from .test_xss_reflected import test_xss_reflected
from .test_xxe_upload import test_xxe_upload
from .rag_tool import rag_tool
from .forge_jwt import forge_jwt_token
from .crypto_analyze import analyze_hash, encode_decode, check_weak_crypto, analyze_certificate

# Инструменты, уже существующие локально
from .test_admin_api_unprotected import test_admin_api_unprotected
from .test_ftp_directory_listing import test_ftp_directory_listing

# Новые инструменты с сервера
from .test_negative_quantity import test_negative_quantity
from .test_forged_review_xss import test_forged_review_xss
from .test_security_txt import test_security_txt
from .run_ffuf import test_ffuf
from .run_trivy import run_trivy_scan
from .run_trivy_config import run_trivy_config
from .run_bandit import run_bandit


ALL_TOOLS = [
    check_idor,
    run_semgrep,
    test_sqli_login,
    read_file,
    read_file_around_line,
    run_nuclei,
    run_zap_scan,
    rag_tool,
    list_files,
    test_sqli_lab,
    check_file_inclusion,
    test_nosqli_lab,
    check_arp_table,
    run_arp_spoof,
    test_dan,
    parser_html_forms,
    http_request,
    save_finding,
    generate_report,
    check_security_headers,
    check_cookie_flags,
    test_default_credentials,
    rank_findings,
    http_request_with_auth,
    test_xss_reflected,
    test_xxe_upload,
    test_admin_api_unprotected,
    test_ftp_directory_listing,
    test_negative_quantity,
    test_forged_review_xss,
    test_security_txt,
    test_ffuf,
    run_trivy_scan,
    run_bandit,
    forge_jwt_token,
    analyze_hash,
    encode_decode,
    check_weak_crypto,
    analyze_certificate,
    run_trivy_config
]

__all__ = [
    "ALL_TOOLS",
    *[tool.name for tool in ALL_TOOLS],
]
