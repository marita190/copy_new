import json
import base64
import hashlib
import urllib.parse
from langchain.tools import tool
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.x509 import load_pem_x509_certificate
from ._helpers import _finding


@tool
def analyze_hash(hash_value: str):
    """
    Анализирует хеш: определяет тип, длину, оценивает криптостойкость.
    Полезно для поиска слабых хешей (MD5, SHA1) в коде или БД.
    
    hash_value - строка с хешем (например, 'e541ca7ecf72b8d1286474fc613e5e45')
    
    Возвращает JSON с типом хеша, длиной и оценкой стойкости.
    """
    h = hash_value.strip()
    length = len(h)
    
    # определяем тип по длине и символам
    hash_types = []
    if length == 32 and all(c in "0123456789abcdefABCDEF" for c in h):
        hash_types = ["MD5", "NTLM", "MD4"]
        strength = "CRITICAL — MD5 сломан с 2004 года, коллизии находятся за секунды"
    elif length == 40 and all(c in "0123456789abcdefABCDEF" for c in h):
        hash_types = ["SHA-1"]
        strength = "HIGH — SHA-1 сломан (атака SHAttered, 2017)"
    elif length == 56 and all(c in "0123456789abcdefABCDEF" for c in h):
        hash_types = ["SHA-224"]
        strength = "MEDIUM — устаревший, рекомендуется SHA-256"
    elif length == 64 and all(c in "0123456789abcdefABCDEF" for c in h):
        hash_types = ["SHA-256", "SHA-3-256", "BLAKE2b-256"]
        strength = "OK — современный стандарт"
    elif length == 96 and all(c in "0123456789abcdefABCDEF" for c in h):
        hash_types = ["SHA-384"]
        strength = "OK"
    elif length == 128 and all(c in "0123456789abcdefABCDEF" for c in h):
        hash_types = ["SHA-512", "SHA-3-512", "BLAKE2b-512"]
        strength = "OK — максимальная стойкость"
    elif h.startswith("$2") or h.startswith("$2a$") or h.startswith("$2b$"):
        hash_types = ["bcrypt"]
        strength = "EXCELLENT — рекомендуется для паролей"
    elif h.startswith("$argon2"):
        hash_types = ["Argon2"]
        strength = "EXCELLENT — победитель PHC, лучший для паролей"
    else:
        hash_types = ["Неизвестный тип"]
        strength = "UNKNOWN — требуется ручной анализ"
    
    result = {
        "hash": h,
        "length": length,
        "possible_types": hash_types,
        "strength_assessment": strength,
        "recommendation": (
            "Использовать bcrypt/argon2 для паролей, SHA-256+ для целостности данных. "
            "Избегать MD5/SHA-1 в любых security-контекстах."
        )
    }
    
    return json.dumps(result, ensure_ascii=False, indent=2)


@tool
def encode_decode(data: str, operation: str, encoding: str = "base64"):
    """
    Кодирует или декодирует данные (base64, hex, url, rot13).
    Полезно для анализа подозрительных строк в коде/трафике.
    
    data - строка для обработки
    operation - 'encode' или 'decode'
    encoding - 'base64', 'hex', 'url', 'rot13'
    
    Возвращает результат операции.
    """
    try:
        if encoding == "base64":
            if operation == "encode":
                return base64.b64encode(data.encode()).decode()
            else:
                return base64.b64decode(data).decode(errors="replace")
        
        elif encoding == "hex":
            if operation == "encode":
                return data.encode().hex()
            else:
                return bytes.fromhex(data).decode(errors="replace")
        
        elif encoding == "url":
            if operation == "encode":
                return urllib.parse.quote(data)
            else:
                return urllib.parse.unquote(data)
        
        elif encoding == "rot13":
            import codecs
            return codecs.encode(data, "rot_13")
        
        else:
            return f"Неизвестное кодирование: {encoding}"
            
    except Exception as e:
        return f"Ошибка операции: {e}"


@tool
def check_weak_crypto(code_snippet: str):
    """
    Анализирует фрагмент кода на использование слабых криптографических примитивов.
    Ищет: MD5, SHA1, DES, ECB mode, фиксированные IV, слабые PRNG.
    
    code_snippet - фрагмент кода для анализа
    
    Возвращает JSON со списком найденных проблем.
    """
    issues = []
    
    weak_patterns = {
        "MD5": {
            "patterns": ["hashlib.md5", "crypto.createHash('md5')", "MessageDigest.getInstance(\"MD5\")"],
            "severity": "CRITICAL",
            "recommendation": "Заменить на SHA-256 или bcrypt (для паролей)"
        },
        "SHA1": {
            "patterns": ["hashlib.sha1", "crypto.createHash('sha1')", "MessageDigest.getInstance(\"SHA1\")"],
            "severity": "HIGH",
            "recommendation": "Заменить на SHA-256 или SHA-3"
        },
        "DES": {
            "patterns": ["DES.", "DESede", "crypto.createCipher('des"],
            "severity": "CRITICAL",
            "recommendation": "Заменить на AES-256-GCM"
        },
        "ECB mode": {
            "patterns": ["AES/ECB", "AES.ECB", "mode.ECB"],
            "severity": "HIGH",
            "recommendation": "ECB не скрывает паттерны. Использовать AES-GCM или AES-CBC с HMAC"
        },
        "Math.random()": {
            "patterns": ["Math.random()", "math.random", "random.random()"],
            "severity": "HIGH",
            "recommendation": "Для security-значений использовать crypto.randomBytes / secrets.token_hex"
        },
        "Fixed IV/Salt": {
            "patterns": ["iv=b'", "iv = b'", "salt=b'constant", "salt = \"fixed"],
            "severity": "CRITICAL",
            "recommendation": "IV и salt должны быть уникальными и случайными для каждого шифрования"
        },
    }
    
    for algo, info in weak_patterns.items():
        for pattern in info["patterns"]:
            if pattern.lower() in code_snippet.lower():
                issues.append({
                    "algorithm": algo,
                    "severity": info["severity"],
                    "matched_pattern": pattern,
                    "recommendation": info["recommendation"]
                })
    
    if not issues:
        return json.dumps({
            "status": "clean",
            "message": "Явных слабых криптографических примитивов не обнаружено"
        }, ensure_ascii=False, indent=2)
    
    return json.dumps({
        "status": "vulnerable",
        "total_issues": len(issues),
        "issues": issues
    }, ensure_ascii=False, indent=2)


@tool
def analyze_certificate(pem_data: str):
    """
    Анализирует X.509 сертификат: срок действия, алгоритм подписи, ключ.
    Полезно для проверки TLS-конфигурации.
    
    pem_data - PEM-строка сертификата (начинается с -----BEGIN CERTIFICATE-----)
    
    Возвращает JSON с деталями сертификата.
    """
    try:
        cert = load_pem_x509_certificate(pem_data.encode())
        
        # проверяем алгоритм подписи
        sig_algo = cert.signature_algorithm_oid._name
        weak_algos = ["md5", "sha1"]
        is_weak_sig = any(w in sig_algo.lower() for w in weak_algos)
        
        # проверяем размер ключа
        pub_key = cert.public_key()
        key_size = pub_key.key_size if hasattr(pub_key, 'key_size') else "unknown"
        
        result = {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "valid_from": cert.not_valid_before_utc.isoformat(),
            "valid_until": cert.not_valid_after_utc.isoformat(),
            "signature_algorithm": sig_algo,
            "key_size": key_size,
            "issues": []
        }
        
        if is_weak_sig:
            result["issues"].append(f"Слабый алгоритм подписи: {sig_algo}. Рекомендуется SHA-256+")
        
        if isinstance(key_size, int) and key_size < 2048:
            result["issues"].append(f"Слабый ключ ({key_size} бит). Рекомендуется минимум 2048 для RSA")
        
        return json.dumps(result, ensure_ascii=False, indent=2)
        
    except Exception as e:
        return f"Ошибка анализа сертификата: {e}"