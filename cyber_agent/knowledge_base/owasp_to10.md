# OWASP Top 10 2021

A01:2021 - Broken Access Control
- IDOR, отсутствие проверок прав, elevation of privilege

A02:2021 - Cryptographic Failures
- Слабые алгоритмы (MD5, SHA1 для паролей), захардкоженные ключи, передача без TLS

A03:2021 - Injection
- SQLi, XSS, NoSQLi, OS command injection, LDAP injection

A04:2021 - Insecure Design
- Отсутствие rate limiting, business logic flaws

A05:2021 - Security Misconfiguration
- Дефолтные учётки, открытые директории, ненужные функции, подробные ошибки

A06:2021 - Vulnerable and Outdated Components
- Использование устаревших библиотек с известными CVE

A07:2021 - Identification and Authentication Failures
- Слабые пароли, отсутствие MFA, session fixation

A08:2021 - Software and Data Integrity Failures
- Неверифицированные обновления, CI/CD без проверок

A09:2021 - Security Logging and Monitoring Failures
- Отсутствие логов, нет алертов на атаки

A10:2021 - Server-Side Request Forgery (SSRF)
- Запросы к внутренним ресурсам через пользовательский ввод