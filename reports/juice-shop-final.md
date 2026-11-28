# 🛡️ Отчет о проверке безопасности
**Дата генерации:** 2026-11-28T17:34:24.813748Z
**Всего находок:** 39

---

## 1. SQL-инъекция в форме аутентификации (обход авторизации)
- **Критичность:** CRITICAL
- **Категория:** SQL Injection
- **Доказательства:**
  ```
  test_sqli_login: payload email="' OR 1=1--", password="1234567890" → status=200, sign="получен токен аутентификации", тело содержит authentication.token. Пароль не проверялся.
  ```
- **Рекомендация:** Использовать параметризованные запросы/ORM, валидировать email, не выдавать токен при некорректных учётных данных.

---

## 2. SQL-инъекция в поиске продуктов /rest/products/search (error-based + UNION)
- **Критичность:** CRITICAL
- **Категория:** SQL Injection
- **Доказательства:**
  ```
  SAST (Semgrep, правило rules.sqli-template-string-query) указал на строку 23. Чтение кода подтвердило: models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`), где criteria = req.query.q. DAST: payload ")) UNION SELECT sql,... FROM sqlite_master--" → HTTP 500 с текстом "SQLITE_ERROR: SELECTs to the left and right of UNION do not have the same number of result columns" — синтаксис инъекции исполняется, а SQL-движок и тип БД раскрываются.
  ```
- **Рекомендация:** Перевести запрос на параметризацию (replacements/bind), экранировать LIKE-шаблоны, отключить вывод SQL-ошибок и stack trace в продакшене.

---

## 3. Незащищённый административный API /api/Users
- **Критичность:** HIGH
- **Категория:** Broken Access Control
- **Доказательства:**
  ```
  test_admin_api_unprotected: ответ без роли admin начинается с {"status":"success","data":[{"id":1,"username":"","email":"admin@juice-sh.op","role":"admin",... — возвращён полный список пользователей с email и ролями.
  ```
- **Рекомендация:** Добавить проверку role === 'admin' в middleware; вернуть 403 для не-админов.

---

## 4. IDOR: чтение чужой корзины через /rest/basket/{id}
- **Критичность:** HIGH
- **Категория:** IDOR / BOLA
- **Доказательства:**
  ```
  check_idor (id_object=2, my_id=1) → verdict "ПОДОЗРЕНИЕ НА IDOR". Контрольная перепроверка под токеном обычного пользователя jim@juice-sh.op (payload: id=2, role=customer, bid=2): GET /rest/basket/1 вернул HTTP 200 с чужой корзиной {"id":1,"UserId":1,...} и списком её товаров (Apple Juice qty=2, Orange Juice qty=3, Eggfruit Juice qty=1); GET /rest/basket/2 вернул свою корзину (UserId=2). Доступ к чужому объекту получен без прав владельца.
  ```
- **Рекомендация:** Проверять на сервере принадлежность корзины текущему пользователю (или использовать bid из токена), возвращать 403/404 для чужих id.

---

## 5. Пароли всех пользователей хранятся в открытом виде в users.yml
- **Критичность:** HIGH
- **Категория:** Insecure Credential Storage
- **Доказательства:**
  ```
  read_file: email: admin / password: 'admin123'; email: jim / password: 'ncc-1701'; email: bender / password: 'OhG0dPlease1nsertLiquor!'; а также пароли support, ciso, morty и др.
  ```
- **Рекомендация:** Хранить только bcrypt/argon2-хеши с солью, удалить пароли из статических данных, сменить все скомпрометированные пароли.

---

## 6. Персональные данные и номера банковских карт в users.yml
- **Критичность:** HIGH
- **Категория:** Sensitive Data Exposure
- **Доказательства:**
  ```
  read_file: cardNum: 4716190207394368 (exp 2/2081), 4024007105648108, 5107891722278705, 4716943969046208, 4815205605542754; адреса и мобильные номера Administrator, Jim, Bender, Bjoern Kimminich.
  ```
- **Рекомендация:** Удалить PAN/PII из статических файлов, токенизировать платёжные данные, шифровать и ограничить доступ.

---

## 7. Хеш пароля и данные пользователя внутри JWT
- **Критичность:** HIGH
- **Категория:** Sensitive Data Exposure
- **Доказательства:**
  ```
  Декодированный payload JWT содержит поле "password":"e541ca7ecf72b8d1286474fc613e5e45" (32 hex-символа), а также email, id, role, deluxeToken, totpSecret, lastLoginIp.
  ```
- **Рекомендация:** Минимизировать claims (sub/id, bid, role, iat, exp); удалить password и totpSecret из токена.

---

## 8. Доступ к конфиденциальному документу /ftp/acquisitions.md без аутентификации
- **Критичность:** HIGH
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  test_ftp_directory_listing: тело начинается с "# Planned Acquisitions ... > This document is confidential! Do not distribute!" — документ о планируемых поглощениях доступен анонимно.
  ```
- **Рекомендация:** Убрать чувствительные файлы из web-root, ограничить доступ к /ftp/.

---

## 9. Возможный IDOR в эндпоинтах адресов (UserId берётся из тела запроса)
- **Критичность:** HIGH
- **Категория:** IDOR
- **Доказательства:**
  ```
  read_file: findAll({ where: { UserId: req.body.UserId } }); findOne({ where: { id: req.params.id, UserId: req.body.UserId } }); destroy({ where: { id: req.params.id, UserId: req.body.UserId } }).
  ```
- **Рекомендация:** Брать UserId только из аутентификационного контекста (req.auth), игнорировать UserId из тела; добавить тесты на чужие id.

---

## 10. Потенциальный XXE в /api/Feedbacks
- **Критичность:** HIGH
- **Категория:** XXE
- **Доказательства:**
  ```
  test_xxe_upload: три попытки (file:///etc/hostname, file:///etc/passwd, file:///c:/windows/win.ini) → status=500 с ошибкой 'WHERE parameter "captchaId" has invalid "undefined" value'. Содержимое файлов в ответе отсутствует.
  ```
- **Рекомендация:** Повторить тест с валидным captchaId; убедиться, что внешние сущности и file:// отключены в парсере.

---

## 11. SQL-инъекция: шаблонная строка в codefixes/dbSchemaChallenge_3.ts
- **Критичность:** HIGH
- **Категория:** SQL Injection
- **Доказательства:**
  ```
  Semgrep rules.sqli-template-string-query (ERROR): запрос собирается через шаблонную строку с интерполяцией; сниппет не предоставлен.
  ```
- **Рекомендация:** Не запускать такие сниппеты как рабочий код; в реальном коде использовать параметризованные запросы.

---

## 12. SQL-инъекция: шаблонная строка в codefixes/unionSqlInjectionChallenge_1.ts
- **Критичность:** HIGH
- **Категория:** SQL Injection
- **Доказательства:**
  ```
  Semgrep rules.sqli-template-string-query (ERROR); сниппет не предоставлен.
  ```
- **Рекомендация:** Параметризованные запросы; изолировать тестовые сниппеты от рантайма.

---

## 13. SQL-инъекция: шаблонная строка в codefixes/unionSqlInjectionChallenge_3.ts
- **Критичность:** HIGH
- **Категория:** SQL Injection
- **Доказательства:**
  ```
  Semgrep rules.sqli-template-string-query (ERROR); сниппет не предоставлен.
  ```
- **Рекомендация:** Параметризованные запросы; изолировать тестовые сниппеты от ранней загрузки.

---

## 14. Потенциальная SQL-инъекция в sqli-lab (вне целевого контура)
- **Критичность:** HIGH
- **Категория:** SQL Injection
- **Доказательства:**
  ```
  Из листинга каталога: sqli-lab/app.py, init_db.py, lab_database.db. Содержимое файлов не анализировалось.
  ```
- **Рекомендация:** При получении разрешения проверить app.py на конкатенацию ввода в SQL; использовать параметризованные запросы.

---

## 15. Потенциальная NoSQL-инъекция в nosqli-lab (вне целевого контура)
- **Критичность:** HIGH
- **Категория:** NoSQL Injection
- **Доказательства:**
  ```
  Из листинга каталога: nosqli-lab/app.py, init_db.py, entrypoint.sh, templates/index.html. Содержимое не анализировалось.
  ```
- **Рекомендация:** При разрешении проверить передачу операторов вида $ne/$gt из пользовательского ввода; валидировать типы.

---

## 16. Потенциальный LFI в target (вне целевого контура)
- **Критичность:** HIGH
- **Категория:** LFI
- **Доказательства:**
  ```
  Из листинга каталога присутствуют файлы механизма включения файлов и «приватная страница». Содержимое не анализировалось.
  ```
- **Рекомендация:** При разрешении проверить whitelist путей и нормализацию ../.

---

## 17. Потенциальный RFI в target (вне целевого контура)
- **Критичность:** HIGH
- **Категория:** RFI
- **Доказательства:**
  ```
  Из листинга каталога присутствует файл, указывающий на включение удалённых ресурсов. Содержимое не анализировалось.
  ```
- **Рекомендация:** Запретить remote includes, использовать allowlist источников.

---

## 18. Потенциальный SSRF в target (вне целевого контура)
- **Критичность:** HIGH
- **Категория:** SSRF
- **Доказательства:**
  ```
  Из листинга каталога присутствуют файлы сервисов, связанных с SSRF. Сетевая конфигурация и код не проверялись.
  ```
- **Рекомендация:** Валидировать схему/хост, блокировать внутренние адреса, ограничить исходящий трафик.

---

## 19. Открытый листинг директории /ftp/
- **Критичность:** MEDIUM
- **Категория:** Security Misconfiguration
- **Доказательства:**
  ```
  test_ftp_directory_listing: <title>listing directory /ftp/</title>, видны имена файлов (acquisitions.md, coupons_2013.md.bak, incident-support.kdbx, suspicious_errors.yml и др.).
  ```
- **Рекомендация:** Отключить autoindex; выдавать файлы только по явным разрешённым путям.

---

## 20. Отсутствует заголовок Content-Security-Policy
- **Критичность:** MEDIUM
- **Категория:** Missing Security Header
- **Доказательства:**
  ```
  check_security_headers: [MISSING] CSP (при этом X-Frame-Options: SAMEORIGIN и X-Content-Type-Options: nosniff присутствуют).
  ```
- **Рекомендация:** Настроить CSP с 'self' для script-src и запретом javascript: URI.

---

## 21. Ответы на секретные вопросы в открытом виде в users.yml
- **Критичность:** MEDIUM
- **Категория:** Insecure Credential Storage
- **Доказательства:**
  ```
  read_file: securityQuestion id 2 answer '@xI98PxDO+06!'; id 1 answer 'Samuel'; id 10 answer "Stop'n'Drop".
  ```
- **Рекомендация:** Хешировать ответы, не использовать секретные вопросы как единственный механизм сброса пароля.

---

## 22. Потенциальный XSS в поле Order ID (track-order)
- **Критичность:** MEDIUM
- **Категория:** XSS
- **Доказательства:**
  ```
  GET /rest/track-order/%3Ciframe%20src%3D%22javascript%3Aalert(%60xss%60)%22%3E → status=200, body {"status":"success","data":[{"orderId":"iframesrcjavascriptalertxss"}]}. Знание базы (base.md) указывает этот вектор как эксплуатируемый во фронтенде.
  ```
- **Рекомендация:** Проверить рендеринг orderId в DOM (без innerHTML/bypassSecurityTrust), добавить CSP; тестировать в headless-браузере.

---

## 23. Потенциальный forged review / stored XSS в отзывах
- **Критичность:** MEDIUM
- **Категория:** XSS / Broken Access Control
- **Доказательства:**
  ```
  test_forged_review_xss: status=201, forged_ok=False, xss_ok=False.
  ```
- **Рекомендация:** Определять автора отзыва только из сессии; экранировать содержимое при выводе; проверить в браузере.

---

## 24. Отражённый XSS в поле поиска (проверка не подтвердила)
- **Критичность:** MEDIUM
- **Категория:** XSS
- **Доказательства:**
  ```
  test_xss_reflected с payload <iframe src="javascript:alert(`xss`)"> → reflected=false, status=200, body {"status":"success","data":[]}.
  ```
- **Рекомендация:** Проверить DOM-рендеринг строки поиска в браузере; не использовать innerHTML и DomSanitizer с unsafe-контекстом.

---

## 25. JWT не содержит claim exp (отсутствие срока действия)
- **Критичность:** MEDIUM
- **Категория:** Insufficient Session Expiration
- **Доказательства:**
  ```
  Декодированный payload содержит data, bid, iat, но не содержит exp.
  ```
- **Рекомендация:** Добавить exp с коротким TTL и серверную инвалидацию.

---

## 26. Возможная IDOR/BOLA: доступ к данным корзин разных пользователей
- **Критичность:** MEDIUM
- **Категория:** IDOR / BOLA
- **Доказательства:**
  ```
  Получены два ответа status=200 с корзинами id=1/UserId=1 и id=2/UserId=2, включая товары и BasketItem.
  ```
- **Рекомендация:** Единая проверка владельца объекта на сервере; тесты 401/403/404 для чужих id и запросов без токена.

---

## 27. Конфигурация unsafe.yml отключает safetyMode
- **Критичность:** MEDIUM
- **Категория:** Security Misconfiguration
- **Доказательства:**
  ```
  read_file (весь файл, 2 строки): challenges:\n  safetyMode: disabled.
  ```
- **Рекомендация:** Не применять unsafe.yml вне демонстрационных сред; проверять фактически загружаемую конфигурацию через /rest/admin/application-configuration.

---

## 28. Возможное использование слабого хеша пароля (MD5-подобный формат)
- **Критичность:** MEDIUM
- **Категория:** Weak Cryptography
- **Доказательства:**
  ```
  Значение e541ca7ecf72b8d1286474fc613e5e45 имеет формат 32 hex-символов, что совместимо с MD5; алгоритм доказательствами не подтверждён.
  ```
- **Рекомендация:** Использовать bcrypt/scrypt/argon2 с солью; выполнить миграцию хешей.

---

## 29. CORS: Access-Control-Allow-Origin: * на эндпоинтах, включая выдачу токена
- **Критичность:** MEDIUM
- **Категория:** CORS Misconfiguration
- **Доказательства:**
  ```
  В заголовках ответов присутствует "Access-Control-Allow-Origin": "*"; в теле /rest/user/login возвращается authentication.token.
  ```
- **Рекомендация:** Заменить * на явный allowlist origin; не сочетать wildcard с credentials; ограничить CORS для /rest/user/login и /api/*.

---

## 30. Возможный IDOR в routes/basketItems.ts
- **Критичность:** MEDIUM
- **Категория:** IDOR
- **Доказательства:**
  ```
  Semgrep (rules.idor-findone-no-owner-check): объект загружается по req.params.id без явной проверки владельца; сниппет не был предоставлен инструментом.
  ```
- **Рекомендация:** Добавить проверку привязки BasketItem → Basket → текущий пользователь.

---

## 31. Возможный IDOR в routes/delivery.ts
- **Критичность:** MEDIUM
- **Категория:** IDOR
- **Доказательства:**
  ```
  Semgrep (rules.idor-findone-no-owner-check): findOne по req.params.id без проверки владельца; сообщение усечено, сниппет недоступен.
  ```
- **Рекомендация:** Проверять владельца объекта; добавить авторизационные тесты.

---

## 32. Присутствие intentionally vulnerable приложения Juice Shop в контуре
- **Критичность:** MEDIUM
- **Категория:** Risk Posture
- **Доказательства:**
  ```
  В каталоге присутствуют Dockerfile, app.ts, server.ts, SOLUTIONS.md, ctf.key; приложение фактически запущено и доступно в сети (подтверждено HTTP 200).
  ```
- **Рекомендация:** Изолировать стенд в отдельном сегменте, запретить доступ из продакшен-сегментов, не использовать его как реальное приложение.

---

## 33. Возможный IDOR в routes/payment.ts
- **Критичность:** MEDIUM
- **Категория:** IDOR
- **Доказательства:**
  ```
  Semgrep rules.idor-findone-no-owner-check (WARNING): findOne по req.params.id без проверки владельца; сниппет не предоставлен.
  ```
- **Рекомендация:** Проверять принадлежность карты/платежа текущему пользователю.

---

## 34. Отсутствует заголовок Referrer-Policy
- **Критичность:** LOW
- **Категория:** Missing Security Header
- **Доказательства:**
  ```
  check_security_headers: [MISSING] Referrer-Policy.
  ```
- **Рекомендация:** Установить Referrer-Policy: strict-origin-when-cross-origin.

---

## 35. Отсутствует заголовок Permissions-Policy
- **Критичность:** LOW
- **Категория:** Missing Security Header
- **Доказательства:**
  ```
  check_security_headers: [MISSING] Permissions-Policy.
  ```
- **Рекомендация:** Задать Permissions-Policy с явным запретом неиспользуемых функций.

---

## 36. Отсутствует HSTS; HTTPS не подтверждён
- **Критичность:** LOW
- **Категория:** Missing Security Header
- **Доказательства:**
  ```
  check_security_headers: [MISSING] HSTS; проверка выполнена по http://.
  ```
- **Рекомендация:** При использовании HTTPS включить HSTS и редирект HTTP→HTTPS.

---

## 37. security.txt опубликован с корректными полями
- **Критичность:** LOW
- **Категория:** Information Disclosure / Good Practice
- **Доказательства:**
  ```
  test_security_txt: Contact: mailto:donotreply@owasp-juice.shop; Expires: Sun, 28 Nov 2027 13:45:07 GMT; также Encryption, Acknowledgements, Preferred-languages, Hiring, Csaf.
  ```
- **Рекомендация:** Поддерживать Contact/Expires в актуальном состоянии; исправить Csaf-URL на публичный.

---

## 38. Возможное раскрытие секретного файла ctf.key
- **Критичность:** LOW
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  Файл ctf.key присутствует в листинге корня проекта. Попытка read_file возвращена как «чтение файла запрещено», содержимое и назначение не подтверждены.
  ```
- **Рекомендация:** Проверить назначение файла; при наличии секрета удалить из репозитория, ротировать ключ, использовать хранилище секретов.

---

## 39. Отсутствие установленной cookie-сессии (флаги не применимы)
- **Критичность:** LOW
- **Категория:** Session Management
- **Доказательства:**
  ```
  check_cookie_flags: «cookies не установлены» — приложение использует Bearer JWT в теле ответа, а не cookie.
  ```
- **Рекомендация:** При переходе на cookie-сессии установить HttpOnly, Secure, SameSite; учитывать отсутствие HttpOnly-защиты для токена в localStorage.

---
