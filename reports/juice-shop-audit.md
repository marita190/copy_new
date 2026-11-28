# 🛡️ Отчет о проверке безопасности
**Дата генерации:** 2026-11-28T18:23:27.257950Z
**Всего находок:** 37

---

## 1. SQL Injection (UNION SELECT) с выгрузкой email и хешей паролей в /rest/products/search
- **Критичность:** CRITICAL
- **Категория:** SQL Injection
- **Доказательства:**
  ```
  Статика: models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`) — criteria = req.query.q без параметризации. Динамика: payload ')) UNION SELECT id,email,password,4,5,6,7,8,9 FROM Users-- вернул HTTP 200 со строками таблицы Users, вшитыми в выдачу товаров: id=1 name=admin@juice-sh.op description=0192023a7bbd73250516f069df18b500; id=2 name=jim@juice-sh.op description=e541ca7ecf72b8d1286474fc613e5e45; id=3 bender@juice-sh.op; id=4 bjoern.kimminich@gmail.com; id=5 ciso@juice-sh.op; id=6 support@juice-sh.op; id=7 morty@juice-sh.op. Ошибочный payload ')) UNION SELECT sql,...FROM sqlite_master-- вызвал 500 SQLITE_ERROR 'SELECTs to the left and right of UNION do not have the same number of result columns', что подтверждает контроль над SQL-синтаксисом.
  ```
- **Рекомендация:** Перевести запрос на параметризацию (sequelize replacements/bind) или ORM-условия (Op.like), никогда не конкатенировать ввод в SQL; ограничить привилегии БД; убрать SQL-ошибки из ответов; добавить регрессионные тесты и WAF-правило.

---

## 2. Хардкод RSA приватного ключа подписи JWT в исходном коде
- **Критичность:** CRITICAL
- **Категория:** Hardcoded Secret / Broken Authentication
- **Доказательства:**
  ```
  const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA...\r\n-----END RSA PRIVATE KEY-----'; используется в authorize(): jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' }). Публичный ключ читается из encryptionkeys/jwt.pub и доступен по маршруту /rest/keyServer (routes/keyServer.ts).
  ```
- **Рекомендация:** Убрать ключ из кода и истории git, отозвать/ротировать пару ключей, хранить в secret manager / KMS, выпустить JWT с новым kid; добавить секрет-сканирование в CI.

---

## 3. Слабое хеширование паролей (неосолёный MD5)
- **Критичность:** HIGH
- **Категория:** Cryptographic Failures
- **Доказательства:**
  ```
  export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex'). В ответе SQLi-инъекции хеши паролей имеют формат 32 hex-символов, например admin@juice-sh.op -> 0192023a7bbd73250516f069df18b500 (известный MD5 от 'admin123'), что подтверждает неосолёный MD5 без итераций.
  ```
- **Рекомендация:** Мигрировать на bcrypt/argon2id с солью и адекватной стоимостью, форсировать сброс паролей, добавить rate-limit на смену пароля.

---

## 4. IDOR: чтение чужой корзины через /rest/basket/{id}
- **Критичность:** HIGH
- **Категория:** IDOR / Broken Access Control
- **Доказательства:**
  ```
  check_idor: GET /rest/basket/2 (чужой объект) -> 200, body_len=557, в теле UserId=2 и список товаров; GET /rest/basket/1 (свой объект) -> 200, body_len=1310, UserId=1. Вердикт инструмента: 'ПОДОЗРЕНИЕ НА IDOR: доступ к чужому объекту, тело отличается от вашего'.
  ```
- **Рекомендация:** Взять идентификатор корзины из токена/сессии, а не из URL; проверить принадлежность на сервере; добавить тесты на IDOR для всех объектов.

---

## 5. Незащищённый административный API /api/Users
- **Критичность:** HIGH
- **Категория:** Broken Access Control
- **Доказательства:**
  ```
  test_admin_api_unprotected: ответ без роли admin содержит полный список пользователей: id=1 admin@juice-sh.op role=admin; id=2 jim@juice-sh.op role=customer; id=3 bender@juice-sh.op и др., включая поля role, deluxeToken, lastLoginIp, isActive.
  ```
- **Рекомендация:** Добавить middleware проверки role==='admin' (а не только факта аутентификации) на все CRUD-маршруты /api/Users; вернуть 403 для не-админов; логировать обращения.

---

## 6. Доступ к конфиденциальному документу /ftp/acquisitions.md без аутентификации
- **Критичность:** HIGH
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  test_ftp_directory_listing: GET /ftp/acquisitions.md -> 200, тело начинается с '# Planned Acquisitions > This document is confidential! Do not distribute! Our company plans to acquire several competitors within the next year. This will have a significant stock market impact...'
  ```
- **Рекомендация:** Убрать чувствительные файлы из web-root, хранить вне публичного каталога, выдавать через авторизованный контроллер; сканировать репозиторий на секреты.

---

## 7. SSRF: сервер загружает произвольный URL из profileImageUrl
- **Критичность:** HIGH
- **Категория:** SSRF
- **Доказательства:**
  ```
  const url = req.body.imageUrl; if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true; ... const response = await fetch(url); ... fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`); При ошибке URL сохраняется как есть: user?.update({ profileImage: url }).
  ```
- **Рекомендация:** Allowlist протоколов (https) и хостов, блокировка внутренних/loopback/link-local диапазонов и 169.254.169.254, отключить follow-redirect, ограничение размера и таймаут, канонический резолвинг DNS до подключения.

---

## 8. XXE: парсер XML намеренно разрешает внешние сущности с доступом к ФС
- **Критичность:** HIGH
- **Категория:** XXE
- **Доказательства:**
  ```
  xmlRegisterFsInputProviders() — комментарий: 'Grants the WASM sandbox host filesystem access so external entities like file:///etc/passwd resolve - required for the XXE challenges.'; option = XML_PARSE_NOENT | XML_PARSE_DTDLOAD | ...; parseXmlString выполняется в vm.runInContext с timeout 2000 мс.
  ```
- **Рекомендация:** Отключить XML_PARSE_NOENT/DTDLOAD и внешние сущности, не давать парсеру доступ к ФС, использовать безопасный парсер, лимитировать размер и глубину сущностей.

---

## 9. Потенциальная RCE / DoS через небезопасную оценку orderLinesData (b2bOrder)
- **Критичность:** HIGH
- **Категория:** Code Injection
- **Доказательства:**
  ```
  import vm from 'node:vm'; import { eval as safeEval } from 'notevil'; const sandbox = { safeEval, orderLinesData }; vm.createContext(sandbox); vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 }) — пользовательский body.orderLinesData исполняется как код.
  ```
- **Рекомендация:** Не исполнять пользовательский ввод как код; использовать парсер выражений с allowlist операций; при необходимости — жёсткая изоляция (отдельный процесс/контейнер без ФС и сети), лимиты CPU/памяти.

---

## 10. Потенциальный path traversal / чтение файлов в keyServer
- **Критичность:** HIGH
- **Категория:** Path Traversal
- **Доказательства:**
  ```
  const file = params.file; if (!file.includes('/')) { res.sendFile(path.resolve('encryptionkeys/', file)) } else { res.status(403) } — единственная проверка отсутствие прямого слэша; в функции нет проверки аутентификации/роли.
  ```
- **Рекомендация:** Строгий allowlist имён файлов, канонизация path.resolve и проверка префикса каталога, блокировка '\', URL-encoding и null byte, добавить авторизацию.

---

## 11. Потенциальный path traversal и обход allowlist расширений через null byte в fileServer
- **Критичность:** HIGH
- **Категория:** Path Traversal / Input Validation
- **Доказательства:**
  ```
  if (!file.includes('/')) { verify(file) } ... if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) { file = security.cutOffPoisonNullByte(file); res.sendFile(path.resolve('ftp/', file)) }. cutOffPoisonNullByte вырезает всё после '%00' ПОСЛЕ проверки расширения. В /ftp/ реально лежат eastere.gg, package.json.bak, coupons_2013.md.bak, suspicious_errors.yml, incident-support.kdbx.
  ```
- **Рекомендация:** Отклонять запросы с null byte, канонизируйте путь и проверяйте расширение после всех декодирований, использовать allowlist конкретных файлов вместо endsWith.

---

## 12. Supply chain: curl | bash в GitHub Actions
- **Критичность:** HIGH
- **Категория:** Supply Chain
- **Доказательства:**
  ```
  Semgrep правило yaml.github-actions.security.gha-curl-pipe-shell (ERROR): в run-шаге вывод curl/wget передаётся напрямую в shell-интерпретатор. Тело сниппета недоступно ('requires login').
  ```
- **Рекомендация:** Скачивать скрипт в файл, проверять checksum/подпись, затем исполнять; либо использовать захардкоженный проверенный экшен.

---

## 13. Supply chain: shell injection через интерполяцию github-контекста в run-шагах
- **Критичность:** HIGH
- **Категория:** CI/CD Injection
- **Доказательства:**
  ```
  Semgrep правило yaml.github-actions.security.run-shell-injection (ERROR, 5 срабатываний): '${{...}}' с github-context данными подставляется в run-шаг. Тела сниппетов недоступны ('requires login').
  ```
- **Рекомендация:** Передавать значения github-контекста через env:, а не интерполяцию в run; валидировать входные данные issue/PR title/body.

---

## 14. Открытый листинг директории /ftp/
- **Критичность:** MEDIUM
- **Категория:** Security Misconfiguration
- **Доказательства:**
  ```
  test_ftp_directory_listing: GET /ftp/ -> HTML 'listing directory /ftp/' (autoindex включён).
  ```
- **Рекомендация:** Отключить autoindex/directory listing; выдавать файлы только через авторизованный контроллер с allowlist.

---

## 15. Подделка автора отзыва: author берётся из тела запроса
- **Критичность:** MEDIUM
- **Категория:** Broken Access Control / Data Integrity
- **Доказательства:**
  ```
  const user = security.authenticatedUsers.from(req); challengeUtils.solveIf(challenges.forgedReviewChallenge, () => user?.data?.email !== req.body.author); await reviewsCollection.insert({ product: req.params.id, message: req.body.message, author: req.body.author, ... }) — author записывается из req.body без сверки с сессией.
  ```
- **Рекомендация:** Устанавливать author из аутентифицированной сессии; игнорировать/отклонять author из тела; добавить целостные тесты.

---

## 16. Open Redirect: allowlist проверяется через url.includes вместо точного совпадения
- **Критичность:** MEDIUM
- **Категория:** Open Redirect
- **Доказательства:**
  ```
  isRedirectAllowed: allowed = allowed || url.includes(allowedUrl) — подстрока, а не префикс/origin. performRedirect: if (security.isRedirectAllowed(toUrl)) { ... res.redirect(toUrl) }. Внутренняя проверка isUnintendedRedirect использует startsWith, то есть расходится с фактической проверкой допуска. Попытка GET /redirect?to=http://evil.example/?x=https://github.com/juice-shop/juice-shop привела к исходящему запросу клиента на evil.example (DNS не разрешился в тестовой сети).
  ```
- **Рекомендация:** Сравнивать точный origin/hostname (new URL(toUrl).origin === allowedOrigin) или использовать ключ из allowlist вместо сырого URL; запретить userinfo, кастомные схемы и редирект на произвольный Location.

---

## 17. CORS: Access-Control-Allow-Origin: * на API-ответах
- **Критичность:** MEDIUM
- **Категория:** Security Misconfiguration
- **Доказательства:**
  ```
  Фактические заголовки ответа: 'Access-Control-Allow-Origin: *', 'X-Content-Type-Options: nosniff', 'X-Frame-Options: SAMEORIGIN', 'Feature-Policy: payment self', 'X-Recruiting: /#/jobs'.
  ```
- **Рекомендация:** Заменить wildcard на точный allowlist origin, не комбинировать '*' с credentials; проверить, отдаются ли приватные ресурсы с CORS-разрешением.

---

## 18. Небезопасная конфигурация: отключён safetyMode
- **Критичность:** MEDIUM
- **Категория:** Security Misconfiguration
- **Доказательства:**
  ```
  challenges:\n  safetyMode: disabled
  ```
- **Рекомендация:** Не разворачивать unsafe.yml вне изолированного учебного стенда; включить safetyMode; проверять активный профиль запуска (lib/startup/validateConfig.ts).

---

## 19. Хардкод HMAC-ключа и предсказуемая генерация купонов
- **Критичность:** MEDIUM
- **Категория:** Hardcoded Secret / Business Logic
- **Доказательства:**
  ```
  export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex'); generateCoupon: const coupon = utils.toMMMYY(date) + '-' + discount; return z85.encode(coupon); discountFromCoupon валидирует только совпадение текущего месяца/года и формата /(JAN|...)[0-9]{2}-[0-9]{2}/.
  ```
- **Рекомендация:** Вынести ключи в secret manager; подписывать купоны серверным секретом с привязкой к пользователю и одноразовостью; хранить выданные купоны и их лимиты на сервере.

---

## 20. Возможное наличие секретного материала в ctf.key
- **Критичность:** MEDIUM
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  В выводе list_files указан файл /app/juice-shop/ctf.key. Содержимое, назначение, права доступа и доступность извне НЕ проверялись.
  ```
- **Рекомендация:** Проверить содержимое и использование файла; при наличии секретов удалить из репозитория, ротировать, добавить в .gitignore, выполнить секрет-сканирование истории.

---

## 21. Supply chain: небезопасные (mutable) теги GitHub Actions
- **Критичность:** MEDIUM
- **Категория:** Supply Chain
- **Доказательства:**
  ```
  Semgrep правило github-actions-mutable-action-tag (WARNING, 7 срабатываний): шаги ссылаются на теги/ветки вместо фиксированного commit SHA. Тела сниппетов недоступны ('requires login').
  ```
- **Рекомендация:** Запинить экшены на полный commit SHA; включить Dependabot/Renovate для обновления пинов.

---

## 22. Harcoded учётные данные в коде фронтенда
- **Критичность:** MEDIUM
- **Категория:** Hardcoded Secret
- **Доказательства:**
  ```
  Semgrep njsscan generic.hardcoded_secrets.node_password (ERROR) и node_username (WARNING) — в т.ч. login.component.ts:63 помечен как hardcoded password в plain text. Тела сниппетов недоступны ('requires login').
  ```
- **Рекомендация:** У убрать реальные учётные данные из клиентского кода; для демо-доступа использовать явно помеченные тестовые аккаунты, не совпадающие с реальными; добавить секрет-сканирование.

---

## 23. Отсутствие Content-Security-Policy
- **Критичность:** MEDIUM
- **Категория:** Security Headers
- **Доказательства:**
  ```
  check_security_headers: [MISSING] CSP при status=200.
  ```
- **Рекомендация:** Внедрить CSP (default-src 'self', запрет unsafe-inline/unsafe-eval, nonce/hash для скриптов), начать с report-only.

---

## 24. Недостаточная зрелость npm-конфигурации: отсутствует min-release-age
- **Критичность:** LOW
- **Категория:** Supply Chain
- **Доказательства:**
  ```
  Semgrep правило npm-missing-minimum-release-age (MEDIUM): в .npmrc не задан min-release-age, что позволяет разрешать только что опубликованные (в т.ч. вредоносные) версии пакетов.
  ```
- **Рекомендация:** Добавить min-release-age = 7 в .npmrc, зафиксировать lockfile и включить provenance/SBOM-проверки.

---

## 25. Слабый генератор случайных чисел (Math.random / pseudoRandomBytes)
- **Критичность:** LOW
- **Категория:** Cryptographic Failures
- **Доказательства:**
  ```
  Semgrep правило crypto_node.node_insecure_random_generator (WARNING, 7 срабатываний): crypto.pseudoRandomBytes()/Math.random() — криптографически слабый ГПСЧ.
  ```
- **Рекомендация:** Для security-значимых значений использовать crypto.randomBytes / crypto.getRandomValues; проверить, что ГПСЧ не используется для токенов, сброса пароля и купонов.

---

## 26. Непостоянное (timing) сравнение строк во фронтенде
- **Критичность:** LOW
- **Категория:** Cryptographic Failures
- **Доказательства:**
  ```
  Semgrep правило crypto.timing_attack_node.node_timing_attack (WARNING, 3 срабатывания): сравнения '===' / '==' строк.
  ```
- **Рекомендация:** Секретные значения сравнивать на сервере через crypto.timingSafeEqual; клиентские проверки формы не являются защитой.

---

## 27. Отсутствие Referrer-Policy
- **Критичность:** LOW
- **Категория:** Security Headers
- **Доказательства:**
  ```
  check_security_headers: [MISSING] Referrer-Policy.
  ```
- **Рекомендация:** Добавить Referrer-Policy: strict-origin-when-cross-origin или no-referrer.

---

## 28. Отсутствие Permissions-Policy
- **Критичность:** LOW
- **Категория:** Security Headers
- **Доказательства:**
  ```
  check_security_headers: [MISSING] Permissions-Policy (при наличии только Feature-Policy: payment 'self').
  ```
- **Рекомендация:** Добавить Permissions-Policy с минимально необходимыми разрешениями (camera, microphone, geolocation и т.д.).

---

## 29. Отсутствие HSTS (требует проверки HTTPS)
- **Критичность:** LOW
- **Категория:** Security Headers
- **Доказательства:**
  ```
  check_security_headers: [MISSING] Strict-Transport-Security на HTTP-эндпоинте.
  ```
- **Рекомендация:** При использовании HTTPS добавить Strict-Transport-Security: max-age=31536000; includeSubDomains.

---

## 30. Избыточное раскрытие информации в страницах ошибок (стек, версия фреймворка)
- **Критичность:** LOW
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  Тело 500-го ответа: '<h1>OWASP Juice Shop (Express ^4.22.1)</h1><h2><em>500</em> Error: SQLITE_ERROR: near "UNION": syntax error</h2>' и блок #stacktrace.
  ```
- **Рекомендация:** Отключить show-error-details в production, возвращать общие сообщения, логировать детали на сервере; версия Express/фреймворка не должна публиковаться.

---

## 31. HTTP 500 при добавлении позиции корзины (обработка ошибок)
- **Критичность:** LOW
- **Категория:** Error Handling
- **Доказательства:**
  ```
  test_negative_quantity вернул: 'add status 500' с HTML-страницей ошибки (без деталей). Причина — запрос без корректной аутентификации/корзины, а не подтверждённая логическая уязвимость.
  ```
- **Рекомендация:** Воспроизвести с валидной тестовой корзиной и токеном, затем повторять проверку отрицательного quantity; убедиться, что 500 не раскрывает стек.

---

## 32. Отрицательный результат проверки stored XSS / подделки отзыва инструментом
- **Критичность:** LOW
- **Категория:** XSS (не подтверждено)
- **Доказательства:**
  ```
  test_forged_review_xss: status=201, forged_ok=False, xss_ok=False.
  ```
- **Рекомендация:** Проверить санитизацию message при выводе (showProductReviews) и рендеринге во фронтенде; проверить в браузере (headless) исполнение payload; учесть отсутствие CSP.

---

## 33. Отрицательный результат проверки XXE на /file-upload
- **Критичность:** LOW
- **Категория:** XXE (не подтверждено динамически)
- **Доказательства:**
  ```
  test_xxe_upload: для file:///etc/hostname, file:///etc/passwd, file:///c:/windows/win.ini получен status=410 'B2B customer complaints via file upload have been deprecated for security reasons'; xxe_confirmed=false.
  ```
- **Рекомендация:** Найти иные пути разбора XML (complaints/файловые эндпоинты, интеграции) или подтвердить на версии без deprecation; в любом случае устранить небезопасную конфигурацию парсера в lib/xml.ts.

---

## 34. security.txt опубликован и корректно заполнен
- **Критичность:** LOW
- **Категория:** Informational / Security Policy
- **Доказательства:**
  ```
  test_security_txt: Contact: mailto:donotreply@owasp-juice.shop; Encryption: https://keybase.io/bkimminich/pgp_keys.asc?fingerprint=19c01cb7157e4645e9e2c863062a85a8cbfbdcda; Acknowledgements: /#/score-board; Preferred-languages: en, ar, az, ...; Hiring: /#/jobs; Csaf: http://localhost:3000/.well-known/csaf/provider-metadata.json; Expires: Sun, 28 Nov 2027 18:13:17 GMT.
  ```
- **Рекомендация:** Поддерживать Contact/Expires в актуальном состоянии; заменить абсолютный localhost в поле Csaf на публичный хост.

---

## 35. Cookies с флагами безопасности не установлены (нет сессионных cookies)
- **Критичность:** LOW
- **Категория:** Session Management
- **Доказательства:**
  ```
  check_cookie_flags: 'cookies не установлены'. Приложение использует Bearer JWT в заголовке/куке 'token' (lib/insecurity.ts: res.cookie('token', token) — без явных httpOnly/secure/sameSite в этом вызове).
  ```
- **Рекомендация:** Если токен хранится в cookie — установить HttpOnly, Secure, SameSite=Lax/Strict; иначе явно задокументировать, что токен хранится в localStorage (риск кражи при XSS).

---

## 36. Ограничения аудита: RAG-база знаний не проиндексирована
- **Критичность:** LOW
- **Категория:** Methodology / Limitation
- **Доказательства:**
  ```
  Ответ инструмента: 'Ошибка: База знаний RAG еще не проиндексирована. Запустите скрипт индексации.'
  ```
- **Рекомендация:** Проиндексировать базу знаний и повторить проход с RAG-подсказками по челленджам/CVE; дополнительно запустить ZAP full-scan и Nuclei с полным набором шаблонов.

---

## 37. Ложноположительные/нерелевантные срабатывания SAST в учебных и тестовых файлах
- **Критичность:** LOW
- **Категория:** Analysis Note
- **Доказательства:**
  ```
  Semgrep: express-sequelize-injection (ERROR) в codefixes/*.ts и aws-subnet-has-public-ip-address / insecure-load-balancer-tls-version (WARNING) в codefixes/*.tf. Эти файлы — варианты ответов coding-challenge заданий, а не исполняемый код приложения.
  ```
- **Рекомендация:** Исключить каталог data/static/codefixes/** и *.spec.ts из SAST-пайплайна (или маркировать как учебные артефакты), чтобы не завышать число находок.

---
