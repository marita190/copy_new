# 🛡️ Отчет о проверке безопасности
**Дата генерации:** 2026-11-28T19:21:23.214652Z
**Всего находок:** 54

---

## 1. SQL-инъекция в поиске товаров (searchProducts)
- **Критичность:** CRITICAL
- **Категория:** SQL Injection
- **Доказательства:**
  ```
  models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`) — criteria = req.query.q, только обрезка до 200 символов, без параметризации.
  ```
- **Рекомендация:** Использовать replacements/bind параметры Sequelize или ORM-фильтры (Op.like).

---

## 2. SQL-инъекция в маршруте логина
- **Критичность:** CRITICAL
- **Категория:** SQL Injection
- **Доказательства:**
  ```
  models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`) — email из тела запроса конкатенируется в SQL без экранирования, что позволяет обойти проверку пароля (' OR 1=1--).
  ```
- **Рекомендация:** Параметризованные запросы / UserModel.findOne({where}); не собирать SQL из пользовательского ввода.

---

## 3. В исходном коде зашит приватный RSA-ключ (подпись JWT)
- **Критичность:** CRITICAL
- **Категория:** Hardcoded Secret / Cryptographic Issues
- **Доказательства:**
  ```
  const privateKey = '-----BEGIN RSA PRIVATE KEY-----...-----END RSA PRIVATE KEY-----' используется в authorize() = jwt.sign(user, privateKey, {algorithm:'RS256'}). Публичный ключ лежит рядом в encryptionkeys/jwt.pub и раздаётся листингом /encryptionkeys. Любой, кто имеет доступ к коду, может выпускать валидные токены любого пользователя/роли.
  ```
- **Рекомендация:** Убрать ключ из репозитория, хранить в secret-хранилище, ротировать пару ключей, добавить .gitignore/scanning для ключей.

---

## 4. curl | sh в GitHub Actions (установка Heroku CLI)
- **Критичность:** HIGH
- **Категория:** CI/CD Supply Chain
- **Доказательства:**
  ```
  - name: "Install Heroku CLI"\n  run: curl https://cli-assets.heroku.com/install.sh | sh — вывод удалённого скрипта выполняется в shell без проверки целостности; job имеет доступ к secrets.HEROKU_API_KEY, DOCKERHUB_TOKEN.
  ```
- **Рекомендация:** Фиксировать версию CLI из доверенного источника, проверять контрольную сумму/подпись, либо использовать готовый образ/экшен по SHA.

---

## 5. XXE: парсер XML с подстановкой сущностей и доступом к ФС хоста
- **Критичность:** HIGH
- **Категория:** XXE
- **Доказательства:**
  ```
  option = XML_PARSE_NOENT | XML_PARSE_DTDLOAD | ... плюс xmlRegisterFsInputProviders() с комментарием 'Grants the WASM sandbox host filesystem access so external entities like file:///etc/passwd resolve'. В test/files присутствуют xxeForLinux.xml/xxeBillionLaughs.xml как штатные эксплойты.
  ```
- **Рекомендация:** Отключить NOENT/DTDLOAD и внешние сущности, не регистрировать FS-провайдеры, ограничить размер/глубину документа.

---

## 6. Динамическое выполнение пользовательского ввода в b2b-заказе (RCE-риск)
- **Критичность:** HIGH
- **Категория:** Code Injection / RCE
- **Доказательства:**
  ```
  vm.runInContext('safeEval(orderLinesData)', sandbox, {timeout:2000}) — ввод из body.orderLinesData исполняется как JS. notevil + vm снижают риск, но vm не является границей безопасности; обход notevil динамически не проверялся (эндпоинт требует isAuthorized()).
  ```
- **Рекомендация:** Полностью отказаться от eval: парсить orderLinesData как JSON/CSV со схемой валидации.

---

## 7. SSRF: сервер загружает произвольный URL из imageUrl
- **Критичность:** HIGH
- **Категория:** SSRF
- **Доказательства:**
  ```
  const url = req.body.imageUrl; ... const response = await fetch(url) — нет проверки схемы/хоста/IP/редиректов. Расширение берётся из suffix URL и подставляется в имя файла записи. При ошибке URL сохраняется в profileImage как есть (дальнейшая SSRF/инъекция в рендер).
  ```
- **Рекомендация:** Allowlist схем http/https, блокировка приватных/loopback-диапазонов и metadata-endpoint, запрет редиректов, лимит размера, whitelist хостов.

---

## 8. Обход allowlist расширений через null byte в /ftp/:file
- **Критичность:** HIGH
- **Категория:** Improper Input Validation / Information Disclosure
- **Доказательства:**
  ```
  Проверка endsWithAllowlistedFileType(file) выполняется ДО file = security.cutOffPoisonNullByte(file); далее res.sendFile(path.resolve('ftp/', file)). В коде прямо проверяются 'package.json.bak', 'coupons_2013.md.bak', 'suspicious_errors.yml', 'eastere.gg' как штатно доступные после отсечения — т.е. обход allowlist работает.
  ```
- **Рекомендация:** Сначала канонализировать имя (удалять %00), затем проверять расширение; использовать path.basename + containment/realpath-проверку.

---

## 9. Захардкоженная мнемоническая фраза Ethereum
- **Критичность:** HIGH
- **Категория:** Hardcoded Secret
- **Доказательства:**
  ```
  const mnemonic = 'purpose betray marriage blame crunch monitor spin slide donate sport lift clutch' → HDNodeWallet.fromPhrase(mnemonic) даёт приватный ключ; эндпоинт без авторизации и с прямым сравнением req.body.privateKey === privateKey (oracle).
  ```
- **Рекомендация:** Убрать мнемонику из кода, использовать secret-хранилище, убрать сравнение «в лоб» / oracle-ответы.

---

## 10. MD5 для хеширования паролей и захардкоженный HMAC-ключ
- **Критичность:** HIGH
- **Категория:** Cryptographic Issues
- **Доказательства:**
  ```
  hash = crypto.createHash('md5') (используется для паролей в login.ts и для deluxeToken/order-номеров); hmac = crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj') — ключ в открытом коде; deluxeToken() дополнительно подписывается приватным RSA-ключом из исходников.
  ```
- **Рекомендация:** bcrypt/argon2 для паролей, секреты HMAC — из env, ротация ключей.

---

## 11. Потенциальный IDOR/BAC в истории заказов и статусе доставки
- **Критичность:** HIGH
- **Категория:** Broken Access Control
- **Доказательства:**
  ```
  allOrders и toggleDeliveryStatus защищены только security.isAccounting() (роль из JWT), а GET /rest/order-history зарегистрирован БЕЗ security.isAuthorized() и без appendUserId — реализация routes/orderHistory.ts динамически не проверялась, поэтому факт IDOR не доказан.
  ```
- **Рекомендация:** Проверить привязку заказов к текущему пользователю в orderHistory.ts; добавить isAuthorized() и серверную проверку владельца.

---

## 12. Потенциальные уязвимости в маршрутах загрузки файлов (ZIP/XML/YAML)
- **Критичность:** HIGH
- **Категория:** File Upload / XXE / DoS
- **Доказательства:**
  ```
  routes/fileUpload.ts не читался; в test/files есть zip-bomb/passwordProtected.zip, xxeBillionLaughs.xml, yamlBomb.yml — косвенно указывает на существующие векторы. Динамические проверки на работающем стенде не выполнялись.
  ```
- **Рекомендация:** Проверить fileUpload.ts: лимиты распаковки, безопасный парсинг XML/YAML, хранение вне web-root, антивирус/карантин.

---

## 13. GitHub Actions: изменяемые теги вместо commit SHA
- **Критичность:** MEDIUM
- **Категория:** CI/CD Supply Chain
- **Доказательства:**
  ```
  uses: github/codeql-action/init@v3, .../autobuild@v3, .../analyze@v3 и uses: coverallsapp/github-action@v2 — теги могут быть переназначены владельцем. Для сравнения: большинство остальных шагов в ci.yml уже закреплены по SHA.
  ```
- **Рекомендация:** Зафиксировать все third-party actions на полных commit SHA + Dependabot/Renovate для обновлений.

---

## 14. GitHub Actions: интерполяция ${{ github.* }} внутри run (shell injection)
- **Критичность:** MEDIUM
- **Категория:** CI/CD Injection
- **Доказательства:**
  ```
  run: if [ "${{ github.ref_name }}" = "master" ]; then ... — значение подставляется в shell-строку до выполнения. В этих workflow триггеры — push в master/develop и workflow_dispatch, поэтому контроль над ref_name у внешнего контрибьютора ограничен; Semgrep помечает как ERROR.
  ```
- **Рекомендация:** Передавать контекст через env: REF_NAME: ${{ github.ref_name }} и использовать "$REF_NAME"; добавить shellcheck-проверку workflow'ов.

---

## 15. DoS через разрастание XML-сущностей (billion laughs / quadratic blowup)
- **Критичность:** MEDIUM
- **Категория:** Denial of Service
- **Доказательства:**
  ```
  Защита — только vm timeout 2000 мс; явных лимитов на количество/размер сущностей нет. Динамическое подтверждение (замер деградации сервиса) не выполнялось.
  ```
- **Рекомендация:** Лимиты на сущности и размер, жёсткий таймаут, rate limit на /file-upload.

---

## 16. DoS через загрузку CPU в b2b-заказе (бесконечный цикл)
- **Критичность:** MEDIUM
- **Категория:** Denial of Service
- **Доказательства:**
  ```
  Таймаут 2000 мс на запрос; код отдельно обрабатывает 'Script execution timed out' и 'Infinite loop detected'. Многопоточная отправка таких запросов может деградировать event loop; количественных замеров не делалось.
  ```
- **Рекомендация:** Снизить таймаут, rate limit на /b2b/v2/orders, убрать исполнение кода.

---

## 17. Недостаточная защита от path traversal в fileServer / logfileServer / keyServer
- **Критичность:** MEDIUM
- **Категория:** Path Traversal
- **Доказательства:**
  ```
  Единственная проверка — if (!file.includes('/')). Обратный слеш, '..' без слешей и особенности path.resolve на Windows не проверялись; server.ts нормализует только дубликаты слэшей (req.url.replace(/[/]+/g,'/')). Динамическая эксплуатация не проверялась (стенд не запускался).
  ```
- **Рекомендация:** path.basename() + канонический resolve + строгая проверка, что итоговый путь внутри базового каталога.

---

## 18. Open redirect: allowlist проверяется через String.includes
- **Критичность:** MEDIUM
- **Категория:** Open Redirect
- **Доказательства:**
  ```
  isRedirectAllowed: allowed = allowed || url.includes(allowedUrl) — любой URL, содержащий разрешённую подстроку, проходит (напр. https://evil.example/?x=https://github.com/juice-shop/juice-shop) и передаётся в res.redirect(toUrl). Дополнительно allowlist содержит крипто-адреса (redirectCryptoCurrencyChallenge).
  ```
- **Рекомендация:** Парсить URL и сравнивать origin/путь точно (new URL(to).origin === allowed.origin), либо использовать маппинг ключей на серверные URL.

---

## 19. Подделка continue code: захардкоженный salt + маршрут без авторизации
- **Критичность:** MEDIUM
- **Категория:** Broken Access Control
- **Доказательства:**
  ```
  new Hashids('this is my salt', ...), 'this is the salt for findIt challenges', 'yet another salt for the fixIt challenges' — секреты в открытом коде. Маршруты app.put('/rest/continue-code*/apply/:continueCode', ...) зарегистрированы БЕЗ security.isAuthorized()/appendUserId, т.е. доступны неаутентифицированно; декодированные id напрямую помечают челленджи решёнными (challengeUtils.solve(challenge, true)).
  ```
- **Рекомендация:** Требовать аутентификацию, привязывать continue code к пользователю, использовать серверный секрет из env и подпись (HMAC) вместо Hashids с публичным salt.

---

## 20. Отсутствие привязки автора отзыва к сессии (подделка автора)
- **Критичность:** MEDIUM
- **Категория:** Broken Access Control / Data Integrity
- **Доказательства:**
  ```
  reviewsCollection.insert({ product: req.params.id, message: req.body.message, author: req.body.author, ... }) — author берётся из тела; расхождение с email аутентифицированного пользователя только засчитывает challenge (solveIf), но не блокирует запись.
  ```
- **Рекомендация:** Брать автора из сессии (user.data.email) и отклонять запрос при несовпадении; валидировать product/message.

---

## 21. Создание отзыва доступно без аутентификации
- **Критичность:** MEDIUM
- **Категория:** Broken Access Control
- **Доказательства:**
  ```
  В отличие от PATCH/POST /rest/products/reviews (security.isAuthorized()), на PUT-маршрут middleware авторизации не повешен; в обработчике user может быть undefined, запись в MongoDB выполняется.
  ```
- **Рекомендация:** Добавить security.isAuthorized() на создание отзывов.

---

## 22. Недостаточная валидация данных, записываемых в MongoDB
- **Критичность:** MEDIUM
- **Категория:** Improper Input Validation / NoSQL
- **Доказательства:**
  ```
  req.params.id, req.body.message, req.body.author передаются в insert() без схемной валидации; тип-коэрция драйвера и последующие find()-запросы (showProductReviews, dataExport) не анализировались динамически. Динамическая NoSQL-проверка на этом стенде не выполнялась.
  ```
- **Рекомендация:** Схема/валидатор (joi/zod) перед записью, строгая типизация полей, проверка на операторы-объекты в строковых полях.

---

## 23. CORS: разрешены все источники
- **Критичность:** MEDIUM
- **Категория:** Security Misconfiguration
- **Доказательства:**
  ```
  Комментарий в коде: 'Bludgeon solution for possible CORS problems: Allow everything!' — глобальный cors() без allowlist origin/credentials.
  ```
- **Рекомендация:** Строгий allowlist origin, явные методы/заголовки, аккуратность с credentials.

---

## 24. Эндпоинт /metrics доступен без аутентификации
- **Критичность:** MEDIUM
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  Маршрут зарегистрирован без security.isAuthorized()/ролевых middleware (в коде помечен vuln-line exposedMetricsChallenge); Prometheus-метрики включают пользовательские/бизнес-показатели.
  ```
- **Рекомендация:** Allowlist по сети/отдельный внутренний порт/токен; ограничить набор метрик.

---

## 25. Административные эндпоинты доступны без проверки роли
- **Критичность:** MEDIUM
- **Категория:** Broken Access Control
- **Доказательства:**
  ```
  /rest/admin/* зарегистрированы без security.isAuthorized() и без проверки роли admin. Для /api/Users стоит только isAuthorized(), который (lib/insecurity.ts) проверяет лишь валидность JWT через expressJwt — роль не проверяется, поэтому любой аутентифицированный пользователь читает список всех пользователей.
  ```
- **Рекомендация:** Разделить аутентификацию и авторизацию: middleware проверки roles.admin для /rest/admin/* и /api/Users.

---

## 26. Обход rate limiting сброса пароля через X-Forwarded-For
- **Критичность:** MEDIUM
- **Категория:** Broken Authentication / Rate Limit Bypass
- **Доказательства:**
  ```
  Ключ лимита берётся из полностью контролируемого клиентом заголовка X-Forwarded-For, поэтому лимит 100/5 мин обходится подстановкой разных значений (в коде — vuln-line resetPasswordMortyChallenge).
  ```
- **Рекомендация:** Настроить trust proxy по доверенным подсетям, ключ считать по проверяемому IP/сессии, добавить блокировки и алерты на брутфорс.

---

## 27. Открытый листинг каталогов /ftp, /support/logs, /encryptionkeys, /infrastructure, /.well-known
- **Критичность:** MEDIUM
- **Категория:** Information Disclosure / Directory Listing
- **Доказательства:**
  ```
  serveIndex(...) подключен без авторизации; для /infrastructure отдельный обработчик отдаёт содержимое .tf/.yml/Dockerfile (удаляя только комментарии vuln-code-snippet). В /ftp лежат acquisitions.md, incident-support.kdbx, *.bak, suspicious_errors.yml.
  ```
- **Рекомендация:** Отключить serveIndex для служебных каталогов, убрать из веб-корня бэкапы/ключи/логи, IaC не отдавать по HTTP.

---

## 28. Захардкоженные пароли демо-пользователей в маршруте логина
- **Критичность:** MEDIUM
- **Категория:** Hardcoded Credentials
- **Доказательства:**
  ```
  В открытом коде перечислены соответствия email→пароль для admin@, support@, mc.safesearch@, amy@, J12934@, testing@ и др. (например admin@juice-sh.op / admin123).
  ```
- **Рекомендация:** Для production — не хранить креды в коде; сменить все демо-пароли и отключить challenge-логику.

---

## 29. Потенциально небезопасный парсинг YAML (swagger.yml, codefixes .info.yml)
- **Критичность:** MEDIUM
- **Категория:** Insecure Deserialization
- **Доказательства:**
  ```
  Используется js-yaml load(). Для js-yaml v4 load() по умолчанию безопасен (без произвольных тегов), однако версия библиотеки и обработка загружаемого пользователем YAML (handleYamlUpload, test/files/yamlBomb.yml) не проверены динамически.
  ```
- **Рекомендация:** Подтвердить версию js-yaml, использовать DEFAULT_SCHEMA/SAFE_SCHEMA, лимитировать размер и глубину YAML, rate limit на /file-upload.

---

## 30. Потенциальное повышение привилегий в deluxe-подписке
- **Критичность:** MEDIUM
- **Категория:** Privilege Escalation
- **Доказательства:**
  ```
  deluxeToken(email) = HMAC(email+role, приватным ключом из исходников); логика проверки оплаты в routes/deluxe.ts не анализировалась динамически.
  ```
- **Рекомендация:** Проверить серверную валидацию оплаты; вынести ключ HMAC из кода; не строить авторизацию на клиентском токене.

---

## 31. Потенциальный обход image captcha
- **Критичность:** MEDIUM
- **Категория:** Broken Authentication
- **Доказательства:**
  ```
  verifyImageCaptcha вызывается отдельным middleware перед dataExport; реализация (одноразовость, привязка к сессии) не проверялась.
  ```
- **Рекомендация:** Одноразовость, привязка к сессии, серверная проверка состояния, срок жизни ответа.

---

## 32. Потенциальные уязвимости в загрузке изображений профиля
- **Критичность:** MEDIUM
- **Категория:** File Upload / SSRF
- **Доказательства:**
  ```
  profileImageFileUpload не читался; multer для /profile/image/file использует checkFileType, но проверка содержимого (magic bytes) не подтверждена. SSRF в profileImageUrlUpload подтверждён отдельной находкой.
  ```
- **Рекомендация:** Проверять содержимое, перекодировать изображения, хранить вне web-root, запретить SVG-исполнение.

---

## 33. Потенциальное раскрытие исходного кода через /snippets/*
- **Критичность:** MEDIUM
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  serveCodeSnippet/serveCodeFixes отдают фрагменты исходного кода и варианты исправлений; в vulnCodeSnippet.ts путь формируется из req-параметра ('./data/static/codefixes/' + key + '.info.yml') без whitelist (есть только fs.stat/regExp-ограничения на уровне getCodeChallenges). Динамическая проверка не выполнялась.
  ```
- **Рекомендация:** Whitelist challengeKey, доступ по роли, не отдавать исправления/подсказки неаутентифицированным.

---

## 34. Потенциально небезопасная интеграция чат-бота с LLM
- **Критичность:** MEDIUM
- **Категория:** SSRF / Prompt Injection
- **Доказательства:**
  ```
  LLM вызывается по http (без TLS) на localhost; routes/chat.ts и наличие системного промпта (test/server/system-prompt-extraction.unit.test.ts) указывают на риск prompt injection/SSRF. Реализация не анализировалась.
  ```
- **Рекомендация:** Allowlist llmApiUrl, HTTPS, фильтрация ввода, минимизация чувствительного контекста, изоляция инструментов LLM.

---

## 35. Локальное резервное копирование прогресса включено
- **Критичность:** MEDIUM
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  Функция restoreProgress/continueCode + localBackupEnabled; место и способ хранения бэкапа не проверялись (test/files/outdatedLocalBackup.json, validLocalBackup.json).
  ```
- **Рекомендация:** Ограничить доступ к бэкапам, шифровать, отключать в production.

---

## 36. HTML в конфигурации welcomeBanner (риск XSS при изменении конфигурации)
- **Критичность:** MEDIUM
- **Категория:** XSS
- **Доказательства:**
  ```
  Сообщение содержит HTML и рендерится фронтендом; конфигурация доступна на чтение через GET /rest/admin/application-configuration (без проверки роли — см. соответствующую находку). Динамическое исполнение в браузере не проверялось.
  ```
- **Рекомендация:** Экранировать/санитизировать вывод конфигурации, ограничить чтение конфигурации ролью admin.

---

## 37. Отсутствует Content-Security-Policy и отключён xssFilter
- **Критичность:** MEDIUM
- **Категория:** Security Misconfiguration
- **Доказательства:**
  ```
  Из helmet подключены только noSniff и frameguard; CSP не настроен, xssFilter закомментирован с комментарием '= no protection from persisted XSS via RESTful API'. Это усиливает эффект от stored XSS/HTML-инъекций в отзывах.
  ```
- **Рекомендация:** Включить строгую CSP (без unsafe-inline), X-Frame-Options/frame-ancestors, Referrer-Policy, HSTS на TLS.

---

## 38. Отключён safetyMode в конфигурации unsafe.yml
- **Критичность:** MEDIUM
- **Категория:** Security Misconfiguration
- **Доказательства:**
  ```
  challenges: safetyMode: disabled — отключает защитный режим челленджей (в т.ч. блокировку разрушительных сценариев). Активируется только при запуске с NODE_ENV=unsafe.
  ```
- **Рекомендация:** Никогда не использовать unsafe.yml в публичных/продакшен-развёртываниях; держать safetyMode включённым.

---

## 39. В CodeQL отключён security-запрос js/missing-rate-limiting
- **Критичность:** MEDIUM
- **Категория:** Security Control Bypass (CI/CD)
- **Доказательства:**
  ```
  query-filters: - exclude: id: js/missing-rate-limiting при queries: security-extended. Класс реально присутствует в проекте (см. находку об обходе rate limiting через X-Forwarded-For).
  ```
- **Рекомендация:** Убрать исключение или задокументировать компенсирующие controls; добавить отдельную проверку rate limiting.

---

## 40. Workflow на pull_request имеет право security-events: write и выполняет autobuild
- **Критичность:** MEDIUM
- **Категория:** CI/CD Privilege
- **Доказательства:**
  ```
  on: push, pull_request + permissions: security-events: write + шаг autobuild, обрабатывающий код из PR. Реальная возможность злоупотребления GITHUB_TOKEN из fork PR не проверялась (зависит от настроек репозитория).
  ```
- **Рекомендация:** Запускать анализ PR из форков в pull_request_target-изолированном виде или через отдельный job без write-прав; применять code scanning approvals.

---

## 41. Файл ctf.key в каталоге приложения
- **Критичность:** MEDIUM
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  Файл присутствует в листинге каталога; чтение запрещено инструментом (access denied), содержимое и доступность через HTTP не подтверждены. Каталог /encryptionkeys открыт листингом, но ctf.key лежит в корне приложения, а не в раздаваемом каталоге.
  ```
- **Рекомендация:** Проверить содержимое и права; не хранить ключи в корне приложения, вынести в env/secret-хранилище.

---

## 42. Слабый секрет подписи cookie
- **Критичность:** LOW
- **Категория:** Cryptographic Issues
- **Доказательства:**
  ```
  Секрет подписи cookie захардкожен и тривиально подбирается.
  ```
- **Рекомендация:** Длинный криптостойкий секрет из env/secret-хранилища, ротация.

---

## 43. Math.random()/pseudoRandomBytes в генерации идентификаторов
- **Критичность:** LOW
- **Категория:** Cryptographic Issues
- **Доказательства:**
  ```
  Semgrep/njsscan: node_insecure_random_generator в перечисленных строках. Для datacreator.ts это генерация демо-данных, а не токенов; для токенов используется JWT/RS256.
  ```
- **Рекомендация:** Для любых security-значимых значений — crypto.randomBytes; Math.random оставить только для UI/демо.

---

## 44. Небезопасное сравнение строк (timing attack) во фронтенде
- **Критичность:** LOW
- **Категория:** Cryptographic Issues
- **Доказательства:**
  ```
  Semgrep/njsscan: node_timing_attack на ===/== в компонентах Angular (совпадение паролей/повторов на клиенте).
  ```
- **Рекомендация:** Сравнения секретов выполнять только на сервере через crypto.timingSafeEqual; клиентские проверки — UX, не защита.

---

## 45. Захардкоженные тестовые учётные данные во фронтенде
- **Критичность:** LOW
- **Категория:** Hardcoded Credentials
- **Доказательства:**
  ```
  public testingUsername = 'testing@juice-sh.op'; public testingPassword = 'IamUsedForTesting' — опубликованы в клиентском бандле; Semgrep помечает node_password ERROR.
  ```
- **Рекомендация:** Не встраивать рабочие креды в клиентский код; тестовые аккаунты отключать/не создавать в публичных окружениях.

---

## 46. Потенциальное раскрытие стека вызовов через errorhandler
- **Критичность:** LOW
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  errorhandler подключается в configureApp() безусловно; в коде нет явной проверки NODE_ENV==='production' для этого middleware.
  ```
- **Рекомендация:** Подключать errorhandler только в development; в production — обработчик без стека и внутренних деталей.

---

## 47. В GitLab CI отключены тесты и DAST, часть путей исключена из SAST
- **Критичность:** LOW
- **Категория:** Security Misconfiguration (CI/CD)
- **Доказательства:**
  ```
  variables: TEST_DISABLED: 'true', DAST_DISABLED: 'true', SAST_EXCLUDED_PATHS: 'frontend/src/assets/private/**' при подключённом шаблоне Auto-DevOps.
  ```
- **Рекомендация:** Включить SAST/DAST/тесты для основных веток, пересмотреть исключения путей.

---

## 48. CodeQL игнорирует каталог data/static/codefixes
- **Критичность:** LOW
- **Категория:** Security Control Bypass (CI/CD)
- **Доказательства:**
  ```
  paths-ignore: - 'data/static/codefixes'. Именно там Semgrep нашёл уязвимые Sequelize-запросы (dbSchemaChallenge_1.ts:5, dbSchemaChallenge_3.ts:11, unionSqlInjectionChallenge_1.ts:6, unionSqlInjectionChallenge_3.ts:10) — они намеренно являются учебными «неправильными» фиксами.
  ```
- **Рекомендация:** Оставить исключение только с явным обоснованием; сканировать каталог отдельным профилем, чтобы не пропустить реальный код.

---

## 49. Возможное раскрытие секретов в CI/CD и артефактах
- **Критичность:** LOW
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  Секреты передаются в шаги, которые выполняют сторонние экшены и curl|sh; в e2e-шагах включён record: true (Cypress Cloud). Утечек в логах не наблюдалось — статический анализ.
  ```
- **Рекомендация:** Минимизировать secrets на шаг, mask-значения, отключить запись внешних сервисов из PR, аудит логов.

---

## 50. Возможное раскрытие модели угроз и внутренних деталей
- **Критичность:** LOW
- **Категория:** Information Disclosure
- **Доказательства:**
  ```
  Файлы содержат описание уязвимых мест и решений. Их доступность по HTTP не проверялась (стенд не запускался); часть каталогов (/ftp, /infrastructure) открыта листингом — см. соответствующую находку.
  ```
- **Рекомендация:** Не размещать threat-model/solutions в веб-корне; ограничить доступ к документации безопасности.

---

## 51. Terraform-файлы могут содержать чувствительные параметры инфраструктуры
- **Критичность:** LOW
- **Категория:** Information Disclosure (IaC)
- **Доказательства:**
  ```
  Семантическое чтение .tf заблокировано инструментом ('файлы данного расширения не подходят для чтения'), содержимое не анализировалось. Semgrep по ним нашёл: aws-subnet-has-public-ip-address и insecure-load-balancer-tls-version (в codefixes/iacLeakedKeyChallenge_*.tf). Важно: /infrastructure раздаётся по HTTP с отдачей содержимого .tf-файлов.
  ```
- **Рекомендация:** Проверить .tf на секреты/открытые подсети и старый TLS; не раздавать IaC по HTTP; state-файлы хранить в защищённом бэкенде.

---

## 52. Semgrep: уязвимые Sequelize-запросы в учебных codefixes
- **Критичность:** LOW
- **Категория:** SQL Injection (учебные фикстуры)
- **Доказательства:**
  ```
  Semgrep ERROR express-sequelize-injection в файлах codefixes. Это намеренные «неправильные» варианты coding-challenge; в рантайм-маршрутах они не импортируются напрямую (подача идёт через routes/vulnCodeFixes.ts).
  ```
- **Рекомендация:** Не считать продуктовыми уязвимостями; при необходимости исключить из отчётов SAST с явным обоснованием и не отдавать наружу через /snippets.

---

## 53. Semgrep: npm без min-release-age (supply chain)
- **Критичность:** LOW
- **Категория:** Supply Chain
- **Доказательства:**
  ```
  В .npmrc не задан min-release-age, поэтому свежеопубликованные (в т.ч. вредоносные) версии пакетов могут попасть в сборку.
  ```
- **Рекомендация:** Добавить min-release-age = 7, lockfile + npm ci, audit/signature verification в CI.

---

## 54. security.txt: формируется маршрутом, файл в репозитории — placeholder
- **Критичность:** LOW
- **Категория:** Security Policy / Informational
- **Доказательства:**
  ```
  Статический файл содержит только 'this is a placeholder and the security.txt will be delivered via a route'. Маршрут отдаёт securityTxt({contact: mailto:donotreply@owasp-juice.shop, encryption, acknowledgements, hiring, csaf, expires: now+1y}) из config/default.yml — т.е. Contact и Expires в ответе присутствуют. Дополнительно /ftp и /.well-known открыты листингом, а доступ к маршруту ограничен verify.accessControlChallenges().
  ```
- **Рекомендация:** Не хранить placeholder в веб-корне; формировать security.txt только маршрутом либо привести файл к RFC 9116 (Contact, Expires).

---
