# 🛡️ Отчет о проверке безопасности
**Дата генерации:** 2026-11-28T18:08:21.410269Z
**Всего находок:** 29

---

## 1. SQL-инъекция в searchProducts через подстановку пользовательского ввода в SQL-запрос
- **Критичность:** CRITICAL
- **Категория:** sql_injection
- **Доказательства:**
  ```
  В коде формируется SQL-запрос через шаблонную строку с прямой подстановкой переменной criteria, полученной из req.query.q: models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`).
  ```
- **Рекомендация:** Использовать параметризованный запрос Sequelize (replacements/bind) или ORM-методы, не подставляя req.query.q напрямую в SQL-строку.

---

## 2. Жёстко зашитный приватный RSA-ключ (подпись JWT)
- **Критичность:** CRITICAL
- **Категория:** hardcoded_secret
- **Доказательства:**
  ```
  В файле /app/juice-shop/lib/insecurity.ts объявлена константа privateKey со значением PEM-блока '-----BEGIN RSA PRIVATE KEY----- ... -----END RSA PRIVATE KEY-----' (само значение ключа намеренно не раскрывается в отчёте). Тот же файл использует её в authorize(): jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' }), а verification идёт по publicKey из encryptionkeys/jwt.pub.
  ```
- **Рекомендация:** Удалить ключ из исходного кода, хранить в защищённом хранилище секретов (env/vault), сгенерировать и ротировать новую ключевую пару, ограничить доступ к encryptionkeys/.

---

## 3. IDOR в dataExport: выбор memories по произвольному UserId из тела запроса
- **Критичность:** HIGH
- **Категория:** idor
- **Доказательства:**
  ```
  memories = await MemoryModel.findAll({ where: { UserId: req.body.UserId } }) — при этом аутентифицированный пользователь определяется отдельно (loggedInUser = security.authenticatedUsers.get(...)) и используется только для username/email.
  ```
- **Рекомендация:** Использовать только loggedInUser.data.id для выборки memories либо явно проверять совпадение req.body.UserId с идентификатором текущей сессии.

---

## 4. SSRF в profileImageUrlUpload: fetch по произвольному URL из тела запроса
- **Критичность:** HIGH
- **Категория:** ssrf
- **Доказательства:**
  ```
  const url = req.body.imageUrl; ... const response = await fetch(url). В коде присутствует только детект злоупотребления (req.app.locals.abused_ssrf_bug при совпадении с путь solve/challenges/server-side), но не блокировка. При ошибке загрузки URL сохраняется в профиль как есть: await user?.update({ profileImage: url }).
  ```
- **Рекомендация:** Валидировать URL: разрешить только http/https и публичные хосты, заблокировать localhost/private/link-local адреса, использовать allowlist и сетевые egress-ограничения; не сохранять непроверенный URL в профиль.

---

## 5. Обход оплаты при апгрейде до Deluxe при отсутствии кошелька
- **Критичность:** HIGH
- **Категория:** business_logic_bypass
- **Доказательства:**
  ```
  if ((wallet != null) && wallet.balance < 49) { res.status(400)... return } else { await WalletModel.decrement({ balance: 49 }, { where: { UserId: req.body.UserId } }) } — при wallet == null выполняется ветка else, decrement не затрагивает ни одну запись, но выполнение продолжается к user.update({ role: security.roles.deluxe, deluxeToken: security.deluxeToken(user.email) }).
  ```
- **Рекомендация:** Явно проверять существование кошелька и достаточность баланса до изменения роли; при wallet == null возвращать 400 и прерывать обработку; списание и смену роли выполнять в одной транзакции.

---

## 6. Потенциальный sandbox escape / RCE в b2bOrder (vm.runInContext + notevil safeEval)
- **Критичность:** HIGH
- **Категория:** code_injection_rce
- **Доказательства:**
  ```
  const orderLinesData = body.orderLinesData || ''; const sandbox = { safeEval, orderLinesData }; vm.createContext(sandbox); vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
  ```
- **Рекомендация:** Не выполнять пользовательский ввод через eval/vm; использовать безопасный парсер/валидатор структуры данных; при необходимости — сильная изоляция (отдельный процесс/контейнер), отключение опасных API и жёсткие лимиты ресурсов.

---

## 7. Потенциальный path traversal в serveKeyFiles (раздача JWT-ключей)
- **Критичность:** HIGH
- **Категория:** path_traversal
- **Доказательства:**
  ```
  const file = params.file; if (!file.includes('/')) { res.sendFile(path.resolve('encryptionkeys/', file)) } else { res.status(403) ... }
  ```
- **Рекомендация:** После path.resolve проверять через path.relative, что путь не выходит за пределы encryptionkeys/; использовать строгий allowlist имён файлов (например, *.pub).

---

## 8. Потенциальный path traversal в serveLogFiles
- **Критичность:** HIGH
- **Категория:** path_traversal
- **Доказательства:**
  ```
  const file = params.file; if (!file.includes('/')) { res.sendFile(path.resolve('logs/', file)) } else { res.status(403) ... }
  ```
- **Рекомендация:** Канонизировать путь и проверять принадлежность к logs/; ограничить набор раздаваемых файлов; оценить необходимость публичной раздачи логов вообще.

---

## 9. Потенциальный path traversal в servePublicFiles (каталог /ftp/)
- **Критичность:** HIGH
- **Категория:** path_traversal
- **Доказательства:**
  ```
  if (!file.includes('/')) { verify(...) } ... if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) { file = security.cutOffPoisonNullByte(file); ... res.sendFile(path.resolve('ftp/', file)) }
  ```
- **Рекомендация:** Канонизировать путь и проверять префикс каталога ftp/; строгий allowlist имён; убрать чувствительные файлы из раздаваемого каталога.

---

## 10. Обход allowlist расширений через null byte в servePublicFiles (проверка до санитизации)
- **Критичность:** HIGH
- **Категория:** null_byte_poisoning
- **Доказательства:**
  ```
  Порядок операций: endsWithAllowlistedFileType(file) вызывается ДО security.cutOffPoisonNullByte(file). Реализация cutOffPoisonNullByte найдена в lib/insecurity.ts:43-49: при наличии '%00' строка обрезается до этой позиции. Таким образом проверка расширения выполняется над строкой вида 'eastere.gg%00.md', а к res.sendFile передаётся уже 'eastere.gg'.
  ```
- **Рекомендация:** Сначала полностью санитизировать и канонизировать имя файла, затем проверять расширение; явно отклонять null-байты и управляющие символы.

---

## 11. GitHub Actions: curl/wget pipe to shell в CI
- **Критичность:** HIGH
- **Категория:** insecure_installation
- **Доказательства:**
  ```
  Semgrep: check_id=yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell, path=/app/juice-shop/.github/workflows/ci.yml, line=359, severity=ERROR. Snippet в выводе недоступен ('requires login'), точная команда не видна.
  ```
- **Рекомендация:** Скачивать скрипт в файл, проверять контрольную сумму/подпись и только затем выполнять; предпочитать верифицированные actions/пакеты.

---

## 12. Дублирующая находка: жёстко зашитный приватный RSA-ключ
- **Критичность:** HIGH
- **Категория:** hardcoded_secret
- **Доказательства:**
  ```
  В выводе read_file для /app/juice-shop/lib/insecurity.ts присутствует константа privateKey с PEM-блоком '-----BEGIN RSA PRIVATE KEY----- ... -----END RSA PRIVATE KEY-----' (значение намеренно не раскрывается).
  ```
- **Рекомендация:** Удалить ключ из исходного кода, хранить в защищённом хранилище секретов, выполнить ротацию ключевой пары и проверить все места использования (authorize, deluxeToken).

---

## 13. Возможный open redirect в performRedirect (allowlist через includes)
- **Критичность:** MEDIUM
- **Категория:** open_redirect
- **Доказательства:**
  ```
  routes/redirect.ts: const toUrl = query.to; if (security.isRedirectAllowed(toUrl)) { ... res.redirect(toUrl) }. Реализация найдена: isRedirectAllowed выполняет allowed = allowed || url.includes(allowedUrl) по списку redirectAllowlist (8 URL, включая крипто-адреса).
  ```
- **Рекомендация:** Парсить URL и сравнивать протокол, host и путь со строгим allowlistом (точное совпадение), либо использовать косвенные ссылки (ID из списка) вместо прямого redirect по пользовательскому URL.

---

## 14. Возможный IDOR / отсутствие привязки к текущему пользователю в upgradeToDeluxe
- **Критичность:** MEDIUM
- **Категория:** broken_access_control
- **Доказательства:**
  ```
  const user = await UserModel.findOne({ where: { id: req.body.UserId, role: security.roles.customer } }) — UserId берётся из тела запроса; в обработчике нет явной проверки совпадения с аутентифицированным пользователем.
  ```
- **Рекомендация:** Проверить маршрутизацию: применять appendUserId()/updateAuthenticatedUsers() либо брать пользователя исключительно из аутентификационного контекста.

---

## 15. Подделка автора отзыва в createProductReviews (author из тела запроса)
- **Критичность:** MEDIUM
- **Категория:** spoofing
- **Доказательства:**
  ```
  const user = security.authenticatedUsers.from(req); challengeUtils.solveIf(challenges.forgedReviewChallenge, () => user?.data?.email !== req.body.author); await reviewsCollection.insert({ product: req.params.id, message: req.body.message, author: req.body.author, ... })
  ```
- **Рекомендация:** Использовать в качестве author email текущей сессии и отклонять запрос (400/403) при несовпадении req.body.author.

---

## 16. Возможное отсутствие обязательной проверки аутентификации в createProductReviews
- **Критичность:** MEDIUM
- **Категория:** broken_access_control
- **Доказательства:**
  ```
  const user = security.authenticatedUsers.from(req) вызывается, но в теле обработчика нет проверки user на undefined перед reviewsCollection.insert(...).
  ```
- **Рекомендация:** Явно проверять наличие аутентифицированного пользователя в обработчике и возвращать 401 при его отсутствии; убедиться, что маршрут закрыт security.isAuthorized().

---

## 17. Возможный stored XSS через загрузку SVG в profileImageUrlUpload
- **Критичность:** MEDIUM
- **Категория:** xss
- **Доказательства:**
  ```
  const ext = ['jpg','jpeg','png','svg','gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? ... : 'jpg'; fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`)
  ```
- **Рекомендация:** Исключить SVG из разрешённых типов или очищать его (DOMPurify/SVG-санитайзер) и отдавать с Content-Disposition: attachment и строгой CSP.

---

## 18. Hardcoded Ethereum mnemonic в маршруте checkKeys
- **Критичность:** MEDIUM
- **Категория:** hardcoded_secret
- **Доказательства:**
  ```
  const mnemonic = 'purpose betray marriage blame crunch monitor spin slide donate sport lift clutch'; const mnemonicWallet = HDNodeWallet.fromPhrase(mnemonic); const privateKey = mnemonicWallet.privateKey — далее сравнение req.body.privateKey === privateKey.
  ```
- **Рекомендация:** Убрать seed-фразу из кода в защищённое хранилище, вывести ключи из артефактов сборки, унифицировать ответы эндпоинта, чтобы исключить oracle-поведение.

---

## 19. Предсказуемые continue code в restoreProgress из-за захардкоженного salt
- **Критичность:** MEDIUM
- **Категория:** weak_crypto
- **Доказательства:**
  ```
  new Hashids('this is my salt', 60, hashidsAlphabet); new Hashids('this is the salt for findIt challenges', ...); new Hashids('yet another salt for the fixIt challenges', ...) — далее ids = hashids.decode(continueCode) и challengeUtils.solve(challenge, true) для каждого попавшегося id.
  ```
- **Рекомендация:** Использовать подписанные серверным секретом токены (HMAC/JWT) с привязкой к пользователю и проверкой целостности; не хранить salt в коде.

---

## 20. GitHub Actions: mutable tag/branch reference в CI
- **Критичность:** MEDIUM
- **Категория:** supply_chain
- **Доказательства:**
  ```
  Semgrep: check_id=github-actions-mutable-action-tag, path=.github/workflows/ci.yml, line=188, severity=WARNING. Snippet недоступен ('requires login').
  ```
- **Рекомендация:** Зафиксировать actions по commit SHA и обновлять через Dependabot/Renovate.

---

## 21. GitHub Actions: mutable tag/branch reference в CodeQL workflow
- **Критичность:** MEDIUM
- **Категория:** supply_chain
- **Доказательства:**
  ```
  Semgrep: check_id=github-actions-mutable-action-tag, path=.github/workflows/codeql-analysis.yml, line=23, severity=WARNING. Snippet недоступен ('requires login').
  ```
- **Рекомендация:** Зафиксировать actions по commit SHA и обновлять через Dependabot/Renovate.

---

## 22. GitHub Actions: mutable tag/branch reference в CodeQL workflow (вторая позиция)
- **Критичность:** MEDIUM
- **Категория:** supply_chain
- **Доказательства:**
  ```
  Semgrep: check_id=github-actions-mutable-action-tag, path=.github/workflows/codeql-analysis.yml, line=34, severity=WARNING. Snippet недоступен ('requires login').
  ```
- **Рекомендация:** Зафиксировать actions по commit SHA и обновлять через Dependabot/Renovate.

---

## 23. Сохранённая находка без деталей (id=1cae5c11) — артефакт инструмента сохранения
- **Критичность:** MEDIUM
- **Категория:** unknown
- **Доказательства:**
  ```
  Инструмент вернул только 'находка сохранена, id=1cae5c11' без описания уязвимости и подтверждающих данных.
  ```
- **Рекомендация:** Считать дубликатом находки по security.txt (id=1cae5c11); при необходимости получить детали из /app/reports/findings.json.

---

## 24. security.txt содержит placeholder вместо реальных контактов (нет Contact/Expires)
- **Критичность:** LOW
- **Категория:** Security Misconfiguration / Informational
- **Доказательства:**
  ```
  Файл /app/juice-shop/.well-known/security.txt прочитан через read_file: размер 73 байта, 1 строка, содержимое 'this is a placeholder and the security.txt will be delivered via a route'. Обязательные поля Contact: и Expires: отсутствуют.
  ```
- **Рекомендация:** Заменить placeholder на валидный security.txt по RFC 9116 с Contact: и Expires:, либо убедиться, что маршрут, отдающий файл в рантайме, смонтирован и возвращает корректное содержимое.

---

## 25. Возможное наличие секрета в файле ctf.key
- **Критичность:** LOW
- **Категория:** secret_exposure
- **Доказательства:**
  ```
  Файл ctf.key присутствует в листинге каталога. Прямое чтение инструментом отклонено ('чтение файла запрещено'), содержимое не получено.
  ```
- **Рекомендация:** Проверить содержимое и доступность файла в рантайме (не раздаётся ли веб-сервером); при наличии секрета удалить из артефакта и ротировать.

---

## 26. Возможное наличие npm-токенов в .npmrc
- **Критичность:** LOW
- **Категория:** secret_exposure
- **Доказательства:**
  ```
  Файлы присутствуют в листинге; чтение по расширению отклонено инструментом ('файлы данного расширения не подходят для чтения'). Semgrep по этим файлам сообщил только npm-missing-minimum-release-age (MEDIUM) — отсутствие min-release-age, а не токен.
  ```
- **Рекомендация:** Проверить .npmrc на _authToken/_password; вынести креды в env; добавить min-release-age = 7 в .npmrc.

---

## 27. Возможное наличие секретов и небезопасных флагов в конфигурационных YAML
- **Критичность:** LOW
- **Категория:** secret_exposure
- **Доказательства:**
  ```
  Каталог config/ с 14 YAML-профилями виден в листинге; содержимое файлов в результатах инструментов отсутствует.
  ```
- **Рекомендация:** Ревизия всех профилей: секреты вынести в переменные окружения/хранилище, убедиться, что в проде не активен unsafe-профиль, ограничить доступ к конфигурациям.

---

## 28. Возможное наличие секретов в Terraform-файлах
- **Критичность:** LOW
- **Категория:** secret_exposure
- **Доказательства:**
  ```
  Файлы инфраструктуры присутствуют в листинге; содержимое не читалось. Semgrep отдельно нашёл однотипные находки по IaC только в учебных codefix-файлах (iacLeakedKeyChallenge_*.tf): aws-subnet-has-public-ip-address и insecure-load-balancer-tls-version.
  ```
- **Рекомендация:** Проверить .tf на hardcoded креды, использовать переменные без значений/secret-хранилище, state хранить в защищённом бэкенде; для реального IaC — enforce TLS 1.2+ и отсутствие публичных IP.

---

## 29. Возможное раскрытие модели угроз (threat-model.json)
- **Критичность:** LOW
- **Категория:** information_disclosure
- **Доказательства:**
  ```
  Файл threat-model.json присутствует в корне проекта; содержимое не читалось и его доступность через веб-сервер не проверялась.
  ```
- **Рекомендация:** Убедиться, что threat-model.json (и аналогичные SECURITY.md/SOLUTIONS.md) не раздаётся веб-сервером и не попадает в публичный артефакт сборки.

---
