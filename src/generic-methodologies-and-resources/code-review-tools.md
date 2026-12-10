# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Перевірка вихідного коду / інструменти SAST

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Рекомендації та списки інструментів

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Підводні камені під час ручної перевірки C/C++

Під час ручної перевірки **C/C++** шукайте API та шаблони, які окремо здаються безпечними, але можуть стати вразливими до експлуатації, якщо їхні результати повторно використовуються далі в потоці керування.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Порушення перевірок безпеки через буфери libc, що не підтримують повторний вхід

Деякі застарілі допоміжні засоби для роботи з мережею та рядками повертають вказівники на **статичну внутрішню область пам’яті**. Класичний приклад — `inet_ntoa()`: якщо зберегти повернутий вказівник і знову викликати функцію, другий виклик зазвичай перезапише той самий буфер.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Такий код може непомітно звести нанівець **перевірку за списком дозволених значень / на рівність** , оскільки обидва вказівники можуть посилатися на той самий кінцевий рядок. Під час перевірки вважайте ці API підозрілими, якщо повернутий вказівник:

- зберігається для подальшого порівняння
- повторно використовується в різних гілках
- використовується для ухвалення рішень щодо політик, наприклад запобігання SSRF або перевірки хостів за списками дозволених

Надавайте перевагу API, які записують дані в буфер, переданий викликачем (`inet_ntop`, `snprintf`, явне копіювання з фіксованими межами).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Перевірений ввід, повторно використаний пізніше в `system()` / під час запуску команд оболонки

Поширена помилка під час перевірки — перевірити ввід за допомогою парсера, а потім повторно використати **початковий необроблений рядок** у команді оболонки:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Розбір даних **не** робить початковий рядок безпечним. Якщо виконання доходить до `system()`, `popen()`, `execl("/bin/sh", ...)` або подібних допоміжних засобів, що використовують оболонку, метасимволи в початковому вводі все ще можуть призвести до **ін’єкції команд / віддаленого виконання коду (RCE)**.

Під час перевірки звертайте увагу на таку послідовність:

1. Ввід розбирається або нормалізується до структурованого об’єкта.
2. Рішення щодо безпеки ухвалюється на основі розібраної форми.
3. Пізніше початковий рядок передається оболонці.

Безпечніші підходи:

- взагалі не використовувати оболонку
- використовувати `execve()`/`posix_spawn()` із фіксованим масивом argv
- формувати аргумент для виконання з перевіреної канонічної форми, а не з початкового вводу

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Керування потоком виконання ядра через контрольоване користувачем джерело реєстру/конфігурації

У коді драйверів Windows **шлях до реєстру, обраний користувачем** , або подібне джерело конфігурації не повинні безпосередньо впливати на привілейований потік керування. Перевіряйте такі шаблони:

- `WdfRequestRetrieveInputBuffer` або вхідні дані IOCTL, що містять шлях до розділу реєстру
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)`, що записує дані безпосередньо в локальні змінні або змінні стеку
- отримані значення, які визначають зворотні виклики, режими роботи чи інші гілки, важливі для безпеки

Якщо зловмисник контролює шлях до ключа, він часто контролює не лише дані, а й **тип, розмір і семантику наявності/відсутності значення**. Це може перетворити сценарій «прочитати конфігурацію й вибрати зворотний виклик» на **надійний спосіб спричинити DoS** , а іноді й на **примітив для виконання коду в ядрі**.

Тривожні ознаки під час аналізу:

- абсолютні шляхи до реєстру, які приймаються з режиму користувача
- відсутність списку дозволених довірених вуликів/ключів
- відсутність суворої перевірки типу/довжини перед копіюванням у цілі числа/структури
- значення з реєстру зберігаються глобально, а згодом використовуються як покажчики на функції, селектори диспетчеризації чи прапорці можливостей

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Підводні камені обробки шляхів у Windows, на які варто звернути увагу

Під час аналізу програм у режимі користувача для Windows окремо перевіряйте:<sup>[[1]](#references)[[2]](#references)</sup>

- проблеми з **шляхами без лапок** у місцях виклику `CreateProcess*` і визначеннях служб
- невідповідності між ANSI та широкими символами, через які символи Unicode можуть змінюватися під час канонізації шляхів
- проблеми типу **WorstFit / Best-Fit** , коли ANSI API переінтерпретують Unicode як роздільники або примітиви обходу каталогів<sup>[[3]](#references)</sup>

Це особливо важливо, коли шлях проходить перевірку у формі широких символів, але згодом обробляється ANSI API або засобом формування командного рядка.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Інструменти для кількох мов програмування

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus — ШІ-агенти](https://www.naxusai.com/)

Є **безкоштовний пакет для аналізу запитів на злиття**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Конвеєри SAST на основі агентів ШІ

Сучасний **аналіз коду за допомогою ШІ** ефективніше працює як **поетапний конвеєр** , а не як єдиний запит `scan this repo`. Практичний шаблон, який використовують такі інструменти, як **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** :<sup>[[4]](#references)[[5]](#references)</sup>

Масштабні ініціативи із захисту, як-от Project Glasswing, також демонструють дедалі ширше використання передових моделей для виявлення вразливостей, однак результати роботи моделі все одно потребують перевірки людиною на основі доказів перед усуненням проблеми.<sup>[[7]](#references)</sup>

1. **Спершу моделюйте загрози**: перед поглибленим аналізом складіть перелік точок входу, ресурсів, меж довіри, меж API, шляхів авторизації, потенційних джерел забруднених даних і доступних компонентів. За наявності доповніть ці дані відомостями з CMDB, про відомі CVE та засоби контролю, щоб модель визначала пріоритети для реалістичних шляхів атаки, а не для окремих підозрілих фрагментів коду.
2. **Розділяйте дослідження за напрямами**: виконуйте окремі перевірки контролю доступу, бізнес-логіки, криптографії, десеріалізації, IaC, пакетної обробки/ETL або специфічних для мови програмування небезпечних операцій, замість того щоб покладатися на один універсальний аналіз.
3. **Вимагайте детермінованих критеріїв**: підвищуйте статус знахідки, лише якщо вона проходить перевірки політик, як-от повнота доказів, голосування більшістю або повторна незалежна перевірка.
4. **Додайте змагальну перевірку**: виконайте другий прохід, мета якого — довести перетин межі довіри та можливість експлуатації: контрольований зловмисником ввід, досяжність від джерела до точки призначення, відсутність авторизації, перетин межі привілеїв і реалістичний вплив.
5. **Повідомляйте про ланцюжки, а не лише про окремі вразливості**: усувайте дублікати пов’язаних знахідок, зіставляйте їх із **CWE/CVSS** і створюйте вихідні дані у форматі **SARIF** , щоб їх можна було завантажити на платформи сканування коду та керування вразливостями.

Зазвичай це дає менше, але **релевантніших кандидатів для тріажу** і особливо корисно у великих репозиторіях, де вузьким місцем є час аналітиків на тріаж, а не загальна кількість знахідок.

Щоб отримати детерміноване покриття файл за файлом, робочі процеси завдань для мобільних точок входу, аудит шаблонів ядра та валідацію з перевіркою доказів, що не обмежується конкретним інструментом, див. [Перевірка вихідного коду за допомогою ШІ та валідація вразливостей](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Приклад швидкого запуску з `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Корисні практичні відомості:

- `vvaharness scan --resume` пропускає завершені контрольні точки після переривання.
- Результати для кожної цілі зберігаються в `<target>/security-scan/` як звіти Markdown, `*.sarif` і `*_errors.jsonl`.
- Сприймайте результати як **кандидатів для тріажу**, а не як підтверджені вразливості: такий конвеєр найкраще підходить для визначення пріоритетів ручної перевірки, а не для її заміни.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

Це **інструмент із відкритим вихідним кодом**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Підтримувані мови

| Категорія     | Мови                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Загальна доступність           | Мови програмування: C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Бета         | Kotlin · Rust                                                                                         |
| Експериментальна підтримка | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Швидкий початок

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Також можна скористатися [**розширенням semgrep для VSCode**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep), щоб переглядати результати безпосередньо у VSCode.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Правило аналізу поширення забруднених даних для шляху, специфічного для проєкту

Коли універсальне сканування не виявляє джерело або приймач, специфічні для застосунку, напишіть локальне правило taint-аналізу й перевірте підозрюваний шлях від джерела до приймача. Наприклад, параметри запиту Flask контролюються зловмисником, тоді як `os.system()` виконує команду через оболонку. Наведене нижче правило знаходить прямі потоки та потоки всередині функцій від `request.args.get()` до цього приймача.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Збережіть це як `flask-shell.yml`:

```yaml
rules:
  - id: flask-query-to-system
    languages: [python]
    severity: WARNING
    message: Query parameter reaches a shell command.
    mode: taint
    pattern-sources:
      - pattern: request.args.get(...)
        exact: true
    pattern-sinks:
      - pattern: os.system(...)
```

Запустіть `semgrep scan --config flask-shell.yml /path/to/repo`. Замініть обидва шаблони на фактичні API введення даних і виконання цільового застосунку, а потім перевірте кожне спрацювання на досяжність і наявність реальної валідації. Semgrep Community Edition не відстежує потоки між файлами, тому чистий результат не виключає потік через обгортки в іншому файлі; перевірте їх окремо або скористайтеся аналізатором міжфайлових потоків.<sup>[[17]](#references)[[20]](#references)</sup> Щоб дізнатися про поведінку корисного навантаження після підтвердження точки приймання, див. [ін’єкцію команд](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Доступна **безкоштовна версія** для встановлення.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Швидкий початок

```bash
# Run the platform in Docker
docker run -d --name sonarqube -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p 9000:9000 sonarqube:latest
# Install cli tool
brew install sonar-scanner

# Go to localhost:9000 and login with admin:admin or admin:sonar
# Generate a local project and then a TOKEN for it

# Using the token and from the folder with the repo, scan it
cd path/to/repo
sonar-scanner \
  -Dsonar.projectKey=<project-name> \
  -Dsonar.sources=. \
  -Dsonar.host.url=http://localhost:9000 \
  -Dsonar.token=<sonar_project_token>
```

### CodeQL

CLI CodeQL доступний для досліджень і використання у відкритих проєктах; перш ніж використовувати його для приватного чи комерційного аналізу, ознайомтеся з актуальними умовами використання CodeQL від GitHub.

#### <span class="translation-source-anchor" id="install"></span>Встановити

```bash
# Download your release from https://github.com/github/codeql-action/releases
## Example
wget https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.14.3/codeql-bundle-osx64.tar.gz

# Move it to the destination folder
mkdir ~/codeql
mv codeql-bundle* ~/codeql

# Decompress it
cd ~/codeql
tar -xzvf codeql-bundle-*.tar.gz
rm codeql-bundle-*.tar.gz

# Add to path
echo 'export PATH="$PATH:/Users/username/codeql/codeql"' >> ~/.zshrc

# Check it's correctly installed
## Open a new terminal
codeql resolve qlpacks #Get paths to QL packs
```

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Швидкий старт — підготовка бази даних

> [!TIP]
> Спочатку потрібно **підготувати базу даних** (створити дерево коду), щоб потім виконувати над нею запити.

- Можна дозволити codeql автоматично визначити мову репозиторію та створити базу даних

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Це може спричинити помилку, якщо вказано або автоматично виявлено кілька мов. Скористайтеся одним із наведених нижче варіантів.

- Це можна зробити **вручну, вказавши** **репозиторій** і **мову** ([список мов](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Якщо у вашому репозиторії використовується **більше ніж одна мова**, можна також створити **окрему базу даних для кожної мови** , указавши їх.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Також можна дозволити `codeql` **визначити всі мови** за вас і створити окрему базу даних для кожної. Для цього потрібно надати **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Швидкий старт — аналіз коду

> [!TIP]
> Нарешті настав час проаналізувати код

Якщо ви вибрали кілька мов, CodeQL створить **окрему базу даних для кожної мови** у вказаному каталозі.

```bash
# Default analysis
codeql database analyze <database> --format=<format> --output=</out/file/path>
# Example
codeql database analyze /tmp/codeql_db/javascript --format=sarif-latest --output=/tmp/graphql_results.sarif

# Specify QL pack to use in the analysis
codeql database analyze <database> \
    <qls pack> --sarif-category=<language> \
    --sarif-add-baseline-file-info --format=<format> \
    --output=/out/file/path>
# Example
codeql database analyze /tmp/codeql_db \
    javascript-security-extended --sarif-category=javascript \
    --sarif-add-baseline-file-info --format=sarif-latest \
    --output=/tmp/sec-extended.sarif
```

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Швидкий старт — сценарій

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
export REPO_PATH=/path/to/repo
export OUTPUT_DIR_PATH="$REPO_PATH/codeql_results"
mkdir -p "$OUTPUT_DIR_PATH"
export FINAL_MSG="Results available in: "

echo "Creating DB"
codeql database create "$REPO_PATH/codeql_db" --db-cluster --source-root "$REPO_PATH"
for db_path in "$REPO_PATH"/codeql_db/*; do
    db=$(basename "$db_path")
    echo "Analyzing $db"
    codeql database analyze "$db_path" --format=sarif-latest --output="${OUTPUT_DIR_PATH}/$db.sarif"
    FINAL_MSG="$FINAL_MSG ${OUTPUT_DIR_PATH}/$db.sarif ,"
    echo ""
done

echo $FINAL_MSG
```

Ви можете переглянути результати в [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) або за допомогою розширення VSCode [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer).

Ви також можете скористатися [**розширенням VSCode**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql), щоб переглядати результати у VSCode. Вам усе одно потрібно буде створити базу даних вручну, але потім можна вибрати будь-які файли й натиснути `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

Є **безкоштовна версія для встановлення**. Для Snyk Code використовуйте `snyk code test`; `snyk test` сканує залежності.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Швидкий початок

```bash
# Install
sudo npm install -g snyk

# Authenticate (you can use a free account)
snyk auth

# Test for open source vulns & license issues
snyk test [--all-projects]

# Test for code vulnerabilities
## This will upload your code and you need to enable this option in: Settings > Snyk Code
snyk code test

# Test for vulns in images
snyk container test [image]

# Test for IaC vulns
snyk iac test
```

Ви також можете скористатися [**розширенням Snyk для VSCode**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner), щоб переглядати результати у VSCode.

### <span class="translation-source-anchor" id="insider"></span>[Інсайдер](https://github.com/insidersec/insider)

Це **програмне забезпечення з відкритим кодом**, але воно, схоже, **не підтримується**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Підтримувані мови

Java (Maven і Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# і JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Швидкий початок

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Безкоштовно для **публічних репозиторіїв**.

## NodeJS

- **`yarn`**

```bash
# Install
brew install yarn
# Run
cd /path/to/repo
yarn install
yarn audit # In lower versions
yarn npm audit # In 2+ versions

npm audit
```

- **`pnpm`**

```bash
# Install
npm install -g pnpm
# Run
cd /path/to/repo
pnpm install
pnpm audit
```

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): статичний сканер безпеки коду (SAST) для застосунків Node.js на основі [libsast](https://github.com/ajinabraham/libsast) і [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): мета Retire.js — допомогти виявити використання версій бібліотек JS із відомими вразливостями.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): інструмент для виявлення помилок конфігурації та антишаблонів безпеки в застосунках на основі Electron.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit — це інструмент для пошуку поширених проблем безпеки в коді Python. Для цього Bandit обробляє кожен файл, будує з нього AST і запускає відповідні плагіни для вузлів AST. Після сканування всіх файлів Bandit створює звіт.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety перевіряє залежності Python на наявність відомих вразливостей безпеки та пропонує відповідні способи їх усунення. Safety можна запускати на комп’ютерах розробників, у конвеєрах CI/CD і на виробничих системах.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): не підтримується.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Для перевірки небезпечного коду та відтворюваних перевірок Miri див. [Основи Rust](rust-basics.md#unsafe-code--memory-safety).

```bash
# Install
cargo install cargo-audit

# Run
cargo audit

#Update the Advisory Database
cargo audit fetch
```

## Java

```bash
# JD-Gui
https://github.com/java-decompiler/jd-gui

# Java compilation step-by-step
javac -source 1.8 -target 1.8 test.java
mkdir META-INF
echo "Main-Class: test" > META-INF/MANIFEST.MF
jar cmvf META-INF/MANIFEST.MF test.jar test.class
```

| Завдання            | Команда                                                   |
| --------------- | --------------------------------------------------------- |
| Виконати JAR-файл     | java -jar \[JAR-файл]                                          |
| Розпакувати JAR-файл       | unzip -d \[каталог виводу] \[jar]                       |
| Створити JAR-файл      | jar -cmf META-INF/MANIFEST.MF \[вихідний JAR-файл] \*            |
| SHA256 у Base64   | Використайте наведену нижче команду                                     |
| Видалити підпис  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Видалити з JAR-файлу | zip -d \[jar] \[файл для видалення]                           |
| Декомпілювати клас | procyon -o . \[шлях до класу]                             |
| Декомпілювати JAR-файл   | procyon -jar \[jar] -o \[каталог виводу]                |
| Компілювати клас   | javac \[шлях до файлу .java]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Перейти

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) і [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>Плагіни WordPress

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Виявлення

1. Burp:
   - Пошук і виявлення вмісту
   - Карта сайту > фільтр
   - Карта сайту > клацніть правою кнопкою миші домен > Інструменти взаємодії > Пошук скриптів
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Статичний аналіз

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [Форматувач JavaScript OlaJS](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Також перегляньте деякі інструменти, згадані нижче в розділі «Деобфускація/розпакування».

#### Deobfuscate/Unpack

**Примітка**: Повністю виконати деобфускацію може бути неможливо.<sup>[[6]](#references)</sup>

1. Пошук і використання файлів .map:
   - Якщо файли .map доступні, їх можна використовувати для простої деобфускації.
   - Зазвичай foo.js.map відповідає foo.js. Шукайте їх вручну.
   - Скористайтеся [JS Miner](https://github.com/PortSwigger/js-miner), щоб пошукати їх.
   - Переконайтеся, що виконано активне сканування.
   - Прочитайте «[Поради/Примітки](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)»
   - Якщо знайдете, скористайтеся [Maximize](https://www.npmjs.com/package/maximize) для деобфускації.
   - Щоб дізнатися про структуру чанків webpack, ін’єкцію під час виконання, внутрішню будову React/Vue/Angular і робочі процеси DevTools, див. нотатки з реверс-інжинірингу webpack і відповідні дослідницькі гісти з JavaScript.<sup>[[11]](#references)[[12]](#references)</sup>
2. Якщо файлів .map немає, спробуйте JSnice:
   - Джерела: [http://jsnice.org/](http://jsnice.org/) і [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Якщо користуєтеся jsnice.org, натисніть кнопку параметрів поруч із кнопкою «Nicify JavaScript» і зніміть прапорець «Infer types», щоб у коді було менше коментарів.
     - Не залишайте порожніх рядків перед скриптом, оскільки це може вплинути на процес деобфускації та призвести до неточних результатів.
3. Можливо, вас зацікавлять такі сучасніші альтернативи JSNice:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru — набір інструментів для декомпіляції, розпакування та скасування мініфікації JavaScript, призначений для сучасного фронтенду. Він відновлює початковий код зі зібраного й транспільованого вихідного коду.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Деобфускація obfuscator.io, скасування мініфікації та розпакування зібраного JavaScript
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Скасовуйте мініфікацію коду JavaScript за допомогою LLM. Модель пропонує назви змінних і функцій, а Babel виконує структурні перетворення, щоб зберегти еквівалентність коду.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Використання LLM для відновлення назв змінних JavaScript після мініфікації

4. Використовуйте `console.log()`:
   - Знайдіть значення, яке повертається наприкінці, і замініть його на `console.log(<packerReturnVariable>);`, щоб вивести деобфускований JavaScript замість його виконання.
   - Потім вставте змінений (але все ще обфускований) js у [https://jsconsole.com/](https://jsconsole.com/), щоб побачити деобфускований js у консолі.
   - Нарешті, вставте деобфускований результат у [https://prettier.io/playground/](https://prettier.io/playground/), щоб відформатувати його для аналізу.
   - **Примітка**: Якщо ви й досі бачите упакований (але інший) js, можливо, його упаковано рекурсивно. Повторіть процес.

#### <span class="translation-source-anchor" id="tools"></span>Інструменти

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Покроковий посібник із динамічного аналізу: динамічний аналіз JavaScript за допомогою DAST.<sup>[[8]](#references)</sup>
- Матеріали для огляду Angular: архівні статті «Angular для пентестерів», частини 1 і 2.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) стане в пригоді для декодування, декомпресії та перетворення даних зі збережених збірок.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) і його репозиторій вихідного коду пропонують легкі засоби перевірки якості JavaScript і статичного аналізу.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Блог Trail of Bits: опануйте C і C++ із новим розділом нашого посібника з тестування](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Посібник із тестування Trail of Bits: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit — розкриття прихованих трансформаторів у Windows ANSI](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Агентний тестовий комплекс для вразливостей Visa](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Архітектура VVAH](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias — деобфускація / скасування мініфікації обфускованого коду вебзастосунків (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Проєкт Anthropic Glasswing](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST — динамічний аналіз JavaScript](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Блог nVisium: Angular для пентестерів — частина 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [Блог nVisium: Angular для пентестерів — частина 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias — зворотне проєктування застосунків Webpack (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias — інші гісти GitHub, пов’язані з JavaScript (пошук)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [Форматувач JavaScript OlaJS](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (репозиторій GitHub)](https://github.com/jshint/jshint/)
- [17] [Semgrep: огляд аналізу поширення даних](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: короткий посібник](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: глосарій статичного аналізу та написання правил](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: перевірка коду](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: тест](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
