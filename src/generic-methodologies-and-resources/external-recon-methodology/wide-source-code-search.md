# <span class="translation-source-anchor" id="wide-source-code-search"></span>Широкий пошук у вихідному коді

{{#include ../../banners/hacktricks-training.md}}

Мета цієї сторінки — перелічити **платформи, які дають змогу шукати код** (буквально, за регулярними виразами, з урахуванням символів або в межах указаного шляху) у **тисячах чи мільйонах репозиторіїв**.

Це корисно для:

- **Пошуку витоку інформації**
- **Пошуку вразливих шаблонів**
- **Виявлення технологій, внутрішніх хостів, CI/CD та інфраструктури як коду**
- **Пошуку репозиторіїв, гілок і файлів із цінними даними за назвою компанії чи організації**

- [**Sourcebot**](https://www.sourcebot.dev/): пошук коду з відкритим вихідним кодом або на власному сервері — із підтримкою регулярних виразів, символів і фільтрів у репозиторіях. Налаштуйте додаткові гілки й теги та шукайте в них за допомогою `rev:`, якщо важливо охопити потрібні гілки.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): пошук коду з підтримкою регулярних виразів, булевих операторів, символів, репозиторіїв/файлів/мов, гілок/комітів, відмінностей і повідомлень комітів.<sup>[[8]](#references)[[10]](#references)</sup> Структурний пошук необов’язковий, оскільки в актуальній документації зазначено, що за замовчуванням він вимкнений і має обмежену продуктивність.<sup>[[9]](#references)</sup>
- [**Пошук коду GitHub**](https://github.com/search): підтримує регулярні вирази, булеву логіку та кваліфікатори, як-от `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` і `is:`.<sup>[[1]](#references)</sup>
- [**Точний пошук коду GitLab**](https://docs.gitlab.com/user/search/exact_code_search/): пошук коду на базі Zoekt із точним режимом і режимом регулярних виразів, а також фільтрами, як-от `file:`, `lang:`, `repo:` і `sym:`.<sup>[[2]](#references)</sup>
  - [**Розширений пошук GitLab**](https://docs.gitlab.com/user/search/advanced_search/) — ширша альтернатива, оскільки він дає змогу шукати код, коментарі, коміти, запити на злиття та вікі.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): сервіс аналізу коду з булевим пошуком, пошуком за регулярними виразами та структурним пошуком, а також отриманням файлів і символів.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): публічний пошук коду в мільйоні репозиторіїв GitHub із пошуком за вмістом, файлами та шляхами.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Корисні можливості пошуку

Під час аудиту організації в контексті програми винагород за виявлення помилок або роботи червоної команди зазвичай найбільш корисні такі можливості:

- Підтримка **регулярних виразів** для пошуку форматів токенів, схем URL, назв небезпечних функцій або багаторядкових фрагментів.
- **Фільтри шляхів** , щоб одразу переходити до важливих файлів, як-от `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` або `nginx.conf`.
- **Фільтри за мовою** , щоб відокремлювати код застосунку від інфраструктури як коду та конвеєрів.
- **Пошук з урахуванням символів** , щоб знаходити обробники, проміжне програмне забезпечення автентифікації, обробники вебхуків, небезпечні допоміжні функції або певні класи й методи.
- **Булеві оператори** , щоб зменшити кількість нерелевантних результатів: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Пошук за ревізіями/відмінностями** , якщо доступний, щоб відновити **видалені рядки**, відстежувати **зміни, важливі для безпеки** або переглядати **нестандартні гілки/теги** , не клонуючи все заздалегідь.

## <span class="translation-source-anchor" id="practical-methodology"></span>Практична методика

1. **Починайте з платформ з індексованим пошуком** , щоб швидко знаходити репозиторії, власників, шляхи та сімейства коду.
2. **Переходьте до місць із високою інформативністю** , а не шукайте лише загальні рядки `password`/`secret`.
3. **Шукайте поверхню атаки, а не лише облікові дані**:
   - Робочі процеси CI/CD, повторно використовувані робочі процеси, складені дії та скрипти розгортання
   - Файли початкового налаштування Dev Containers / Codespaces і власні функції
   - Маніфести Terraform/Helm/Kubernetes
   - Інтеграції SSO/OIDC/SAML
   - Внутрішні URL-адреси, тестові хости, панелі адміністратора, брокери повідомлень і кінцеві точки зворотного виклику
   - Небезпечні шляхи в коді (`exec`, рендеринг шаблонів, засоби отримання даних із SSRF, десеріалізатори, розпакування ZIP, завантажувачі YAML тощо)
4. **Клонуйте репозиторій і виконуйте пошук локально** , якщо потрібні нестандартні гілки, повна історія, краща підтримка регулярних виразів або масова автоматизація.
5. **Переходьте до спеціалізованих сканерів** , якщо мета — сортування чи перевірка секретів (наприклад, див. спеціальну сторінку нижче).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Ідеї для високоінформативних запитів

Ці запити навмисно широкі, щоб ви могли адаптувати їх до синтаксису GitHub, GitLab, Sourcegraph або Sourcebot:

```text
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "ACTIONS_STEP_DEBUG")
org:target (path:terraform OR path:helm OR language:HCL OR language:YAML) ("role_arn" OR "assume_role" OR "client_secret" OR "access_key")
org:target ("BEGIN PRIVATE KEY" OR "ghp_" OR "github_pat_" OR "AIza" OR "xoxb-")
org:target (path:.env OR path:values.yaml OR path:application-prod OR path:credentials)
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "workflow_call" OR "secrets: inherit" OR "id-token: write" OR "self-hosted")
org:target path:.github/workflows ("uses:" AND NOT /@[0-9a-f]{40}/)
org:target (path:.devcontainer OR path:devcontainer.json) ("remoteEnv" OR "containerEnv" OR "initializeCommand" OR "postCreateCommand" OR "mounts")
org:target ("devcontainer-feature.json" OR "install.sh") ("curl " OR "wget " OR "docker.sock" OR "sudo ")
org:target ("internal" OR "corp" OR "staging") ("https://" OR "ssh://") NOT path:test
```

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Нові файли з високою інформативністю, яким варто надати пріоритет

- **`.github/workflows/*.yml`**: Перевіряйте привілейовані тригери `pull_request_target` і `workflow_run`, а також рядки сторонніх дій `uses:`, прив’язані лише до тегів/гілок, а не до повних SHA комітів.<sup>[[3]](#references)</sup> Також шукайте `workflow_call`, `secrets: inherit`, `id-token: write` і `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** і **`.devcontainer.json`**: шукайте `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, а також згадані файли Dockerfile/скрипти, щоб виявити значення середовища, команди початкового налаштування, монтування та пов’язані файли.<sup>[[4]](#references)</sup>
- **Функції Dev Container** (`devcontainer-feature.json`, `install.sh`): перевіряйте обидва файли, оскільки мінімальна структура Feature містить метадані та скрипт точки входу `install.sh`.<sup>[[14]](#references)</sup>
- **Інші файли CI/площини керування**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Масовий локальний пошук, коли індексованого пошуку недостатньо

```bash
gh repo list TARGET_ORG --limit 1000 --json nameWithOwner,sshUrl \
| jq -r '.[].sshUrl' \
| while read -r repo; do
    dst="repos/$(basename "$repo" .git)"
    git clone --depth 1 "$repo" "$dst" 2>/dev/null || true
  done

rg -n --pcre2 \
  -g '!{.git,node_modules,vendor,dist,build,coverage}' \
  '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|AIza[0-9A-Za-z\-_]{35}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)' \
  repos/
```

Використовуйте локальний пошук, коли потрібно:

- Пошук у **неосновних гілках** або **тегах**
- Пошук в **історії Git**
- Агресивніше виконання запитів **PCRE2/у багаторядковому режимі**
- Пакетне сортування багатьох репозиторіїв без обмежень інтерфейсу

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Явний пошук в історії, гілках і відмінностях

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Це особливо корисно, коли потрібний рядок був лише в **гілці релізу**, **тезі** або **видаленому коміті**. Якщо ваше розгортання Sourcegraph це підтримує, пошук за `type:diff` і `type:commit` — чудовий спосіб перейти до пошуку тієї самої проблеми без клонування.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Типові сліпі зони

- Часто індексується лише **гілка за замовчуванням** . Не припускайте, що пошук коду охоплює всі гілки, теги й історію.
- **Великі файли, сторонній код, згенерований код або архіви** можуть пропускатися або створювати багато зайвих результатів.
- **Коментарі, обговорення, PR, гісти й вікі** часто не входять до сфери дії звичайного пошуку коду, тож для них можуть знадобитися спеціалізовані інструменти платформи.
- **Конфігурації Codespaces / devcontainer можуть залежати від гілки**. Вони можуть міститися в кількох шляхах `.devcontainer/<variant>/devcontainer.json`, тому чиста гілка за замовчуванням не означає, що середовище розробки чисте в усіх гілках.<sup>[[4]](#references)</sup>
- **Багаторазово використовувані робочі процеси/дії та функції devcontainer можуть бути поза очевидним файлом**. Шукайте в `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` і `install.sh`, а не лише у файлі робочого процесу верхнього рівня.
- **Синтаксис пошуку відрізняється залежно від платформи**. Запит, який працює в GitHub Code Search, може потребувати невеликих змін для GitLab, Sourcegraph або Sourcebot.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Особливості платформ

- **GitHub Code Search** корисний для швидкого дослідження, але шукає лише в **гілці за замовчуванням** . Якщо потрібні гілки функцій, видалені секрети чи історичний код, клонуйте репозиторій і шукайте локально.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** має обмеження: пошук ведеться лише в **гілці за замовчуванням** та індексуються лише файли розміром до 1 МБ із кількістю триграм меншою за 20 000.<sup>[[2]](#references)</sup> **Розширений пошук** усе ще може охоплювати коментарі, коміти й вікі.<sup>[[11]](#references)</sup>
- **Sourcebot** за замовчуванням індексує **гілку за замовчуванням** , але його можна налаштувати для індексування додаткових гілок/тегів, після чого виконувати пошук за фільтрами `rev:`, якщо ви керуєте індексом.<sup>[[7]](#references)</sup>
- **Sourcegraph** підтримує запити з регулярними виразами, символами, відмінностями й комітами; структурний пошук використовуйте лише там, де його ввімкнено, і зважайте на задокументовані обмеження продуктивності.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Шукаючи витоки в репозиторії та виконуючи щось на кшталт `git log -p`, не забувайте, що **в інших гілках можуть бути інші коміти** із секретами!

Щоб цілеспрямовано шукати секрети, виконувати загальноорганізаційні пошукові запити GitHub і користуватися такими інструментами, як TruffleHog/Gitleaks, перегляньте [сторінку GitHub про витік секретів](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Синтаксис GitHub Code Search](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [Точний пошук коду GitLab](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Довідник із безпечного використання GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Довідник метаданих Dev Container](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [API пошуку Sourcebot](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Індексування кількох гілок у Sourcebot](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Пошук коду Sourcegraph](https://sourcegraph.com/docs/code-search)
- [9] [Структурний пошук Sourcegraph](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Синтаксис пошукових запитів Sourcegraph](https://sourcegraph.com/docs/code-search/queries)
- [11] [Розширений пошук GitLab](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Створення функції Dev Container](https://containers.dev/guide/author-a-feature)
- [15] [Інструменти розслідування інцидентів безпеки](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
