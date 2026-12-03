# <span class="translation-source-anchor" id="wide-source-code-search"></span>Wyszukiwanie kodu w wielu źródłach

{{#include ../../banners/hacktricks-training.md}}

Celem tej strony jest zestawienie **platform umożliwiających wyszukiwanie kodu** (dosłowne, za pomocą wyrażeń regularnych, uwzględniające symbole lub ograniczone do ścieżki) w **tysiącach lub milionach repozytoriów**.

Przydaje się to do:

- **Wyszukiwania wyciekłych informacji**
- **Wyszukiwania podatnych wzorców**
- **Mapowania technologii, hostów wewnętrznych, CI/CD i infrastruktury jako kodu**
- **Przejścia od nazwy firmy lub organizacji do repozytoriów, gałęzi i plików o dużej wartości informacyjnej**

- [**Sourcebot**](https://www.sourcebot.dev/): Wyszukiwanie kodu typu open source lub hostowane samodzielnie, z obsługą wyrażeń regularnych, symboli i filtrowania w wielu repozytoriach. Skonfiguruj dodatkowe gałęzie lub tagi i przeszukuj je za pomocą `rev:`, gdy istotne jest objęcie wyszukiwaniem różnych gałęzi.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): Wyszukiwanie kodu z użyciem wyrażeń regularnych, logiki boolowskiej, symboli, repozytoriów/plików/języków, gałęzi/commitów, różnic, oraz zapytań dotyczących komunikatów commitów.<sup>[[8]](#references)[[10]](#references)</sup> Wyszukiwanie strukturalne jest opcjonalne, ponieważ aktualna dokumentacja wskazuje, że jest domyślnie wyłączone i ograniczone wydajnościowo.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): Obsługuje wyrażenia regularne, logikę boolowską i kwalifikatory, takie jak `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` i `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): Wyszukiwanie kodu oparte na Zoekt, oferujące tryb dokładny i tryb wyrażeń regularnych oraz filtry, takie jak `file:`, `lang:`, `repo:` i `sym:`.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) to szersza opcja awaryjna, ponieważ umożliwia wyszukiwanie kodu, komentarzy, commitów, merge requestów i wiki.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): Usługa analizy kodu oferująca wyszukiwanie z użyciem logiki boolowskiej, wyrażeń regularnych i struktury kodu, a także pobieranie plików i symboli.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): Publiczna wyszukiwarka kodu w milionie repozytoriów GitHub, umożliwiająca wyszukiwanie treści, plików i ścieżek.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Przydatne możliwości wyszukiwania

Podczas audytu organizacji w ramach programu bug bounty lub działań red teamu zwykle najbardziej przydatne są:

- Obsługa **wyrażeń regularnych** do wyszukiwania formatów tokenów, schematów URL, nazw niebezpiecznych funkcji lub wielowierszowych fragmentów.
- **Filtry ścieżek** , które pozwalają szybko przejść do ważnych plików, takich jak `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` lub `nginx.conf`.
- **Filtry języka** pozwalające oddzielić kod aplikacji od IaC i potoków.
- **Wyszukiwanie uwzględniające symbole** do wyszukiwania handlerów, middleware uwierzytelniania, odbiorców webhooków, niebezpiecznych funkcji pomocniczych lub określonych klas i metod.
- **Operatory boolowskie** ograniczające szum: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Wyszukiwanie zmian/różnic** , jeśli jest dostępne, pozwala odzyskać **usunięte ciągi**, śledzić **zmiany istotne z punktu widzenia bezpieczeństwa** lub sprawdzać **gałęzie/tagi inne niż domyślne** bez wcześniejszego klonowania całego repozytorium.

## <span class="translation-source-anchor" id="practical-methodology"></span>Praktyczna metodologia

1. **Zacznij od indeksowanych platform** , aby szybko znaleźć repozytoria, właścicieli, ścieżki i rodziny kodu.
2. **Przejdź do miejsc o dużej wartości sygnałowej** , zamiast szukać wyłącznie ogólnych ciągów `password`/`secret`.
3. **Szukaj powierzchni ataku, a nie tylko danych uwierzytelniających**:
   - Przepływy pracy CI/CD, przepływy pracy wielokrotnego użytku, akcje złożone i skrypty wdrożeniowe
   - Pliki inicjalizacyjne Dev Containers / Codespaces i funkcje niestandardowe
   - Manifesty Terraform/Helm/Kubernetes
   - Integracje SSO/OIDC/SAML
   - Wewnętrzne adresy URL, hosty stagingowe, panele administracyjne, brokery komunikatów i punkty końcowe wywołań zwrotnych
   - Niebezpieczne ścieżki kodu (`exec`, renderowanie szablonów, narzędzia pobierające dane podatne na SSRF, deserializatory, rozpakowywanie ZIP, parsery YAML itp.)
4. **Klonuj repozytorium i szukaj lokalnie** , gdy potrzebujesz gałęzi innych niż domyślna, pełnej historii, lepszej obsługi wyrażeń regularnych lub automatyzacji wsadowej.
5. **Sięgnij po dedykowane skanery** , gdy celem jest weryfikacja lub analiza wykrytych sekretów (zob. na przykład dedykowaną stronę poniżej).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Pomysły na zapytania o dużej wartości sygnałowej

Celowo są one szerokie, aby można je było dostosować do składni GitHub, GitLab, Sourcegraph lub Sourcebot:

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Nowsze pliki o dużej wartości sygnałowej, którym warto nadać priorytet

- **`.github/workflows/*.yml`**: Sprawdź uprzywilejowane wyzwalacze `pull_request_target` i `workflow_run` oraz wiersze `uses:` odwołujące się do rozwiązań zewnętrznych, które są przypięte wyłącznie do tagów/gałęzi, a nie do pełnych identyfikatorów SHA commitów.<sup>[[3]](#references)</sup> Wyszukaj także `workflow_call`, `secrets: inherit`, `id-token: write` i `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** oraz **`.devcontainer.json`**: Wyszukaj `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, oraz wskazane pliki Dockerfile/skrypty, aby znaleźć wartości środowiskowe, polecenia inicjalizacyjne, podmontowania i powiązane pliki.<sup>[[4]](#references)</sup>
- **Funkcje Dev Container** (`devcontainer-feature.json`, `install.sh`): Sprawdź oba pliki, ponieważ minimalny układ funkcji obejmuje metadane i skrypt wejściowy `install.sh`.<sup>[[14]](#references)</sup>
- **Inne pliki CI/płaszczyzny sterowania**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Masowe wyszukiwanie lokalne, gdy wyszukiwanie indeksowane nie wystarcza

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

Korzystaj z wyszukiwania lokalnego, gdy chcesz:

- Szukaj w **gałęziach innych niż domyślna** lub **tagach**
- Przeszukuj **historię gita**
- Uruchamiaj bardziej agresywne zapytania **PCRE2/wielowierszowe**
- Prowadź selekcję wielu repozytoriów partiami, bez ograniczeń interfejsu użytkownika

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Jawnie przeszukuj historię, gałęzie i różnice

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Jest to szczególnie przydatne, gdy interesujący ciąg znaków występował tylko w **gałęzi wydania**, **tagu** lub **usuniętym commicie**. Jeśli Twoje wdrożenie Sourcegraph to obsługuje, wyszukiwania `type:diff` i `type:commit` są świetnym sposobem na zbadanie tego samego problemu bez klonowania.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Często pomijane obszary

- **Indeksowanie tylko gałęzi domyślnej** jest powszechne. Nie zakładaj, że wyszukiwanie kodu obejmuje wszystkie gałęzie, tagi i historię.
- **Duże pliki, kod dołączony jako zależność, kod wygenerowany lub archiwa** mogą być pomijane albo powodować szum.
- **Komentarze, zgłoszenia, PR-y, gisty i wiki** często nie są objęte ogólnym wyszukiwaniem kodu i mogą wymagać narzędzi właściwych dla danej platformy.
- **Konfiguracje Codespaces i devcontainerów mogą zależeć od gałęzi**. Mogą znajdować się w wielu ścieżkach `.devcontainer/<variant>/devcontainer.json`, więc czysta gałąź domyślna nie oznacza, że środowisko programistyczne jest czyste wszędzie.<sup>[[4]](#references)</sup>
- **Wielokrotnego użytku workflowy i akcje oraz funkcje devcontainerów mogą znajdować się poza oczywistym plikiem**. Przeszukuj `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` i `install.sh`, a nie tylko plik workflow na najwyższym poziomie.
- **Składnia wyszukiwania różni się w zależności od platformy**. Zapytanie dork działające w GitHub Code Search może wymagać drobnych zmian w GitLab, Sourcegraph lub Sourcebot.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Pułapki charakterystyczne dla platform

- **GitHub Code Search** przydaje się do szybkiego rozpoznania, ale przeszukuje tylko **gałąź domyślną** . Jeśli potrzebujesz gałęzi funkcjonalnych, usuniętych sekretów lub historycznego kodu, sklonuj repozytorium i przeszukaj je lokalnie.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** ma ograniczenie do **gałęzi domyślnej** i indeksuje tylko pliki mniejsze niż 1 MB, zawierające mniej niż 20 000 trygramów.<sup>[[2]](#references)</sup> **Advanced Search** nadal może obejmować komentarze, commity i wiki.<sup>[[11]](#references)</sup>
- **Sourcebot** domyślnie indeksuje **gałąź domyślną** , ale można skonfigurować indeksowanie dodatkowych gałęzi i tagów, a następnie przeszukiwać je za pomocą filtrów `rev:`, jeśli kontrolujesz indeks.<sup>[[7]](#references)</sup>
- **Sourcegraph** obsługuje zapytania dotyczące wyrażeń regularnych, symboli, różnic i commitów; wyszukiwania strukturalnego używaj tylko tam, gdzie jest włączone, i uwzględniaj udokumentowane ograniczenia wydajności.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Szukając wycieków w repozytorium i uruchamiając polecenie takie jak `git log -p`, nie zapomnij, że mogą istnieć **inne gałęzie z innymi commitami** zawierającymi sekrety!

Aby wyszukiwać sekrety, tworzyć zapytania dork dla całej organizacji w GitHubie oraz korzystać z narzędzi takich jak TruffleHog/Gitleaks, zajrzyj na [stronę GitHub poświęconą wyciekłym sekretom](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Składnia GitHub Code Search](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [Dokładne wyszukiwanie kodu GitLab](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Dokumentacja bezpiecznego korzystania z GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Informacje o metadanych Dev Container](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [Interfejs API wyszukiwania Sourcebot](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Indeksowanie wielu gałęzi w Sourcebot](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Wyszukiwanie kodu Sourcegraph](https://sourcegraph.com/docs/code-search)
- [9] [Wyszukiwanie strukturalne Sourcegraph](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Składnia zapytań wyszukiwania Sourcegraph](https://sourcegraph.com/docs/code-search/queries)
- [11] [Zaawansowane wyszukiwanie GitLab](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Tworzenie funkcji Dev Container](https://containers.dev/guide/author-a-feature)
- [15] [Narzędzia do badania incydentów bezpieczeństwa](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
