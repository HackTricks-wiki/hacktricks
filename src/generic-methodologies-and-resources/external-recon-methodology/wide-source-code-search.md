# <span class="translation-source-anchor" id="wide-source-code-search"></span>Široka pretraga izvornog koda

{{#include ../../banners/hacktricks-training.md}}

Cilj ove stranice je da nabroji **platforme koje omogućavaju pretragu koda** (doslovnu, regularnim izrazima, pretragu koja prepoznaje simbole ili pretragu ograničenu putanjom) u **hiljadama/milionima repozitorijuma**.

Ovo je korisno za:

- **Traženje procurelih informacija**
- **Traženje ranjivih obrazaca**
- **Mapiranje tehnologija, internih hostova, CI/CD-a i infrastrukture kao koda**
- **Prelazak sa naziva kompanije/organizacije na repozitorijume, grane i datoteke sa vrednim signalima**

- [**Sourcebot**](https://www.sourcebot.dev/): Pretraga koda otvorenog koda ili za sopstveno hostovanje, sa regularnim izrazima, simbolima i filtriranom pretragom kroz repozitorijume. Podesite dodatne grane/oznake i pretražujte ih pomoću `rev:` kada je važno obuhvatiti grane.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): Pretraga koda pomoću regularnih izraza, Bulove logike, simbola, repozitorijuma/datoteke/jezika, grane/uređenja, razlika, i upita za poruke komita.<sup>[[8]](#references)[[10]](#references)</sup> Strukturna pretraga nije obavezna jer je, prema aktuelnoj dokumentaciji, podrazumevano isključena i ograničena performansama.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): Podržava regularne izraze, Bulovu logiku i kvalifikatore kao što su `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` i `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): Pretraga koda zasnovana na Zoekt-u, sa režimima za doslovno poklapanje i regularne izraze i filterima kao što su `file:`, `lang:`, `repo:` i `sym:`.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) je šira rezervna opcija jer omogućava pretragu koda, komentara, komita, zahteva za spajanje i viki stranica.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): Usluga za inteligentnu analizu koda sa pretragom pomoću Bulove logike, regularnih izraza i strukture, kao i pronalaženjem datoteka i simbola.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): Javna pretraga koda u milionu GitHub repozitorijuma, koja obuhvata sadržaj, datoteke i putanje.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Korisne mogućnosti pretrage

Pri proveri organizacije u okviru programa za nagrađivanje za prijavu bagova ili angažmana crvenog tima, najčešće su najkorisnije sledeće mogućnosti:

- **Podrška za regularne izraze** za traženje formata tokena, URL šema, naziva opasnih funkcija ili višelinijskih fragmenata.
- **Filteri putanja** za neposredan pristup važnim datotekama kao što su `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` ili `nginx.conf`.
- **Filteri jezika** za razdvajanje koda aplikacije od infrastrukture kao koda i cevovoda.
- **Pretraga koja prepoznaje simbole** za nabrajanje rukovalaca, posredničkog softvera za autentifikaciju, potrošača veb-hukova, opasnih pomoćnih funkcija ili određenih klasa/metoda.
- **Bulovi operatori** za smanjenje šuma: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Претрага ревизија/разлика** када је доступна, како бисте могли да пронађете **обрисане низове**, пратите **безбедносно важне измене** или прегледате **неподразумеване гране/ознаке** без претходног клонирања свега.

## <span class="translation-source-anchor" id="practical-methodology"></span>Практична методологија

1. **Почните од индексираних платформи** да бисте брзо пронашли репозиторијуме, власнике, путање и породице кода.
2. **Пређите на локације са много корисних сигнала** уместо да тражите само опште низове `password`/`secret`.
3. **Тражите нападну површину, а не само акредитиве**:
   - CI/CD токови рада, поново употребљиви токови рада, композитне радње и скрипте за распоређивање
   - Датотеке за покретање Dev Containers-а / Codespaces-а и прилагођене функције
   - Terraform/Helm/Kubernetes манифести
   - SSO/OIDC/SAML интеграције
   - Интерне URL адресе, хостови за тестно окружење, административни панели, брокери порука и крајње тачке за повратне позиве
   - Опасне путање кода (`exec`, рендеровање шаблона, SSRF преузимачи, десеријализатори, распакивање ZIP архива, YAML учитивачи итд.)
4. **Клонирајте и претражујте локално** када су вам потребне неподразумеване гране, целокупна историја, боља подршка за регуларне изразе или групна аутоматизација.
5. **Пређите на наменске скенере** када је циљ тријажа или провера тајни (на пример, погледајте наменску страницу у наставку).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Предлози упита са много корисних сигнала

Намерно су општи како бисте их могли прилагодити синтакси GitHub-а, GitLab-а, Sourcegraph-а или Sourcebot-а:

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Новије датотеке са много корисних сигнала којима треба дати предност

- **`.github/workflows/*.yml`**: Прегледајте привилеговане окидаче `pull_request_target` и `workflow_run`, као и линије `uses:` трећих страна које су везане само за ознаке/гране, уместо за пуне SHA вредности комита.<sup>[[3]](#references)</sup> Потражите и `workflow_call`, `secrets: inherit`, `id-token: write` и `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** и **`.devcontainer.json`**: Потражите `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, као и референце на Dockerfile-ове/скрипте да бисте открили вредности окружења, команде за покретање, монтирања и повезане датотеке.<sup>[[4]](#references)</sup>
- **Dev Container функције** (`devcontainer-feature.json`, `install.sh`): Прегледајте обе датотеке, јер минимални распоред функције укључује метаподатке и улазну скрипту `install.sh`.<sup>[[14]](#references)</sup>
- **Друге датотеке CI/контролне равни**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Масовна локална претрага када индексирана претрага није довољна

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

Користите локалну претрагу када треба да:

- Pretražite **grane koje nisu podrazumevane** ili **oznake**
- Pretražite **Git istoriju**
- Pokrenite upite **PCRE2/multiline** agresivnije
- Grupno istražite probleme u mnogim repozitorijumima bez ograničenja korisničkog interfejsa

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Izričito pretražujte istoriju, grane i razlike

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Ovo je naročito korisno kada je zanimljiv niz postojao samo u **grani izdanja**, **oznaci** ili **obrisanom komitu**. Ako vaša Sourcegraph instalacija to podržava, pretrage `type:diff` i `type:commit` predstavljaju odličan način da istražite isti problem bez kloniranja.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Uobičajene slepe tačke

- **Indeksiranje samo podrazumevane grane** je uobičajeno. Nemojte pretpostavljati da pretraga koda obuhvata sve grane/oznake/istoriju.
- **Velike datoteke, vendorizovani kod, generisani kod ili arhive** mogu biti izostavljeni ili davati mnogo neželjenih rezultata.
- **Komentari, problemi, zahtevi za spajanje, gist-ovi i vikiji** često nisu obuhvaćeni opštom pretragom koda i za njih mogu biti potrebni alati specifični za platformu.
- **Konfiguracije Codespaces/devcontainer mogu se razlikovati po granama**. Mogu se nalaziti u više `.devcontainer/<variant>/devcontainer.json` putanja, pa čista podrazumevana grana ne znači da je razvojno okruženje čisto svuda.<sup>[[4]](#references)</sup>
- **Ponovo upotrebljivi tokovi rada/radnje i funkcije devcontainer-a mogu biti izvan očigledne datoteke**. Pretražite `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` i `install.sh`, a ne samo datoteku toka rada najvišeg nivoa.
- **Sintaksa pretrage razlikuje se od platforme do platforme**. Upit koji radi u GitHub Code Search-u možda će zahtevati manje izmene za GitLab, Sourcegraph ili Sourcebot.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Zamke specifične za platformu

- **GitHub Code Search** je koristan za brzo izviđanje, ali pretražuje samo **podrazumevanu granu** . Ako su vam potrebne grane funkcionalnosti, obrisane tajne ili istorijski kod, klonirajte repozitorijum i pretražite ga lokalno.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** ima ograničenje na **podrazumevanu granu** i indeksira samo datoteke manje od 1 MB sa manje od 20.000 trigramova.<sup>[[2]](#references)</sup> **Napredna pretraga** i dalje može da obuhvati komentare, komitove i vikije.<sup>[[11]](#references)</sup>
- **Sourcebot** podrazumevano indeksira **podrazumevanu granu** , ali se može podesiti da indeksira dodatne grane/oznake, a zatim pretraživati pomoću filtera `rev:` kada upravljate indeksom.<sup>[[7]](#references)</sup>
- **Sourcegraph** podržava upite za regularne izraze, simbole, razlike i komitove; strukturnu pretragu koristite samo kada je omogućena i vodite računa o dokumentovanim ograničenjima performansi.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Kada tražite procurele podatke u repozitorijumu i pokrenete nešto poput `git log -p`, ne zaboravite da možda postoje **druge grane sa drugim komitovima** koji sadrže tajne!

Za namensko traženje tajni, GitHub upite za celu organizaciju i alate kao što su TruffleHog/Gitleaks, pogledajte [stranicu GitHub-a o procurelim tajnama](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Sintaksa GitHub Code Search-a](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [GitLab pretraga tačnog koda](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Referenca za bezbedno korišćenje GitHub Actions-a](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Референца метаподатака за Dev Container](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [API за претрагу у Sourcebot-у](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Индексирање више грана у Sourcebot-у](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Претрага кода у Sourcegraph-у](https://sourcegraph.com/docs/code-search)
- [9] [Структурна претрага у Sourcegraph-у](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Синтакса упита за претрагу у Sourcegraph-у](https://sourcegraph.com/docs/code-search/queries)
- [11] [Напредна претрага у GitLab-у](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Ауторисање функције Dev Container-а](https://containers.dev/guide/author-a-feature)
- [15] [Алати за истрагу безбедносних инцидената](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
