# <span class="translation-source-anchor" id="wide-source-code-search"></span>Ricerca ampia del codice sorgente

{{#include ../../banners/hacktricks-training.md}}

Questa pagina ha lo scopo di elencare **le piattaforme che consentono di cercare codice** (letterale, con regex, basata sui simboli o limitata ai percorsi) in **migliaia o milioni di repository**.

È utile per:

- **Cercare informazioni divulgate**
- **Cercare pattern vulnerabili**
- **Mappare tecnologie, host interni, CI/CD e infrastruttura come codice**
- **Partire dal nome di un'azienda o di un'organizzazione per individuare repository, branch e file di particolare interesse**

- [**Sourcebot**](https://www.sourcebot.dev/): ricerca del codice open source o self-hosted con regex, simboli e filtri nei repository. Configura branch/tag aggiuntivi e interrogali con `rev:` quando è importante coprire i branch.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): ricerca del codice con regex, operatori booleani, simboli, repository/file/linguaggio, branch/commit, diff, e query nei messaggi di commit.<sup>[[8]](#references)[[10]](#references)</sup> La ricerca strutturale è facoltativa: la documentazione attuale indica che è disattivata per impostazione predefinita e soggetta a limitazioni di prestazioni.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): supporta regex, logica booleana e qualificatori come `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` e `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): ricerca del codice basata su Zoekt, con modalità esatta e regex e filtri come `file:`, `lang:`, `repo:` e `sym:`.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) è un'alternativa più ampia, perché consente di cercare nel codice, nei commenti, nei commit, nelle merge request e nei wiki.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): servizio di code intelligence con ricerca booleana, regex e strutturale, oltre al recupero di file e simboli.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): ricerca pubblica del codice in un milione di repository GitHub, con ricerca nei contenuti, nei file e nei percorsi.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Funzionalità di ricerca utili

Quando si esegue un audit di un'organizzazione nell'ambito di un bug bounty o di un red team, le funzionalità più utili sono solitamente:

- Supporto alle **regex** per cercare formati di token, schemi URL, nomi di funzioni pericolose o frammenti su più righe.
- I **filtri per percorso** consentono di accedere direttamente a file di particolare interesse come `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` o `nginx.conf`.
- I **filtri per linguaggio** consentono di distinguere il codice dell'applicazione dall'infrastruttura come codice e dalle pipeline.
- La **ricerca basata sui simboli** consente di individuare handler, middleware di autenticazione, consumer di webhook, funzioni helper pericolose o classi/metodi specifici.
- Gli **operatori booleani** riducono i risultati irrilevanti: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Ricerca di revisioni/diff** quando disponibile, così puoi recuperare **stringhe eliminate**, seguire **modifiche rilevanti per la sicurezza** o esaminare **branch/tag non predefiniti** senza dover prima clonare tutto.

## <span class="translation-source-anchor" id="practical-methodology"></span>Metodologia pratica

1. **Inizia dalle piattaforme indicizzate** per individuare rapidamente repository, proprietari, percorsi e famiglie di codice.
2. **Passa a posizioni con segnali più significativi** invece di cercare solo stringhe generiche come `password`/`secret`.
3. **Cerca la superficie di attacco, non solo le credenziali**:
   - workflow CI/CD, workflow riutilizzabili, azioni composite e script di distribuzione
   - file di bootstrap e funzionalità personalizzate di Dev Containers / Codespaces
   - manifesti Terraform/Helm/Kubernetes
   - integrazioni SSO/OIDC/SAML
   - URL interni, host di staging, pannelli di amministrazione, broker di messaggi ed endpoint di callback
   - percorsi di codice pericolosi (`exec`, rendering di template, strumenti di recupero SSRF, deserializzatori, estrazione ZIP, loader YAML ecc.)
4. **Clona e cerca localmente** quando ti servono branch non predefiniti, la cronologia completa, un supporto migliore per le espressioni regolari o l'automazione in blocco.
5. **Passa a strumenti di scansione dedicati** quando l'obiettivo è il triage o la verifica dei segreti (ad esempio, consulta la pagina dedicata qui sotto).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Idee per query ad alto segnale

Sono volutamente ampie, così puoi adattarle alla sintassi di GitHub, GitLab, Sourcegraph o Sourcebot:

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>File più recenti ad alto segnale a cui dare priorità

- **`.github/workflows/*.yml`**: esamina i trigger privilegiati `pull_request_target` e `workflow_run` e le righe `uses:` di terze parti, fissate solo a tag/branch anziché a SHA di commit completi.<sup>[[3]](#references)</sup> Cerca anche `workflow_call`, `secrets: inherit`, `id-token: write` e `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** e **`.devcontainer.json`**: cerca `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, e i Dockerfile/script a cui fanno riferimento per individuare valori dell'ambiente, comandi di bootstrap, mount e file correlati.<sup>[[4]](#references)</sup>
- **Funzionalità di Dev Container** (`devcontainer-feature.json`, `install.sh`): esamina entrambi i file, perché la struttura minima di una funzionalità include metadati e uno script entrypoint `install.sh`.<sup>[[14]](#references)</sup>
- **Altri file CI/control plane**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Ricerca locale su larga scala quando la ricerca indicizzata non basta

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

Ricorri alla ricerca locale quando devi:

- Cerca **rami non predefiniti** o **tag**
- Cerca nella **cronologia di Git**
- Esegui query **PCRE2/multiline** in modo più aggressivo
- Esegui il triage in batch di molti repository senza limiti dell'interfaccia utente

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Cerca esplicitamente nella cronologia, nei rami e nelle differenze

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

È particolarmente utile quando la stringa interessante esisteva solo in un **ramo di rilascio**, un **tag** o un **commit eliminato**. Se la tua distribuzione di Sourcegraph lo supporta, le ricerche `type:diff` e `type:commit` sono un'ottima alternativa senza clonazione per lo stesso problema.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Punti ciechi comuni

- L'**indicizzazione limitata al ramo predefinito** è comune. Non dare per scontato che la ricerca del codice copra tutti i rami, i tag e la cronologia.
- I **file di grandi dimensioni, il codice vendorizzato o generato e gli archivi** potrebbero essere esclusi o generare risultati rumorosi.
- **Commenti, issue, PR, gist e wiki** spesso non rientrano nell'ambito della ricerca generica del codice e potrebbero richiedere strumenti specifici della piattaforma.
- Le **configurazioni di Codespaces/devcontainer possono variare da un ramo all'altro**. Potrebbero trovarsi in diversi percorsi `.devcontainer/<variant>/devcontainer.json`, quindi un ramo predefinito pulito non significa che l'ambiente di sviluppo sia pulito ovunque.<sup>[[4]](#references)</sup>
- I **workflow/action riutilizzabili e le funzionalità dei devcontainer potrebbero trovarsi al di fuori del file più ovvio**. Cerca `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` e `install.sh`, non solo il file di workflow di primo livello.
- La **sintassi di ricerca varia da una piattaforma all'altra**. Una query mirata che funziona in GitHub Code Search potrebbe richiedere piccole modifiche per GitLab, Sourcegraph o Sourcebot.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Insidie specifiche delle piattaforme

- **GitHub Code Search** è utile per una ricognizione rapida, ma cerca solo nel **ramo predefinito** . Se ti servono rami di funzionalità, segreti eliminati o codice storico, clona il repository ed esegui la ricerca localmente.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** presenta una limitazione relativa al **ramo predefinito** e indicizza solo file più piccoli di 1 MB con meno di 20.000 trigrammi.<sup>[[2]](#references)</sup> **Advanced Search** può comunque includere commenti, commit e wiki.<sup>[[11]](#references)</sup>
- **Sourcebot** indicizza per impostazione predefinita il **ramo predefinito** , ma può essere configurato per indicizzare altri rami e tag, che poi si possono cercare con i filtri `rev:` quando si controlla l'indice.<sup>[[7]](#references)</sup>
- **Sourcegraph** supporta query regex, simboli, differenze e commit; usa la ricerca strutturale solo dove è abilitata e tieni conto dei limiti di prestazioni documentati.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Quando cerchi fughe di segreti in un repository ed esegui qualcosa come `git log -p`, non dimenticare che potrebbero esserci **altri rami con altri commit** contenenti segreti!

Per la ricerca mirata di segreti, le query mirate su GitHub a livello di organizzazione e strumenti come TruffleHog/Gitleaks, consulta [la pagina di GitHub sui segreti trapelati](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Sintassi di GitHub Code Search](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [Ricerca esatta del codice di GitLab](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Riferimento per l'uso sicuro di GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Riferimento dei metadati dei Dev Container](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [API di ricerca di Sourcebot](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Indicizzazione di più branch di Sourcebot](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Ricerca di codice di Sourcegraph](https://sourcegraph.com/docs/code-search)
- [9] [Ricerca strutturale di Sourcegraph](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sintassi delle query di ricerca di Sourcegraph](https://sourcegraph.com/docs/code-search/queries)
- [11] [Ricerca avanzata di GitLab](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Creare una funzionalità per Dev Container](https://containers.dev/guide/author-a-feature)
- [15] [Strumenti di indagine per gli incidenti di sicurezza](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
