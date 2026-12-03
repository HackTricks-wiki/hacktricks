# <span class="translation-source-anchor" id="wide-source-code-search"></span>Repositoryübergreifende Quellcodesuche

{{#include ../../banners/hacktricks-training.md}}

Ziel dieser Seite ist es, **Plattformen aufzulisten, mit denen sich Code durchsuchen lässt** (wörtlich, per Regex, symbolbasiert oder auf bestimmte Pfade beschränkt) – und zwar in **Tausenden oder Millionen von Repositories**.

Das ist hilfreich, um:

- **nach durchgesickerten Informationen zu suchen**
- **nach anfälligen Mustern zu suchen**
- **Technologien, interne Hosts, CI/CD und Infrastructure as Code zu erfassen**
- **ausgehend von einem Unternehmens- oder Organisationsnamen zu Repositories, Branches und besonders aussagekräftigen Dateien zu gelangen**

- [**Sourcebot**](https://www.sourcebot.dev/): Open-Source-Code-Suche zum Selbsthosten mit Regex-, Symbol- und gefilterter Suche über mehrere Repositories hinweg. Zusätzliche Branches und Tags konfigurieren und mit `rev:` abfragen, wenn die Abdeckung von Branches wichtig ist.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): Codesuche mit Regex, boolescher Logik, Symbol-, Repository-/Datei-/Sprach-, Branch-/Commit-, Diff- und Commit-Nachrichten-Abfragen.<sup>[[8]](#references)[[10]](#references)</sup> Die Struktursuche ist optional, da sie laut aktueller Dokumentation standardmäßig deaktiviert ist und Leistungseinschränkungen unterliegt.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): Unterstützt Regex, boolesche Logik und Qualifizierer wie `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` und `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): Codesuche auf Basis von Zoekt mit Modi für exakte Suche und Regex sowie Filtern wie `file:`, `lang:`, `repo:` und `sym:`.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) ist eine breiter angelegte Ausweichmöglichkeit, da damit Code, Kommentare, Commits, Merge Requests und Wikis durchsucht werden können.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): Dienst für Code-Intelligenz mit boolescher, Regex- und struktureller Codesuche sowie dem Abruf von Dateien und Symbolen.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): Öffentliche Codesuche über eine Million GitHub-Repositories hinweg, mit Suche nach Inhalten, Dateien und Pfaden.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Nützliche Suchfunktionen

Bei der Prüfung einer Organisation im Rahmen eines Bug-Bounty- oder Red-Team-Auftrags sind in der Regel folgende Funktionen besonders nützlich:

- **Regex-Unterstützung** für die Suche nach Token-Formaten, URL-Schemata, gefährlichen Funktionsnamen oder mehrzeiligen Fragmenten.
- **Pfadfilter** , um direkt zu besonders wichtigen Dateien wie `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` oder `nginx.conf` zu springen.
- **Sprachfilter** , um Anwendungscode von IaC und Pipelines zu trennen.
- **Symbolbasierte Suche** , um Handler, Authentifizierungs-Middleware, Webhook-Verbraucher, gefährliche Hilfsfunktionen oder bestimmte Klassen und Methoden zu finden.
- **Boolesche Operatoren** , um Störtreffer zu reduzieren: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Suche nach Revisionen/Diffs** , sofern verfügbar, damit du **gelöschte Zeichenfolgen** wiederherstellen, **sicherheitsrelevante Änderungen** nachvollziehen oder **nicht standardmäßige Branches/Tags** untersuchen kannst, ohne vorher alles zu klonen.

## <span class="translation-source-anchor" id="practical-methodology"></span>Praktische Vorgehensweise

1. **Beginne mit den indizierten Plattformen** , um schnell Repositories, Eigentümer, Pfade und Code-Familien zu identifizieren.
2. **Wechsle gezielt zu aussagekräftigen Fundstellen** , statt nur nach allgemeinen Zeichenfolgen wie `password`/`secret` zu suchen.
3. **Suche nach Angriffsflächen, nicht nur nach Zugangsdaten**:
   - CI/CD-Workflows, wiederverwendbare Workflows, zusammengesetzte Aktionen und Bereitstellungsskripte
   - Dev-Container-/Codespaces-Bootstrap-Dateien und benutzerdefinierte Features
   - Terraform-/Helm-/Kubernetes-Manifeste
   - SSO-/OIDC-/SAML-Integrationen
   - Interne URLs, Staging-Hosts, Admin-Panels, Nachrichten-Broker und Callback-Endpunkte
   - Gefährliche Codepfade (`exec`, Template-Rendering, SSRF-Abrufe, Deserialisierer, ZIP-Extraktion, YAML-Loader usw.)
4. **Klonen und lokal suchen** , wenn du nicht standardmäßige Branches, den vollständigen Verlauf, bessere Regex-Unterstützung oder Massenautomatisierung benötigst.
5. **Nutze spezielle Scanner** , wenn es um die Triage oder Überprüfung von Geheimnissen geht (siehe beispielsweise die entsprechende Seite weiter unten).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Ideen für aussagekräftige Suchanfragen

Diese sind bewusst allgemein gehalten, damit du sie an die Syntax von GitHub, GitLab, Sourcegraph oder Sourcebot anpassen kannst:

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Neuere aussagekräftige Dateien, die Vorrang haben sollten

- **`.github/workflows/*.yml`**: Prüfe privilegierte `pull_request_target`- und `workflow_run`-Trigger sowie die `uses:`-Zeilen von Drittanbietern, die nur auf Tags/Branches statt auf vollständige Commit-SHAs festgelegt sind.<sup>[[3]](#references)</sup> Suche außerdem nach `workflow_call`, `secrets: inherit`, `id-token: write` und `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** und **`.devcontainer.json`**: Suche nach `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, sowie referenzierten Dockerfiles/Skripten, um Umgebungswerte, Bootstrap-Befehle, Mounts und zugehörige Dateien zu entdecken.<sup>[[4]](#references)</sup>
- **Dev-Container-Features** (`devcontainer-feature.json`, `install.sh`): Untersuche beide Dateien, denn das Mindestlayout eines Features umfasst Metadaten und ein `install.sh`-Einstiegsskript.<sup>[[14]](#references)</sup>
- **Weitere CI-/Control-Plane-Dateien**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Umfangreiche lokale Suche, wenn die indizierte Suche nicht ausreicht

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

Nutze die lokale Suche, wenn du:

- Suche in **Nicht-Standard-Branches** oder **Tags**
- **Git-Verlauf** durchsuchen
- **PCRE2-/Mehrzeilen** -Abfragen intensiver ausführen
- Viele Repositories ohne UI-Beschränkungen gesammelt überprüfen

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Verlauf, Branches und Diffs gezielt durchsuchen

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Das ist besonders nützlich, wenn die interessante Zeichenfolge nur in einem **Release-Branch**, **Tag** oder **gelöschten Commit** vorhanden war. Wenn deine Sourcegraph-Installation dies unterstützt, sind Suchanfragen mit `type:diff` und `type:commit` eine hervorragende Möglichkeit, dasselbe Problem ohne Klonen anzugehen.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Häufige blinde Flecken

- Die **Indexierung nur des Standard-Branches** ist weit verbreitet. Gehe nicht davon aus, dass die Codesuche alle Branches, Tags und den gesamten Verlauf abdeckt.
- **Große Dateien, vendorter Code, generierter Code oder Archive** werden möglicherweise übersprungen oder liefern viele irrelevante Ergebnisse.
- **Kommentare, Issues, PRs, Gists und Wikis** liegen oft außerhalb des Umfangs einer allgemeinen Codesuche und erfordern möglicherweise plattformspezifische Tools.
- **Codespaces- und Devcontainer-Konfigurationen können branch-spezifisch sein**. Sie können an mehreren `.devcontainer/<variant>/devcontainer.json` Pfaden liegen. Ein sauberer Standard-Branch bedeutet also nicht, dass die Entwicklungsumgebung überall sauber ist.<sup>[[4]](#references)</sup>
- **Wiederverwendbare Workflows/Aktionen und Devcontainer-Features können sich außerhalb der offensichtlichen Datei befinden**. Durchsuche `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` und `install.sh`, nicht nur die Workflow-Datei im Stammverzeichnis.
- **Die Suchsyntax unterscheidet sich je nach Plattform**. Ein Dork, der in der GitHub-Code-Suche funktioniert, muss für GitLab, Sourcegraph oder Sourcebot möglicherweise leicht angepasst werden.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Plattformspezifische Stolperfallen

- **GitHub Code Search** eignet sich zur schnellen Erkundung, durchsucht aber nur den **Standard-Branch** . Wenn du Feature-Branches, gelöschte Geheimnisse oder historischen Code benötigst, klone das Repository und durchsuche es lokal.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** ist auf den **Standard-Branch** beschränkt und indexiert nur Dateien, die kleiner als 1 MB sind und weniger als 20.000 Trigramme enthalten.<sup>[[2]](#references)</sup> **Advanced Search** kann weiterhin Kommentare, Commits und Wikis abdecken.<sup>[[11]](#references)</sup>
- **Sourcebot** indexiert standardmäßig den **Standard-Branch** , kann aber so konfiguriert werden, dass es zusätzliche Branches und Tags indexiert. Wenn du den Index kontrollierst, kannst du anschließend mit `rev:`-Filtern suchen.<sup>[[7]](#references)</sup>
- **Sourcegraph** unterstützt Regex-, Symbol-, Diff- und Commit-Abfragen. Verwende die strukturelle Suche nur, wenn sie aktiviert ist, und berücksichtige die dokumentierten Leistungseinschränkungen.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Wenn du in einem Repository nach Leaks suchst und etwas wie `git log -p` ausführst, vergiss nicht, dass es **weitere Branches mit anderen Commits** geben könnte, die Geheimnisse enthalten.!

Für die gezielte Suche nach Geheimnissen, GitHub-Dorks für die gesamte Organisation und Tools wie TruffleHog/Gitleaks siehe [die GitHub-Seite zu geleakten Geheimnissen](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Syntax der GitHub-Code-Suche](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [Exakte Codesuche in GitLab](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Referenz zur sicheren Verwendung von GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Referenz zu Dev-Container-Metadaten](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [Sourcebot-Such-API](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Sourcebot-Indexierung mehrerer Branches](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Sourcegraph-Code-Suche](https://sourcegraph.com/docs/code-search)
- [9] [Sourcegraph-Struktursuche](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Syntax für Sourcegraph-Suchabfragen](https://sourcegraph.com/docs/code-search/queries)
- [11] [Erweiterte GitLab-Suche](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Erstellen eines Dev-Container-Features](https://containers.dev/guide/author-a-feature)
- [15] [Untersuchungswerkzeuge für Sicherheitsvorfälle](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
