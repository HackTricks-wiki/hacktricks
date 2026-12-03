# <span class="translation-source-anchor" id="wide-source-code-search"></span>Recherche de code source à grande échelle

{{#include ../../banners/hacktricks-training.md}}

Cette page a pour objectif de répertorier les **plateformes permettant de rechercher du code** (littéral, par expression régulière, avec prise en compte des symboles ou limité à certains chemins) dans **des milliers ou des millions de dépôts**.

Cela permet de :

- **Rechercher des informations divulguées**
- **Rechercher des motifs vulnérables**
- **Cartographier les technologies, les hôtes internes, la CI/CD et l’infrastructure sous forme de code**
- **Partir du nom d’une entreprise ou d’une organisation pour explorer ses dépôts, branches et fichiers révélateurs**

- [**Sourcebot**](https://www.sourcebot.dev/) : outil de recherche de code open source et auto-hébergeable, avec recherche par expression régulière, par symbole et avec filtres dans les dépôts. Configurez des branches et des tags supplémentaires, puis interrogez-les avec `rev:` lorsque la couverture des branches est importante.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search) : recherche de code par expression régulière, opérateurs booléens, symbole, dépôt/fichier/langage, branche/commit, différences, et messages de commit.<sup>[[8]](#references)[[10]](#references)</sup> La recherche structurelle est facultative, car la documentation actuelle indique qu’elle est désactivée par défaut et limitée en matière de performances.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search) : prend en charge les expressions régulières, la logique booléenne et des qualificatifs tels que `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` et `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/) : recherche de code optimisée par Zoekt, avec des modes exact et par expression régulière, ainsi que des filtres tels que `file:`, `lang:`, `repo:` et `sym:`.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) constitue une solution de repli plus large, car elle permet de rechercher dans le code, les commentaires, les commits, les demandes de fusion et les wikis.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/) : service d’intelligence du code proposant une recherche booléenne, par expression régulière ou structurelle, ainsi que la récupération de fichiers et de symboles.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/) : recherche publique de code dans un million de dépôts GitHub, avec recherche dans le contenu, les fichiers et les chemins.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Fonctionnalités de recherche utiles

Lors de l’audit d’une organisation dans le cadre d’un programme de prime aux bogues ou d’une opération d’équipe rouge, les fonctionnalités les plus utiles sont généralement :

- La prise en charge des **expressions régulières** pour rechercher des formats de jetons, des schémas d’URL, des noms de fonctions dangereuses ou des fragments multilignes.
- Les **filtres de chemin** pour accéder directement aux fichiers à forte valeur, tels que `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` ou `nginx.conf`.
- Les **filtres de langage** pour distinguer le code applicatif de l’infrastructure sous forme de code et des pipelines.
- La **recherche prenant en compte les symboles** pour répertorier les gestionnaires, les intergiciels d’authentification, les consommateurs de webhooks, les fonctions utilitaires dangereuses ou des classes et méthodes précises.
- Les **opérateurs booléens** pour réduire le bruit : `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Recherche de révisions/différences** , lorsqu’elle est disponible, pour récupérer des **chaînes supprimées**, suivre les **changements liés à la sécurité** ou examiner des **branches/tags non par défaut** sans tout cloner au préalable.

## <span class="translation-source-anchor" id="practical-methodology"></span>Méthodologie pratique

1. **Commencez par les plateformes indexées** pour repérer rapidement les dépôts, les propriétaires, les chemins et les familles de code.
2. **Orientez votre recherche vers les emplacements à forte valeur** au lieu de rechercher uniquement les chaînes génériques `password`/`secret`.
3. **Recherchez la surface d’attaque, pas seulement les identifiants** :
   - Workflows CI/CD, workflows réutilisables, actions composites et scripts de déploiement
   - Fichiers d’amorçage Dev Containers / Codespaces et fonctionnalités personnalisées
   - Manifestes Terraform/Helm/Kubernetes
   - Intégrations SSO/OIDC/SAML
   - URL internes, hôtes de préproduction, panneaux d’administration, courtiers de messages et points de terminaison de rappel
   - Chemins de code dangereux (`exec`, rendu de modèles, récupérateurs SSRF, désérialiseurs, extraction ZIP, chargeurs YAML, etc.)
4. **Clonez et effectuez les recherches localement** si vous avez besoin de branches non par défaut, de l’historique complet, d’une meilleure prise en charge des expressions régulières ou d’une automatisation en masse.
5. **Passez à des outils d’analyse spécialisés** si l’objectif est le tri ou la vérification de secrets (par exemple, consultez la page dédiée ci-dessous).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Idées de requêtes à forte valeur

Elles sont volontairement générales afin que vous puissiez les adapter à la syntaxe de GitHub, GitLab, Sourcegraph ou Sourcebot :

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Fichiers récents à forte valeur à examiner en priorité

- **`.github/workflows/*.yml`** : Examinez les déclencheurs privilégiés `pull_request_target` et `workflow_run`, ainsi que les lignes `uses:` de tiers épinglées uniquement sur des tags/branches plutôt que sur des SHA de commit complets.<sup>[[3]](#references)</sup> Recherchez également `workflow_call`, `secrets: inherit`, `id-token: write` et `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** et **`.devcontainer.json`** : Recherchez `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, ainsi que les Dockerfiles/scripts référencés pour découvrir les valeurs d’environnement, les commandes d’amorçage, les montages et les fichiers associés.<sup>[[4]](#references)</sup>
- **Fonctionnalités Dev Container** (`devcontainer-feature.json`, `install.sh`) : Examinez les deux fichiers, car la structure minimale d’une fonctionnalité comprend des métadonnées et un script d’entrée `install.sh`.<sup>[[14]](#references)</sup>
- **Autres fichiers CI/plan de contrôle** : `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Recherche locale à grande échelle lorsque la recherche indexée ne suffit pas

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

Utilisez la recherche locale lorsque vous devez :

- Rechercher dans les **branches autres que la branche par défaut** ou les **tags**
- Rechercher dans l’**historique Git**
- Exécuter des requêtes **PCRE2/multilignes** de façon plus intensive
- Trier par lots de nombreux dépôts sans les limites de l’interface utilisateur

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Rechercher explicitement dans l’historique, les branches et les différences

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

C’est particulièrement utile lorsque la chaîne recherchée n’existait que dans une **branche de version**, un **tag** ou un **commit supprimé**. Si votre déploiement Sourcegraph le permet, les recherches `type:diff` et `type:commit` constituent une excellente solution de repli sans clonage pour le même problème.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Angles morts courants

- L’**indexation limitée à la branche par défaut** est courante. Ne partez pas du principe que la recherche de code couvre toutes les branches, tous les tags ou tout l’historique.
- Les **fichiers volumineux, le code fournisseur, le code généré ou les archives** peuvent être ignorés ou générer du bruit.
- Les **commentaires, problèmes, demandes de fusion, gists et wikis** échappent souvent au périmètre de la recherche de code générique et peuvent nécessiter des outils propres à la plateforme.
- Les **configurations Codespaces / devcontainer peuvent être propres à une branche**. Elles peuvent se trouver dans plusieurs chemins `.devcontainer/<variant>/devcontainer.json`, donc une branche par défaut propre ne signifie pas que l’environnement de développement est propre partout.<sup>[[4]](#references)</sup>
- Les **workflows/actions réutilisables et les fonctionnalités devcontainer peuvent se trouver ailleurs que dans le fichier évident**. Recherchez `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` et `install.sh`, et pas seulement dans le fichier de workflow à la racine.
- La **syntaxe de recherche varie selon la plateforme**. Une requête ciblée qui fonctionne dans GitHub Code Search peut nécessiter de légères modifications pour GitLab, Sourcegraph ou Sourcebot.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Particularités propres aux plateformes

- **GitHub Code Search** est utile pour une reconnaissance rapide, mais ne recherche que dans la **branche par défaut** . Si vous avez besoin des branches de fonctionnalités, des secrets supprimés ou du code historique, clonez le dépôt et effectuez la recherche localement.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** est limité à la **branche par défaut** et n’indexe que les fichiers de moins de 1 Mo et contenant moins de 20 000 trigrammes.<sup>[[2]](#references)</sup> **Advanced Search** peut néanmoins couvrir les commentaires, les commits et les wikis.<sup>[[11]](#references)</sup>
- **Sourcebot** indexe la **branche par défaut** par défaut, mais peut être configuré pour indexer d’autres branches/tags, qui peuvent ensuite être recherchés à l’aide de filtres `rev:` lorsque vous contrôlez l’index.<sup>[[7]](#references)</sup>
- **Sourcegraph** prend en charge les requêtes par expression régulière, symbole, différence et commit ; n’utilisez la recherche structurelle que si elle est activée et tenez compte de ses limites de performances documentées.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Lorsque vous recherchez des fuites dans un dépôt et exécutez une commande comme `git log -p`, n’oubliez pas qu’il peut y avoir d’**autres branches contenant d’autres commits** avec des secrets!

Pour rechercher spécifiquement des secrets, utiliser des requêtes ciblées GitHub à l’échelle de l’organisation et des outils comme TruffleHog/Gitleaks, consultez [la page GitHub sur les secrets divulgués](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Syntaxe de GitHub Code Search](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [Recherche exacte de code GitLab](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Référence pour une utilisation sécurisée de GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Référence des métadonnées Dev Container](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [API de recherche Sourcebot](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Indexation multi-branche de Sourcebot](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Recherche de code Sourcegraph](https://sourcegraph.com/docs/code-search)
- [9] [Recherche structurelle Sourcegraph](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Syntaxe des requêtes de recherche Sourcegraph](https://sourcegraph.com/docs/code-search/queries)
- [11] [Recherche avancée GitLab](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Créer une fonctionnalité Dev Container](https://containers.dev/guide/author-a-feature)
- [15] [Outils d’investigation des incidents de sécurité](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
