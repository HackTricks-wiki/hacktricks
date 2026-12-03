# <span class="translation-source-anchor" id="wide-source-code-search"></span>Búsqueda de código en múltiples fuentes

{{#include ../../banners/hacktricks-training.md}}

El objetivo de esta página es enumerar **plataformas que permiten buscar código** (literal, con expresiones regulares, con reconocimiento de símbolos o limitada a rutas) en **miles o millones de repositorios**.

Esto es útil para:

- **Buscar información filtrada**
- **Buscar patrones vulnerables**
- **Mapear tecnologías, hosts internos, CI/CD e infraestructura como código**
- **Pasar del nombre de una empresa u organización a sus repositorios, ramas y archivos con señales relevantes**

- [**Sourcebot**](https://www.sourcebot.dev/): búsqueda de código de código abierto o autohospedada con expresiones regulares, símbolos y filtros en todos los repositorios. Configura ramas y etiquetas adicionales, y consulta en ellas con `rev:` cuando importe la cobertura de las ramas.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): búsqueda de código con expresiones regulares, operadores booleanos, símbolos, repositorios/archivos/lenguajes, ramas/confirmaciones, diferencias, y consultas de mensajes de confirmación.<sup>[[8]](#references)[[10]](#references)</sup> La búsqueda estructural es opcional porque la documentación actual indica que está deshabilitada de forma predeterminada y tiene limitaciones de rendimiento.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): admite expresiones regulares, lógica booleana y calificadores como `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` y `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): búsqueda de código basada en Zoekt, con modos exacto y de expresiones regulares, y filtros como `file:`, `lang:`, `repo:` y `sym:`.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) es una alternativa más amplia porque puede buscar en código, comentarios, confirmaciones, solicitudes de fusión y wikis.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): servicio de inteligencia de código con búsqueda booleana, por expresiones regulares y estructural, además de recuperación de archivos y símbolos.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): búsqueda pública de código en un millón de repositorios de GitHub, con búsqueda de contenido, archivos y rutas.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Funciones de búsqueda útiles

Al auditar una organización en el contexto de un programa de recompensas por errores o de un equipo rojo, las funciones más útiles suelen ser:

- Compatibilidad con **expresiones regulares** para buscar formatos de tokens, esquemas de URL, nombres de funciones peligrosas o fragmentos de varias líneas.
- **Filtros de ruta** para ir directamente a archivos de gran valor, como `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` o `nginx.conf`.
- **Filtros de lenguaje** para separar el código de la aplicación de la infraestructura como código y las canalizaciones.
- **Búsqueda con reconocimiento de símbolos** para enumerar manejadores, middleware de autenticación, consumidores de webhooks, funciones auxiliares peligrosas o clases y métodos específicos.
- **Operadores booleanos** para reducir el ruido: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Búsqueda de revisiones/diferencias** cuando esté disponible, para poder recuperar **cadenas eliminadas**, seguir **cambios relevantes para la seguridad** o inspeccionar **ramas/etiquetas que no sean las predeterminadas** sin clonar todo primero.

## <span class="translation-source-anchor" id="practical-methodology"></span>Metodología práctica

1. **Empieza por las plataformas indexadas** para identificar rápidamente repositorios, propietarios, rutas y familias de código.
2. **Busca en ubicaciones de alto valor** en lugar de buscar únicamente cadenas genéricas como `password`/`secret`.
3. **Busca la superficie de ataque, no solo credenciales**:
   - Flujos de trabajo de CI/CD, flujos reutilizables, acciones compuestas y scripts de implementación
   - Archivos de inicialización y características personalizadas de Dev Containers / Codespaces
   - Manifiestos de Terraform/Helm/Kubernetes
   - Integraciones de SSO/OIDC/SAML
   - URL internas, hosts de staging, paneles de administración, agentes de mensajes y endpoints de devolución de llamada
   - Rutas de código peligrosas (`exec`, renderizado de plantillas, mecanismos de obtención SSRF, deserializadores, extracción de ZIP, cargadores de YAML, etc.)
4. **Clona y busca localmente** cuando necesites ramas no predeterminadas, el historial completo, mejor compatibilidad con expresiones regulares o automatización masiva.
5. **Recurre a analizadores especializados** cuando el objetivo sea clasificar o verificar secretos (por ejemplo, consulta la página especializada que aparece abajo).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Ideas para consultas de alto valor

Estas consultas son deliberadamente amplias para que puedas adaptarlas a la sintaxis de GitHub, GitLab, Sourcegraph o Sourcebot:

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Archivos recientes de alto valor que conviene priorizar

- **`.github/workflows/*.yml`**: Revisa los activadores privilegiados `pull_request_target` y `workflow_run`, así como las líneas `uses:` de terceros que estén fijadas solo a etiquetas o ramas en lugar de a SHA de confirmación completos.<sup>[[3]](#references)</sup> Busca también `workflow_call`, `secrets: inherit`, `id-token: write` y `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** y **`.devcontainer.json`**: Busca `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, y Dockerfiles/scripts referenciados para descubrir valores de entorno, comandos de inicialización, montajes y archivos relacionados.<sup>[[4]](#references)</sup>
- **Características de Dev Container** (`devcontainer-feature.json`, `install.sh`): Inspecciona ambos archivos, porque la estructura mínima de una característica incluye metadatos y un script de punto de entrada `install.sh`.<sup>[[14]](#references)</sup>
- **Otros archivos de CI/plano de control**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Búsqueda local masiva cuando la búsqueda indexada no basta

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

Usa la búsqueda local cuando necesites:

- Buscar **ramas que no sean la predeterminada** o **etiquetas**
- Buscar en el **historial de Git**
- Ejecutar consultas **PCRE2/multilínea** de forma más exhaustiva
- Analizar por lotes muchos repositorios sin límites de la interfaz

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Buscar explícitamente en el historial, las ramas y las diferencias

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Esto resulta especialmente útil cuando la cadena que te interesa solo existía en una **rama de lanzamiento**, una **etiqueta** o un **commit eliminado**. Si tu implementación de Sourcegraph lo admite, las búsquedas `type:diff` y `type:commit` son una excelente alternativa sin clonar para el mismo problema.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Puntos ciegos habituales

- La **indexación limitada únicamente a la rama predeterminada** es habitual. No des por sentado que la búsqueda de código abarca todas las ramas, etiquetas y el historial.
- Es posible que se omitan los **archivos grandes, el código de terceros, el código generado o los archivos comprimidos** , o que generen ruido.
- Los **comentarios, las incidencias, las solicitudes de incorporación de cambios, los gists y las wikis** suelen quedar fuera del alcance de la búsqueda de código genérica y pueden requerir herramientas específicas de la plataforma.
- Las **configuraciones de Codespaces y devcontainer pueden variar según la rama**. Pueden estar en varias rutas `.devcontainer/<variant>/devcontainer.json`, así que una rama predeterminada limpia no significa que el entorno de desarrollo esté limpio en todas partes.<sup>[[4]](#references)</sup>
- Los **flujos de trabajo y las acciones reutilizables, así como las funciones de devcontainer, pueden estar fuera del archivo más evidente**. Busca `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` y `install.sh`, no solo el archivo de flujo de trabajo de nivel superior.
- La **sintaxis de búsqueda varía según la plataforma**. Una consulta especializada que funciona en GitHub Code Search quizá requiera pequeños cambios para GitLab, Sourcegraph o Sourcebot.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Particularidades de cada plataforma

- **GitHub Code Search** es útil para una exploración rápida, pero solo busca en la **rama predeterminada** . Si necesitas ramas de funcionalidades, secretos eliminados o código histórico, clona el repositorio y búscalo localmente.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** tiene una limitación que restringe la búsqueda a la **rama predeterminada** y solo indexa archivos de menos de 1 MB con menos de 20 000 trigramas.<sup>[[2]](#references)</sup> **Advanced Search** aún puede abarcar comentarios, commits y wikis.<sup>[[11]](#references)</sup>
- **Sourcebot** indexa la **rama predeterminada** de forma predeterminada, pero se puede configurar para indexar ramas o etiquetas adicionales y, cuando controlas el índice, buscar en ellas con filtros `rev:`.<sup>[[7]](#references)</sup>
- **Sourcegraph** admite consultas de expresiones regulares, símbolos, diferencias y commits; usa la búsqueda estructural solo donde esté habilitada y ten en cuenta sus límites de rendimiento documentados.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Cuando busques filtraciones en un repositorio y ejecutes algo como `git log -p`, no olvides que puede haber **otras ramas con otros commits** que contengan secretos!

Para buscar secretos específicamente, hacer consultas especializadas en GitHub para toda la organización y usar herramientas como TruffleHog/Gitleaks, consulta [la página de GitHub sobre secretos filtrados](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Sintaxis de búsqueda de código de GitHub](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [Búsqueda exacta de código de GitLab](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Referencia sobre el uso seguro de GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Referencia de metadatos de Dev Container](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [API de búsqueda de Sourcebot](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Indexación de varias ramas de Sourcebot](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Búsqueda de código de Sourcegraph](https://sourcegraph.com/docs/code-search)
- [9] [Búsqueda estructural de Sourcegraph](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sintaxis de consultas de búsqueda de Sourcegraph](https://sourcegraph.com/docs/code-search/queries)
- [11] [Búsqueda avanzada de GitLab](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Cómo crear una característica de Dev Container](https://containers.dev/guide/author-a-feature)
- [15] [Herramientas de investigación para incidentes de seguridad](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
