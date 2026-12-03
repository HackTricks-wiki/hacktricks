# <span class="translation-source-anchor" id="wide-source-code-search"></span>Pesquisa abrangente de código-fonte

{{#include ../../banners/hacktricks-training.md}}

O objetivo desta página é enumerar **plataformas que permitem pesquisar código** (literal, por expressão regular, com reconhecimento de símbolos ou restrita a caminhos) em **milhares/milhões de repositórios**.

Isso é útil para:

- **Pesquisar informações vazadas**
- **Pesquisar padrões vulneráveis**
- **Mapear tecnologias, hosts internos, CI/CD e infraestrutura como código**
- **Partir do nome de uma empresa/organização para chegar a repositórios, branches e arquivos com sinais relevantes**

- [**Sourcebot**](https://www.sourcebot.dev/): pesquisa de código de código aberto/auto-hospedada, com expressões regulares, símbolos e filtros em vários repositórios. Configure branches/tags adicionais e consulte-os com `rev:` quando a cobertura de branches for importante.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): pesquisa de código com expressões regulares, operadores booleanos, símbolos, repositórios/arquivos/linguagens, branches/commits, diffs, e consultas a mensagens de commit.<sup>[[8]](#references)[[10]](#references)</sup> A pesquisa estrutural é opcional, pois a documentação atual a descreve como desativada por padrão e limitada em termos de desempenho.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): oferece suporte a expressões regulares, lógica booleana e qualificadores como `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` e `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): pesquisa de código baseada no Zoekt, com modos exato e de expressão regular e filtros como `file:`, `lang:`, `repo:` e `sym:`.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) é uma alternativa mais abrangente, pois permite pesquisar código, comentários, commits, solicitações de merge e wikis.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): serviço de inteligência de código com pesquisa booleana, por expressões regulares e estrutural, além de recuperação de arquivos e símbolos.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): pesquisa pública de código em um milhão de repositórios do GitHub, com busca por conteúdo, arquivos e caminhos.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Recursos de pesquisa úteis

Ao auditar uma organização em um contexto de programa de recompensas por bugs/equipe vermelha, os recursos mais úteis geralmente são:

- Suporte a **expressões regulares** para pesquisar formatos de tokens, esquemas de URL, nomes de funções perigosas ou trechos com várias linhas.
- **Filtros de caminho** para ir diretamente a arquivos de alto valor, como `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` ou `nginx.conf`.
- **Filtros de linguagem** para separar o código da aplicação da infraestrutura como código e dos pipelines.
- **Pesquisa com reconhecimento de símbolos** para enumerar handlers, middleware de autenticação, consumidores de webhook, funções auxiliares perigosas ou classes/métodos específicos.
- **Operadores booleanos** para reduzir o ruído: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Pesquisa de revisões/diffs** , quando disponível, para recuperar **strings excluídas**, acompanhar **alterações relevantes para a segurança** ou inspecionar **branches/tags não padrão** sem clonar tudo primeiro.

## <span class="translation-source-anchor" id="practical-methodology"></span>Metodologia prática

1. **Comece pelas plataformas indexadas** para identificar rapidamente repositórios, responsáveis, caminhos e famílias de código.
2. **Explore locais com alto sinal** em vez de pesquisar apenas strings genéricas como `password`/`secret`.
3. **Pesquise a superfície de ataque, não apenas credenciais**:
   - Fluxos de trabalho de CI/CD, fluxos reutilizáveis, ações compostas e scripts de implantação
   - Arquivos de inicialização do Dev Containers / Codespaces e recursos personalizados
   - Manifestos de Terraform/Helm/Kubernetes
   - Integrações de SSO/OIDC/SAML
   - URLs internas, hosts de staging, painéis de administração, brokers de mensagens e endpoints de callback
   - Caminhos de código perigosos (`exec`, renderização de templates, buscadores SSRF, desserializadores, extração de ZIP, carregadores YAML etc.)
4. **Clone e pesquise localmente** quando precisar de branches não padrão, histórico completo, melhor suporte a expressões regulares ou automação em lote.
5. **Recorra a scanners dedicados** quando o objetivo for triagem ou verificação de segredos (por exemplo, consulte a página específica abaixo).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Ideias de consultas com alto sinal

Estas consultas são intencionalmente amplas para que você possa adaptá-las à sintaxe do GitHub, GitLab, Sourcegraph ou Sourcebot:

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Arquivos recentes com alto sinal que vale a pena priorizar

- **`.github/workflows/*.yml`**: revise os gatilhos privilegiados `pull_request_target` e `workflow_run`, além das linhas de terceiros `uses:` fixadas apenas a tags/branches em vez de SHAs de commit completos.<sup>[[3]](#references)</sup> Pesquise também por `workflow_call`, `secrets: inherit`, `id-token: write` e `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** e **`.devcontainer.json`**: pesquise por `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, e pelos Dockerfiles/scripts referenciados para descobrir valores de ambiente, comandos de inicialização, mounts e arquivos relacionados.<sup>[[4]](#references)</sup>
- **Recursos do Dev Container** (`devcontainer-feature.json`, `install.sh`): inspecione ambos os arquivos, pois a estrutura mínima de um recurso inclui metadados e um script de entrada `install.sh`.<sup>[[14]](#references)</sup>
- **Outros arquivos de CI/plano de controle**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Pesquisa local em massa quando a pesquisa indexada não for suficiente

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

Pesquise localmente quando precisar:

- Pesquisar **branches não padrão** ou **tags**
- Pesquisar **o histórico do Git**
- Executar consultas **PCRE2/multilinha** com mais agressividade
- Fazer triagem em lote de muitos repositórios, sem limites da interface

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Pesquisar explicitamente no histórico, nas branches e nos diffs

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Isso é especialmente útil quando a string interessante só existia em uma **branch de lançamento**, **tag** ou **commit excluído**. Se a sua implantação do Sourcegraph oferecer suporte, as pesquisas `type:diff` e `type:commit` são uma excelente alternativa sem precisar clonar para investigar o mesmo problema.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Pontos cegos comuns

- A **indexação apenas da branch padrão** é comum. Não presuma que a pesquisa de código abranja todas as branches, tags e o histórico.
- **Arquivos grandes, código de terceiros, código gerado ou arquivos compactados** podem ser ignorados ou gerar ruído.
- **Comentários, issues, PRs, gists e wikis** muitas vezes estão fora do escopo da pesquisa genérica de código e podem exigir ferramentas específicas da plataforma.
- **As configurações do Codespaces/devcontainer podem variar conforme a branch**. Elas podem estar em vários caminhos `.devcontainer/<variant>/devcontainer.json`, então uma branch padrão limpa não significa que o ambiente de desenvolvimento esteja limpo em todos os lugares.<sup>[[4]](#references)</sup>
- **Workflows/actions reutilizáveis e recursos de devcontainer podem estar fora do arquivo óbvio**. Pesquise `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` e `install.sh`, não apenas o arquivo de workflow de nível superior.
- **A sintaxe de pesquisa varia de uma plataforma para outra**. Uma consulta avançada que funciona na Pesquisa de Código do GitHub pode precisar de pequenos ajustes no GitLab, Sourcegraph ou Sourcebot.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Particularidades de cada plataforma

- A **Pesquisa de Código do GitHub** é útil para uma investigação rápida, mas pesquisa apenas a **branch padrão** . Se precisar de branches de recursos, segredos excluídos ou código histórico, clone o repositório e pesquise localmente.<sup>[[15]](#references)</sup>
- A **Pesquisa Exata de Código do GitLab** tem a limitação da **branch padrão** e indexa apenas arquivos menores que 1 MB e com menos de 20.000 trigramas.<sup>[[2]](#references)</sup> **A Pesquisa Avançada** ainda pode abranger comentários, commits e wikis.<sup>[[11]](#references)</sup>
- O **Sourcebot** indexa a **branch padrão** por padrão, mas pode ser configurado para indexar branches/tags adicionais, que podem ser pesquisadas com filtros `rev:` quando você controla o índice.<sup>[[7]](#references)</sup>
- O **Sourcegraph** oferece suporte a consultas de regex, símbolos, diffs e commits; use a pesquisa estrutural apenas quando estiver habilitada e leve em conta os limites de desempenho documentados.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Ao procurar vazamentos em um repositório e executar algo como `git log -p`, não se esqueça de que pode haver **outras branches com outros commits** contendo segredos!

Para procurar segredos especificamente, usar consultas avançadas no GitHub para toda a organização e ferramentas como TruffleHog/Gitleaks, consulte [a página do GitHub sobre segredos vazados](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Sintaxe da Pesquisa de Código do GitHub](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [Pesquisa Exata de Código do GitLab](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Referência para uso seguro do GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Referência de metadados do Dev Container](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [API de pesquisa do Sourcebot](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Indexação de várias ramificações do Sourcebot](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Pesquisa de código do Sourcegraph](https://sourcegraph.com/docs/code-search)
- [9] [Pesquisa estrutural do Sourcegraph](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sintaxe de consulta de pesquisa do Sourcegraph](https://sourcegraph.com/docs/code-search/queries)
- [11] [Pesquisa avançada do GitLab](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Criação de um recurso do Dev Container](https://containers.dev/guide/author-a-feature)
- [15] [Ferramentas de investigação para incidentes de segurança](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
