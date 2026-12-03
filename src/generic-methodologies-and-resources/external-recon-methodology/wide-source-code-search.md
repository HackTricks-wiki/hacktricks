# <span class="translation-source-anchor" id="wide-source-code-search"></span>大规模源码搜索

{{#include ../../banners/hacktricks-training.md}}

本页旨在列举**支持代码搜索的平台**（字面匹配、正则表达式、符号感知或限定路径搜索），覆盖**数千/数百万个代码仓库**。

这有助于：

- **搜索泄露的信息**
- **搜索易受攻击的模式**
- **梳理技术、内部主机、CI/CD 和基础设施即代码**
- **从公司/组织名称入手，定位代码仓库、分支和高价值文件**

- [**Sourcebot**](https://www.sourcebot.dev/)：开源且可自托管的代码搜索工具，支持正则表达式、符号搜索，以及跨仓库的筛选搜索。可配置其他分支/标签，并在需要覆盖这些分支时使用 `rev:` 查询。<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search)：支持正则表达式、布尔逻辑、符号、仓库/文件/语言、分支/提交、差异， 以及提交消息查询。<sup>[[8]](#references)[[10]](#references)</sup>结构化搜索为可选功能，因为当前文档指出该功能默认禁用，且性能受限。<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search)：支持正则表达式、布尔逻辑，以及 `repo:`、`org:`、`user:`、`path:`、`language:`、`symbol:` 等限定符， `content:` 和 `is:`。<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/)：由 Zoekt 驱动的代码搜索，支持精确匹配和正则表达式模式，以及 `file:`、`lang:`、`repo:` 和 `sym:` 等筛选条件。<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/)可作为更广泛的备用方案，因为它支持搜索代码、评论、提交、合并请求和 Wiki。<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/)：代码智能服务，支持布尔逻辑/正则表达式/结构化代码搜索，以及文件和符号检索。<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/)：可在 GitHub 上的百万个代码仓库中进行公开代码搜索，支持搜索内容、文件和路径。<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>实用的搜索功能

在漏洞赏金/红队场景中审计某个组织时，通常最实用的功能包括：

- 支持**正则表达式**，以搜索令牌格式、URL 方案、危险函数名或多行片段。
- 使用**路径筛选器**直接定位高价值文件，例如 `.github/workflows/`、`terraform/`、`helm/`、`.env`、`values.yaml`、`secrets.*`、`credentials.*`、`Dockerfile`、`Jenkinsfile` 或 `nginx.conf`。
- 使用**语言筛选器**，将应用代码与基础设施即代码和流水线区分开来。
- 使用**符号感知搜索**，列出处理程序、身份验证中间件、Webhook 消费者、危险的辅助函数或特定类/方法。
- 使用**布尔运算符**减少噪声：`NOT path:test`、`NOT is:generated`、`NOT is:vendored`、`foo OR bar`。
- 有条件时进行**修订/差异搜索**，以便找回**已删除的字符串**、跟踪**与安全相关的更改**，或在无需先克隆所有内容的情况下检查**非默认分支/标签**。

## <span class="translation-source-anchor" id="practical-methodology"></span>实用方法

1. 先从**已建立索引的平台入手**，快速识别代码库、所有者、路径和代码类别。
2. 将搜索范围转向**高信号位置**，不要只搜索通用的`password`/`secret`字符串。
3. **搜索攻击面，而不只是凭据**：
   - CI/CD 工作流、可复用工作流、复合操作和部署脚本
   - Dev Containers / Codespaces 引导文件和自定义功能
   - Terraform/Helm/Kubernetes 清单
   - SSO/OIDC/SAML 集成
   - 内部 URL、预发布主机、管理面板、消息代理和回调端点
   - 危险代码路径（`exec`、模板渲染、SSRF 获取器、反序列化器、ZIP 解压、YAML 加载器等）
4. 当需要非默认分支、完整历史记录、更好的正则表达式支持或批量自动化时，**克隆代码库并在本地搜索**。
5. 当目标是对机密进行分类或验证时，**升级到专用扫描器**（例如，参见下方的专门页面）。

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>高信号查询思路

以下查询特意写得比较宽泛，方便你根据 GitHub、GitLab、Sourcegraph 或 Sourcebot 的语法进行调整：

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>值得优先检查的新近高信号文件

- **`.github/workflows/*.yml`**：检查具有高权限的 `pull_request_target` 和 `workflow_run` 触发器，以及第三方 `uses:` 行是否仅固定到标签/分支，而非完整的提交 SHA。<sup>[[3]](#references)</sup>还要搜索 `workflow_call`， `secrets: inherit`、`id-token: write` 和 `runs-on: self-hosted`。
- **`.devcontainer/devcontainer.json`**、**`.devcontainer/<variant>/devcontainer.json`** 和 **`.devcontainer.json`**：搜索 `remoteEnv`、`containerEnv`、`initializeCommand`、`postCreateCommand`、`mounts`， 以及被引用的 Dockerfile/脚本，以发现环境值、引导命令、挂载项和相关文件。<sup>[[4]](#references)</sup>
- **Dev Container 功能**（`devcontainer-feature.json`、`install.sh`）：检查这两个文件，因为 Feature 的最低布局要求包含元数据和一个 `install.sh` 入口脚本。<sup>[[14]](#references)</sup>
- **其他 CI/控制平面文件**：`.gitlab-ci.yml`、`azure-pipelines.yml`、`cloudbuild.yaml`、`Jenkinsfile`、`buildkite*`、`atlantis.yaml`， `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>索引搜索不足时进行大规模本地搜索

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

在以下情况下使用本地搜索：

- 搜索**非默认分支**或**标签**
- 搜索**Git 历史记录**
- 更积极地运行 **PCRE2/多行**查询
- 批量排查多个代码库，不受 UI 限制

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>明确搜索历史记录、分支和差异

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

当目标字符串只存在于某个**发布分支**、**标签**或**已删除的提交**中时，这尤其有用。如果你的 Sourcegraph 部署支持此功能，`type:diff` 和 `type:commit` 搜索是在不克隆代码库的情况下处理同一问题的绝佳切入点。<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>常见盲点

- **仅对默认分支建立索引**很常见。不要以为代码搜索涵盖了所有分支、标签和历史记录。
- **大型文件、第三方代码、生成的代码或存档**可能会被跳过，或产生大量噪声。
- **评论、议题、PR、代码片段和 Wiki**通常不在通用代码搜索的范围内，可能需要使用特定平台的工具。
- **Codespaces / devcontainer 配置可能因分支而异**。它们可能位于多个`.devcontainer/<variant>/devcontainer.json`路径中，因此默认分支干净，并不代表所有地方的开发环境都干净。<sup>[[4]](#references)</sup>
- **可复用的工作流/操作和 devcontainer 功能可能位于不那么显眼的文件中**。请搜索 `.github/actions/`、`action.yml`、`action.yaml`、`devcontainer-feature.json` 和 `install.sh`，而不只是顶层工作流文件。
- **不同平台的搜索语法各不相同**。适用于 GitHub Code Search 的搜索语句，在 GitLab、Sourcegraph 或 Sourcebot 上可能需要稍作修改。

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>各平台的注意事项

- **GitHub Code Search**适合快速侦察，但它只搜索**默认分支**。如果你需要查找功能分支、已删除的密钥或历史代码，请克隆代码库并在本地搜索。<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search**有**默认分支**限制，而且只会为小于 1 MB 且三元组数量少于 20,000 的文件建立索引。<sup>[[2]](#references)</sup> **Advanced Search**仍可搜索评论、提交和 Wiki。<sup>[[11]](#references)</sup>
- **Sourcebot**默认会为**默认分支**建立索引，但你可以将其配置为索引其他分支/标签；如果你能控制索引，还可以使用 `rev:` 筛选条件进行搜索。<sup>[[7]](#references)</sup>
- **Sourcegraph**支持正则表达式、符号、差异和提交查询；仅在启用结构化搜索的情况下使用该功能，并留意文档所述的性能限制。<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> 在代码库中查找泄露信息并运行类似 `git log -p` 的命令时，别忘了**其他分支中可能还有包含密钥的其他提交** !

如需专门搜寻密钥、在整个组织范围内使用 GitHub 搜索语句，以及使用 TruffleHog/Gitleaks 等工具，请参阅[GitHub 泄露密钥页面](github-leaked-secrets.md)。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [GitHub Code Search 语法](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [GitLab 精确代码搜索](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [GitHub Actions 安全使用参考](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Dev Container 元数据参考](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [Sourcebot 搜索 API](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Sourcebot 多分支索引](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Sourcegraph 代码搜索](https://sourcegraph.com/docs/code-search)
- [9] [Sourcegraph 结构化搜索](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sourcegraph 搜索查询语法](https://sourcegraph.com/docs/code-search/queries)
- [11] [GitLab 高级搜索](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [编写 Dev Container 功能](https://containers.dev/guide/author-a-feature)
- [15] [安全事件调查工具](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
