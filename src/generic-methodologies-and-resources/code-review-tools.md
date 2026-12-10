# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>源代码审查 / SAST 工具

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>指南和工具列表

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>C/C++ 手动审查中容易忽略的问题

手动审查 **C/C++** 代码时，请留意那些单独看来安全、但在控制流后续阶段重复使用其输出时可能变得可被利用的 API 和模式。<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>非可重入的 libc 返回缓冲区导致安全检查失效

一些旧式网络/字符串辅助函数会返回指向**静态内部存储区**的指针。一个典型例子是 `inet_ntoa()`：保存其返回的指针后再次调用该函数，通常会导致第二次调用覆盖同一个缓冲区。

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

这类代码可能会悄无声息地破坏**允许列表 / 相等性检查**，因为两个指针可能指向同一个最终字符串。审查时，只要返回的指针符合以下情况，就应将这些 API 视为可疑：

- 被保存起来以供之后比较
- 在不同分支中重复使用
- 用于 SSRF 防护或主机允许列表等策略决策

优先使用将结果写入调用方提供的缓冲区的 API（`inet_ntop`、`snprintf`、带固定边界的显式复制）。

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>经过验证的输入随后又被用于 `system()` / shell 调用

一种常见的审查疏漏是：先用解析器验证输入，之后又在 shell 命令中重复使用**原始字符串**：

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

解析数据**并不能**让原始字符串变得安全。如果执行流到达 `system()`、`popen()`、`execl("/bin/sh", ...)` 或类似的 shell 后端辅助函数，原始输入中的元字符仍可能导致**命令注入 / 远程代码执行（RCE）**。

审查时，请检查是否存在以下步骤：

1. 将输入解析或规范化为结构化对象。
2. 使用解析后的形式作出安全决策。
3. 之后又将原始字符串传递给 shell。

更安全的模式：

- 完全避免使用 shell
- 使用 `execve()`/`posix_spawn()`，并传入固定的 argv 数组
- 根据经过验证的规范形式生成要执行的参数，而不是使用原始输入

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>由用户控制的注册表/配置来源操纵内核控制流

在 Windows 驱动程序代码中，**由用户选择的注册表路径**或类似配置来源不应直接影响特权控制流。请审查以下模式：

- `WdfRequestRetrieveInputBuffer` 或提供注册表路径的 IOCTL 输入
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` 直接写入栈变量/局部变量
- 用于选择回调、操作模式或其他安全敏感分支的查询值

如果攻击者控制键路径，通常就不仅能控制数据，还能控制**值类型、大小以及是否存在的语义**。这可能使“读取配置并选择回调”的工作流演变为**可靠的 DoS**，有时甚至成为**内核代码执行原语**。

审查时的危险信号：

- 接受来自用户模式的绝对注册表路径
- 没有可信注册表配置单元/键的允许列表
- 复制到整数/结构体之前，没有严格验证类型/长度
- 从注册表读取的值被全局存储，之后用作函数指针、分发选择器或能力标志

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>值得检查的 Windows 路径处理陷阱

审查 Windows 用户模式代码时，明确检查：<sup>[[1]](#references)[[2]](#references)</sup>

- `CreateProcess*` 调用点和服务定义中的**未加引号路径**问题
- ANSI/宽字符不匹配，导致 Unicode 字符在路径规范化过程中发生转换
- **WorstFit / Best-Fit** 类问题：ANSI API 将 Unicode 重新解释为分隔符或路径遍历原语<sup>[[3]](#references)</sup>

当路径以宽字符形式通过验证，但之后由 ANSI API 或命令行构造器处理时，这些问题尤其值得关注。

## <span class="translation-source-anchor" id="multi-language-tools"></span>多语言工具

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - AI 智能体](https://www.naxusai.com/)

有一个**免费审查 PR 的软件包**。

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>智能体式 SAST 流水线

现代**AI 辅助代码审查**采用**分阶段流水线**的效果，比使用单条`scan this repo`提示词更好。诸如 **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** 等工具采用的一种实用模式是：<sup>[[4]](#references)[[5]](#references)</sup>

Project Glasswing 等大型防御计划也体现了前沿模型在漏洞发现中的应用日益广泛，但在修复问题之前，仍需由人依据证据验证模型的输出。<sup>[[7]](#references)</sup>

1. **先进行威胁建模**：在深入审查之前，梳理入口点、资产、信任边界、API 边界、授权路径、污点候选项和可达组件。如果条件允许，可结合 CMDB、已知 CVE 和控制措施数据，让模型优先关注现实的攻击路径，而不是孤立的代码异味。
2. **按视角拆分研究**：分别针对访问控制、业务逻辑、密码学、反序列化、IaC、批处理/ETL 或特定语言的危险点进行审查，而不是依赖一次通用审查。
3. **要求确定性门控**：只有当发现通过证据完整性、多数投票或重复独立审查等策略检查时，才予以提升。
4. **加入对抗性验证**：强制进行第二轮检查，尝试证明信任边界被跨越且漏洞可被利用：输入由攻击者控制、源到汇可达、缺少授权、跨越权限边界，以及影响切实可行。
5. **报告漏洞链，而不仅是单个漏洞**：合并重复的相关发现，将其映射到 **CWE/CVSS**，并生成 **SARIF**，以便代码扫描和漏洞管理平台接收输出。

这通常会产生数量更少但**信号更强的分诊候选项**；在大型代码仓库中尤其有用，因为瓶颈通常在分析人员的分诊时间，而非原始发现数量。

如需了解确定性的逐文件覆盖、移动端入口点任务流、内核模式审计，以及针对特定工具之外的证据门控验证，请参阅 [AI 辅助源代码审查与漏洞验证](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review)。

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>使用 `vvaharness` 的快速入门示例

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

实用操作详情：

- `vvaharness scan --resume` 会在中断后跳过已完成的检查点。
- 每个目标的输出都会写入 `<target>/security-scan/`，包括 Markdown 报告、`*.sarif` 和 `*_errors.jsonl`。
- 请将结果视为**分诊候选项**，而非已确认的漏洞：这类流程最适合用于确定人工审查的优先级，而非取代人工审查。

### [**Semgrep**](https://github.com/returntocorp/semgrep)

它是一款**开源工具**。

#### <span class="translation-source-anchor" id="supported-languages"></span>支持的语言

| 类别     | 语言                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| 正式发布           | C#语言 · Go语言 · Java语言 · JavaScript语言 · JSX · JSON · PHP语言 · Python语言 · Ruby语言 · Scala语言 · Terraform · TypeScript语言 · TSX |
| 测试版         | Kotlin · Rust                                                                                         |
| 实验性 | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>快速入门

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

你也可以使用 [**semgrep VSCode 扩展**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep)，在 VSCode 中查看发现结果。

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>针对项目特定路径的污点规则

当通用扫描遗漏了应用程序特有的源或汇时，编写本地污点规则，并测试疑似的源到汇路径。例如，Flask 查询参数由攻击者控制，而 `os.system()` 会通过 shell 执行命令。以下规则可查找从 `request.args.get()` 到该汇的直接流和函数内流。<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

将其保存为 `flask-shell.yml`：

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

运行 `semgrep scan --config flask-shell.yml /path/to/repo`。将这两种模式替换为目标应用程序实际使用的输入和执行 API，然后检查每条命中结果，确认其可达性以及是否经过真实验证。Semgrep Community Edition 不会跨文件追踪，因此结果干净并不能排除数据流经由另一个文件中的包装函数；请单独审查这些情况，或使用跨文件分析器。<sup>[[17]](#references)[[20]](#references)</sup>确认存在接收点后，若要了解载荷行为，请参阅[命令注入](../pentesting-web/command-injection.md)。

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

有可安装的**免费版本**。

#### <span class="translation-source-anchor" id="quick-start-1"></span>快速入门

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

CodeQL CLI 可用于研究和开源项目；将其用于私有或商业分析之前，请查阅 GitHub 当前的 CodeQL 条款。

#### <span class="translation-source-anchor" id="install"></span>安装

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>快速入门 - 准备数据库

> [!TIP]
> 首先需要**准备数据库**（创建代码树），以便稍后对其运行查询。

- 你可以让 codeql 自动识别仓库所用的语言并创建数据库

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> 如果指定或自动检测到多种语言，可能会报错。请使用以下选项之一。

- 你可以通过**手动指定** **仓库**和**语言**来完成此操作（[语言列表](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create)）

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- 如果你的仓库使用**多种语言**，也可以为每种语言创建**一个数据库**，并注明相应语言。

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- 你也可以让 `codeql` 帮你**识别所有语言**，并为每种语言创建一个数据库。你需要提供 **GITHUB_TOKEN**。

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>快速入门 - 分析代码

> [!TIP]
> 现在终于可以开始分析代码了

如果选择了多种语言，CodeQL 会在指定路径下为每种语言创建**一个数据库**。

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>快速入门 - 脚本化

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

你可以在 [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) 中查看分析结果，也可以使用 VSCode 扩展 [**SARIF 查看器**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer)。

你也可以使用 [**VSCode 扩展**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) 在 VSCode 中查看分析结果。你仍然需要手动创建数据库，不过之后可以选择任意文件，然后点击 `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

有一个**可安装的免费版本**。对于 Snyk Code，请使用 `snyk code test`；`snyk test` 扫描的是依赖项。<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>快速入门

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

你也可以使用 [**snyk VSCode 扩展**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) 在 VSCode 中查看分析结果。

### <span class="translation-source-anchor" id="insider"></span>[内幕人士](https://github.com/insidersec/insider)

它是**开源的**，但看起来**已无人维护**。

#### <span class="translation-source-anchor" id="supported-languages-1"></span>支持的语言

Java（Maven 和 Android）、Kotlin（Android）、Swift（iOS）、.NET Full Framework、C# 和 JavaScript（Node.js）。

#### <span class="translation-source-anchor" id="quick-start-3"></span>快速入门

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

对**公开仓库**免费。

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan)：由 [libsast](https://github.com/ajinabraham/libsast) 和 [semgrep](https://github.com/returntocorp/semgrep) 提供支持的 Node.js 应用静态安全代码扫描器（SAST）。

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js)：Retire.js 旨在帮助你检测是否使用了存在已知漏洞的 JS 库版本。

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity)：这是一款用于识别基于 Electron 的应用中的错误配置和安全反模式的工具。

## Python

- [**Bandit**](https://github.com/PyCQA/bandit)：Bandit 是一款用于查找 Python 代码中常见安全问题的工具。为此，Bandit 会处理每个文件，从中构建 AST，并针对 AST 节点运行相应的插件。扫描完所有文件后，Bandit 会生成一份报告。

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety)：Safety 会检查 Python 依赖项是否存在已知安全漏洞，并为检测到的漏洞建议适当的修复措施。Safety 可在开发者的计算机、CI/CD 流水线和生产系统上运行。

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt)：已无人维护。

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

有关不安全代码审查和可复现的 Miri 检查，请参阅 [Rust 基础知识](rust-basics.md#unsafe-code--memory-safety)。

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

| 任务            | 命令                                                   |
| --------------- | --------------------------------------------------------- |
| 执行 Jar     | java -jar \[JAR 文件]                                          |
| 解压 Jar       | unzip -d \[输出目录] \[jar]                       |
| 创建 Jar      | jar -cmf META-INF/MANIFEST.MF \[输出 Jar] \*            |
| Base64 SHA256   | 使用以下命令                                     |
| 移除签名  | 删除 META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| 从 Jar 中删除 | zip -d \[jar] \[要删除的文件]                           |
| 反编译 class | procyon -o . \[class 文件路径]                             |
| 反编译 Jar   | procyon -jar \[jar] -o \[输出目录]                |
| 编译 class   | javac \[.java 文件路径]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>执行

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) 和 [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html)。

### <span class="translation-source-anchor" id="wordpress-plugins"></span>WordPress 插件

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>发现

1. Burp:
   - 爬取并发现内容
   - 站点地图 > 筛选
   - 站点地图 > 右键点击域名 > 互动工具 > 查找脚本
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls)：
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>静态分析

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS JavaScript 格式化工具](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- 另请参阅下文“反混淆/解包”中提到的一些工具。

#### Deobfuscate/Unpack

**注意**：可能无法完全反混淆。<sup>[[6]](#references)</sup>

1. 查找并使用 .map 文件：
   - 如果 .map 文件可访问，就可以利用它们轻松进行反混淆。
   - 通常，foo.js.map 对应 foo.js。请手动查找这些文件。
   - 使用 [JS Miner](https://github.com/PortSwigger/js-miner) 查找这些文件。
   - 确保执行主动扫描。
   - 阅读“[提示/备注](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)”
   - 如果找到，请使用 [Maximize](https://www.npmjs.com/package/maximize) 进行反混淆。
   - 有关 webpack 分块结构、运行时注入、React/Vue/Angular 内部机制以及 DevTools 工作流，请参阅 webpack 逆向工程笔记及相关的 JavaScript 研究 gist。<sup>[[11]](#references)[[12]](#references)</sup>
2. 如果没有 .map 文件，请尝试使用 JSnice：
   - 参考资料：[http://jsnice.org/](http://jsnice.org/) 和 [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - 如果使用 jsnice.org，请点击“Nicify JavaScript”按钮旁边的选项按钮，然后取消选择“Infer types”，以减少代码中的注释，避免杂乱。
     - 确保脚本前面没有空行，否则可能会影响反混淆过程并导致结果不准确。
3. 如果你想了解一些比 JSNice 更新的替代方案，可以看看以下内容：

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru 是一款 JavaScript 反编译、解包和反压缩工具包，专为现代前端开发设计。它可以从打包并转译后的源代码中还原原始代码。
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > 反混淆 obfuscator.io、反压缩并解包打包后的 JavaScript
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > 使用 LLM 反压缩 JavaScript 代码。模型会建议变量和函数名称，而 Babel 则执行结构转换，以保留等效代码。
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > 使用 LLM 还原被压缩的 JavaScript 变量名

4. 使用 `console.log()`：
   - 找到末尾的返回值并将其改为 `console.log(<packerReturnVariable>);`，这样就会打印反混淆后的 JavaScript，而不是执行它。
   - 然后，将修改后的（仍经过混淆的）js 粘贴到 [https://jsconsole.com/](https://jsconsole.com/)，即可在控制台中查看记录的反混淆 js。
   - 最后，将反混淆后的输出粘贴到 [https://prettier.io/playground/](https://prettier.io/playground/)，以便美化代码并进行分析。
   - **注意**：如果你看到的仍是打包后的 js（但内容有所不同），它可能经过了递归打包。请重复此过程。

#### <span class="translation-source-anchor" id="tools"></span>工具

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- 动态分析指南：DAST JavaScript 动态分析。<sup>[[8]](#references)</sup>
- Angular 专项审查背景资料：已归档的《面向渗透测试人员的 Angular》第 1 和第 2 部分。<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) 可用于解码、解压缩和转换捕获的 bundle 数据。<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) 及其源代码仓库提供轻量级的 JavaScript 质量和静态检查。<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Trail of Bits 博客：通过全新的测试手册章节精通 C 和 C++](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Trail of Bits 测试手册：C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE：WorstFit——揭示 Windows ANSI 中隐藏的转换器](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Visa 漏洞代理测试框架](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [VVAH 架构](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – 反混淆/反压缩混淆后的 Web 应用代码（GitHub Gist）](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Anthropic「玻璃翼计划」](https://www.anthropic.com/glasswing)
- [8] [YouTube：DAST - JavaScript 动态分析](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [nVisium 博客：面向渗透测试人员的 Angular – 第 1 部分](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisium 博客：面向渗透测试人员的 Angular——第 2 部分](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias——对 Webpack 应用进行逆向工程（GitHub Gist）](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias——其他与 JavaScript 相关的 GitHub Gist（搜索）](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS JavaScript 代码美化工具](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint（GitHub 仓库）](https://github.com/jshint/jshint/)
- [17] [Semgrep：污点分析概述](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask：快速入门](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python：os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep：静态分析与规则编写术语表](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI：代码测试](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI：测试](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
