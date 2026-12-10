# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Revisão de código-fonte / ferramentas SAST

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Orientações e listas de ferramentas

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Armadilhas da revisão manual de C/C++

Ao revisar **C/C++** manualmente, procure APIs e padrões que parecem seguros isoladamente, mas se tornam exploráveis quando suas saídas são reutilizadas posteriormente no fluxo de controle.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Buffers de retorno não reentrantes da libc comprometendo verificações de segurança

Algumas funções auxiliares legadas de rede e manipulação de strings retornam ponteiros para **armazenamento interno estático**. Um exemplo clássico é `inet_ntoa()`: armazenar o ponteiro retornado e chamar a função novamente geralmente significa que a segunda chamada sobrescreve o mesmo buffer.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Esse tipo de código pode anular silenciosamente uma **verificação de lista de permissões / igualdade** , pois ambos os ponteiros podem se referir à mesma string final. Durante a revisão, trate essas APIs com suspeita sempre que o ponteiro retornado for:

- armazenado para comparação posterior
- reutilizado em diferentes ramificações
- usado para decisões de política, como prevenção de SSRF ou listas de permissões de hosts

Prefira APIs que gravam em um buffer fornecido pelo chamador (`inet_ntop`, `snprintf`, cópias explícitas com limites fixos).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Entrada validada reutilizada posteriormente em `system()` / chamadas ao shell

Uma falha frequente em revisões é validar a entrada com um analisador e depois reutilizar a **string original sem tratamento** em um comando do shell:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Analisar os dados **não** torna a string original segura. Se a execução chegar a `system()`, `popen()`, `execl("/bin/sh", ...)` ou a funções auxiliares semelhantes que usam o shell, os metacaracteres na entrada original ainda podem resultar em **injeção de comandos / RCE**.

Durante a revisão, verifique se ocorre esta sequência:

1. A entrada é analisada ou normalizada em um objeto estruturado.
2. Uma decisão de segurança é tomada com base na forma analisada.
3. A string original é posteriormente passada para um shell.

Padrões mais seguros:

- evite completamente o shell
- use `execve()`/`posix_spawn()` com um array argv fixo
- derive o argumento executado da forma canônica validada, em vez de usar a entrada original

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Fonte de configuração/registro controlada pelo usuário direcionando o fluxo de controle do kernel

No código de drivers do Windows, um **caminho do registro escolhido pelo usuário** ou uma fonte de configuração semelhante não deve influenciar diretamente o fluxo de controle privilegiado. Revise padrões como:

- `WdfRequestRetrieveInputBuffer` ou entrada de IOCTL que fornece um caminho do Registro
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` gravando diretamente em variáveis locais ou na pilha
- valores consultados que selecionam callbacks, modos de operação ou outros ramos sensíveis à segurança

Se o invasor controla o caminho da chave, muitas vezes controla não só os dados, mas também a **semântica do tipo, do tamanho e da presença/ausência do valor**. Isso pode transformar um fluxo de trabalho de «ler a configuração e escolher um callback» em um **DoS confiável** e, às vezes, em uma **primitiva de execução de código no kernel**.

Sinais de alerta durante a análise:

- caminhos absolutos do Registro aceitos do modo usuário
- ausência de uma lista de permissões de hives/chaves confiáveis
- ausência de validação rigorosa de tipo/comprimento antes da cópia para inteiros/estruturas
- valores derivados do Registro armazenados globalmente e usados posteriormente como ponteiros de função, seletores de despacho ou sinalizadores de capacidade

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Armadilhas no tratamento de caminhos do Windows que vale a pena verificar

Em análises de código do modo usuário do Windows, audite explicitamente:<sup>[[1]](#references)[[2]](#references)</sup>

- problemas de **caminhos sem aspas** em pontos de chamada de `CreateProcess*` e definições de serviços
- incompatibilidades entre ANSI e caracteres largos que permitem que caracteres Unicode sejam transformados durante a canonicalização do caminho
- problemas do tipo **WorstFit / Best-Fit** , em que APIs ANSI reinterpretam Unicode como separadores ou primitivas de travessia<sup>[[3]](#references)</sup>

Esses problemas são especialmente relevantes quando um caminho passa pela validação em formato de caracteres largos, mas depois é processado por uma API ANSI ou por um construtor de linha de comando.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Ferramentas multilíngues

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - Agentes de IA](https://www.naxusai.com/)

Há um **pacote gratuito para revisar PRs**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Pipelines de SAST agêntico

A **revisão de código assistida por IA** moderna funciona melhor como um **pipeline em etapas** do que como um único prompt de `scan this repo`. Um padrão prático usado por ferramentas como o **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** é:<sup>[[4]](#references)[[5]](#references)</sup>

Grandes iniciativas defensivas, como o Project Glasswing, também ilustram o uso crescente de modelos de fronteira para descobrir vulnerabilidades, mas os resultados dos modelos ainda precisam de validação humana baseada em evidências antes da remediação.<sup>[[7]](#references)</sup>

1. **Comece pela modelagem de ameaças**: faça o inventário dos pontos de entrada, ativos, limites de confiança, limites de API, caminhos de autorização, possíveis fontes de dados contaminados e componentes alcançáveis antes da análise aprofundada. Se disponíveis, complemente isso com dados de CMDB, CVEs conhecidas e controles, para que o modelo priorize caminhos de ataque realistas em vez de sinais isolados de problemas no código.
2. **Divida a pesquisa por enfoque**: execute análises separadas para controle de acesso, lógica de negócios, criptografia, desserialização, IaC, processamento em lote/ETL ou pontos de entrada específicos da linguagem, em vez de confiar em uma única análise genérica.
3. **Exija critérios determinísticos**: promova uma descoberta somente se ela passar por verificações de política, como completude das evidências, votação por maioria ou revisão independente repetida.
4. **Adicione verificação adversarial**: force uma segunda análise que tente comprovar a transposição da fronteira de confiança e a explorabilidade: entrada controlada pelo atacante, alcançabilidade da origem ao destino, autorização ausente, fronteira de privilégios transposta e impacto realista.
5. **Relate cadeias, não apenas bugs isolados**: elimine descobertas relacionadas duplicadas, mapeie-as para **CWE/CVSS** e gere **SARIF** para que a saída possa ser ingerida por plataformas de análise de código e gerenciamento de vulnerabilidades.

Isso geralmente produz menos **candidatos à triagem com maior relevância** e é especialmente útil em repositórios grandes, nos quais o gargalo é o tempo dos analistas dedicado à triagem, e não a quantidade bruta de descobertas.

Para obter cobertura determinística arquivo por arquivo, fluxos de tarefas para pontos de entrada móveis, auditorias de padrões de kernel e validação condicionada por evidências que vá além de uma ferramenta específica, consulte [Revisão de código-fonte e validação de vulnerabilidades assistidas por IA](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Exemplo de início rápido com `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Detalhes operacionais úteis:

- `vvaharness scan --resume` ignora os pontos de verificação concluídos após uma interrupção.
- A saída de cada alvo é gravada em `<target>/security-scan/` como relatórios Markdown, `*.sarif` e `*_errors.jsonl`.
- Trate os resultados como **candidatos à triagem**, não como vulnerabilidades confirmadas: esse tipo de pipeline é mais eficaz para priorizar a revisão manual, não para substituí-la.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

É uma **ferramenta de código aberto**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Linguagens compatíveis

| Categoria     | Linguagens                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| GA           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Beta         | Kotlin · Rust                                                                                         |
| Experimental | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Início rápido

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Você também pode usar a [**extensão do Semgrep para VSCode**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) para ver as descobertas no VSCode.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Regra de taint direcionada a um caminho específico do projeto

Quando uma análise genérica não detecta uma fonte ou um destino específico da aplicação, escreva uma regra local de taint e teste o caminho suspeito da fonte ao destino. Por exemplo, os parâmetros de consulta do Flask são controlados pelo atacante, enquanto `os.system()` executa um comando através de um shell. A regra a seguir encontra fluxos diretos e intrafuncionais de `request.args.get()` para esse destino.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Salve isto como `flask-shell.yml`:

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

Execute `semgrep scan --config flask-shell.yml /path/to/repo`. Substitua os dois padrões pelas APIs reais de entrada e execução da aplicação-alvo e, em seguida, examine cada ocorrência quanto à alcançabilidade e à validação efetiva. O Semgrep Community Edition não rastreia fluxos entre arquivos, portanto um resultado sem ocorrências não descarta um fluxo através de wrappers em outro arquivo; analise-os separadamente ou use um analisador entre arquivos.<sup>[[17]](#references)[[20]](#references)</sup> Para saber como os payloads se comportam depois de confirmar um ponto de injeção, consulte [injeção de comandos](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Há uma **versão gratuita** disponível para instalação.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Início rápido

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

A CLI do CodeQL está disponível para pesquisa e uso em projetos de código aberto; consulte os termos atuais do GitHub CodeQL antes de usá-la para análise privada ou comercial.

#### <span class="translation-source-anchor" id="install"></span>Instalação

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Início rápido - Preparar o banco de dados

> [!TIP]
> A primeira coisa a fazer é **preparar o banco de dados** (criar a árvore de código) para que as consultas posteriores sejam executadas nele.

- Você pode permitir que o codeql identifique automaticamente a linguagem do repositório e crie o banco de dados

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Isso pode gerar um erro quando mais de uma linguagem é especificada ou detectada automaticamente. Use uma das opções a seguir.

- Você pode fazer isso **indicando manualmente** o **repositório** e a **linguagem** ([lista de linguagens](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Se o seu repositório usar **mais de uma linguagem**, você também poderá criar **um banco de dados por linguagem** , indicando cada linguagem.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Você também pode permitir que o `codeql` **identifique todas as linguagens** para você e crie um banco de dados por linguagem. Você precisa fornecer um **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Início rápido - Analisar o código

> [!TIP]
> Agora, finalmente, é hora de analisar o código

Se você selecionou várias linguagens, o CodeQL cria **um banco de dados por linguagem** no caminho especificado.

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Início rápido - Automatizado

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

Você pode visualizar os resultados em [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) ou usando a extensão do VSCode [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer).

Você também pode usar a [**extensão do VSCode**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) para ver os resultados dentro do VSCode. Ainda será necessário criar um banco de dados manualmente, mas depois você poderá selecionar qualquer arquivo e clicar em `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

Há uma **versão gratuita instalável**. Para o Snyk Code, use `snyk code test`; `snyk test` verifica dependências.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Início rápido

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

Você também pode usar a [**extensão do Snyk para VSCode**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) para ver os resultados dentro do VSCode.

### [Insider](https://github.com/insidersec/insider)

É **de código aberto**, mas parece **sem manutenção**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Linguagens compatíveis

Java (Maven e Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C#, e JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Início rápido

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Gratuito para **repositórios públicos**.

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): scanner estático de segurança de código (SAST) para aplicações Node.js, baseado em [libsast](https://github.com/ajinabraham/libsast) e [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): O objetivo do Retire.js é ajudar você a detectar o uso de versões de bibliotecas JS com vulnerabilidades conhecidas.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): É uma ferramenta para identificar configurações incorretas e padrões de segurança inadequados em aplicações baseadas em Electron.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit é uma ferramenta criada para encontrar problemas de segurança comuns em código Python. Para isso, o Bandit processa cada arquivo, cria uma AST a partir dele e executa os plugins apropriados nos nós da AST. Quando termina de analisar todos os arquivos, gera um relatório.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): O Safety verifica as dependências Python em busca de vulnerabilidades de segurança conhecidas e sugere as correções adequadas para as vulnerabilidades detectadas. O Safety pode ser executado nas máquinas dos desenvolvedores, em pipelines de CI/CD e em sistemas de produção.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Sem manutenção.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Para revisar código inseguro e executar verificações reproduzíveis com Miri, consulte [Fundamentos de Rust](rust-basics.md#unsafe-code--memory-safety).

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

| Tarefa            | Comando                                                   |
| --------------- | --------------------------------------------------------- |
| Executar Jar     | java -jar \[jar]                                          |
| Descompactar Jar       | unzip -d \[diretório de saída] \[jar]                       |
| Criar Jar      | jar -cmf META-INF/MANIFEST.MF \[jar de saída] \*            |
| SHA256 em Base64   | Use o comando abaixo                                     |
| Remover assinatura  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Excluir do Jar | zip -d \[jar] \[arquivo a remover]                           |
| Descompilar classe | procyon -o . \[caminho para a classe]                             |
| Descompilar Jar   | procyon -jar \[jar] -o \[diretório de saída]                |
| Compilar classe   | javac \[caminho para o arquivo .java]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Ir

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) e [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>Plugins do WordPress

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Descoberta

1. Burp:
   - Rastrear e descobrir conteúdo
   - Mapa do site > filtro
   - Mapa do site > clique com o botão direito no domínio > Ferramentas de engajamento > Encontrar scripts
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Análise estática

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [Formatador de JavaScript OlaJS](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Confira também algumas das ferramentas mencionadas abaixo em «Desofuscar/Desempacotar».

#### Deobfuscate/Unpack

**Observação**: talvez não seja possível desofuscar completamente.<sup>[[6]](#references)</sup>

1. Encontrar e usar arquivos .map:
   - Se os arquivos .map estiverem expostos, eles poderão ser usados para desofuscar facilmente.
   - Geralmente, foo.js.map corresponde a foo.js. Procure-os manualmente.
   - Use [JS Miner](https://github.com/PortSwigger/js-miner) para procurá-los.
   - Certifique-se de realizar uma varredura ativa.
   - Leia «[Dicas/Notas](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)»
   - Se encontrar, use [Maximize](https://www.npmjs.com/package/maximize) para desofuscar.
   - Para estrutura de chunks do webpack, injeção em tempo de execução, elementos internos do React/Vue/Angular e fluxos de trabalho do DevTools, consulte as notas de engenharia reversa do webpack e os gists relacionados à pesquisa em JavaScript.<sup>[[11]](#references)[[12]](#references)</sup>
2. Sem arquivos .map, experimente o JSnice:
   - Referências: [http://jsnice.org/](http://jsnice.org/) e [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Se estiver usando jsnice.org, clique no botão de opções ao lado do botão "Nicify JavaScript" e desmarque "Infer types" para reduzir o excesso de comentários no código.
     - Certifique-se de não deixar linhas em branco antes do script, pois isso pode afetar o processo de desofuscação e gerar resultados imprecisos.
3. Para algumas alternativas mais modernas ao JSNice, talvez você queira conferir o seguinte:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > O Wakaru, kit de ferramentas para descompilar, desempacotar e desminificar JavaScript, é um descompilador de JavaScript para front-ends modernos. Ele recupera o código original a partir de uma fonte empacotada e transpilada.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Desofusque o obfuscator.io, desminifique e desempacote JavaScript empacotado
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Desminifique código JavaScript usando um LLM. O modelo sugere nomes de variáveis e funções, enquanto o Babel realiza transformações estruturais para preservar um código equivalente.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Usando LLMs para reverter a minificação dos nomes de variáveis JavaScript

4. Use `console.log()`:
   - Encontre o valor de retorno no final e altere-o para `console.log(<packerReturnVariable>);` para que o JavaScript desofuscado seja impresso em vez de executado.
   - Em seguida, cole o js modificado (e ainda ofuscado) em [https://jsconsole.com/](https://jsconsole.com/) para ver o js desofuscado registrado no console.
   - Por fim, cole a saída desofuscada em [https://prettier.io/playground/](https://prettier.io/playground/) para formatá-la e analisá-la.
   - **Observação**: se você ainda estiver vendo js empacotado (mas diferente), ele pode ter sido empacotado recursivamente. Repita o processo.

#### <span class="translation-source-anchor" id="tools"></span>Ferramentas

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Guia passo a passo de análise dinâmica: análise dinâmica de JavaScript com DAST.<sup>[[8]](#references)</sup>
- Contexto de análise específico do Angular: as partes 1 e 2 arquivadas de “Angular para pentesters”.<sup>[[9]](#references)[[10]](#references)</sup>
- O [CyberChef](https://cyberchef.org/) é útil para decodificar, descompactar e transformar dados capturados de bundles.<sup>[[13]](#references)</sup>
- O [JSHint](https://jshint.com/) e seu repositório de código-fonte oferecem verificações leves de qualidade e análise estática de JavaScript.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Blog da Trail of Bits: domine C e C++ com o novo capítulo do nosso manual de testes](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Manual de testes da Trail of Bits: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit — revelando transformadores ocultos no Windows ANSI](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Harness agentivo do agente de vulnerabilidades da Visa](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Arquitetura do VVAH](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – Desofuscando/desminificando código ofuscado de aplicativos Web (Gist do GitHub)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Projeto Glasswing da Anthropic](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST — análise dinâmica de JavaScript](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Blog da nVisium: Angular para pentesters — Parte 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [Blog da nVisium: Angular para pentesters – Parte 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Engenharia reversa de aplicativos Webpack (Gist do GitHub)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – outros Gists do GitHub relacionados a JavaScript (pesquisa)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [Formatador de JavaScript OlaJS](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (repositório do GitHub)](https://github.com/jshint/jshint/)
- [17] [Semgrep: visão geral da análise de fluxo de dados](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: início rápido](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: glossário de análise estática e criação de regras](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [CLI do Snyk: teste de código](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Teste](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
