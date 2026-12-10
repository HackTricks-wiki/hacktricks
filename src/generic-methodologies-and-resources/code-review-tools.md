# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Revisión de código fuente / herramientas SAST

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Orientación y listas de herramientas

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Errores comunes en la revisión manual de C/C++

Al revisar **C/C++** manualmente, busca API y patrones que parezcan seguros de forma aislada, pero que puedan explotarse cuando sus resultados se reutilizan más adelante en el flujo de control.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Los búferes de retorno no reentrantes de libc pueden invalidar las comprobaciones de seguridad

Algunos auxiliares antiguos de redes y cadenas devuelven punteros a **almacenamiento interno estático**. Un ejemplo clásico es `inet_ntoa()`: si guardas el puntero devuelto y vuelves a llamar a la función, normalmente la segunda llamada sobrescribe el mismo búfer.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Este tipo de código puede invalidar silenciosamente una **lista de permitidos / comprobación de igualdad** , porque ambos punteros pueden hacer referencia a la misma cadena final. Durante la revisión, considera sospechosas estas API siempre que el puntero devuelto se:

- guarde para compararlo más adelante
- reutilice en distintas ramas
- use para tomar decisiones de políticas, como prevenir SSRF o aplicar listas de permitidos de hosts

Prefiere API que escriban en un búfer proporcionado por quien llama (`inet_ntop`, `snprintf`, copias explícitas con límites fijos).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Entrada validada que luego se reutiliza en `system()` / llamadas al shell

Un error frecuente en las revisiones es validar la entrada con un analizador y luego reutilizar la **cadena original sin procesar** en un comando de shell:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Analizar los datos **no** hace que la cadena original sea segura. Si la ejecución llega a `system()`, `popen()`, `execl("/bin/sh", ...)` o a funciones auxiliares similares que usan el shell, los metacaracteres de la entrada original todavía pueden provocar **inyección de comandos / ejecución remota de código (RCE)**.

Durante la revisión, comprueba esta secuencia:

1. La entrada se analiza o normaliza en un objeto estructurado.
2. Se toma una decisión de seguridad usando la forma analizada.
3. Más adelante, la cadena original se pasa a un shell.

Patrones más seguros:

- evita por completo el shell
- usa `execve()`/`posix_spawn()` con una matriz argv fija
- deriva el argumento que se ejecutará de la forma canónica validada, en vez de la entrada original

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Una fuente de configuración o del registro controlada por el usuario dirige el flujo de control del kernel

En el código de controladores de Windows, una **ruta del registro elegida por el usuario** o una fuente de configuración similar no debería influir directamente en el flujo de control privilegiado. Revisa patrones como:

- `WdfRequestRetrieveInputBuffer` o una entrada IOCTL que proporcione una ruta del Registro
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` escribiendo directamente en variables locales o de la pila
- valores consultados que seleccionan devoluciones de llamada, modos de operación u otras ramas sensibles a la seguridad

Si el atacante controla la ruta de la clave, a menudo controla no solo los datos, sino también la **semántica del tipo, el tamaño y la presencia o ausencia del valor**. Esto puede convertir un flujo de trabajo de «leer la configuración y elegir una devolución de llamada» en un **DoS fiable** y, a veces, en una **primitiva de ejecución de código en el kernel**.

Señales de alerta durante la revisión:

- aceptación de rutas absolutas del Registro desde el modo de usuario
- falta de una lista de permitidos de subárboles y claves de confianza
- falta de validación estricta del tipo y la longitud antes de copiar en enteros o estructuras
- valores derivados del Registro almacenados globalmente y usados después como punteros a funciones, selectores de distribución o indicadores de capacidad

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Errores habituales en el manejo de rutas de Windows que conviene comprobar

En las revisiones de aplicaciones de Windows en modo de usuario, audite explícitamente lo siguiente:<sup>[[1]](#references)[[2]](#references)</sup>

- problemas de **rutas sin comillas** en los puntos de llamada a `CreateProcess*` y en las definiciones de servicios
- incompatibilidades entre ANSI y caracteres anchos que permiten que los caracteres Unicode se transformen durante la canonicalización de rutas
- problemas del tipo **WorstFit / Best-Fit** , en los que las API ANSI reinterpretan Unicode como separadores o elementos de recorrido de directorios<sup>[[3]](#references)</sup>

Esto es especialmente relevante cuando una ruta pasa la validación en formato de caracteres anchos, pero después la procesa una API ANSI o un generador de líneas de comandos.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Herramientas multilingües

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - Agentes de IA](https://www.naxusai.com/)

Hay un **paquete gratuito para revisar PR**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Flujos de análisis estático de seguridad con agentes

La **revisión de código asistida por IA** moderna funciona mejor como un **flujo de trabajo por etapas** que como una única instrucción `scan this repo`. Un patrón práctico que usan herramientas como **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** es el siguiente:<sup>[[4]](#references)[[5]](#references)</sup>

Las grandes iniciativas de defensa, como Project Glasswing, también ilustran el uso cada vez mayor de modelos de frontera para descubrir vulnerabilidades, pero los resultados de los modelos aún requieren validación humana basada en evidencias antes de aplicar medidas correctivas.<sup>[[7]](#references)</sup>

1. **Primero, modelar las amenazas**: inventariar los puntos de entrada, los activos, los límites de confianza, los límites de las API, las rutas de autorización, los posibles datos contaminados y los componentes alcanzables antes de iniciar una revisión en profundidad. Si están disponibles, enriquecer esto con datos de CMDB, CVE conocidos y controles, para que el modelo priorice rutas de ataque realistas en lugar de anomalías de código aisladas.
2. **Dividir la investigación por enfoque**: ejecutar pasadas independientes para el control de acceso, la lógica de negocio, la criptografía, la deserialización, la IaC, los procesos por lotes/ETL o los puntos sensibles específicos del lenguaje, en lugar de confiar en una revisión genérica.
3. **Exige controles deterministas**: promueve un hallazgo solo si supera comprobaciones de políticas, como la integridad de las pruebas, la votación mayoritaria o revisiones independientes repetidas.
4. **Agrega verificación adversarial**: fuerza una segunda pasada que intente demostrar el cruce del límite de confianza y la explotabilidad: entrada controlada por el atacante, alcanzabilidad desde el origen hasta el destino, falta de autorización, cruce de límites de privilegios e impacto realista.
5. **Informa cadenas, no solo errores aislados**: deduplica los hallazgos relacionados, asígnales **CWE/CVSS** y genera **SARIF** para que las plataformas de análisis de código y gestión de vulnerabilidades puedan ingerir los resultados.

Esto suele generar menos **candidatos de mayor valor para el triaje** y resulta especialmente útil en repositorios grandes donde el cuello de botella es el tiempo de triaje de los analistas, no la cantidad bruta de hallazgos.

Para obtener cobertura determinista archivo por archivo, flujos de tareas de puntos de entrada móviles, auditorías de patrones del kernel y validación sujeta a evidencias más allá de una herramienta específica, consulta [Revisión de código fuente y validación de vulnerabilidades asistidas por IA](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Ejemplo de inicio rápido con `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Detalles operativos útiles:

- `vvaharness scan --resume` omite los puntos de control completados tras una interrupción.
- Los resultados de cada objetivo se guardan en `<target>/security-scan/` como informes Markdown, `*.sarif` y `*_errors.jsonl`.
- Considera los resultados **candidatos para el triaje**, no vulnerabilidades confirmadas: este tipo de flujo de trabajo es más eficaz para priorizar la revisión manual que para sustituirla.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

Es una **herramienta de código abierto**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Lenguajes compatibles

| Categoría     | Lenguajes                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Disponibilidad general           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Beta         | Kotlin · Rust                                                                                         |
| Experimental | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Inicio rápido

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

También puedes usar la [**extensión de Semgrep para VSCode**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) para ver los hallazgos en VSCode.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Regla de taint dirigida a una ruta específica del proyecto

Cuando un análisis genérico no detecte una fuente o un sumidero específico de la aplicación, escribe una regla local de taint y comprueba la ruta sospechosa de la fuente al sumidero. Por ejemplo, los parámetros de consulta de Flask están controlados por un atacante, mientras que `os.system()` ejecuta un comando mediante un shell. La siguiente regla detecta los flujos directos y dentro de una misma función desde `request.args.get()` hasta ese sumidero.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Guarda esto como `flask-shell.yml`:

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

Ejecuta `semgrep scan --config flask-shell.yml /path/to/repo`. Sustituye los dos patrones por las API reales de entrada y ejecución de la aplicación objetivo, y luego inspecciona cada resultado para comprobar que el flujo sea alcanzable y que exista una validación efectiva. Semgrep Community Edition no rastrea entre archivos, por lo que un resultado limpio no descarta un flujo a través de envoltorios en otro archivo; revísalos por separado o usa un analizador entre archivos.<sup>[[17]](#references)[[20]](#references)</sup> Para conocer el comportamiento de las cargas útiles tras confirmar un punto de entrada, consulta [inyección de comandos](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Hay una **versión gratuita** instalable.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Inicio rápido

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

La CLI de CodeQL está disponible para investigación y uso en proyectos de código abierto; consulta las condiciones vigentes de GitHub CodeQL antes de usarla para análisis privados o comerciales.

#### <span class="translation-source-anchor" id="install"></span>Instalar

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Inicio rápido - Preparar la base de datos

> [!TIP]
> Lo primero que debes hacer es **preparar la base de datos** (crear el árbol de código) para que las consultas posteriores se ejecuten sobre ella.

- Puedes permitir que codeql identifique automáticamente el lenguaje del repositorio y cree la base de datos

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Esto puede generar un error si se especifica o detecta automáticamente más de un lenguaje. Usa una de las siguientes opciones.

- Puedes hacerlo **indicando manualmente** el **repositorio** y el **lenguaje** ([lista de lenguajes](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Si tu repositorio usa **más de un lenguaje**, también puedes crear **una base de datos por lenguaje** , indicando cada uno.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- También puedes permitir que `codeql` **identifique todos los lenguajes** por ti y cree una base de datos por lenguaje. Debes proporcionarle un **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Inicio rápido - Analizar el código

> [!TIP]
> Por fin, es hora de analizar el código

Si seleccionaste varios lenguajes, CodeQL crea **una base de datos por lenguaje** en la ruta especificada.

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Inicio rápido - Con scripts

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

Puedes visualizar los resultados en [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) o mediante la extensión de VSCode [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer).

También puedes usar la [**extensión de VSCode**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) para ver los resultados dentro de VSCode. Aun así, tendrás que crear una base de datos manualmente, pero después podrás seleccionar cualquier archivo y hacer clic en `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

Hay una **versión gratuita instalable**. Para Snyk Code, usa `snyk code test`; `snyk test` analiza las dependencias.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Inicio rápido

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

También puedes usar la [**extensión de Snyk para VSCode**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) para ver los resultados dentro de VSCode.

### [Insider](https://github.com/insidersec/insider)

Es **de código abierto**, pero parece **sin mantenimiento**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Lenguajes compatibles

Java (Maven y Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# y JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Inicio rápido

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Gratis para **repositorios públicos**.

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): Analizador estático de seguridad de código (SAST) para aplicaciones Node.js, basado en [libsast](https://github.com/ajinabraham/libsast) y [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): El objetivo de Retire.js es ayudarte a detectar el uso de versiones de bibliotecas JS con vulnerabilidades conocidas.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): Es una herramienta para identificar errores de configuración y patrones de seguridad inadecuados en aplicaciones basadas en Electron.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit es una herramienta diseñada para encontrar problemas de seguridad comunes en el código Python. Para ello, Bandit procesa cada archivo, crea un AST a partir de él y ejecuta los complementos adecuados en los nodos del AST. Cuando Bandit termina de analizar todos los archivos, genera un informe.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety comprueba si las dependencias de Python tienen vulnerabilidades de seguridad conocidas y sugiere las medidas correctivas adecuadas para las vulnerabilidades detectadas. Safety se puede ejecutar en los equipos de desarrollo, en canalizaciones de CI/CD y en sistemas de producción.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Sin mantenimiento.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Para revisar código inseguro y realizar comprobaciones reproducibles con Miri, consulta [Fundamentos de Rust](rust-basics.md#unsafe-code--memory-safety).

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

| Tarea            | Comando                                                   |
| --------------- | --------------------------------------------------------- |
| Ejecutar Jar     | java -jar \[archivo JAR]                                          |
| Descomprimir Jar       | unzip -d \[directorio de salida] \[jar]                       |
| Crear Jar      | jar -cmf META-INF/MANIFEST.MF \[jar de salida] \*            |
| SHA256 en Base64   | Usa el siguiente comando                                     |
| Eliminar firma  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Eliminar del Jar | zip -d \[jar] \[archivo que se eliminará]                           |
| Descompilar clase | procyon -o . \[ruta de la clase]                             |
| Descompilar Jar   | procyon -jar \[jar] -o \[directorio de salida]                |
| Compilar clase   | javac \[ruta al archivo .java]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Ir

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) y [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>Plugins de WordPress

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Detección

1. Burp:
   - Rastrear y descubrir contenido
   - Mapa del sitio > filtro
   - Mapa del sitio > hacer clic derecho en el dominio > Herramientas de interacción > Buscar scripts
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Análisis estático

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [Formateador de JavaScript de OlaJS](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Consulta también algunas de las herramientas mencionadas en «Desofuscar/Desempaquetar» más abajo.

#### Deobfuscate/Unpack

**Nota**: Es posible que no se pueda desofuscar por completo.<sup>[[6]](#references)</sup>

1. Buscar y usar archivos .map:
   - Si los archivos .map están expuestos, se pueden usar para desofuscar fácilmente.
   - Por lo general, foo.js.map corresponde a foo.js. Búscalos manualmente.
   - Usa [JS Miner](https://github.com/PortSwigger/js-miner) para buscarlos.
   - Asegúrate de realizar un análisis activo.
   - Lee «[Consejos/Notas](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)»
   - Si lo encuentras, usa [Maximize](https://www.npmjs.com/package/maximize) para desofuscar.
   - Para obtener información sobre la estructura de fragmentos de webpack, la inyección en tiempo de ejecución, los componentes internos de React/Vue/Angular y los flujos de trabajo de DevTools, consulta las notas sobre ingeniería inversa de webpack y los gists de investigación relacionados con JavaScript.<sup>[[11]](#references)[[12]](#references)</sup>
2. Si no hay archivos .map, prueba JSnice:
   - Referencias: [http://jsnice.org/](http://jsnice.org/) y [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Si usas jsnice.org, haz clic en el botón de opciones que está junto al botón «Nicify JavaScript» y desmarca «Infer types» para evitar llenar el código de comentarios.
     - Asegúrate de no dejar líneas vacías antes del script, ya que esto puede afectar al proceso de desofuscación y producir resultados imprecisos.
3. Si buscas algunas alternativas más modernas a JSNice, quizá te interese echar un vistazo a las siguientes:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru, un kit de herramientas para descompilar, desempaquetar y desminificar JavaScript, es el descompilador de JavaScript para el frontend moderno. Recupera el código original a partir de código fuente empaquetado y transpilado.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Desofuscar obfuscator.io, desminificar y desempaquetar JavaScript empaquetado
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Desminifica código JavaScript con un LLM. El modelo sugiere nombres para variables y funciones, mientras que Babel realiza transformaciones estructurales para conservar código equivalente.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Uso de LLM para revertir la minificación de nombres de variables de JavaScript

4. Usa `console.log()`:
   - Busca el valor de retorno al final y cámbialo por `console.log(<packerReturnVariable>);` para que se imprima el JavaScript desofuscado en lugar de ejecutarse.
   - Luego, pega el código js modificado (y aún ofuscado) en [https://jsconsole.com/](https://jsconsole.com/) para ver el js desofuscado en la consola.
   - Por último, pega el resultado desofuscado en [https://prettier.io/playground/](https://prettier.io/playground/) para darle formato y analizarlo.
   - **Nota**: Si sigues viendo js empaquetado (aunque diferente), es posible que se haya empaquetado de forma recursiva. Repite el proceso.

#### <span class="translation-source-anchor" id="tools"></span>Herramientas

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Guía práctica de análisis dinámico: análisis dinámico de JavaScript con DAST.<sup>[[8]](#references)</sup>
- Información general para revisiones específicas de Angular: las partes 1 y 2 archivadas de «Angular for Pentesters».<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) es útil para decodificar, descomprimir y transformar datos capturados de paquetes.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) y su repositorio de código fuente ofrecen comprobaciones ligeras de calidad y análisis estático de JavaScript.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Blog de Trail of Bits: Domina C y C++ con el nuevo capítulo de nuestro manual de pruebas](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Manual de pruebas de Trail of Bits: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit: revelación de transformadores ocultos en Windows ANSI](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Arnés agentivo de vulnerabilidades de Visa](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Arquitectura de VVAH](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias: desofuscar y desminificar código ofuscado de aplicaciones web (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Proyecto Glasswing de Anthropic](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST: análisis dinámico de JavaScript](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Blog de nVisium: Angular for Pentesters, parte 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisium Blog: Angular para pentesters – Parte 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Ingeniería inversa de aplicaciones Webpack (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – más Gists de GitHub relacionados con JavaScript (búsqueda)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [Formateador de JavaScript OlaJS](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (repositorio de GitHub)](https://github.com/jshint/jshint/)
- [17] [Semgrep: descripción general del análisis de contaminación](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: inicio rápido](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: glosario de análisis estático y redacción de reglas](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [CLI de Snyk: prueba de código](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Prueba](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
