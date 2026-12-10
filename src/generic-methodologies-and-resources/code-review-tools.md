# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Quellcode-Review- / SAST-Tools

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Leitfäden und Toollisten

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Fallstricke bei der manuellen C/C++-Überprüfung

Achten Sie bei der manuellen Überprüfung von **C/C++** auf APIs und Muster, die für sich genommen sicher wirken, aber ausnutzbar werden, wenn ihre Ausgaben später im Kontrollfluss wiederverwendet werden.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Nicht wiedereintrittsfähige Rückgabepuffer der libc, die Sicherheitsprüfungen aushebeln

Einige ältere Netzwerk- und String-Hilfsfunktionen geben Zeiger auf **statischen internen Speicher** zurück. Ein klassisches Beispiel ist `inet_ntoa()`: Wird der zurückgegebene Zeiger gespeichert und die Funktion erneut aufgerufen, überschreibt der zweite Aufruf in der Regel denselben Puffer.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Solcher Code kann eine **Allowlist- / Gleichheitsprüfung** unbemerkt aushebeln, da beide Zeiger auf dieselbe endgültige Zeichenfolge verweisen können. Betrachten Sie diese APIs bei der Überprüfung als verdächtig, wenn der zurückgegebene Zeiger:

- für einen späteren Vergleich gespeichert wird
- über mehrere Zweige hinweg wiederverwendet wird
- als Grundlage für Richtlinienentscheidungen wie die Verhinderung von SSRF oder Host-Allowlists dient

Bevorzugen Sie APIs, die in einen vom Aufrufer bereitgestellten Puffer schreiben (`inet_ntop`, `snprintf`, explizite Kopien mit festen Grenzen).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Validierte Eingaben, die später in `system()` / Shell-Aufrufen wiederverwendet werden

Ein häufiger Fehler bei der Überprüfung besteht darin, Eingaben mit einem Parser zu validieren und später die **ursprüngliche rohe Zeichenfolge** in einem Shell-Befehl wiederzuverwenden:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Das Parsen der Daten macht die ursprüngliche Zeichenfolge **nicht** sicher. Wenn die Ausführung `system()`, `popen()`, `execl("/bin/sh", ...)` oder ähnliche Shell-basierte Hilfsfunktionen erreicht, können Metazeichen in der ursprünglichen Eingabe weiterhin zu **Befehlsinjektion / RCE** führen.

Achten Sie bei der Überprüfung auf diese Abfolge:

1. Die Eingabe wird in ein strukturiertes Objekt geparst oder normalisiert.
2. Eine Sicherheitsentscheidung wird anhand der geparsten Form getroffen.
3. Die ursprüngliche Zeichenfolge wird später an eine Shell übergeben.

Sicherere Vorgehensweisen:

- Vermeiden Sie die Shell vollständig
- Verwenden Sie `execve()`/`posix_spawn()` mit einem festen argv-Array
- Leiten Sie das auszuführende Argument aus der validierten kanonischen Form ab, nicht aus der ursprünglichen Eingabe

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Vom Benutzer kontrollierte Registry-/Konfigurationsquelle steuert den Kontrollfluss des Kernels

In Windows-Treibercode sollte ein **vom Benutzer gewählter Registry-Pfad** oder eine ähnliche Konfigurationsquelle den privilegierten Kontrollfluss nicht direkt beeinflussen. Prüfen Sie Muster wie:

- `WdfRequestRetrieveInputBuffer` oder IOCTL-Eingabe, die einen Registrierungspfad bereitstellt
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)`, das direkt in Stack-/lokale Variablen schreibt
- abgefragte Werte, die Callbacks, Betriebsmodi oder andere sicherheitssensible Verzweigungen auswählen

Wenn der Angreifer den Schlüsselpfad kontrolliert, kontrolliert er häufig nicht nur die Daten, sondern auch **Werttyp, Größe und Semantik von Vorhandensein/Nichtvorhandensein**. Dadurch kann aus einem Ablauf wie „Konfiguration lesen und Callback auswählen“ ein **zuverlässiger DoS** und manchmal sogar ein **Primitive zur Kernel-Codeausführung** werden.

Warnsignale bei der Überprüfung:

- absolute Registrierungspfade, die im Benutzermodus akzeptiert werden
- keine Zulassungsliste vertrauenswürdiger Hives/Schlüssel
- keine strenge Typ-/Längenprüfung vor dem Kopieren in Ganzzahlen/Strukturen
- aus der Registrierung stammende Werte, die global gespeichert und später als Funktionszeiger, Dispatch-Auswahlen oder Fähigkeitsflags verwendet werden

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Fallstricke bei der Behandlung von Windows-Pfaden, auf die man achten sollte

Prüfen Sie bei Überprüfungen von Windows-Programmen im Benutzermodus ausdrücklich auf Folgendes:<sup>[[1]](#references)[[2]](#references)</sup>

- Probleme mit **nicht in Anführungszeichen gesetzten Pfaden** an Aufrufstellen von `CreateProcess*` und in Dienstdefinitionen
- ANSI-/Wide-Char-Abweichungen, durch die Unicode-Zeichen bei der Kanonisierung von Pfaden umgewandelt werden können
- Probleme vom Typ **WorstFit / Best-Fit** , bei denen ANSI-APIs Unicode in Trennzeichen oder Traversierungsprimitive umdeuten<sup>[[3]](#references)</sup>

Diese Punkte sind besonders relevant, wenn ein Pfad in Wide-Char-Form validiert, später aber von einer ANSI-API oder einem Befehlszeilen-Generator verarbeitet wird.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Mehrsprachige Tools

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus – AI-Gents](https://www.naxusai.com/)

Es gibt ein **kostenloses Paket zur Überprüfung von PRs**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Agentische SAST-Pipelines

Moderne **KI-gestützte Codeüberprüfung** funktioniert als **gestaffelte Pipeline** besser denn als einzelne Aufforderung wie `scan this repo`. Ein praktisches Muster, das Tools wie **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** verwenden, ist:<sup>[[4]](#references)[[5]](#references)</sup>

Große defensive Initiativen wie Project Glasswing veranschaulichen ebenfalls den zunehmenden Einsatz von Frontier-Modellen zur Schwachstellensuche; Modellausgaben müssen jedoch vor der Behebung weiterhin evidenzbasiert von Menschen überprüft werden.<sup>[[7]](#references)</sup>

1. **Zuerst das Bedrohungsmodell**: Erfassen Sie Einstiegspunkte, Assets, Vertrauensgrenzen, API-Grenzen, Autorisierungspfade, potenzielle Taint-Quellen und erreichbare Komponenten, bevor Sie die eingehende Überprüfung beginnen. Falls verfügbar, ergänzen Sie dies um CMDB-, bekannte CVE- und Kontrolldaten, damit das Modell realistische Angriffspfade statt isolierter Code-Smells priorisiert.
2. **Recherche nach Blickwinkel aufteilen**: Führen Sie separate Prüfungen für Zugriffskontrolle, Geschäftslogik, Kryptografie, Deserialisierung, IaC, Batch-/ETL-Verarbeitung oder sprachspezifische Senken durch, statt sich auf eine einzige allgemeine Überprüfung zu verlassen.
3. **Deterministische Gates verlangen**: Übernimm einen Befund nur, wenn er Richtlinienprüfungen wie die Vollständigkeit der Belege, Mehrheitsentscheidungen oder wiederholte unabhängige Prüfungen besteht.
4. **Adversariale Verifizierung hinzufügen**: Erzwinge einen zweiten Durchlauf, der versucht, das Überschreiten der Vertrauensgrenze und die Ausnutzbarkeit nachzuweisen: vom Angreifer kontrollierte Eingaben, Erreichbarkeit vom Ursprung bis zum Ziel, fehlende Autorisierung, überschrittene Berechtigungsgrenze und realistische Auswirkungen.
5. **Angriffsketten statt nur einzelner Bugs melden**: Dedupliziere zusammengehörige Befunde, ordne sie **CWE/CVSS** zu und gib **SARIF** aus, damit die Ergebnisse von Plattformen für Code-Scanning und Schwachstellenmanagement eingelesen werden können.

Das liefert in der Regel weniger, aber **aussagekräftigere Kandidaten für die Triage** und ist besonders in großen Repositories nützlich, in denen nicht die Anzahl der Rohbefunde, sondern die Zeit für die Analyse-Triage den Engpass darstellt.

Informationen zu deterministischer dateiweiser Abdeckung, Taskflows für mobile Einstiegspunkte, Audits von Kernel-Mustern und evidenzgestützter Validierung, die über ein bestimmtes Tool hinausgeht, finden Sie unter [KI-gestützte Quelltextprüfung und Schwachstellenvalidierung](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Schnellstartbeispiel mit `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Nützliche Betriebsdetails:

- `vvaharness scan --resume` überspringt nach einer Unterbrechung bereits abgeschlossene Checkpoints.
- Die Ausgabe für jedes Ziel wird unter `<target>/security-scan/` als Markdown-Berichte, `*.sarif` und `*_errors.jsonl` gespeichert.
- Betrachten Sie die Ergebnisse als **Triage-Kandidaten**, nicht als bestätigte Schwachstellen: Diese Art von Pipeline eignet sich am besten dazu, manuelle Prüfungen zu priorisieren, nicht sie zu ersetzen.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

Es ist ein **Open-Source-Tool**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Unterstützte Sprachen

| Kategorie     | Sprachen                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Allgemein verfügbar           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Beta         | Kotlin · Rust                                                                                         |
| Experimentell | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Schnellstart

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Sie können auch die [**semgrep-VSCode-Erweiterung**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) verwenden, um die Befunde in VSCode anzuzeigen.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Gezielte Taint-Regel für einen projektspezifischen Pfad

Wenn ein allgemeiner Scan eine anwendungsspezifische Quelle oder Senke übersieht, schreiben Sie eine lokale Taint-Regel und testen Sie den vermuteten Pfad von der Quelle zur Senke. Beispielsweise werden Flask-Abfrageparameter vom Angreifer kontrolliert, während `os.system()` einen Befehl über eine Shell ausführt. Die folgende Regel findet direkte und innerhalb einer Funktion verlaufende Datenflüsse von `request.args.get()` zu dieser Senke.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Speichern Sie dies als `flask-shell.yml`:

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

Führen Sie `semgrep scan --config flask-shell.yml /path/to/repo` aus. Ersetzen Sie die beiden Muster durch die tatsächlichen Eingabe- und Ausführungs-APIs der Zielanwendung und prüfen Sie anschließend jeden Treffer auf Erreichbarkeit und echte Validierung. Semgrep Community Edition verfolgt keine Datenflüsse über Dateigrenzen hinweg. Ein unauffälliges Ergebnis schließt daher einen Datenfluss über Wrapper in einer anderen Datei nicht aus; prüfe diese separat oder verwende einen dateiübergreifenden Analyzer.<sup>[[17]](#references)[[20]](#references)</sup> Informationen zum Verhalten von Payloads nach der Bestätigung eines Senks findest du unter [Befehlsinjektion](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Es gibt eine installierbare **kostenlose Version**.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Schnellstart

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

Die CodeQL-CLI ist für Forschungszwecke und die Nutzung in Open-Source-Projekten verfügbar. Prüfen Sie die aktuellen GitHub-CodeQL-Nutzungsbedingungen, bevor Sie sie für private oder kommerzielle Analysen einsetzen.

#### <span class="translation-source-anchor" id="install"></span>Installation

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Schnellstart – Datenbank vorbereiten

> [!TIP]
> Als Erstes müssen Sie die **Datenbank vorbereiten** (den Codebaum erstellen), damit die Abfragen anschließend darauf ausgeführt werden können.

- Sie können CodeQL die Sprache des Repositorys automatisch erkennen und die Datenbank erstellen lassen.

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Dies kann einen Fehler melden, wenn mehr als eine Sprache angegeben oder automatisch erkannt wird. Verwenden Sie eine der folgenden Optionen.

- Sie können dies **manuell tun, indem Sie** das **Repository** und die **Sprache** angeben ([Sprachenliste](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create)).

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Wenn Ihr Repository **mehr als eine Sprache** verwendet, können Sie auch **eine Datenbank pro Sprache** erstellen, indem Sie jede Sprache einzeln angeben.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Sie können außerdem `codeql` erlauben, **alle Sprachen für Sie zu erkennen** und eine Datenbank pro Sprache zu erstellen. Sie müssen dafür ein **GITHUB_TOKEN** angeben.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Schnellstart – Code analysieren

> [!TIP]
> Jetzt ist es endlich an der Zeit, den Code zu analysieren.

Wenn Sie mehrere Sprachen ausgewählt haben, erstellt CodeQL unter dem angegebenen Pfad **eine Datenbank pro Sprache** .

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Schnellstart – Skriptgesteuert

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

Sie können die Ergebnisse in [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) oder mit der VSCode-Erweiterung [**SARIF Viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer) visualisieren.

Sie können auch die [**VSCode-Erweiterung**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) verwenden, um die Ergebnisse in VSCode anzuzeigen. Sie müssen weiterhin manuell eine Datenbank erstellen, können dann aber beliebige Dateien auswählen und auf `Right Click` -> `CodeQL: Run Queries in Selected Files` klicken.

### [**Snyk**](https://snyk.io/product/snyk-code/)

Es gibt eine **installierbare kostenlose Version**. Verwenden Sie für Snyk Code `snyk code test`; `snyk test` scannt stattdessen Abhängigkeiten.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Schnellstart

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

Sie können auch die [**snyk-VSCode-Erweiterung**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) verwenden, um Ergebnisse in VSCode anzuzeigen.

### [Insider](https://github.com/insidersec/insider)

Es ist **Open Source**, wirkt aber **nicht mehr gepflegt**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Unterstützte Sprachen

Java (Maven und Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# und JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Schnellstart

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Kostenlos für **öffentliche Repositories**.

## Node.js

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): Statischer Sicherheitsscanner für Code (SAST) für Node.js-Anwendungen, unterstützt von [libsast](https://github.com/ajinabraham/libsast) und [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Ziel von Retire.js ist es, die Verwendung von Versionen von JS-Bibliotheken mit bekannten Sicherheitslücken zu erkennen.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): Ein Tool zum Erkennen von Fehlkonfigurationen und Sicherheits-Anti-Patterns in Electron-basierten Anwendungen.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit ist ein Tool, das häufige Sicherheitsprobleme in Python-Code aufspüren soll. Dazu verarbeitet Bandit jede Datei, erstellt daraus einen AST und führt geeignete Plugins für die AST-Knoten aus. Nachdem Bandit alle Dateien gescannt hat, erstellt es einen Bericht.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety überprüft Python-Abhängigkeiten auf bekannte Sicherheitslücken und schlägt geeignete Maßnahmen für erkannte Schwachstellen vor. Safety kann auf Entwicklerrechnern, in CI/CD-Pipelines und auf Produktionssystemen ausgeführt werden.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Wird nicht mehr gepflegt.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Informationen zur Überprüfung von unsicherem Code und zu reproduzierbaren Miri-Prüfungen finden Sie unter [Rust-Grundlagen](rust-basics.md#unsafe-code--memory-safety).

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

| Aufgabe            | Befehl                                                   |
| --------------- | --------------------------------------------------------- |
| JAR ausführen     | java -jar \[JAR-Datei]                                          |
| JAR entpacken       | unzip -d \[Ausgabeverzeichnis] \[jar]                       |
| JAR erstellen      | jar -cmf META-INF/MANIFEST.MF \[Ausgabe-JAR] \*            |
| Base64-SHA256   | Verwenden Sie den folgenden Befehl                                     |
| Signatur entfernen  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Aus JAR löschen | zip -d \[jar] \[zu entfernende Datei]                           |
| Klasse dekompilieren | procyon -o . \[Pfad zur Klasse]                             |
| JAR dekompilieren   | procyon -jar \[jar] -o \[Ausgabeverzeichnis]                |
| Klasse kompilieren   | javac \[Pfad zur .java-Datei]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Los

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) und [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### WordPress-Plugins

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Entdeckung

1. Burp:
   - Inhalte crawlen und entdecken
   - Sitemap > filtern
   - Sitemap > Domain rechtsklicken > Engagement-Tools > Skripte finden
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Statische Analyse

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS-JavaScript-Formatierer](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Siehe auch einige der unten unter „Deobfuscate/Unpack“ erwähnten Tools.

#### Deobfuscate/Unpack

**Hinweis**: Eine vollständige Deobfuskierung ist möglicherweise nicht möglich.<sup>[[6]](#references)</sup>

1. .map-Dateien finden und verwenden:
   - Wenn .map-Dateien zugänglich sind, lassen sie sich zur einfachen Deobfuskierung verwenden.
   - Häufig verweist foo.js.map auf foo.js. Suchen Sie manuell danach.
   - Verwenden Sie [JS Miner](https://github.com/PortSwigger/js-miner), um danach zu suchen.
   - Stellen Sie sicher, dass ein aktiver Scan durchgeführt wird.
   - Lesen Sie „[Tipps/Anmerkungen](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)“
   - Verwenden Sie, falls gefunden, [Maximize](https://www.npmjs.com/package/maximize) zur Deobfuskierung.
   - Informationen zur Webpack-Chunk-Struktur, Runtime-Injection, den Interna von React/Vue/Angular und DevTools-Workflows finden Sie in den Notizen zum Reverse Engineering von Webpack und den zugehörigen JavaScript-Recherche-Gists.<sup>[[11]](#references)[[12]](#references)</sup>
2. Ohne .map-Dateien versuchen Sie es mit JSnice:
   - Referenzen: [http://jsnice.org/](http://jsnice.org/) & [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Wenn Sie jsnice.org verwenden, klicken Sie auf die Optionenschaltfläche neben der Schaltfläche „Nicify JavaScript“ und deaktivieren Sie „Infer types“, um zu verhindern, dass der Code durch Kommentare überladen wird.
     - Lassen Sie vor dem Skript keine Leerzeilen stehen, da dies den Deobfuskierungsprozess beeinträchtigen und zu ungenauen Ergebnissen führen kann.
3. Wenn Sie nach moderneren Alternativen zu JSNice suchen, könnten Sie sich Folgendes ansehen:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru, ein JavaScript-Decompiler, -Entpacker und -Deminifizierungstool, ist der JavaScript-Decompiler für moderne Frontends. Es stellt den ursprünglichen Code aus gebündeltem und transpiliertem Quellcode wieder her.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Obfuscator.io deobfuskieren, gebündeltes JavaScript entpacken und demminifizieren
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > JavaScript-Code mithilfe eines LLM demminifizieren. Das Modell schlägt Variablen- und Funktionsnamen vor, während Babel strukturelle Transformationen durchführt, um äquivalenten Code zu erhalten.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > LLMs nutzen, um die Minifizierung von JavaScript-Variablennamen rückgängig zu machen

4. `console.log()` verwenden:
   - Suchen Sie den Rückgabewert am Ende und ändern Sie ihn in `console.log(<packerReturnVariable>);`, damit das deobfuskierte JavaScript ausgegeben statt ausgeführt wird.
   - Fügen Sie anschließend das geänderte (und weiterhin obfuskierte) JS in [https://jsconsole.com/](https://jsconsole.com/) ein, damit das deobfuskierte JS in der Konsole protokolliert wird.
   - Fügen Sie schließlich die deobfuskierte Ausgabe in [https://prettier.io/playground/](https://prettier.io/playground/) ein, um sie für die Analyse zu formatieren.
   - **Hinweis**: Wenn weiterhin gepacktes (aber anderes) JS angezeigt wird, ist es möglicherweise rekursiv gepackt. Wiederholen Sie den Vorgang.

#### <span class="translation-source-anchor" id="tools"></span>Werkzeuge

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Walkthrough zur dynamischen Analyse: Dynamische DAST-JavaScript-Analyse.<sup>[[8]](#references)</sup>
- Hintergrund zur Angular-spezifischen Prüfung: die archivierten Teile 1 und 2 von „Angular for Pentesters“.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) ist hilfreich, um erfasste Bundle-Daten zu dekodieren, zu dekomprimieren und umzuwandeln.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) und sein Quellcode-Repository bieten einfache Qualitäts- und statische Prüfungen für JavaScript.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Trail of Bits-Blog: C und C++ meistern – mit unserem neuen Kapitel im Testing Handbook](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Trail of Bits-Testhandbuch: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit – Verborgene Transformer in Windows ANSI enthüllt](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Agentenbasiertes Testgerüst für Visa-Sicherheitslücken](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [VVAH-Architektur](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – Obfuskierung von Code in obfuskierten Web-Apps rückgängig machen und demminifizieren (GitHub-Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Anthropic-Projekt Glasswing](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST – Dynamische JavaScript-Analyse](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [nVisium-Blog: Angular for Pentesters – Teil 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisium-Blog: Angular für Pentester – Teil 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Reverse Engineering von Webpack-Apps (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – weitere JavaScript-bezogene GitHub Gists (Suche)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS-JavaScript-Formatierer](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (GitHub-Repository)](https://github.com/jshint/jshint/)
- [17] [Semgrep: Überblick zur Taint-Analyse](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: Schnellstart](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: Glossar zu statischer Analyse und Regeldefinition](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: Code testen](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Testen](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
