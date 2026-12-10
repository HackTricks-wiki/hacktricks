# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Revisione del codice sorgente / strumenti SAST

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Linee guida ed elenchi di strumenti

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Insidie nella revisione manuale di C/C++

Quando si esamina manualmente **C/C++** , cercare API e schemi che sembrano sicuri se considerati isolatamente, ma che diventano sfruttabili quando i loro output vengono riutilizzati in seguito nel flusso di controllo.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Buffer di restituzione della libc non rientranti che compromettono i controlli di sicurezza

Alcune funzioni helper obsolete per la rete e le stringhe restituiscono puntatori a **memoria interna statica**. Un esempio classico è `inet_ntoa()`: memorizzare il puntatore restituito e richiamare la funzione di solito fa sì che la seconda chiamata sovrascriva lo stesso buffer.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Questo tipo di codice può vanificare silenziosamente un **controllo di allowlist / uguaglianza** , perché entrambi i puntatori possono fare riferimento alla stessa stringa finale. Durante la revisione, considerare sospette queste API ogni volta che il puntatore restituito viene:

- memorizzato per un confronto successivo
- riutilizzato in rami diversi
- usato per decisioni di policy, come la prevenzione SSRF o le allowlist degli host

Preferire API che scrivono in un buffer fornito dal chiamante (`inet_ntop`, `snprintf`, copie esplicite con limiti fissi).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Input convalidato riutilizzato in seguito in `system()` / chiamate a shell

Un errore frequente in fase di revisione consiste nel convalidare l'input con un parser e poi riutilizzare la **stringa originale non elaborata** in un comando shell:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Analizzare i dati **non** rende sicura la stringa originale. Se l'esecuzione raggiunge `system()`, `popen()`, `execl("/bin/sh", ...)` o helper simili basati sulla shell, i metacaratteri nell'input originale possono ancora causare **iniezione di comandi / RCE**.

Durante la revisione, verificare la seguente sequenza:

1. L'input viene analizzato o normalizzato in un oggetto strutturato.
2. Viene presa una decisione di sicurezza usando la forma analizzata.
3. In seguito, la stringa originale viene passata a una shell.

Approcci più sicuri:

- evitare del tutto la shell
- usare `execve()`/`posix_spawn()` con un array argv fisso
- ricavare l'argomento da eseguire dalla forma canonica convalidata, invece che dall'input originale

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Fonte di registro/configurazione controllata dall'utente che dirige il flusso di controllo del kernel

Nel codice dei driver Windows, un **percorso del registro scelto dall'utente** o una fonte di configurazione simile non dovrebbe influenzare direttamente il flusso di controllo privilegiato. Esaminare schemi come:

- `WdfRequestRetrieveInputBuffer` o un input IOCTL che fornisce un percorso del Registro di sistema
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` che scrive direttamente in variabili locali o sullo stack
- valori interrogati che selezionano callback, modalità operative o altri percorsi sensibili alla sicurezza

Se l'autore dell'attacco controlla il percorso della chiave, spesso controlla non solo i dati, ma anche la **semantica del tipo, delle dimensioni e della presenza/assenza del valore**. Questo può trasformare un flusso di lavoro «leggi la configurazione e scegli una callback» in un **DoS affidabile** e, talvolta, in una **primitiva per l'esecuzione di codice nel kernel**.

Segnali d'allarme durante la revisione:

- percorsi assoluti del Registro di sistema accettati dalla modalità utente
- assenza di un elenco consentito di hive/chiavi attendibili
- assenza di una rigorosa convalida del tipo e della lunghezza prima di copiare i dati in interi/strutture
- valori derivati dal Registro di sistema salvati globalmente e usati in seguito come puntatori a funzione, selettori di dispatch o flag di capacità

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Insidie nella gestione dei percorsi Windows da tenere d'occhio

Nelle revisioni del codice Windows in modalità utente, verifica esplicitamente:<sup>[[1]](#references)[[2]](#references)</sup>

- problemi di **percorsi non racchiusi tra virgolette** nei punti in cui viene chiamato `CreateProcess*` e nelle definizioni dei servizi
- incongruenze tra ANSI e caratteri wide che consentono ai caratteri Unicode di trasformarsi durante la canonicalizzazione dei percorsi
- problemi del tipo **WorstFit / Best-Fit** , in cui le API ANSI reinterpretano i caratteri Unicode come separatori o elementi per l'attraversamento dei percorsi<sup>[[3]](#references)</sup>

Questi aspetti sono particolarmente rilevanti quando un percorso viene convalidato in formato wide, ma in seguito viene elaborato da un'API ANSI o da un componente che genera righe di comando.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Strumenti multilingue

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - Agenti IA](https://www.naxusai.com/)

È disponibile un **pacchetto gratuito per esaminare le PR**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Pipeline SAST agentiche

La moderna **revisione del codice assistita dall'IA** funziona meglio come **pipeline a fasi** che con un singolo prompt del tipo `scan this repo`. Un modello pratico adottato da strumenti come **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** è il seguente:<sup>[[4]](#references)[[5]](#references)</sup>

Anche iniziative difensive su larga scala, come Project Glasswing, illustrano il crescente impiego di modelli avanzati per individuare vulnerabilità, ma i risultati dei modelli richiedono comunque una convalida umana basata su prove prima di procedere alla correzione.<sup>[[7]](#references)</sup>

1. **Prima il modello delle minacce**: censisci i punti di ingresso, gli asset, i confini di fiducia, i confini delle API, i percorsi di autorizzazione, i potenziali flussi di dati contaminati e i componenti raggiungibili prima di avviare un'analisi approfondita. Se disponibili, integra i dati CMDB, sulle CVE note e sui controlli, in modo che il modello dia priorità a percorsi d'attacco realistici anziché a singoli odori di codice.
2. **Suddividi la ricerca per ambito**: esegui analisi separate per controllo degli accessi, logica di business, crittografia, deserializzazione, IaC, elaborazioni batch/ETL o sink specifici del linguaggio, invece di affidarti a un'unica revisione generica.
3. **Richiedi controlli deterministici**: promuovi un risultato solo se supera verifiche basate su criteri quali la completezza delle prove, il voto a maggioranza o revisioni indipendenti ripetute.
4. **Aggiungi una verifica avversariale**: imponi un secondo passaggio che cerchi di dimostrare il superamento del confine di fiducia e la possibilità di sfruttamento: input controllato dall’attaccante, raggiungibilità dalla sorgente alla destinazione, autorizzazione mancante, superamento di un confine di privilegi e impatto realistico.
5. **Segnala le catene, non solo i singoli bug**: deduplica i risultati correlati, mappali a **CWE/CVSS** e genera **SARIF** , in modo che l’output possa essere acquisito dalle piattaforme di scansione del codice e di gestione delle vulnerabilità.

Di solito questo produce meno **candidati al triage con un segnale più forte** ed è particolarmente utile nei repository di grandi dimensioni, dove il collo di bottiglia è il tempo degli analisti dedicato al triage, non il numero grezzo di risultati.

Per una copertura deterministica file per file, taskflow per i punti di ingresso delle app mobili, verifiche dei pattern del kernel e convalide basate su prove che vadano oltre uno strumento specifico, consulta [Revisione del codice assistita dall’IA e convalida delle vulnerabilità](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Esempio di avvio rapido con `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Dettagli operativi utili:

- `vvaharness scan --resume` ignora i checkpoint completati dopo un’interruzione.
- L’output per ogni target viene scritto in `<target>/security-scan/` sotto forma di report Markdown, `*.sarif` e `*_errors.jsonl`.
- Considera i risultati come **candidati al triage**, non come vulnerabilità confermate: questo tipo di pipeline è ideale per dare priorità alla revisione manuale, non per sostituirla.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

È uno **strumento open source**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Linguaggi supportati

| Categoria     | Linguaggi                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| GA           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Beta         | Kotlin · Rust                                                                                         |
| Sperimentale | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Avvio rapido

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Puoi anche usare l’[**estensione Semgrep per VS Code**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) per visualizzare i risultati direttamente in VS Code.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Regola taint mirata per un percorso specifico del progetto

Quando una scansione generica non rileva una sorgente o un sink specifico dell’applicazione, scrivi una regola taint locale e verifica il percorso sospetto dalla sorgente al sink. Ad esempio, i parametri di query di Flask sono controllati da un potenziale attaccante, mentre `os.system()` esegue un comando tramite una shell. La regola seguente rileva i flussi diretti e intrafunzione da `request.args.get()` a quel sink.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Salvala come `flask-shell.yml`:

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

Esegui `semgrep scan --config flask-shell.yml /path/to/repo`. Sostituisci i due pattern con le API effettive dell’applicazione di destinazione per l’input e l’esecuzione, quindi esamina ogni risultato per verificare la raggiungibilità e l’effettiva validazione. Semgrep Community Edition non traccia attraverso i file, quindi un risultato pulito non esclude un flusso attraverso wrapper in un altro file; esaminali separatamente oppure usa un analizzatore interfile.<sup>[[17]](#references)[[20]](#references)</sup> Per il comportamento dei payload dopo aver confermato un sink, consulta [l’injection di comandi](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

È disponibile una **versione gratuita** installabile.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Avvio rapido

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

La CLI di CodeQL è disponibile per la ricerca e l’uso open source; consulta i termini attuali di GitHub CodeQL prima di utilizzarla per analisi private o commerciali.

#### <span class="translation-source-anchor" id="install"></span>Installazione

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Avvio rapido - Preparare il database

> [!TIP]
> La prima cosa da fare è **preparare il database** (creare l’albero del codice), in modo che le query successive vengano eseguite su di esso.

- Puoi consentire a codeql di identificare automaticamente il linguaggio del repository e creare il database

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Potrebbe essere segnalato un errore quando viene specificato o rilevato automaticamente più di un linguaggio. Usa una delle opzioni seguenti.

- Puoi farlo **indicando manualmente** il **repository** e il **linguaggio** ([elenco dei linguaggi](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Se il tuo repository usa **più di un linguaggio**, puoi anche creare **un database per ogni linguaggio** , specificandoli uno per uno.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Puoi anche consentire a `codeql` di **identificare tutti i linguaggi** per te e creare un database per ciascuno. Devi fornire un **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Avvio rapido - Analizzare il codice

> [!TIP]
> Finalmente è il momento di analizzare il codice

Se hai selezionato più linguaggi, CodeQL crea **un database per ogni linguaggio** nel percorso specificato.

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Avvio rapido - Esecuzione tramite script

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

Puoi visualizzare i risultati in [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) oppure usando l'estensione VSCode [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer).

Puoi anche usare l'[**estensione VSCode**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) per visualizzare i risultati in VSCode. Dovrai comunque creare manualmente un database, ma poi potrai selezionare qualsiasi file e fare clic su `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

È disponibile una **versione gratuita installabile**. Per Snyk Code, usa `snyk code test`; `snyk test` analizza invece le dipendenze.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Avvio rapido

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

Puoi anche usare l'[**estensione Snyk per VSCode**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) per visualizzare i risultati in VSCode.

### [Insider](https://github.com/insidersec/insider)

È **open source**, ma sembra **non più mantenuto**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Linguaggi supportati

Java (Maven e Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# e JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Avvio rapido

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Gratuito per i **repository pubblici**.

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): scanner statico di sicurezza del codice (SAST) per applicazioni Node.js, basato su [libsast](https://github.com/ajinabraham/libsast) e [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Retire.js ha l'obiettivo di aiutarti a rilevare l'uso di versioni di librerie JavaScript con vulnerabilità note.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): è uno strumento per individuare configurazioni errate e pratiche di sicurezza sconsigliate nelle applicazioni basate su Electron.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit è uno strumento progettato per individuare i problemi di sicurezza più comuni nel codice Python. A questo scopo, Bandit elabora ogni file, ne crea un AST ed esegue i plugin appropriati sui nodi dell'AST. Al termine dell'analisi di tutti i file, Bandit genera un rapporto.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety verifica la presenza di vulnerabilità di sicurezza note nelle dipendenze Python e suggerisce le correzioni appropriate per quelle rilevate. Safety può essere eseguito sui computer degli sviluppatori, nelle pipeline CI/CD e sui sistemi di produzione.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Non più mantenuto.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Per la revisione del codice non sicuro e i controlli Miri riproducibili, consulta [Fondamenti di Rust](rust-basics.md#unsafe-code--memory-safety).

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

| Attività            | Comando                                                   |
| --------------- | --------------------------------------------------------- |
| Esegui Jar     | java -jar \[file JAR]                                          |
| Decomprimi Jar       | unzip -d \[directory di output] \[jar]                       |
| Crea Jar      | jar -cmf META-INF/MANIFEST.MF \[jar di output] \*            |
| SHA256 in Base64   | Usa il comando seguente                                     |
| Rimuovi la firma  | rimuovi META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Elimina da Jar | zip -d \[jar] \[file da rimuovere]                           |
| Decompila classe | procyon -o . \[percorso della classe]                             |
| Decompila Jar   | procyon -jar \[jar] -o \[directory di output]                |
| Compila classe   | javac \[percorso del file .java]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Vai

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) e [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>Plugin di WordPress

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Detección

1. Burp:
   - Individuare e scoprire i contenuti
   - Mappa del sito > filtro
   - Mappa del sito > fai clic con il tasto destro sul dominio > Strumenti di coinvolgimento > Trova script
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Analisi statica

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [Formattatore JavaScript di OlaJS](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Vedi anche alcuni degli strumenti menzionati di seguito in «Deoffuscare/Decomprimere».

#### Deobfuscate/Unpack

**Nota**: potrebbe non essere possibile deoffuscare completamente.<sup>[[6]](#references)</sup>

1. Trova e usa i file .map:
   - Se i file .map sono esposti, possono essere usati per deoffuscare facilmente.
   - Spesso foo.js.map corrisponde a foo.js. Cercali manualmente.
   - Usa [JS Miner](https://github.com/PortSwigger/js-miner) per cercarli.
   - Assicurati di eseguire una scansione attiva.
   - Leggi «[Suggerimenti/Note](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)»
   - Se viene trovato, usa [Maximize](https://www.npmjs.com/package/maximize) per deoffuscare.
   - Per la struttura dei chunk di webpack, l'iniezione del runtime, gli interni di React/Vue/Angular e i flussi di lavoro di DevTools, consulta le note sul reverse engineering di webpack e i gist di ricerca JavaScript correlati.<sup>[[11]](#references)[[12]](#references)</sup>
2. Se non hai file .map, prova JSnice:
   - Riferimenti: [http://jsnice.org/](http://jsnice.org/) & [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Se usi jsnice.org, fai clic sul pulsante delle opzioni accanto al pulsante «Nicify JavaScript» e deseleziona «Infer types» per ridurre i commenti superflui nel codice.
     - Assicurati di non lasciare righe vuote prima dello script, perché potrebbero influire sul processo di deoffuscamento e produrre risultati imprecisi.
3. Per alcune alternative più moderne a JSNice, potrebbe interessarti dare un’occhiata a quanto segue:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru, toolkit per decompilare, decomprimere e de-minificare JavaScript, è un decompilatore JavaScript per il frontend moderno. Ricostruisce il codice originale a partire da una sorgente assemblata e transpile.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Deoffuscare obfuscator.io, de-minificare e decomprimere JavaScript assemblato
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > De-minificare codice JavaScript usando un LLM. Il modello suggerisce nomi per variabili e funzioni, mentre Babel esegue trasformazioni strutturali per preservare codice equivalente.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Usare gli LLM per ripristinare i nomi delle variabili JavaScript rimossi dalla minificazione

4. Usa `console.log()`:
   - Individua il valore restituito alla fine e modificalo in `console.log(<packerReturnVariable>);` per stampare il JavaScript deoffuscato anziché eseguirlo.
   - Quindi, incolla il js modificato (e ancora offuscato) in [https://jsconsole.com/](https://jsconsole.com/) per vedere il js deoffuscato registrato nella console.
   - Infine, incolla l’output deoffuscato in [https://prettier.io/playground/](https://prettier.io/playground/) per formattarlo e analizzarlo.
   - **Nota**: se continui a vedere js compresso (ma diverso), potrebbe essere stato compresso ricorsivamente. Ripeti la procedura.

#### <span class="translation-source-anchor" id="tools"></span>Strumenti

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Procedura guidata per l’analisi dinamica: DAST JavaScript Dynamic Analysis.<sup>[[8]](#references)</sup>
- Contesto per la revisione specifica di Angular: le parti 1 e 2 dell’archiviato “Angular for Pentesters”.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) è utile per decodificare, decomprimere e trasformare i dati acquisiti dai bundle.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) e il relativo repository del codice sorgente offrono controlli leggeri di qualità e analisi statica per JavaScript.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Blog di Trail of Bits: padroneggia C e C++ con il nuovo capitolo del nostro Testing Handbook](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Testing Handbook di Trail of Bits: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit - alla scoperta dei transformer nascosti in Windows ANSI](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Harness agentico per le vulnerabilità Visa](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Architettura VVAH](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – deoffuscamento e de-minificazione del codice offuscato di applicazioni web (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Progetto Glasswing di Anthropic](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST - analisi dinamica di JavaScript](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Blog di nVisium: Angular for Pentesters – parte 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [Blog nVisium: Angular per pentester – Parte 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Reverse engineering delle app Webpack (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – altri Gist GitHub relativi a JavaScript (ricerca)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [Formattatore JavaScript OlaJS](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (repository GitHub)](https://github.com/jshint/jshint/)
- [17] [Semgrep: panoramica sull’analisi dei flussi contaminati](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: guida rapida](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: glossario sull’analisi statica e sulla scrittura di regole](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [CLI Snyk: test del codice](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Test](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
