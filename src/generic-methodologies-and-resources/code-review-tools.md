# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Bronkodeurgaan / SAST-nutsmiddels

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Riglyne en lys van nutsmiddels

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Slaggate by handmatige C/C++-hersiening

Wanneer jy **C/C++** handmatig hersien, let op API’s en patrone wat op hul eie veilig lyk, maar uitbuitbaar raak wanneer hul uitsette later in die beheervloei hergebruik word.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Nie-herbetreebare libc-terugkeerbuffers wat sekuriteitskontroles ondermyn

Sommige verouderde netwerk-/stringhulpfunksies gee wysers na **statiese interne berging** terug. ’n Klassieke voorbeeld is `inet_ntoa()`: as jy die teruggekeerde wyser stoor en die funksie weer aanroep, word dieselfde buffer gewoonlik deur die tweede oproep oorskryf.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Hierdie soort kode kan ’n **toelatingslys-/gelykheidkontrole** ongemerk laat misluk, omdat albei wysers na dieselfde uiteindelike string kan verwys. Beskou hierdie API’s tydens hersiening as verdag wanneer die teruggekeerde wyser:

- vir latere vergelyking gestoor word
- oor vertakkings heen hergebruik word
- gebruik word vir beleidsbesluite, soos die voorkoming van SSRF of gasheertoelatingslyste

Gebruik eerder API’s wat na ’n buffer skryf wat deur die oproeper verskaf word (`inet_ntop`, `snprintf`, eksplisiete kopieë met vaste grense).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Gevalideerde invoer wat later in `system()` / dopoproepe hergebruik word

’n Algemene hersieningsfout is om invoer met ’n ontleder te valideer en later die **oorspronklike rou string** in ’n dopopdrag te hergebruik:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Die ontleding van data maak die oorspronklike string **nie** veilig nie. As uitvoering `system()`, `popen()`, `execl("/bin/sh", ...)` of soortgelyke dopgebaseerde hulpfunksies bereik, kan metatekens in die oorspronklike invoer steeds tot **opdrag-inspuiting / RCE** lei.

Kyk tydens hersiening vir hierdie volgorde:

1. Invoer word in ’n gestruktureerde objek ontleed of genormaliseer.
2. ’n Sekuriteitsbesluit word op grond van die ontlede vorm geneem.
3. Die oorspronklike string word later aan ’n dop deurgegee.

Veiliger patrone:

- vermy die dop heeltemal
- gebruik `execve()`/`posix_spawn()` met ’n vaste argv-skikking
- lei die argument wat uitgevoer word af van die gevalideerde kanonieke vorm, eerder as van die oorspronklike invoer

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Register-/konfigurasiebron onder gebruikersbeheer wat kernbeheervloei stuur

In Windows-drywerkode behoort ’n **registerpad wat deur die gebruiker gekies is** of ’n soortgelyke konfigurasiebron nie die bevoorregte beheervloei direk te beïnvloed nie. Hersien patrone soos:

- `WdfRequestRetrieveInputBuffer` of IOCTL-invoer wat ’n registerpad verskaf
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` wat direk na stapel-/plaaslike veranderlikes skryf
- navraagwaardes wat terugroepe, bewerkingsmodusse of ander sekuriteitsensitiewe vertakkings kies

As die aanvaller die sleutelpad beheer, beheer hulle dikwels nie net die data nie, maar ook die **waardetipe, grootte en teenwoordigheid-/afwesigheidssemantiek**. Dit kan ’n werkvloei van “lees konfigurasie en kies ’n terugroep” omskep in **betroubare diensweiering** en soms ’n **primitief vir kernkode-uitvoering**.

Waarskuwingstekens tydens hersiening:

- absolute registerpaaie wat vanaf gebruikersmodus aanvaar word
- geen toelaatlys van vertroude korwe/sleutels nie
- geen streng tipe-/lengtevalidering voordat daar na heelgetalle/strukture gekopieer word nie
- registerafgeleide waardes wat wêreldwyd gestoor en later as funksiewysers, versendingskiesers of vermoëvlae gebruik word

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Slaggate in Windows-padhantering wat die moeite werd is om na te gaan

Vir hersienings van Windows-gebruikersmodus, oudit spesifiek vir:<sup>[[1]](#references)[[2]](#references)</sup>

- kwessies met **ongekwoteerde paaie** in `CreateProcess*`-oproepplekke en diensdefinisies
- ANSI-/wye-karakter-wanpassings wat Unicode-karakters tydens padkanonisering kan laat verander
- kwessies in die styl van **WorstFit / Best-Fit** , waar ANSI-API’s Unicode as skeiers of deurkruisprimitiewe herinterpreteer<sup>[[3]](#references)</sup>

Dit is veral relevant wanneer ’n pad in wye-karaktervorm gevalideer word, maar later deur ’n ANSI-API of opdragreëlbouer gebruik word.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Veeltalige nutsgoed

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - KI-agente](https://www.naxusai.com/)

Daar is ’n **gratis pakket om PR’s te hersien**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Agentiese SAST-pyplyne

Moderne **KI-ondersteunde kodehersiening** werk beter as ’n **gefaseerde pyplyn** as as ’n enkele `scan this repo`-opdrag. ’n Praktiese patroon wat deur nutsgoed soos **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** gebruik word, is:<sup>[[4]](#references)[[5]](#references)</sup>

Groot verdedigingsinisiatiewe soos Project Glasswing illustreer ook die toenemende gebruik van grensmodelle vir die ontdekking van kwesbaarhede, maar modeluitsette vereis steeds menslike validering gegrond op bewyse voordat regstellings aangebring word.<sup>[[7]](#references)</sup>

1. **Begin met ’n bedreigingsmodel**: maak ’n inventaris van toegangspunte, bates, vertrouensgrense, API-grense, magtigingspaaie, kandidate vir besmette data en bereikbare komponente voordat jy die kode deeglik hersien. Indien beskikbaar, verryk dit met CMDB-/bekende-CVE-/beheerdata sodat die model realistiese aanvalspaaie prioritiseer eerder as geïsoleerde kodeswakhede.
2. **Verdeel die navorsing volgens invalshoek**: voer afsonderlike deurlope uit vir toegangsbeheer, besigheidslogika, kriptografie, deserialisering, IaC, bondel-/ETL-verwerking of taalspesifieke sinke, eerder as om op een generiese hersiening staat te maak.
3. **Vereis deterministiese hekke**: bevorder ’n bevinding slegs as dit beleidstoetse slaag, soos volledige bewyse, meerderheidsstemming of herhaalde onafhanklike hersiening.
4. **Voeg teenstrydige verifikasie by**: dwing ’n tweede deurloop af wat probeer bewys dat die vertrouensgrens oorgesteek is en dat uitbuiting moontlik is: aanvallerbeheerde invoer, bereikbaarheid van bron tot sink, ontbrekende magtiging, oorskryding van ’n voorreggrens en realistiese impak.
5. **Rapporteer kettings, nie net individuele foute nie**: verwyder duplikate van verwante bevindinge, karteer hulle na **CWE/CVSS** en lewer **SARIF** sodat die uitvoer deur kode-skandering- en kwesbaarheidsbestuursplatforms ingeneem kan word.

Dit lewer gewoonlik minder, maar **kandidate vir triage met ’n hoër seinwaarde** op en is veral nuttig in groot bewaarplekke waar ontlederstyd vir triage, eerder as die rou aantal bevindinge, die knelpunt is.

Vir deterministiese dekking lêer vir lêer, mobiele toegangspunt-taakvloeie, kernpatroonoudits en bewysgebaseerde validering wat nie tot ’n spesifieke instrument beperk is nie, sien [KI-ondersteunde bronkodehersiening en kwesbaarheidsvalidering](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Vinnige beginvoorbeeld met `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Nuttige operasionele besonderhede:

- `vvaharness scan --resume` slaan voltooide kontrolepunte ná ’n onderbreking oor.
- Uitvoer per teiken word onder `<target>/security-scan/` geskryf as Markdown-verslae, `*.sarif` en `*_errors.jsonl`.
- Beskou resultate as **kandidate vir triage**, nie as bevestigde kwesbaarhede nie: hierdie soort pyplyn is die beste om handmatige hersiening te prioritiseer, nie om dit te vervang nie.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

Dit is ’n **oopbronhulpmiddel**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Ondersteunde tale

| Kategorie     | Tale                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Algemeen beskikbaar           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Beta         | Kotlin · Rust                                                                                         |
| Eksperimenteel | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Vinnige begin

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Jy kan ook die [**semgrep VSCode-uitbreiding**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) gebruik om die bevindinge binne VSCode te sien.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Geteikende taint-reël vir ’n projekspesifieke pad

Wanneer ’n generiese skandering ’n toepassingspesifieke bron of sink mis, skryf ’n plaaslike taint-reël en toets die vermoedelike bron-na-sink-pad. Flask-navraagparameters word byvoorbeeld deur aanvallers beheer, terwyl `os.system()` ’n opdrag deur ’n dop uitvoer. Die volgende reël vind direkte vloei en vloei binne ’n funksie vanaf `request.args.get()` na daardie sink.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Stoor dit as `flask-shell.yml`:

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

Voer `semgrep scan --config flask-shell.yml /path/to/repo` uit. Vervang die twee patrone met die teikentoepassing se werklike invoer- en uitvoer-API’s, en ondersoek dan elke treffer vir bereikbaarheid en werklike validering. Semgrep Community Edition volg nie oor lêers heen nie, dus sluit ’n skoon resultaat nie ’n vloei deur omhulsels in ’n ander lêer uit nie; hersien dit afsonderlik of gebruik ’n ontleder wat oor lêers heen werk.<sup>[[17]](#references)[[20]](#references)</sup> Vir loonvraggedrag nadat ’n sink bevestig is, sien [opdraginspuiting](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Daar is ’n installeerbare **gratis weergawe**.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Vinnige begin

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

Die CodeQL CLI is beskikbaar vir navorsings- en oopbron-gebruik; raadpleeg die huidige GitHub CodeQL-bepalings voordat jy dit vir private of kommersiële ontleding gebruik.

#### <span class="translation-source-anchor" id="install"></span>Installeer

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Vinnige begin – Berei die databasis voor

> [!TIP]
> Die eerste ding wat jy moet doen, is om **die databasis voor te berei** (die kodeboom te skep), sodat die navrae later daarop uitgevoer kan word.

- Jy kan codeql toelaat om die taal van die bewaarplek outomaties te identifiseer en die databasis te skep

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Dit kan ’n fout rapporteer wanneer meer as een taal gespesifiseer of outomaties bespeur word. Gebruik een van die volgende opsies.

- Jy kan dit **handmatig doen deur** die **bewaarplek** en die **taal** aan te dui ([lys van tale](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- As jou bewaarplek **meer as 1 taal** gebruik, kan jy ook **1 databasis per taal** skep deur elke taal aan te dui.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Jy kan ook `codeql` toelaat om **al die tale te identifiseer** en ’n databasis per taal te skep. Jy moet dit van ’n **GITHUB_TOKEN** voorsien.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Vinnige begin – Ontleed die kode

> [!TIP]
> Nou is dit uiteindelik tyd om die kode te ontleed

As jy verskeie tale gekies het, skep CodeQL **een databasis per taal** onder die gespesifiseerde pad.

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Vinnige begin – Geskripteer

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

Jy kan die bevindinge visualiseer in [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) of deur die VSCode-uitbreiding [**SARIF-kyker**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer) te gebruik.

Jy kan ook die [**VSCode-uitbreiding**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) gebruik om die bevindinge binne VSCode te kry. Jy sal steeds ’n databasis handmatig moet skep, maar daarna kan jy enige lêers kies en op `Right Click` -> `CodeQL: Run Queries in Selected Files` klik.

### [**Snyk**](https://snyk.io/product/snyk-code/)

Daar is ’n **installeerbare gratis weergawe**. Vir Snyk Code, gebruik `snyk code test`; `snyk test` skandeer eerder afhanklikhede.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Vinnige begin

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

Jy kan ook die [**snyk VSCode-uitbreiding**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) gebruik om bevindinge binne VSCode te kry.

### [Insider](https://github.com/insidersec/insider)

Dit is **oopbron**, maar lyk **ononderhou**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Ondersteunde tale

Java (Maven en Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# en JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Vinnige begin

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Gratis vir **openbare bewaarplekke**.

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): Statiese sekuriteitskodeskandeerder (SAST) vir Node.js-toepassings, aangedryf deur [libsast](https://github.com/ajinabraham/libsast) en [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Die doel van Retire.js is om jou te help om die gebruik van JS-biblioteekweergawes met bekende kwesbaarhede op te spoor.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): Dit is ’n hulpmiddel om verkeerde konfigurasies en sekuriteitsanti-patrone in Electron-gebaseerde toepassings te identifiseer.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit is ’n hulpmiddel wat ontwerp is om algemene sekuriteitskwessies in Python-kode te vind. Om dit te doen, verwerk Bandit elke lêer, bou ’n AST daaruit en voer toepaslike inproppe teen die AST-nodes uit. Sodra Bandit al die lêers geskandeer het, genereer dit ’n verslag.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety kontroleer Python-afhanklikhede vir bekende sekuriteitskwesbaarhede en stel die toepaslike regstellings vir opgespoorde kwesbaarhede voor. Safety kan op ontwikkelaarmasjiene, in CI/CD-pyplyne en op produksiestelsels uitgevoer word.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Word nie onderhou nie.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Vir hersiening van onveilige kode en reproduceerbare Miri-kontroles, sien [Rust Basics](rust-basics.md#unsafe-code--memory-safety).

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

| Taak            | Opdrag                                                   |
| --------------- | --------------------------------------------------------- |
| Voer Jar uit     | java -jar \[JAR-lêer]                                          |
| Pak Jar uit       | unzip -d \[uitvoergids] \[jar]                       |
| Skep Jar      | jar -cmf META-INF/MANIFEST.MF \[uitvoer-Jar] \*            |
| Base64 SHA256   | Gebruik die opdrag hieronder                                     |
| Verwyder ondertekening  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Vee uit Jar uit | zip -d \[jar] \[lêer om te verwyder]                           |
| Dekompileer klas | procyon -o . \[pad na klas]                             |
| Dekompileer Jar   | procyon -jar \[jar] -o \[uitvoergids]                |
| Kompileer klas   | javac \[pad na .java-lêer]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Gaan

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) en [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>WordPress-inproppe

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Ontdekking

1. Burp:
   - Soek inhoud en ontdek dit
   - Werfkaart > filter
   - Werfkaart > regskliek op domein > Betrokkenheidsnutsgoed > Soek skrifte
2. [Wayback-URL'e](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Statiese analise

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS JavaScript-formateerder](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Sien ook sommige van die nutsgoed wat hieronder onder 'Deobfuscate/Unpack' genoem word.

#### Deobfuscate/Unpack

**Let wel**: Dit is moontlik nie haalbaar om die verduistering volledig ongedaan te maak nie.<sup>[[6]](#references)</sup>

1. Soek .map-lêers en gebruik hulle:
   - As die .map-lêers blootgestel is, kan hulle gebruik word om die verduistering maklik ongedaan te maak.
   - Gewoonlik word foo.js.map na foo.js gekoppel. Soek hulle met die hand.
   - Gebruik [JS Miner](https://github.com/PortSwigger/js-miner) om hulle te soek.
   - Maak seker dat 'n aktiewe skandering uitgevoer word.
   - Lees '[Wenke/Notas](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)'
   - As dit gevind word, gebruik [Maximize](https://www.npmjs.com/package/maximize) om die verduistering ongedaan te maak.
   - Vir webpack-brokkiestruktuur, looptydinspuiting, React/Vue/Angular-internals en DevTools-werkvloeie, raadpleeg die webpack-notas oor omgekeerde ingenieurswese en verwante JavaScript-navorsingsgistlêers.<sup>[[11]](#references)[[12]](#references)</sup>
2. Sonder .map-lêers, probeer JSnice:
   - Verwysings: [http://jsnice.org/](http://jsnice.org/) & [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - As jy jsnice.org gebruik, klik op die opsieknoppie langs die "Nicify JavaScript"-knoppie en ontmerk "Infer types" om te voorkom dat die kode met opmerkings deurmekaar raak.
     - Maak seker dat jy geen leë reëls voor die skrif laat nie, aangesien dit die proses om die verduistering ongedaan te maak, kan beïnvloed en onakkurate resultate kan oplewer.
3. Vir ’n paar meer moderne alternatiewe vir JSNice kan jy gerus na die volgende kyk:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru, ’n JavaScript-dekompileerder, uitpakker en toolkit om minifikasie ongedaan te maak, is die JavaScript-dekompileerder vir moderne frontend-ontwikkeling. Dit herstel die oorspronklike kode uit ’n gebondelde en getranspileerde bron.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Deobfuskeer obfuscator.io, maak JavaScript-minifikasie ongedaan en pak gebondelde JavaScript uit
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Maak JavaScript-kode se minifikasie ongedaan met ’n LLM. Die model stel veranderlike- en funksiename voor, terwyl Babel strukturele transformasies uitvoer om kode-ekwivalensie te behou.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Gebruik van LLM’s om JavaScript-veranderlikename se minifikasie om te keer

4. Gebruik `console.log()`:
   - Vind die terugkeerwaarde aan die einde en verander dit na `console.log(<packerReturnVariable>);` sodat die gedeobfuskeerde JavaScript vertoon word pleks van uitgevoer te word.
   - Plak dan die gewysigde (en steeds geobfuskeerde) JS in [https://jsconsole.com/](https://jsconsole.com/) om die gedeobfuskeerde JS in die konsole te laat aanteken.
   - Plak laastens die gedeobfuskeerde afvoer in [https://prettier.io/playground/](https://prettier.io/playground/) om dit vir ontleding te formateer.
   - **Let wel**: As jy steeds verpakte (maar ander) JS sien, is dit moontlik rekursief verpak. Herhaal die proses.

#### <span class="translation-source-anchor" id="tools"></span>Gereedskap

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Dinamiese-ontledingsdeurloop: DAST JavaScript-dinamiese ontleding.<sup>[[8]](#references)</sup>
- Agtergrond vir Angular-spesifieke hersiening: die geargiveerde “Angular for Pentesters”, dele 1 en 2.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) is nuttig om vasgelegde bondeldata te dekodeer, te dekomprimeer en te transformeer.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) en sy bronkodebewaarplek bied liggewig JavaScript-gehalte- en statiese kontroles.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Trail of Bits-blog: Bemeester C en C++ met ons nuwe hoofstuk in die toetsinghandboek](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Trail of Bits-toetsinghandboek: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit – onthulling van verborge transformeerders in Windows ANSI](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Visa-agentiese kwesbaarheidstoetsraamwerk](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [VVAH-argitektuur](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – Deobfuskeering / ongedaanmaking van minifikasie van geobfuskeerde webtoepassingskode (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Anthropic-projek Glasswing](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST – JavaScript-dinamiese ontleding](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [nVisium-blog: Angular for Pentesters – Deel 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisium-blog: Angular vir Pentesters – Deel 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Omgekeerde ingenieurswese van Webpack-toepassings (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – verdere JavaScript-verwante GitHub Gists (soek)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS JavaScript-formateerder](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (GitHub-bewaarplek)](https://github.com/jshint/jshint/)
- [17] [Semgrep: Oorsig van taint-analise](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: Vinnige begin](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: Woordelys vir statiese analise en reëlskryf](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: Kode toets](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Toets](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
