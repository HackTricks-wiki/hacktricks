# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Ukaguzi wa Msimbo Chanzo / Zana za SAST

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Mwongozo na orodha za zana

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Mitego ya Ukaguzi wa Mwongozo wa C/C++

Unapokagua **C/C++** mwenyewe, tafuta API na mifumo inayoonekana salama ikiwa peke yake lakini inaweza kutumiwa vibaya matokeo yake yanapotumiwa tena baadaye katika mtiririko wa udhibiti.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Vibafa vya matokeo vya libc visivyo salama kwa miito sambamba huvuruga ukaguzi wa usalama

Baadhi ya visaidizi vya zamani vya mitandao/mifuatano ya herufi hurejesha viashiria vya **hifadhi tuli ya ndani**. Mfano wa kawaida ni `inet_ntoa()`: kuhifadhi kiashiria kilichorejeshwa na kisha kuita chaguo hilo la kukokotoa tena kwa kawaida humaanisha kwamba mwito wa pili hubatilisha bafa hiyohiyo.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Aina hii ya msimbo inaweza kuvuruga kimyakimya **orodha ya kuruhusu / ukaguzi wa usawa** kwa sababu viashiria vyote viwili vinaweza kuelekeza kwenye mfuatano uleule wa mwisho. Wakati wa ukaguzi, chukulia API hizi kuwa za kutiliwa shaka kila mara kiashiria kilichorejeshwa:

- kinapohifadhiwa kwa ajili ya kulinganisha baadaye
- kinapotumiwa tena katika matawi tofauti
- kinapotegemewa kufanya maamuzi ya sera kama vile kuzuia SSRF au orodha za kuruhusu za wapangishi

Pendelea API zinazoandika kwenye bafa iliyotolewa na mpigaji (`inet_ntop`, `snprintf`, nakala za moja kwa moja zenye vikomo vilivyowekwa).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Ingizo lililothibitishwa linatumiwa tena baadaye katika `system()` / miito ya shell

Hitilafu ya mara kwa mara ya ukaguzi ni kuthibitisha ingizo kwa kichanganuzi na baadaye kutumia tena **mfuatano ghafi wa awali** katika amri ya shell:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Kuchanganua data **hakufanyi** mfuatano asilia kuwa salama. Ikiwa utekelezaji utafikia `system()`, `popen()`, `execl("/bin/sh", ...)`, au visaidizi vingine vinavyotumia shell, herufi maalum katika ingizo asilia bado zinaweza kusababisha **uingizaji wa amri / RCE**.

Wakati wa ukaguzi, chunguza mfuatano huu wa hatua:

1. Ingizo linachanganuliwa au kusawazishwa kuwa kitu chenye muundo.
2. Uamuzi wa usalama unafanywa kwa kutumia umbo lililochanganuliwa.
3. Mfuatano asilia hupitishwa kwa shell baadaye.

Mifumo salama zaidi:

- epuka kabisa kutumia shell
- tumia `execve()`/`posix_spawn()` pamoja na safu ya argv isiyobadilika
- unda hoja itakayotekelezwa kutokana na umbo sanifu lililothibitishwa badala ya ingizo asilia

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Chanzo cha registry/config kinachodhibiti mtiririko wa udhibiti wa kernel

Katika msimbo wa viendeshi vya Windows, **njia ya registry iliyochaguliwa na mtumiaji** au chanzo sawa cha usanidi hakipaswi kuathiri moja kwa moja mtiririko wa udhibiti wenye upendeleo. Kagua mifumo kama vile:

- `WdfRequestRetrieveInputBuffer` au ingizo la IOCTL linalotoa njia ya usajili
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` ikiandika moja kwa moja kwenye vigezo vya stack/ndani
- thamani zilizoulizwa zinazochagua callbacks, modi za operesheni, au matawi mengine nyeti kwa usalama

Ikiwa mshambulizi ana udhibiti wa njia ya ufunguo, mara nyingi hudhibiti si data tu bali pia **aina ya thamani, ukubwa, na semantiki za kuwepo/kutokuwepo**. Hilo linaweza kubadili mtiririko wa "soma usanidi kisha uchague callback" na kuwa **DoS ya uhakika** na wakati mwingine **mbinu ya kutekeleza msimbo ndani ya kernel**.

Dalili za hatari wakati wa ukaguzi:

- njia kamili za usajili zinazokubaliwa kutoka user mode
- hakuna orodha ya ruhusa ya hive/ufunguo zinazoaminika
- hakuna uthibitishaji mkali wa aina/urefu kabla ya kunakili kwenye namba kamili/miundo
- thamani zinazotokana na usajili huhifadhiwa kimataifa na baadaye kutumika kama viashiria vya kazi, viteuzi vya usambazaji, au alama za uwezo

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Mitego ya ushughulikiaji wa njia za Windows inayofaa kukaguliwa

Kwa ukaguzi wa programu za Windows user mode, kagua wazi mambo yafuatayo:<sup>[[1]](#references)[[2]](#references)</sup>

- masuala ya **njia isiyonukuliwa** katika maeneo ya kuita `CreateProcess*` na ufafanuzi wa huduma
- kutolingana kwa ANSI/Wide-char kunakowezesha herufi za Unicode kubadilika wakati wa kusawazisha njia
- masuala ya aina ya **WorstFit / Best-Fit** ambapo API za ANSI hutafsiri upya Unicode kuwa vitenganishi au mbinu za kuvuka saraka<sup>[[3]](#references)</sup>

Haya ni muhimu hasa pale njia inapopitia uthibitishaji katika umbo la wide-char lakini baadaye ikashughulikiwa na API ya ANSI au kijenzi cha mstari wa amri.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Zana za Lugha Nyingi

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - Mawakala wa AI](https://www.naxusai.com/)

Kuna **kifurushi cha bure cha kukagua PR**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Mifumo ya SAST inayotumia mawakala

Ukaguzi wa kisasa wa msimbo **unaosaidiwa na AI** hufanya kazi vizuri zaidi kama **mchakato wa hatua kadhaa** kuliko kidokezo kimoja cha `scan this repo`. Muundo wa vitendo unaotumiwa na zana kama **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** ni:<sup>[[4]](#references)[[5]](#references)</sup>

Mipango mikubwa ya kujilinda kama Project Glasswing pia inaonyesha kuongezeka kwa matumizi ya miundo ya hali ya juu katika kugundua udhaifu, lakini matokeo ya modeli bado yanahitaji uthibitishaji wa kibinadamu unaotegemea ushahidi kabla ya kurekebisha.<sup>[[7]](#references)</sup>

1. **Anza na modeli ya vitisho**: orodhesha sehemu za kuingilia, rasilimali, mipaka ya uaminifu, mipaka ya API, njia za uidhinishaji, wagombea wa data chafu na vipengele vinavyoweza kufikiwa kabla ya ukaguzi wa kina. Ikiwa zinapatikana, boresha hili kwa data ya CMDB / CVE zinazojulikana / vidhibiti ili modeli ipe kipaumbele njia halisi za mashambulizi badala ya harufu za msimbo zilizotengwa.
2. **Gawa utafiti kulingana na mwelekeo**: fanya ukaguzi tofauti wa udhibiti wa ufikiaji, mantiki ya biashara, kriptografia, uondoaji wa mfululizo, IaC, uchakataji wa bechi/ETL, au sehemu hatarishi maalum za lugha badala ya kutegemea ukaguzi mmoja wa jumla.
3. **Hitaji vigezo vya uamuzi thabiti**: pandisha matokeo iwapo tu yatapitisha ukaguzi wa sera kama vile ukamilifu wa ushahidi, upigaji kura wa wengi, au ukaguzi huru unaorudiwa.
4. **Ongeza uthibitishaji wa kiadui**: lazimisha ukaguzi wa pili unaojaribu kuthibitisha kuvukwa kwa mpaka wa uaminifu na uwezekano wa kutumia udhaifu: ingizo linalodhibitiwa na mshambuliaji, ufikikaji kutoka chanzo hadi lengwa, ukosefu wa uidhinishaji, kuvukwa kwa mpaka wa upendeleo, na athari halisi.
5. **Ripoti minyororo, si hitilafu za pekee tu**: ondoa nakala za matokeo yanayohusiana, yapange chini ya **CWE/CVSS**, na utoe **SARIF** ili matokeo yaweze kuingizwa kwenye mifumo ya uchanganuzi wa msimbo na usimamizi wa udhaifu.

Kwa kawaida, hii hutoa **matokeo machache ya kuchunguzwa yenye ishara ya juu zaidi** , na ni muhimu hasa katika hazina kubwa ambapo kikwazo ni muda wa wachambuzi wa kuchunguza matokeo, badala ya idadi ghafi ya matokeo.

Kwa ajili ya ufunikaji thabiti wa faili baada ya faili, mtiririko wa kazi za sehemu za kuingilia kwenye simu, ukaguzi wa mifumo ya kernel, na uthibitishaji unaotegemea ushahidi zaidi ya zana mahususi, tazama [Ukaguzi wa chanzo unaosaidiwa na AI na uthibitishaji wa udhaifu](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Mfano wa kuanza haraka na `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Maelezo muhimu ya uendeshaji:

- `vvaharness scan --resume` huruka vituo vya ukaguzi vilivyokamilika baada ya kukatizwa.
- Matokeo ya kila lengwa huandikwa chini ya `<target>/security-scan/` kama ripoti za Markdown, `*.sarif`, na `*_errors.jsonl`.
- Chukulia matokeo kama **matokeo ya kuchunguzwa**, si udhaifu uliothibitishwa: aina hii ya mchakato hufaa zaidi kwa kuweka kipaumbele katika ukaguzi wa kibinadamu, si kuuchukua nafasi.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

Ni **zana ya Chanzo Huria**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Lugha Zinazotumika

| Aina     | Lugha                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Toleo la jumla (GA)           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Beta         | Kotlin · Rust                                                                                         |
| Jaribio | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Anza Haraka

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Unaweza pia kutumia [**Kiendelezi cha semgrep cha VSCode**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) ili kupata matokeo ndani ya VSCode.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Kanuni lengwa ya uchafuzi kwa njia mahususi ya mradi

Wakati uchanganuzi wa jumla unapokosa chanzo au sinki mahususi ya programu, andika kanuni ya ndani ya taint na ujaribu njia inayoshukiwa kutoka chanzo hadi sinki. Kwa mfano, vigezo vya hoja za Flask vinadhibitiwa na mshambulizi, ilhali `os.system()` hutekeleza amri kupitia shell. Kanuni ifuatayo hupata mtiririko wa moja kwa moja na wa ndani ya kitendakazi kutoka `request.args.get()` hadi kwenye sinki hilo.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Hifadhi hii kama `flask-shell.yml`:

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

Tekeleza `semgrep scan --config flask-shell.yml /path/to/repo`. Badilisha ruwaza hizo mbili kwa API halisi za ingizo na utekelezaji za programu lengwa, kisha kagua kila matokeo ili kuthibitisha kama njia hiyo inaweza kufikiwa na kama kuna uthibitishaji halisi. Semgrep Community Edition haifuatilii mtiririko katika faili tofauti, kwa hivyo matokeo safi hayamaanishi kuwa hakuna mtiririko kupitia vifungashio katika faili nyingine; kagua hizo kando au tumia kichanganuzi cha faili mbalimbali.<sup>[[17]](#references)[[20]](#references)</sup> Kuhusu tabia ya payload baada ya kuthibitisha sinki, tazama [uingizaji wa amri](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Kuna **toleo lisilolipishwa** linaloweza kusakinishwa.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Anza Haraka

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

CodeQL CLI inapatikana kwa matumizi ya utafiti na miradi huria; kagua masharti ya sasa ya GitHub CodeQL kabla ya kuitumia kwa uchanganuzi wa faragha au wa kibiashara.

#### <span class="translation-source-anchor" id="install"></span>Sakinisha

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Mwanzo wa Haraka - Andaa hifadhidata

> [!TIP]
> Jambo la kwanza unalohitaji kufanya ni **kuandaa hifadhidata** (kuunda mti wa msimbo) ili baadaye hoja ziendeshwe juu yake.

- Unaweza kuruhusu codeql itambue lugha ya hazina kiotomatiki na kuunda hifadhidata

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Hili linaweza kutoa hitilafu lugha zaidi ya moja ikibainishwa au kugunduliwa kiotomatiki. Tumia mojawapo ya chaguo zifuatazo.

- Unaweza kufanya hivi kwa **kubainisha mwenyewe** **hazina** na **lugha** ([orodha ya lugha](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Ikiwa hazina yako inatumia **lugha zaidi ya 1**, unaweza pia kuunda **hifadhidata 1 kwa kila lugha** kwa kubainisha kila lugha.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Unaweza pia kuruhusu `codeql` **itambue lugha zote** kwa niaba yako na kuunda hifadhidata kwa kila lugha. Unahitaji kuipa **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Mwanzo wa Haraka - Changanua msimbo

> [!TIP]
> Sasa hatimaye ni wakati wa kuchanganua msimbo

Ukichagua lugha kadhaa, CodeQL huunda **hifadhidata moja kwa kila lugha** katika njia iliyobainishwa.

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Mwanzo wa Haraka - Kwa kutumia hati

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

Unaweza kuona matokeo kwa taswira katika [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) au ukitumia kiendelezi cha VSCode [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer).

Unaweza pia kutumia [**kiendelezi cha VSCode**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) ili kupata matokeo ndani ya VSCode. Bado utahitaji kuunda hifadhidata wewe mwenyewe, lakini kisha unaweza kuchagua faili zozote na kubofya `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

Kuna **toleo la bure linaloweza kusakinishwa**. Kwa Snyk Code, tumia `snyk code test`; `snyk test` huchanganua vitegemezi badala yake.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Anza Haraka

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

Unaweza pia kutumia [**kiendelezi cha snyk cha VSCode**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) ili kupata matokeo ndani ya VSCode.

### [Insider](https://github.com/insidersec/insider)

Ni **Programu Huria**, lakini inaonekana **haidumishwi**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Lugha Zinazotumika

Java (Maven na Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C#, na Javascript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Anza Haraka

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Bure kwa **hazina za umma**.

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): Kichanganuzi tuli cha usalama wa msimbo (SAST) kwa programu za Node.js kinachoendeshwa na [libsast](https://github.com/ajinabraham/libsast) na [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Lengo la Retire.js ni kukusaidia kugundua matumizi ya matoleo ya maktaba za JS yenye udhaifu wa kiusalama unaojulikana.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): Ni zana ya kutambua usanidi usio sahihi na mifumo ya usanifu inayokiuka usalama katika programu zinazotumia Electron.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit ni zana iliyoundwa kutafuta matatizo ya kawaida ya usalama katika msimbo wa Python. Ili kufanya hivyo, Bandit huchakata kila faili, huunda AST kutoka humo, na kuendesha programu-jalizi zinazofaa kwenye nodi za AST. Bandit inapomaliza kuchanganua faili zote, hutengeneza ripoti.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety hukagua vitegemezi vya Python ili kubaini udhaifu wa kiusalama unaojulikana na kupendekeza hatua zinazofaa za kurekebisha udhaifu uliogunduliwa. Safety inaweza kuendeshwa kwenye mashine za wasanidi programu, katika mifumo ya CI/CD na kwenye mifumo ya uzalishaji.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Haidumishwi.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Kwa ukaguzi wa msimbo usio salama na ukaguzi wa Miri unaoweza kurudiwa, angalia [Rust Basics](rust-basics.md#unsafe-code--memory-safety).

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

| Jukumu            | Amri                                                   |
| --------------- | --------------------------------------------------------- |
| Tekeleza Jar     | java -jar \[faili ya JAR]                                          |
| Fungua Jar       | unzip -d \[saraka ya matokeo] \[jar]                       |
| Unda Jar      | jar -cmf META-INF/MANIFEST.MF \[jar ya matokeo] \*            |
| SHA256 ya Base64   | Tumia amri iliyo hapa chini                                     |
| Ondoa Sahihi  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Futa kutoka kwenye Jar | zip -d \[jar] \[faili la kuondoa]                           |
| Decompile darasa | procyon -o . \[njia ya kufikia darasa]                             |
| Fungua Jar kwa decompiler   | procyon -jar \[jar] -o \[saraka ya matokeo]                |
| Kompile darasa   | javac \[njia ya kufikia faili la .java]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Nenda

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) na [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>Programu-jalizi za WordPress

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Ugunduzi

1. Burp:
   - Tambaza na ugundue maudhui
   - Ramani ya tovuti > chuja
   - Ramani ya tovuti > bofya kulia kikoa > Zana za ushirikishaji > Tafuta hati
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Uchanganuzi tuli

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [Kipambaji cha JavaScript cha OlaJS](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Tazama pia baadhi ya zana zilizotajwa katika 'Ondoa ufichaji/Pakia' hapa chini.

#### Deobfuscate/Unpack

**Dokezo**: Huenda isiwezekane kuondoa ufichaji kikamilifu.<sup>[[6]](#references)</sup>

1. Tafuta na utumie faili za .map:
   - Ikiwa faili za .map ziko wazi, zinaweza kutumiwa kuondoa ufichaji kwa urahisi.
   - Kwa kawaida, foo.js.map huweka ramani ya foo.js. Zitafute mwenyewe.
   - Tumia [JS Miner](https://github.com/PortSwigger/js-miner) kuzitafuta.
   - Hakikisha kuwa uchanganuzi amilifu unafanywa.
   - Soma '[Vidokezo/Maelezo](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)'
   - Zikikutwa, tumia [Maximize](https://www.npmjs.com/package/maximize) ili kuondoa ufichaji.
   - Kwa muundo wa vipande vya webpack, uingizaji wa wakati wa utekelezaji, mambo ya ndani ya React/Vue/Angular, na utiririshaji wa kazi wa DevTools, angalia maelezo ya uhandisi wa kubadili webpack na gist za utafiti zinazohusiana na JavaScript.<sup>[[11]](#references)[[12]](#references)</sup>
2. Bila faili za .map, jaribu JSnice:
   - Marejeleo: [http://jsnice.org/](http://jsnice.org/) & [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Ikiwa unatumia jsnice.org, bofya kitufe cha chaguo kilicho karibu na kitufe cha "Nicify JavaScript", kisha ubatilishe uteuzi wa "Infer types" ili kupunguza msongamano wa maoni kwenye msimbo.
     - Hakikisha hauachi mistari tupu kabla ya hati, kwa kuwa inaweza kuathiri mchakato wa kuondoa ufichaji na kutoa matokeo yasiyo sahihi.
3. Kwa baadhi ya njia mbadala za kisasa zaidi za JSNice, unaweza kutazama zifuatazo:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru, zana ya kutenganisha JavaScript, kufungua na kuondoa minification, ni decompiler ya JavaScript kwa frontend za kisasa. Hurejesha msimbo wa awali kutoka kwenye chanzo kilichounganishwa na kubadilishwa kwa transpile.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Ondoa obfuscation ya obfuscator.io, ondoa minification na fungua JavaScript iliyounganishwa
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Ondoa minification kwenye msimbo wa JavaScript kwa kutumia LLM. Muundo hupendekeza majina ya vigeu na vitendaji, huku Babel ikifanya mabadiliko ya kimuundo ili kuhifadhi msimbo unaolingana.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Kutumia LLM kubadilisha nyuma uondoaji wa minification wa majina ya vigeu vya JavaScript

4. Tumia `console.log()`:
   - Tafuta thamani ya kurudishwa mwishoni na uibadilishe kuwa `console.log(<packerReturnVariable>);` ili JavaScript iliyofichuliwa ichapishwe badala ya kutekelezwa.
   - Kisha, bandika js iliyorekebishwa (na ambayo bado imefichwa) kwenye [https://jsconsole.com/](https://jsconsole.com/) ili kuona js iliyofichuliwa ikiandikwa kwenye dashibodi.
   - Hatimaye, bandika matokeo yaliyofichuliwa kwenye [https://prettier.io/playground/](https://prettier.io/playground/) ili kuipamba kwa ajili ya uchanganuzi.
   - **Dokezo**: Ikiwa bado unaona js iliyofungwa (lakini tofauti), huenda imefungwa kwa kujirudia. Rudia mchakato huo.

#### <span class="translation-source-anchor" id="tools"></span>Zana

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Mwongozo wa uchanganuzi wa nguvu: Uchambuzi wa Nguvu wa JavaScript wa DAST.<sup>[[8]](#references)</sup>
- Usuli wa ukaguzi mahususi wa Angular: sehemu za 1 na 2 za “Angular for Pentesters” zilizohifadhiwa kwenye kumbukumbu.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) ni muhimu kwa kusimbua, kufinyaza, na kubadilisha data ya bundle iliyonaswa.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) na hazina yake ya msimbo chanzo hutoa ukaguzi mwepesi wa ubora/tuli wa JavaScript.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Blogu ya Trail of Bits: Bobea katika C na C++ kwa kutumia sura yetu mpya ya Kitabu cha Mwongozo wa Upimaji](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Kitabu cha Mwongozo wa Upimaji cha Trail of Bits: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit - Kufichua Vigeuzi Vilivyofichwa katika ANSI ya Windows](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Kiunzi cha Mawakala wa Udhaifu wa Visa](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Muundo wa VVAH](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – Kufichua / Kuondoa minification ya Msimbo Uliofichwa wa Programu za Wavuti (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Mradi Glasswing wa Anthropic](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST - Uchambuzi wa Nguvu wa JavaScript](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Blogu ya nVisium: Angular for Pentesters – Sehemu ya 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [Blogu ya nVisium: Angular kwa Pentesters – Sehemu ya 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Uhandisi wa kurudi nyuma wa programu za Webpack (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – Gist zaidi za GitHub zinazohusiana na JavaScript (utafutaji)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [Kipambaji cha JavaScript cha OlaJS](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (hazina ya GitHub)](https://github.com/jshint/jshint/)
- [17] [Semgrep: Muhtasari wa uchanganuzi wa mtiririko wa data](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: Mwongozo wa kuanza haraka](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: Uchanganuzi tuli na istilahi za kuandika kanuni](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: Jaribio la msimbo](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Jaribu](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
