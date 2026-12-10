# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Pregled izvornog koda / SAST alati

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Smernice i spiskovi alata

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Zamke pri ručnom pregledu C/C++ koda

Pri ručnom pregledu **C/C++** koda tražite API-je i obrasce koji deluju bezbedno kada se posmatraju zasebno, ali postaju podložni zloupotrebi kada se njihovi rezultati kasnije ponovo koriste u toku kontrole.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Nepovratni baferi libc funkcija koji narušavaju bezbednosne provere

Neki zastareli pomoćni alati za umrežavanje i rad sa stringovima vraćaju pokazivače na **statički interni prostor za skladištenje**. Klasičan primer je `inet_ntoa()`: ako sačuvate vraćeni pokazivač i ponovo pozovete funkciju, drugi poziv obično prepisuje isti bafer.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Ovakav kod može neprimetno da obesmisli **proveru liste dozvoljenih vrednosti / jednakosti** , jer oba pokazivača mogu da upućuju na isti konačni string. Pri pregledu posmatrajte ove API-je kao sumnjive kad god se vraćeni pokazivač:

- čuva radi kasnijeg poređenja
- ponovo koristi u različitim granama
- koristi za donošenje odluka o pravilima, kao što su sprečavanje SSRF napada ili liste dozvoljenih hostova

Dajte prednost API-jima koji upisuju u bafer koji obezbeđuje pozivalac (`inet_ntop`, `snprintf`, eksplicitne kopije sa fiksnim granicama).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Provereni ulaz koji se kasnije ponovo koristi u `system()` / pozivima ljuske

Čest propust pri pregledu jeste provera ulaza parserom, a zatim ponovno korišćenje **originalnog sirovog stringa** u komandi ljuske:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Raščlanjivanje podataka **ne** čini originalni string bezbednim. Ako izvršavanje stigne do `system()`, `popen()`, `execl("/bin/sh", ...)` ili sličnih pomoćnih funkcija koje koriste ljusku, metaznakovi u originalnom ulazu i dalje mogu dovesti do **ubacivanja komandi / RCE napada**.

Pri pregledu proverite da li se odvija sledeći niz:

1. Ulaz se raščlanjuje ili normalizuje u strukturisani objekat.
2. Bezbednosna odluka se donosi na osnovu raščlanjenog oblika.
3. Originalni string se kasnije prosleđuje ljusci.

Bezbedniji obrasci:

- u potpunosti izbegavajte ljusku
- koristite `execve()`/`posix_spawn()` sa fiksnim nizom argv
- izvedite argument koji se izvršava iz proverene kanonske forme, a ne iz originalnog ulaza

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Registar/izvor konfiguracije pod kontrolom korisnika koji usmerava tok kontrole u jezgru

U kodu Windows upravljačkih programa, **putanja registra koju bira korisnik** ili sličan izvor konfiguracije ne bi trebalo direktno da utiče na privilegovani tok kontrole. Pregledajte obrasce kao što su:

- `WdfRequestRetrieveInputBuffer` ili IOCTL ulaz koji sadrži putanju registra
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` уписује директно у променљиве на стеку/локалне променљиве
- upitane vrednosti koje biraju povratne pozive, režime rada ili druge grane osetljive na bezbednost

Ako napadač kontroliše putanju ključa, često kontroliše ne samo podatke već i **tip vrednosti, veličinu i semantiku prisustva/odsustva**. To može da pretvori tok rada „pročitaj konfiguraciju i izaberi povratni poziv“ u **pouzdano uskraćivanje usluge (DoS)** , a ponekad i u **primitiv za izvršavanje koda u jezgru**.

Знаци упозорења током прегледа:

- апсолутне путање регистра прихваћене из корисничког режима
- nema liste dozvoljenih pouzdanih košnica/ključeva
- nema stroge provere tipa/dužine pre kopiranja u celobrojne vrednosti/strukture
- vrednosti izvedene iz registra koje se čuvaju globalno i kasnije koriste kao pokazivači na funkcije, selektori za dispečiranje ili zastavice mogućnosti

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Zamke pri rukovanju Windows putanjama koje vredi proveriti

Za revizije korisničkog režima u Windowsu, izričito proverite:<sup>[[1]](#references)[[2]](#references)</sup>

- проблеми са **путањама без наводника** у местима позива `CreateProcess*` и дефиницијама сервиса
- ANSI/nepodudaranja širokih znakova koja omogućavaju transformaciju Unicode znakova tokom kanonikalizacije putanje
- **Problemi tipa WorstFit / Best-Fit** kod kojih ANSI API-ji ponovo tumače Unicode kao separatore ili primitive za prolazak<sup>[[3]](#references)</sup>

Ovo je posebno važno kada putanja prođe validaciju u obliku širokih znakova, ali je kasnije preuzme ANSI API ili alat za sastavljanje komandne linije.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Višejezični alati

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus — AI-Gents](https://www.naxusai.com/)

Postoji **besplatan paket za pregled PR-ova**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Агентни SAST процеси

Savremeni **pregled koda uz pomoć veštačke inteligencije** bolje funkcioniše kao **višefazni proces** nego kao jedan prompt `scan this repo`. Praktičan obrazac koji koriste alati poput **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** jeste:<sup>[[4]](#references)[[5]](#references)</sup>

Velike inicijative u oblasti odbrane, poput Projekta Glasswing, takođe pokazuju sve veću upotrebu najnaprednijih modela za otkrivanje ranjivosti, ali rezultate modela i dalje moraju da potvrde ljudi na osnovu dokaza pre nego što se pristupi otklanjanju ranjivosti.<sup>[[7]](#references)</sup>

1. **Najpre napravite model pretnji**: pre detaljne provere popišite ulazne tačke, sredstva, granice poverenja, granice API-ja, putanje autorizacije, kandidate za kontaminaciju i dostupne komponente. Ako su dostupni, obogatite ovaj model podacima iz CMDB-a, o poznatim CVE ranjivostima i kontrolama kako bi model davao prednost realističnim putanjama napada, a ne izolovanim mirisima koda.
2. **Razdvojite istraživanje prema fokusu**: sprovedite zasebne provere kontrole pristupa, poslovne logike, kriptografije, deserijalizacije, IaC-a, grupne obrade/ETL-a ili odredišta specifičnih za jezik, umesto da se oslanjate na jednu opštu reviziju.
3. **Zahtevajte determinističke kontrolne tačke**: promovišite nalaz samo ako prođe provere pravila, kao što su potpunost dokaza, većinsko glasanje ili ponovljeni nezavisni pregled.
4. **Dodajte adversarijalnu proveru**: zahtevajte drugi prolaz kojim se pokušava dokazati prelazak granice poverenja i mogućnost eksploatacije: ulaz pod kontrolom napadača, dostupnost od izvora do odredišta, nedostajuća autorizacija, prelazak granice privilegija i realan uticaj.
5. **Prijavljujte lance, a ne samo pojedinačne greške**: uklonite duplikate povezanih nalaza, mapirajte ih na **CWE/CVSS** i generišite **SARIF** kako bi se rezultati mogli uvesti u platforme za skeniranje koda i upravljanje ranjivostima.

Ovim se obično dobija manje, ali **relevantnijih kandidata za trijažu** , što je posebno korisno u velikim repozitorijumima gde je usko grlo vreme analitičara za trijažu, a ne sirov broj nalaza.

Za determinističko pokrivanje datoteka jednu po jednu, tokove zadataka za mobilne ulazne tačke, revizije obrazaca u jezgru i validaciju uslovljenu dokazima koja prevazilazi mogućnosti određenog alata, pogledajte [pregled izvornog koda uz pomoć AI-ja i validaciju ranjivosti](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Primer za brzi početak sa `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Korisni operativni detalji:

- `vvaharness scan --resume` preskače završene kontrolne tačke nakon prekida.
- Izlaz za svaki cilj zapisuje se u direktorijum `<target>/security-scan/` kao Markdown izveštaji, `*.sarif` i `*_errors.jsonl`.
- Tretirajte rezultate kao **kandidate za trijažu**, a ne kao potvrđene ranjivosti: ova vrsta procesa je najkorisnija za davanje prioriteta ručnom pregledu, a ne za njegovu zamenu.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

To je **alat otvorenog koda**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Podržani jezici

| Kategorija     | Jezici                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| GA           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Бета         | Kotlin · Rust                                                                                         |
| Eksperimentalno | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Brzi početak

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Možete koristiti i [**semgrep VSCode Extension**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) da biste videli nalaze u VSCode-u.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Ciljano pravilo za analizu toka podataka za putanju specifičnu za projekat

Kada generičko skeniranje ne otkrije izvor ili ponor specifičan za aplikaciju, napišite lokalno pravilo za praćenje taint-a i testirajte sumnjivi put od izvora do ponora. Na primer, Flask parametri upita su pod kontrolom napadača, dok `os.system()` izvršava komandu putem ljuske. Sledeće pravilo pronalazi direktne tokove i tokove unutar funkcije od `request.args.get()` do tog ponora.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Sačuvajte ovo kao `flask-shell.yml`:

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

Pokrenite `semgrep scan --config flask-shell.yml /path/to/repo`. Zamenite dva obrasca stvarnim API-jima za unos i izvršavanje u ciljnoj aplikaciji, a zatim proverite svaki pogodak da biste utvrdili da li je put dostupan i da li postoji stvarna validacija. Semgrep Community Edition ne prati tokove kroz datoteke, pa čist rezultat ne isključuje tok kroz omotače u drugoj datoteci; pregledajte ih zasebno ili upotrebite analizator između datoteka.<sup>[[17]](#references)[[20]](#references)</sup> Za ponašanje korisnog sadržaja nakon potvrde odredišta, pogledajte [ubrizgavanje komandi](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Dostupna je **besplatna verzija** za instalaciju.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Brzi početak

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

CodeQL CLI je dostupan za istraživačku upotrebu i upotrebu u projektima otvorenog koda; pre privatne ili komercijalne analize proverite aktuelne uslove korišćenja CodeQL-a kompanije GitHub.

#### <span class="translation-source-anchor" id="install"></span>Инсталирај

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Brzi početak – priprema baze podataka

> [!TIP]
> Prvo treba da **pripremite bazu podataka** (napravite stablo koda) kako bi se kasniji upiti izvršavali nad njom.

- Možete dozvoliti codeql-u da automatski prepozna jezik repozitorijuma i kreira bazu podataka.

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Ovo može prijaviti grešku kada je navedeno ili automatski otkriveno više od jednog jezika. Upotrebite jednu od sledećih opcija.

- To možete uraditi tako što ćete **ručno navesti** **repozitorijum** i **jezik** ([spisak jezika](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create)).

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Ako vaš repozitorijum koristi **više od jednog jezika**, možete napraviti i **po jednu bazu podataka za svaki jezik** tako što ćete navesti svaki jezik.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Možete dozvoliti i alatu `codeql` da **prepozna sve jezike** umesto vas i napravi zasebnu bazu podataka za svaki jezik. Potrebno je da mu prosledite **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Brzi početak – analiza koda

> [!TIP]
> Sada je konačno vreme da analizirate kod.

Ako ste izabrali više jezika, CodeQL kreira **po jednu bazu podataka za svaki jezik** na navedenoj putanji.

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Brzi početak – automatizovano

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

Nalaze možete vizualizovati u [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) ili pomoću VSCode dodatka [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer).

Možete koristiti i [**VSCode dodatak**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) da biste videli nalaze unutar VSCode-a. I dalje ćete morati ručno da napravite bazu podataka, ali zatim možete da izaberete bilo koje datoteke i kliknete na `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

Postoji **besplatna verzija koja se može instalirati**. Za Snyk Code koristite `snyk code test`; `snyk test` skenira zavisnosti.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Brzi početak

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

Možete koristiti i [**snyk VSCode dodatak**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) da biste videli nalaze unutar VSCode-a.

### [Insider](https://github.com/insidersec/insider)

To je **otvorenog koda**, ali deluje **kao da se više ne održava**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Podržani jezici

Java (Maven i Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# i JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Brzi početak

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Besplatno za **javne repozitorijume**.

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): Statički skener bezbednosti koda (SAST) za Node.js aplikacije, zasnovan na alatima [libsast](https://github.com/ajinabraham/libsast) i [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Cilj alata Retire.js je da vam pomogne da otkrijete upotrebu verzija JS biblioteka sa poznatim ranjivostima.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): To je alat za prepoznavanje pogrešnih konfiguracija i bezbednosnih antiobrazaca u aplikacijama zasnovanim na Electronu.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit je alat osmišljen za pronalaženje uobičajenih bezbednosnih problema u Python kodu. Da bi to uradio, Bandit obrađuje svaku datoteku, pravi AST od nje i pokreće odgovarajuće dodatke nad čvorovima AST-a. Kada Bandit završi skeniranje svih datoteka, generiše izveštaj.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety proverava Python zavisnosti u potrazi za poznatim bezbednosnim ranjivostima i predlaže odgovarajuće mere za njihovo otklanjanje. Safety se može pokretati na računarima programera, u CI/CD tokovima i na produkcionim sistemima.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Više se ne održava.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Za pregled nebezbednog koda i ponovljive Miri provere pogledajte [Osnove Rust-a](rust-basics.md#unsafe-code--memory-safety).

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

| Zadatak            | Komanda                                                   |
| --------------- | --------------------------------------------------------- |
| Pokreni Jar     | java -jar \[JAR датотека]                                          |
| Raspakuj Jar       | unzip -d \[izlazni direktorijum] \[jar]                       |
| Napravi Jar      | jar -cmf META-INF/MANIFEST.MF \[izlazni jar] \*            |
| SHA256 u Base64 formatu   | Koristite naredbu ispod                                     |
| Ukloni potpis  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Obriši iz Jar-a | zip -d \[jar] \[datoteka za uklanjanje]                           |
| Dekompajliraj klasu | procyon -o . \[putanja do klase]                             |
| Dekompajliraj Jar   | procyon -jar \[jar] -o \[izlazni direktorijum]                |
| Kompajliraj klasu   | javac \[putanja do .java datoteke]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Idi

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) i [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>WordPress dodaci

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Откривање

1. Burp:
   - Pretraživanje i otkrivanje sadržaja
   - Mapa sajta > filter
   - Mapa sajta > kliknite desnim tasterom miša na domen > alati za angažovanje > pronađi skripte
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Statička analiza

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS JavaScript formatirač](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Pogledajte i neke od alata pomenutih u odeljku „Deobfuscate/Unpack“ ispod.

#### Deobfuscate/Unpack

**Napomena**: Možda neće biti moguće potpuno ukloniti obfuskaciju.<sup>[[6]](#references)</sup>

1. Pronađite i koristite .map datoteke:
   - Ako su .map datoteke izložene, mogu se koristiti za jednostavno uklanjanje obfuskacije.
   - Obično se foo.js.map mapira na foo.js. Potražite ih ručno.
   - Koristite [JS Miner](https://github.com/PortSwigger/js-miner) da biste ih potražili.
   - Obavezno sprovedite aktivno skeniranje.
   - Pročitajte „[Saveti/Napomene](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)“
   - Ako je pronađeno, koristite [Maximize](https://www.npmjs.com/package/maximize) da biste uklonili obfuskaciju.
   - Za strukturu webpack chunk-ova, ubacivanje u runtime, interne elemente React/Vue/Angular okruženja i DevTools tokove rada, pogledajte beleške o obrnutom inženjeringu webpack-a i povezane istraživačke gists za JavaScript.<sup>[[11]](#references)[[12]](#references)</sup>
2. Ako nema .map datoteka, isprobajte JSnice:
   - Reference: [http://jsnice.org/](http://jsnice.org/) i [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Ako koristite jsnice.org, kliknite na dugme sa opcijama pored dugmeta „Nicify JavaScript“ i poništite izbor opcije „Infer types“ da biste smanjili zatrpavanje koda komentarima.
     - Uverite se da pre skripte nema praznih redova, jer to može uticati na proces uklanjanja obfuskacije i dovesti do netačnih rezultata.
3. Као неке савременије алтернативе за JSNice, можда би вам било занимљиво да погледате следеће:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru је алат за декомпајлирање, распакивање и уклањање минимизације JavaScript-а, намењен модерном фронтенду. Враћа оригинални код из спакованог и транспајлираног изворног кода.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Декодирање обфускације обfuscator.io, уклањање минимизације и распакивање спакованог JavaScript-а
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Уклањање минимизације JavaScript кода помоћу LLM-а. Модел предлаже имена променљивих и функција, док Babel обавља структурне трансформације како би сачувао еквивалентан код.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Коришћење LLM-ова за враћање имена JavaScript променљивих уклоњених минимизацијом

4. Користите `console.log()`:
   - Пронађите повратну вредност на крају и промените је у `console.log(<packerReturnVariable>);` како би се деобфускирани JavaScript исписао уместо да се изврши.
   - Затим налепите измењени (и даље обфускирани) JS у [https://jsconsole.com/](https://jsconsole.com/) да бисте видели деобфускирани JS исписан у конзоли.
   - На крају налепите деобфускирани излаз у [https://prettier.io/playground/](https://prettier.io/playground/) да бисте га форматирали за анализу.
   - **Напомена**: Ако и даље видите спаковани (али другачији) JS, можда је више пута рекурзивно спакован. Поновите поступак.

#### <span class="translation-source-anchor" id="tools"></span>Алати

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Водич за динамичку анализу: DAST анализа JavaScript-а.<sup>[[8]](#references)</sup>
- Позадинске информације за преглед специфичан за Angular: архивирани делови 1 и 2 водича „Angular за пентестере“.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) је користан за декодирање, декомпримовање и трансформисање снимљених података из пакета.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) и његово изворно складиште пружају лагане провере квалитета и статичке анализе JavaScript-а.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Блог Trail of Bits: Савладајте C и C++ уз ново поглавље нашег приручника за тестирање](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Приручник за тестирање Trail of Bits: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit — откривање скривених трансформатора у Windows ANSI-ју](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Агентски оквир за тестирање рањивости Visa](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Архитектура VVAH-а](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – Деобфускација / уклањање минимизације обфускираног кода веб-апликација (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Projekat Glasswing kompanije Anthropic](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST — динамичка анализа JavaScript-а](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Блог nVisium: Angular за пентестере — 1. део](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisium блог: Angular за пентестере – 2. део](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Реверзно инжењерство Webpack апликација (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – додатни GitHub Gist-ови у вези са JavaScript-ом (претрага)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS JavaScript форматирач кода](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (GitHub репозиторијум)](https://github.com/jshint/jshint/)
- [17] [Semgrep: преглед анализе праћења података](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: брзи почетак](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: појмовник статичке анализе и писања правила](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: тестирање кода](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Testiranje](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
