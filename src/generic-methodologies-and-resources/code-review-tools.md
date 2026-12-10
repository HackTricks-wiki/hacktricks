# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Przegląd kodu źródłowego / narzędzia SAST

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Wskazówki i listy narzędzi

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Pułapki ręcznego przeglądu C/C++

Podczas ręcznego przeglądu **C/C++** szukaj interfejsów API i wzorców, które wydają się bezpieczne w izolacji, ale stają się podatne na wykorzystanie, gdy ich wyniki są później ponownie używane w przebiegu sterowania.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Niereentrantne bufory zwracane przez libc prowadzące do błędów w kontrolach bezpieczeństwa

Niektóre starsze funkcje pomocnicze do obsługi sieci i ciągów znaków zwracają wskaźniki do **statycznej pamięci wewnętrznej**. Klasycznym przykładem jest `inet_ntoa()`: zapisanie zwróconego wskaźnika i ponowne wywołanie funkcji zwykle powoduje nadpisanie tego samego bufora przez drugie wywołanie.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Taki kod może po cichu unieważnić **listę dozwolonych / sprawdzenie równości** , ponieważ oba wskaźniki mogą wskazywać ten sam końcowy ciąg znaków. Podczas przeglądu traktuj te interfejsy API jako podejrzane, gdy zwrócony wskaźnik jest:

- przechowywany do późniejszego porównania
- ponownie używany w różnych gałęziach
- wykorzystywany do podejmowania decyzji dotyczących zasad, na przykład zapobiegania SSRF lub kontroli list dozwolonych hostów

Preferuj interfejsy API zapisujące dane do bufora przekazanego przez wywołującego (`inet_ntop`, `snprintf`, jawne kopiowanie z ustalonymi limitami).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Zweryfikowane dane wejściowe używane później ponownie w `system()` / poleceniach powłoki

Częstym błędem podczas przeglądu jest weryfikowanie danych wejściowych za pomocą parsera, a następnie ponowne użycie **oryginalnego surowego ciągu** w poleceniu powłoki:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Samo sparsowanie danych **nie** sprawia, że oryginalny ciąg jest bezpieczny. Jeśli wykonanie dochodzi do `system()`, `popen()`, `execl("/bin/sh", ...)` lub podobnych funkcji pomocniczych korzystających z powłoki, znaki specjalne w oryginalnych danych wejściowych nadal mogą doprowadzić do **wstrzyknięcia polecenia / zdalnego wykonania kodu (RCE)**.

Podczas przeglądu sprawdź, czy występuje następująca sekwencja:

1. Dane wejściowe są parsowane lub normalizowane do ustrukturyzowanego obiektu.
2. Decyzja dotycząca bezpieczeństwa jest podejmowana na podstawie sparsowanej postaci.
3. Oryginalny ciąg jest później przekazywany do powłoki.

Bezpieczniejsze wzorce:

- całkowicie unikaj używania powłoki
- używaj `execve()`/`posix_spawn()` ze stałą tablicą argv
- wyprowadzaj argument przekazywany do wykonania ze zweryfikowanej postaci kanonicznej, a nie z oryginalnych danych wejściowych

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Źródło rejestru/konfiguracji kontrolowane przez użytkownika sterujące przebiegiem sterowania jądra

W kodzie sterowników Windows **ścieżka rejestru wybrana przez użytkownika** lub podobne źródło konfiguracji nie powinno bezpośrednio wpływać na przebieg sterowania w uprzywilejowanym kontekście. Podczas przeglądu zwróć uwagę na takie wzorce jak:

- `WdfRequestRetrieveInputBuffer` lub wejście IOCTL zawierające ścieżkę rejestru
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` zapisujące bezpośrednio do zmiennych lokalnych lub na stosie
- odczytane wartości wybierające funkcje zwrotne, tryby operacji lub inne gałęzie wrażliwe z punktu widzenia bezpieczeństwa

Jeśli atakujący kontroluje ścieżkę klucza, często kontroluje nie tylko dane, ale także **typ i rozmiar wartości oraz semantykę jej obecności lub braku**. Może to zmienić przepływ „odczytaj konfigurację i wybierz funkcję zwrotną” w **niezawodny sposób na DoS** , a czasem także w **możliwość wykonania kodu w jądrze**.

Sygnały ostrzegawcze podczas przeglądu:

- akceptowanie ścieżek bezwzględnych rejestru przekazywanych z trybu użytkownika
- brak listy dozwolonych zaufanych gałęzi i kluczy
- brak ścisłej walidacji typu i długości przed kopiowaniem do liczb całkowitych lub struktur
- wartości pochodzące z rejestru zapisywane globalnie, a następnie używane jako wskaźniki funkcji, selektory rozgałęzień lub flagi uprawnień

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Pułapki związane z obsługą ścieżek w Windows, które warto sprawdzić

Podczas przeglądów aplikacji działających w trybie użytkownika w Windows należy szczególnie sprawdzić:<sup>[[1]](#references)[[2]](#references)</sup>

- problemy z **nieujętymi w cudzysłów ścieżkami** w miejscach wywołań `CreateProcess*` i definicjach usług
- niezgodności między kodowaniem ANSI a znakami szerokimi, które pozwalają na przekształcanie znaków Unicode podczas kanonikalizacji ścieżek
- problemy typu **WorstFit / Best-Fit** , w których interfejsy API ANSI reinterpretują znaki Unicode jako separatory lub elementy umożliwiające przechodzenie do katalogów nadrzędnych<sup>[[3]](#references)</sup>

Ma to szczególne znaczenie, gdy ścieżka przechodzi walidację w postaci znaków szerokich, ale później jest przetwarzana przez interfejs API ANSI lub narzędzie do budowania wiersza poleceń.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Narzędzia wielojęzyczne

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus – AI-Gents](https://www.naxusai.com/)

Dostępny jest **bezpłatny pakiet do przeglądania PR-ów**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Agentyczne potoki SAST

Nowoczesny **przegląd kodu wspomagany przez AI** sprawdza się lepiej jako **wieloetapowy potok** niż pojedyncze polecenie `scan this repo`. Praktyczny wzorzec wykorzystywany przez narzędzia takie jak **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** wygląda następująco:<sup>[[4]](#references)[[5]](#references)</sup>

Duże inicjatywy obronne, takie jak Project Glasswing, również pokazują coraz szersze wykorzystanie modeli najnowszej generacji do wykrywania luk, jednak przed rozpoczęciem naprawy ich wyniki nadal wymagają weryfikacji przez człowieka na podstawie dowodów.<sup>[[7]](#references)</sup>

1. **Najpierw modelowanie zagrożeń**: przed szczegółowym przeglądem zinwentaryzuj punkty wejścia, zasoby, granice zaufania, granice interfejsów API, ścieżki autoryzacji, potencjalne źródła niezaufanych danych i osiągalne komponenty. Jeśli to możliwe, uzupełnij te informacje o dane z CMDB, znane CVE i mechanizmy kontrolne, aby model priorytetyzował realistyczne ścieżki ataku, a nie odosobnione podejrzane fragmenty kodu.
2. **Podziel analizę według perspektyw**: przeprowadź osobne analizy kontroli dostępu, logiki biznesowej, kryptografii, deserializacji, IaC, przetwarzania wsadowego/ETL lub charakterystycznych dla danego języka punktów ujścia danych, zamiast polegać na jednym ogólnym przeglądzie.
3. **Wymagaj deterministycznych bramek**: promuj ustalenie tylko wtedy, gdy przejdzie kontrole polityk, takie jak kompletność dowodów, głosowanie większościowe lub wielokrotna, niezależna weryfikacja.
4. **Dodaj weryfikację adwersarialną**: wymuś drugą rundę analizy, która ma na celu udowodnienie przekroczenia granicy zaufania i możliwości wykorzystania: dane wejściowe kontrolowane przez atakującego, osiągalność od źródła do ujścia, brak autoryzacji, przekroczenie granicy uprawnień i realny wpływ.
5. **Zgłaszaj łańcuchy, a nie tylko pojedyncze błędy**: usuwaj duplikaty powiązanych ustaleń, mapuj je na **CWE/CVSS** i generuj **SARIF** , aby wyniki można było przetwarzać na platformach do skanowania kodu i zarządzania podatnościami.

Zwykle skutkuje to mniejszą liczbą, ale **trafniejszych kandydatów do analizy** i jest szczególnie przydatne w dużych repozytoriach, w których wąskim gardłem jest czas analityków poświęcany na analizę, a nie sama liczba ustaleń.

Aby uzyskać deterministyczne pokrycie plik po pliku, przepływy zadań dla mobilnych punktów wejścia, audyty wzorców jądra oraz walidację opartą na dowodach, wykraczającą poza konkretne narzędzie, zobacz [Wspomagany przez AI przegląd kodu źródłowego i walidację podatności](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Przykład szybkiego uruchomienia z `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Przydatne informacje operacyjne:

- `vvaharness scan --resume` pomija ukończone punkty kontrolne po przerwaniu działania.
- Wyniki dla każdego celu są zapisywane w `<target>/security-scan/` jako raporty Markdown, `*.sarif` i `*_errors.jsonl`.
- Traktuj wyniki jako **kandydatów do analizy**, a nie potwierdzone podatności: tego rodzaju potoki najlepiej sprawdzają się w ustalaniu priorytetów ręcznego przeglądu, a nie w jego zastępowaniu.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

To **narzędzie open source**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Obsługiwane języki

| Kategoria     | Języki                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Ogólnie dostępne           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Beta         | Kotlin · Rust                                                                                         |
| Eksperymentalne | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Szybki start

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Możesz też użyć [**rozszerzenia semgrep dla VSCode**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep), aby wyświetlać wyniki w VSCode.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Ukierunkowana reguła analizy przepływu danych dla ścieżki specyficznej dla projektu

Gdy ogólne skanowanie nie wykrywa źródła ani ujścia specyficznego dla aplikacji, napisz lokalną regułę taint i przetestuj podejrzewaną ścieżkę od źródła do ujścia. Na przykład parametry zapytania Flask są kontrolowane przez atakującego, a `os.system()` wykonuje polecenie za pośrednictwem powłoki. Poniższa reguła wykrywa bezpośrednie przepływy i przepływy wewnątrz funkcji z `request.args.get()` do tego ujścia.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Zapisz to jako `flask-shell.yml`:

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

Uruchom `semgrep scan --config flask-shell.yml /path/to/repo`. Zastąp oba wzorce rzeczywistymi interfejsami API aplikacji docelowej służącymi do pobierania danych wejściowych i wykonywania poleceń, a następnie sprawdź każde trafienie pod kątem osiągalności i rzeczywistej walidacji. Semgrep Community Edition nie śledzi przepływu między plikami, więc czysty wynik nie wyklucza przepływu przez opakowania w innym pliku; sprawdź je osobno lub użyj analizatora międzyplikowego.<sup>[[17]](#references)[[20]](#references)</sup> Wskazówki dotyczące działania ładunku po potwierdzeniu punktu docelowego znajdziesz w sekcji [wstrzykiwanie poleceń](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Dostępna jest instalowalna **darmowa wersja**.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Szybki start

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

CLI CodeQL jest dostępne do celów badawczych i do pracy nad oprogramowaniem open source; przed użyciem go do prywatnej lub komercyjnej analizy zapoznaj się z aktualnymi warunkami korzystania z CodeQL firmy GitHub.

#### <span class="translation-source-anchor" id="install"></span>Instalacja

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Szybki start — przygotowanie bazy danych

> [!TIP]
> Najpierw należy **przygotować bazę danych** (utworzyć drzewo kodu), aby później uruchamiać na niej zapytania.

- Możesz pozwolić codeql automatycznie wykryć język repozytorium i utworzyć bazę danych.

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Może pojawić się błąd, gdy określono lub automatycznie wykryto więcej niż jeden język. Użyj jednej z poniższych opcji.

- Możesz zrobić to, **ręcznie wskazując** **repozytorium** i **język** ([lista języków](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create)).

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Jeśli repozytorium używa **więcej niż jednego języka**, możesz też utworzyć **osobną bazę danych dla każdego języka** , wskazując je kolejno.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Możesz też pozwolić `codeql` **wykryć wszystkie języki** i utworzyć osobną bazę danych dla każdego z nich. W tym celu musisz podać **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Szybki start — analiza kodu

> [!TIP]
> Wreszcie można przejść do analizy kodu.

Jeśli wybierzesz kilka języków, CodeQL utworzy **osobną bazę danych dla każdego języka** we wskazanej ścieżce.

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Szybki start — uruchamianie za pomocą skryptu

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

Wyniki można zwizualizować w [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) lub za pomocą rozszerzenia VSCode [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer).

Możesz też użyć [**rozszerzenia VSCode**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql), aby wyświetlić wyniki w VSCode. Nadal trzeba będzie ręcznie utworzyć bazę danych, ale potem możesz wybrać dowolne pliki i kliknąć `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

Dostępna jest **darmowa wersja do zainstalowania**. W przypadku Snyk Code użyj `snyk code test`; `snyk test` skanuje zależności.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Szybki start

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

Możesz też użyć [**rozszerzenia snyk do VSCode**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner), aby wyświetlić wyniki w VSCode.

### [Insider](https://github.com/insidersec/insider)

To **oprogramowanie open source**, ale wygląda na **nieutrzymywane**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Obsługiwane języki

Java (Maven i Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# i JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Szybki start

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Bezpłatne dla **publicznych repozytoriów**.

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): statyczny skaner bezpieczeństwa kodu (SAST) dla aplikacji Node.js, oparty na [libsast](https://github.com/ajinabraham/libsast) i [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): celem Retire.js jest pomoc w wykrywaniu użycia wersji bibliotek JS z znanymi lukami w zabezpieczeniach.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): narzędzie do wykrywania błędnych konfiguracji i antywzorców bezpieczeństwa w aplikacjach opartych na Electronie.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit to narzędzie służące do wykrywania typowych problemów bezpieczeństwa w kodzie Pythona. W tym celu Bandit przetwarza każdy plik, tworzy na jego podstawie AST i uruchamia odpowiednie wtyczki dla jego węzłów. Po zeskanowaniu wszystkich plików Bandit generuje raport.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety sprawdza zależności Pythona pod kątem znanych luk w zabezpieczeniach i sugeruje odpowiednie sposoby ich naprawy. Safety można uruchamiać na komputerach programistów, w potokach CI/CD oraz w systemach produkcyjnych.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): nieutrzymywane.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Informacje na temat przeglądu niebezpiecznego kodu i powtarzalnych kontroli Miri znajdziesz w sekcji [Podstawy Rust](rust-basics.md#unsafe-code--memory-safety).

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

| Zadanie            | Polecenie                                                   |
| --------------- | --------------------------------------------------------- |
| Uruchom plik JAR     | java -jar \[plik JAR]                                          |
| Rozpakuj plik JAR       | unzip -d \[katalog wyjściowy] \[plik JAR]                       |
| Utwórz plik JAR      | jar -cmf META-INF/MANIFEST.MF \[plik JAR wyjściowy] \*            |
| SHA256 w Base64   | Użyj poniższego polecenia                                     |
| Usuń podpis  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Usuń z pliku JAR | zip -d \[plik JAR] \[plik do usunięcia]                           |
| Dekompiluj klasę | procyon -o . \[ścieżka do klasy]                             |
| Dekompiluj plik JAR   | procyon -jar \[plik JAR] -o \[katalog wyjściowy]                |
| Skompiluj klasę   | javac \[ścieżka do pliku .java]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## Go

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) i [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>Wtyczki WordPressa

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Wykrywanie

1. Burp:
   - Skanuj i wykrywaj zawartość
   - Mapa witryny > filtr
   - Mapa witryny > kliknij domenę prawym przyciskiem myszy > Narzędzia zaangażowania > Znajdź skrypty
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Analiza statyczna

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS — upiększacz kodu JavaScript](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Zobacz także niektóre narzędzia wymienione poniżej w sekcji „Dekodowanie/rozpakowywanie”.

#### Deobfuscate/Unpack

**Uwaga**: pełne dekodowanie może nie być możliwe.<sup>[[6]](#references)</sup>

1. Znajdź pliki .map i użyj ich:
   - Jeśli pliki .map są dostępne, można ich użyć do łatwego dekodowania.
   - Zwykle foo.js.map odpowiada plikowi foo.js. Poszukaj ich ręcznie.
   - Użyj [JS Miner](https://github.com/PortSwigger/js-miner), aby ich poszukać.
   - Upewnij się, że przeprowadzono aktywne skanowanie.
   - Przeczytaj „[Wskazówki/uwagi](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)”
   - Jeśli je znajdziesz, użyj opcji [Maksymalizuj](https://www.npmjs.com/package/maximize), aby je zdekodować.
   - Informacje o strukturze fragmentów webpacka, wstrzykiwaniu środowiska uruchomieniowego, wewnętrznych mechanizmach Reacta/Vue/Angulara oraz przepływach pracy w DevTools znajdziesz w notatkach dotyczących inżynierii wstecznej webpacka i powiązanych materiałach badawczych JavaScript.<sup>[[11]](#references)[[12]](#references)</sup>
2. Jeśli nie ma plików .map, wypróbuj JSnice:
   - Źródła: [http://jsnice.org/](http://jsnice.org/) i [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Jeśli korzystasz z jsnice.org, kliknij przycisk opcji obok przycisku „Nicify JavaScript” i odznacz „Infer types”, aby ograniczyć zaśmiecanie kodu komentarzami.
     - Upewnij się, że przed skryptem nie ma pustych wierszy, ponieważ może to wpłynąć na proces dekodowania i dać niedokładne wyniki.
3. Jeśli szukasz nowocześniejszych alternatyw dla JSNice, warto zapoznać się z poniższymi narzędziami:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru to zestaw narzędzi do dekompilacji, rozpakowywania i odminifikowywania JavaScriptu, przeznaczony dla nowoczesnego frontendu. Odtwarza oryginalny kod ze zbundlowanego i transpilowanego źródła.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Dekodowanie obfuskacji z obfuscator.io, odminifikowywanie i rozpakowywanie zbundlowanego JavaScriptu
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Odminifikowywanie kodu JavaScript za pomocą LLM. Model proponuje nazwy zmiennych i funkcji, a Babel wykonuje transformacje strukturalne, aby zachować równoważność kodu.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Wykorzystanie LLM-ów do odtwarzania nazw zmiennych w zminifikowanym kodzie JavaScript

4. Użyj `console.log()`:
   - Znajdź wartość zwracaną na końcu i zmień ją na `console.log(<packerReturnVariable>);`, aby wydrukować zdeobfuskowany JavaScript zamiast go wykonywać.
   - Następnie wklej zmodyfikowany (i nadal obfuskowany) kod js do [https://jsconsole.com/](https://jsconsole.com/), aby zobaczyć zdeobfuskowany kod js w konsoli.
   - Na koniec wklej zdeobfuskowany wynik do [https://prettier.io/playground/](https://prettier.io/playground/), aby go sformatować i przeanalizować.
   - **Uwaga**: Jeśli nadal widzisz spakowany (ale inny) kod js, być może został spakowany rekurencyjnie. Powtórz cały proces.

#### <span class="translation-source-anchor" id="tools"></span>Narzędzia

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Samouczek analizy dynamicznej: DAST JavaScript Dynamic Analysis.<sup>[[8]](#references)</sup>
- Materiały dotyczące analizy Angulara: zarchiwizowane części 1 i 2 „Angular for Pentesters”.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) przydaje się do dekodowania, dekompresji i przekształcania przechwyconych danych z bundla.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) i jego repozytorium kodu źródłowego oferują lekkie kontrole jakości i analizę statyczną JavaScriptu.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Blog Trail of Bits: Opanuj C i C++ dzięki nowemu rozdziałowi naszego podręcznika testowania](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Podręcznik testowania Trail of Bits: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit — ujawnienie ukrytych transformerów w Windows ANSI](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Agentowy harness do wykrywania podatności Visa](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Architektura VVAH](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – dekodowanie obfuskacji i odminifikowywanie obfuskowanego kodu aplikacji internetowej (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Projekt Anthropic Glasswing](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST — analiza dynamiczna JavaScriptu](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Blog nVisium: Angular dla pentesterów — część 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [Blog nVisium: Angular dla pentesterów – część 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – inżynieria wsteczna aplikacji Webpack (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – kolejne gisty GitHub związane z JavaScriptem (wyszukiwanie)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS JavaScript Prettifier](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (repozytorium GitHub)](https://github.com/jshint/jshint/)
- [17] [Semgrep: przegląd analizy przepływu danych](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: szybki start](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: glosariusz analizy statycznej i tworzenia reguł](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Interfejs wiersza poleceń Snyk: testowanie kodu](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Testowanie](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
