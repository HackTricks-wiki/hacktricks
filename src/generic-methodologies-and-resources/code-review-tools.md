# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Kaynak Kod İncelemesi / SAST Araçları

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Kılavuz ve araç listeleri

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>C/C++ Manuel İncelemesinde Dikkat Edilmesi Gerekenler

**C/C++** kodunu manuel olarak incelerken, tek başına güvenli görünen ancak çıktıları daha sonra kontrol akışında yeniden kullanıldığında istismar edilebilir hâle gelen API'leri ve kalıpları arayın.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Güvenlik kontrollerini bozan, yeniden girişe uygun olmayan libc dönüş arabellekleri

Bazı eski ağ/string yardımcıları **statik dahili depolamaya** işaretçiler döndürür. Klasik bir örnek `inet_ntoa()` işlevdir: döndürülen işaretçiyi saklayıp işlevi yeniden çağırmak genellikle ikinci çağrının aynı arabelleğin üzerine yazmasına neden olur.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Bu tür kodlar, her iki işaretçi de aynı nihai dizgeye başvurabileceğinden **izin listesi / eşitlik kontrolünü** fark ettirmeden geçersiz kılabilir. İnceleme sırasında, döndürülen işaretçinin şu amaçlarla kullanıldığı her durumda bu API'leri şüpheli kabul edin:

- daha sonra karşılaştırmak üzere saklanması
- dallar arasında yeniden kullanılması
- SSRF önleme veya ana bilgisayar izin listeleri gibi politika kararlarında dayanak alınması

Çağıranın sağladığı bir arabelleğe yazan API'leri tercih edin (`inet_ntop`, `snprintf`, sabit sınırları olan açık kopyalama işlemleri).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Daha sonra `system()` / kabuk çağrılarında yeniden kullanılan, doğrulanmış girdi

Sık rastlanan bir inceleme hatası, girdiyi bir ayrıştırıcıyla doğrulayıp daha sonra **orijinal ham dizgeyi** bir kabuk komutunda yeniden kullanmaktır:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Veriyi ayrıştırmak, özgün dizgeyi güvenli **kılmaz** . Yürütme `system()`, `popen()`, `execl("/bin/sh", ...)` veya benzeri kabuk kullanan yardımcı işlevlere ulaşırsa, özgün girdideki meta karakterler yine de **komut enjeksiyonuna / RCE'ye** yol açabilir.

İnceleme sırasında şu işlem sırasını kontrol edin:

1. Girdi, yapılandırılmış bir nesneye ayrıştırılır veya normalleştirilir.
2. Ayrıştırılmış biçim kullanılarak bir güvenlik kararı verilir.
3. Özgün dizge daha sonra bir kabuğa aktarılır.

Daha güvenli kalıplar:

- kabuk kullanımından tamamen kaçının
- sabit bir argv dizisiyle `execve()`/`posix_spawn()` kullanın
- yürütülecek bağımsız değişkeni özgün girdi yerine doğrulanmış kanonik biçimden türetin

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Çekirdek kontrol akışını yönlendiren, kullanıcı denetimindeki kayıt defteri/yapılandırma kaynağı

Windows sürücü kodunda, **kullanıcının seçtiği bir kayıt defteri yolu** veya benzeri bir yapılandırma kaynağı, ayrıcalıklı kontrol akışını doğrudan etkilememelidir. Şu kalıpları inceleyin:

- `WdfRequestRetrieveInputBuffer` veya kayıt defteri yolu sağlayan IOCTL girdisi
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` ile doğrudan yığın/yerel değişkenlere yazma
- geri çağrıları, işlem kiplerini veya güvenlikle ilgili diğer dalları seçen sorgulanmış değerler

Saldırgan anahtar yolunu denetliyorsa genellikle yalnızca verileri değil, **değer türünü, boyutunu ve var olma/yok olma anlamlarını** da denetler. Bu, “yapılandırmayı oku ve bir geri çağrı seç” iş akışını **güvenilir bir hizmet engelleme (DoS) saldırısına** ve bazen de **çekirdek kodu yürütme olanağına** dönüştürebilir.

İnceleme sırasında dikkat edilmesi gereken uyarı işaretleri:

- kullanıcı modundan kabul edilen mutlak kayıt defteri yolları
- güvenilir kayıt defteri kovanları/anahtarları için izin verilenler listesi olmaması
- tamsayılara/yapılara kopyalamadan önce sıkı tür/uzunluk doğrulaması yapılmaması
- kayıt defterinden türetilen değerlerin genel değişkenlerde saklanıp daha sonra işlev işaretçileri, dağıtım seçicileri veya yetenek bayrakları olarak kullanılması

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Denetlenmesi gereken Windows yolu işleme tuzakları

Windows kullanıcı modu incelemelerinde şunları özellikle denetleyin:<sup>[[1]](#references)[[2]](#references)</sup>

- `CreateProcess*` çağrı noktalarında ve hizmet tanımlarında **tırnak içine alınmamış yol** sorunları
- Yolun standartlaştırılması sırasında Unicode karakterlerin dönüşmesine yol açan ANSI/Geniş karakter uyumsuzlukları
- ANSI API'lerinin Unicode'u ayraçlara veya yol geçişi işlemlerine dönüştürdüğü **WorstFit / Best-Fit** türü sorunlar<sup>[[3]](#references)</sup>

Bunlar, bir yol geniş karakter biçiminde doğrulamadan geçip daha sonra bir ANSI API'si veya komut satırı oluşturucu tarafından kullanıldığında özellikle önemlidir.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Çok Dilli Araçlar

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - Yapay Zekâ Ajanları](https://www.naxusai.com/)

PR'leri incelemek için **ücretsiz bir paket** var.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Ajan tabanlı SAST işlem hatları

Modern **yapay zekâ destekli kod incelemesi** , tek bir `scan this repo` istemi yerine **aşamalı bir işlem hattı** olarak daha iyi çalışır. **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** gibi araçların kullandığı pratik bir örüntü şöyledir:<sup>[[4]](#references)[[5]](#references)</sup>

Project Glasswing gibi kapsamlı savunma girişimleri de güvenlik açıklarını keşfetmek için öncü modellerin giderek daha fazla kullanıldığını gösteriyor; ancak düzeltme işlemine geçmeden önce model çıktılarının hâlâ kanıta dayalı insan doğrulamasından geçmesi gerekiyor.<sup>[[7]](#references)</sup>

1. **Önce tehdit modellemesi**: derinlemesine incelemeden önce giriş noktalarını, varlıkları, güven sınırlarını, API sınırlarını, yetkilendirme yollarını, olası taint kaynaklarını ve erişilebilir bileşenleri envanterleyin. Varsa, modele yalıtılmış kod kokuları yerine gerçekçi saldırı yollarına öncelik verdirmek için bu bilgileri CMDB / bilinen CVE'ler / denetim verileriyle zenginleştirin.
2. **İncelemeyi bakış açılarına göre ayırın**: tek bir genel incelemeye güvenmek yerine erişim denetimi, iş mantığı, kriptografi, serileştirme kaldırma, IaC, toplu işlem/ETL veya dile özgü tehlikeli noktalar için ayrı inceleme turları yürütün.
3. **Deterministik geçitler gerektir**: bir bulguyu yalnızca kanıtların eksiksizliği, çoğunluk oylaması veya tekrarlanan bağımsız inceleme gibi politika kontrollerini geçerse ilerlet.
4. **Hasmane doğrulama ekle**: güven sınırının aşıldığını ve istismar edilebilirliği kanıtlamaya çalışan ikinci bir geçişi zorunlu kıl: saldırganın kontrolündeki girdi, kaynaktan hedefe erişilebilirlik, eksik yetkilendirme, aşılan ayrıcalık sınırı ve gerçekçi etki.
5. **Yalnızca tekil hataları değil, zincirleri raporla**: ilişkili bulguları tekilleştir, bunları **CWE/CVSS** ile eşleştir ve çıktının kod tarama ve güvenlik açığı yönetimi platformlarında alınabilmesi için **SARIF** üret.

Bu genellikle daha az sayıda ama **daha yüksek sinyal değerine sahip triyaj adayı** üretir ve darboğazın ham bulgu sayısından ziyade analistlerin triyaj süresi olduğu büyük depolarda özellikle kullanışlıdır.

Deterministik dosya dosya kapsamı, mobil giriş noktası görev akışları, çekirdek örüntüsü denetimleri ve belirli bir aracın ötesinde kanıt geçitli doğrulama için [Yapay zekâ destekli kaynak incelemesi ve güvenlik açığı doğrulaması](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review) sayfasına bakın.

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>`vvaharness` ile hızlı başlangıç örneği

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Yararlı operasyonel ayrıntılar:

- `vvaharness scan --resume`, kesinti sonrasında tamamlanmış kontrol noktalarını atlar.
- Her hedefin çıktısı `<target>/security-scan/` altında Markdown raporları, `*.sarif` ve `*_errors.jsonl` olarak yazılır.
- Sonuçları doğrulanmış güvenlik açıkları olarak değil, **triyaj adayları** olarak değerlendirin: bu tür bir işlem hattı, manuel incelemenin yerini almaktan çok incelemeye öncelik vermede başarılıdır.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

Bu bir **açık kaynaklı araçtır**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Desteklenen Diller

| Kategori     | Diller                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Genel kullanıma hazır           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Beta         | Kotlin · Rust                                                                                         |
| Deneysel | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Hızlı Başlangıç

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Bulguları VSCode içinde görmek için [**semgrep VSCode uzantısını**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) da kullanabilirsiniz.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Projeye özgü bir yol için hedeflenmiş taint kuralı

Genel bir tarama uygulamaya özgü bir kaynak veya hedefi gözden kaçırdığında, yerel bir taint kuralı yazın ve şüpheli kaynak-hedef yolunu test edin. Örneğin Flask sorgu parametreleri saldırganın kontrolündedir; `os.system()` ise bir komutu kabuk üzerinden çalıştırır. Aşağıdaki kural, `request.args.get()` çağrısından bu hedefe doğrudan ve fonksiyon içi veri akışlarını bulur.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Bunu `flask-shell.yml` adıyla kaydedin:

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

`semgrep scan --config flask-shell.yml /path/to/repo` komutunu çalıştırın. İki kalıbı hedef uygulamanın gerçek girdi ve yürütme API'leriyle değiştirin, ardından her eşleşmenin erişilebilir olup olmadığını ve gerçekten doğrulama yapılıp yapılmadığını inceleyin. Semgrep Community Edition dosyalar arasında izleme yapmaz; bu nedenle temiz bir sonuç, başka bir dosyadaki sarmalayıcılar üzerinden gerçekleşen bir akışı elemez; bunları ayrı ayrı inceleyin veya dosyalar arası bir analiz aracı kullanın.<sup>[[17]](#references)[[20]](#references)</sup> Bir hedef doğrulandıktan sonra yük davranışı hakkında bilgi için [komut enjeksiyonu](../pentesting-web/command-injection.md) konusuna bakın.

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Yüklenebilir bir **ücretsiz sürümü** vardır.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Hızlı Başlangıç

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

CodeQL CLI, araştırma ve açık kaynak kullanımı için kullanılabilir; özel veya ticari analizlerde kullanmadan önce güncel GitHub CodeQL koşullarını inceleyin.

#### <span class="translation-source-anchor" id="install"></span>Kurulum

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Hızlı Başlangıç - Veritabanını hazırlama

> [!TIP]
> Öncelikle **veritabanını hazırlamanız** (kod ağacını oluşturmanız) gerekir; böylece sorgular daha sonra bu veritabanı üzerinde çalıştırılır.

- codeql'nin deponun dilini otomatik olarak belirlemesine ve veritabanını oluşturmasına izin verebilirsiniz.

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Birden fazla dil belirtilmişse veya otomatik olarak algılanmışsa hata bildirilebilir. Aşağıdaki seçeneklerden birini kullanın.

- **Elle belirterek** **depoyu** ve **dili** ([dillerin listesi](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create)) seçebilirsiniz.

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Deponuzda **birden fazla dil** kullanılıyorsa, her dili belirterek **her dil için bir veritabanı** da oluşturabilirsiniz.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Ayrıca `codeql`'nin **tüm dilleri sizin için belirlemesine** ve her dil için bir veritabanı oluşturmasına izin verebilirsiniz. Bunun için bir **GITHUB_TOKEN** sağlamanız gerekir.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Hızlı Başlangıç - Kodu analiz etme

> [!TIP]
> Artık kodu analiz etme zamanı geldi.

Birden çok dil seçtiyseniz CodeQL, belirtilen yolda **her dil için bir veritabanı** oluşturur.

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Hızlı Başlangıç - Betik kullanarak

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

Bulguları [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) içinde veya VSCode uzantısı [**SARIF görüntüleyici**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer) ile görselleştirebilirsiniz.

Bulguları doğrudan VSCode içinde görmek için [**VSCode uzantısını**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) da kullanabilirsiniz. Yine de veritabanını manuel olarak oluşturmanız gerekir; ardından istediğiniz dosyaları seçip `Right Click` -> `CodeQL: Run Queries in Selected Files` seçeneğine tıklayabilirsiniz.

### [**Snyk**](https://snyk.io/product/snyk-code/)

**Yüklenebilir ücretsiz bir sürümü** vardır. Snyk Code için `snyk code test` kullanın; `snyk test` bunun yerine bağımlılıkları tarar.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Hızlı Başlangıç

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

Bulguları VSCode içinde görmek için [**snyk VSCode uzantısını**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) da kullanabilirsiniz.

### <span class="translation-source-anchor" id="insider"></span>[İçeriden](https://github.com/insidersec/insider)

**Açık kaynaklıdır**, ancak **bakımsız görünüyor**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Desteklenen Diller

Java (Maven ve Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# ve Javascript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Hızlı Başlangıç

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

**Herkese açık depolar** için ücretsizdir.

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): [libsast](https://github.com/ajinabraham/libsast) ve [semgrep](https://github.com/returntocorp/semgrep) tarafından desteklenen, Node.js uygulamaları için statik güvenlik kodu tarayıcısı (SAST).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Retire.js'nin amacı, bilinen güvenlik açıklarına sahip JS kitaplığı sürümlerinin kullanımını tespit etmenize yardımcı olmaktır.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): Electron tabanlı uygulamalardaki yanlış yapılandırmaları ve güvenli olmayan kod kalıplarını belirlemeye yarayan bir araçtır.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit, Python kodundaki yaygın güvenlik sorunlarını bulmak için tasarlanmış bir araçtır. Bunun için Bandit her dosyayı işler, dosyadan bir AST oluşturur ve AST düğümlerine uygun eklentileri çalıştırır. Tüm dosyaları taramayı bitirdiğinde bir rapor oluşturur.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety, Python bağımlılıklarını bilinen güvenlik açıklarına karşı denetler ve tespit edilen açıklar için uygun düzeltmeleri önerir. Safety geliştiricilerin makinelerinde, CI/CD işlem hatlarında ve üretim sistemlerinde çalıştırılabilir.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Bakımı yapılmıyor.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Güvenli olmayan kod incelemesi ve tekrarlanabilir Miri kontrolleri için [Rust Temelleri](rust-basics.md#unsafe-code--memory-safety) bölümüne bakın.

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

| Görev            | Komut                                                   |
| --------------- | --------------------------------------------------------- |
| Jar'ı çalıştır     | java -jar \[JAR arşivi]                                          |
| Jar'ı çıkar       | unzip -d \[çıktı dizini] \[jar]                       |
| Jar oluştur      | jar -cmf META-INF/MANIFEST.MF \[çıktı jar'ı] \*            |
| Base64 SHA256   | Aşağıdaki komutu kullanın                                     |
| İmzayı kaldır  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Jar'dan sil | zip -d \[jar] \[silinecek dosya]                           |
| Sınıfın kaynak kodunu çözümle | procyon -o . \[sınıfın yolu]                             |
| Jar'ın kaynak kodunu çözümle   | procyon -jar \[jar] -o \[çıktı dizini]                |
| Sınıfı derle   | javac \[.java dosyasının yolu]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Git

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) ve [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>WordPress-ek pluginak

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Keşif

1. Burp:
   - Arakatu eta aurkitu edukia
   - Gune-mapa > iragazkia
   - Gune-mapa > egin klik eskuineko botoiarekin domeinuan > Interakzio-tresnak > Bilatu scriptak
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Statik Analiz

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS JavaScript Biçimlendirici](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Ikusi beheko «Desobuskatu/Despaketatu» atalean aipatutako tresna batzuk ere.

#### Deobfuscate/Unpack

**Oharra**: Agian ezin izango da guztiz desobuskatu.<sup>[[6]](#references)</sup>

1. Bilatu eta erabili .map fitxategiak:
   - .map fitxategiak agerian badaude, erraz desobuskatzeko erabil daitezke.
   - Normalean, foo.js.map fitxategia foo.js-ri dagokio. Bilatu eskuz.
   - Erabili [JS Miner](https://github.com/PortSwigger/js-miner) haiek bilatzeko.
   - Ziurtatu azterketa aktiboa egiten dela.
   - Irakurri «[Aholkuak/Oharrak](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)»
   - Aurkitu baduzu, erabili [Maximize](https://www.npmjs.com/package/maximize) desobuskatzeko.
   - webpack chunk yapısı, çalışma zamanı enjeksiyonu, React/Vue/Angular iç işleyişi ve DevTools iş akışları için webpack tersine mühendislik notlarına ve ilgili JavaScript araştırma gist'lerine başvurun.<sup>[[11]](#references)[[12]](#references)</sup>
2. .map fitxategirik gabe, saiatu JSnice-rekin:
   - Erreferentziak: [http://jsnice.org/](http://jsnice.org/) eta [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - jsnice.org'u kullanıyorsanız, "JavaScript'i Güzelleştir" düğmesinin yanındaki seçenekler düğmesine tıklayın ve kodun yorumlarla kalabalıklaşmasını önlemek için "Türleri tahmin et" seçeneğinin işaretini kaldırın.
     - Ziurtatu scriptaren aurretik ez dagoela lerro hutsik, horrek desobuskazio-prozesuan eragina izan eta emaitza okerrak eman baititzake.
3. JSNice'a daha modern bazı alternatifler için şunlara göz atabilirsiniz:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > JavaScript decompiler, unpacker ve minify işlemini geri alma araç seti Wakaru, modern frontend için JavaScript decompiler'ıdır. Paketlenmiş ve transpile edilmiş bir kaynaktan özgün kodu geri getirir.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > obfuscator.io kodunu gizlemeden çıkarma, JavaScript'in minify işlemini geri alma ve paketini açma
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Bir LLM kullanarak JavaScript kodunun minify işlemini geri alın. Model değişken ve işlev adları önerirken Babel, eşdeğer kodu korumak için yapısal dönüşümleri gerçekleştirir.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > JavaScript değişken adlarındaki minify işlemini geri almak için LLM'leri kullanma

4. `console.log()` kullanın:
   - En sondaki dönüş değerini bulun ve çalıştırmak yerine gizlenmiş JavaScript'in yazdırılması için bunu `console.log(<packerReturnVariable>);` olarak değiştirin.
   - Ardından, değiştirilmiş (ve hâlâ gizlenmiş) js kodunu konsola gizlemeden çıkarılmış js kodunun yazdırıldığını görmek için [https://jsconsole.com/](https://jsconsole.com/) içine yapıştırın.
   - Son olarak, analiz için biçimlendirmek üzere gizlemeden çıkarılmış çıktıyı [https://prettier.io/playground/](https://prettier.io/playground/) içine yapıştırın.
   - **Not**: Hâlâ paketlenmiş (ancak farklı) js görüyorsanız, kod özyinelemeli olarak paketlenmiş olabilir. İşlemi tekrarlayın.

#### <span class="translation-source-anchor" id="tools"></span>Araçlar

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Dinamik analiz adım adım kılavuzu: DAST JavaScript Dinamik Analizi.<sup>[[8]](#references)</sup>
- Angular'a özgü inceleme bilgileri: arşivlenmiş “Pentester'lar için Angular” 1. ve 2. bölümler.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/), yakalanan bundle verilerini çözmek, sıkıştırılmış hâlden çıkarmak ve dönüştürmek için kullanışlıdır.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) ve kaynak kodu deposu, JavaScript için hafif kalite/statik denetimler sunar.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Trail of Bits blogu: Yeni Test El Kitabı bölümümüzle C ve C++'ta ustalaşın](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Trail of Bits Test El Kitabı: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit - Windows ANSI'deki Gizli Dönüştürücüleri Ortaya Çıkarma](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Visa Güvenlik Açığı Ajan Tertibatı](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [VVAH Mimarisi](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – Gizlenmiş Web Uygulaması Kodundaki Gizlemeyi Kaldırma / Minify İşlemini Geri Alma (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Anthropic Glasswing Projesi](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST - JavaScript Dinamik Analizi](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [nVisium Blogu: Pentester'lar için Angular – 1. Bölüm](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisium Blog: Pentester’lar için Angular – Bölüm 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Webpack Uygulamalarının Tersine Mühendisliği (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – JavaScript’le ilgili diğer GitHub Gist’leri (arama)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS JavaScript Biçimlendirici](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (GitHub deposu)](https://github.com/jshint/jshint/)
- [17] [Semgrep: Taint analizi genel bakışı](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: Hızlı başlangıç](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: Statik analiz ve kural yazma sözlüğü](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: Kod testi](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Test Et](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
