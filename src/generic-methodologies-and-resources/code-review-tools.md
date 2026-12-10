# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>सोर्स कोड समीक्षा / SAST टूल

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>मार्गदर्शन और टूल की सूचियाँ

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>C/C++ की मैन्युअल समीक्षा में होने वाली चूकें

**C/C++** की मैन्युअल समीक्षा करते समय, ऐसे API और पैटर्न देखें जो अलग-अलग सुरक्षित दिखते हैं, लेकिन जिनके आउटपुट का बाद में कंट्रोल फ़्लो में दोबारा इस्तेमाल करने पर उनका दुरुपयोग किया जा सकता है।<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>गैर-रीएंट्रेंट libc रिटर्न बफ़र से सुरक्षा जाँचें टूटना

कुछ पुराने नेटवर्किंग/स्ट्रिंग हेल्पर **स्थिर आंतरिक स्टोरेज** के पॉइंटर लौटाते हैं। इसका एक जाना-पहचाना उदाहरण है `inet_ntoa()`: लौटाए गए पॉइंटर को सहेजने और फ़ंक्शन को दोबारा कॉल करने पर आम तौर पर दूसरी कॉल उसी बफ़र को ओवरराइट कर देती है।

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

इस तरह का कोड चुपचाप **अनुमति-सूची / समानता जाँच** को निष्प्रभावी कर सकता है, क्योंकि दोनों पॉइंटर एक ही अंतिम स्ट्रिंग को संदर्भित कर सकते हैं। समीक्षा के दौरान, जब भी लौटाए गए पॉइंटर का निम्नलिखित तरीकों से इस्तेमाल हो, इन API को संदिग्ध मानें:

- बाद में तुलना के लिए सहेजा जाता है
- अलग-अलग ब्रांच में दोबारा इस्तेमाल किया जाता है
- SSRF रोकथाम या होस्ट अनुमति-सूचियों जैसे नीति-संबंधी फ़ैसलों के लिए इस पर निर्भर किया जाता है

ऐसे API को प्राथमिकता दें जो कॉलर द्वारा दिए गए बफ़र में लिखते हैं (`inet_ntop`, `snprintf`, निश्चित सीमाओं के साथ स्पष्ट कॉपी)।

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>मान्य इनपुट का बाद में `system()` / शेल कमांड में दोबारा इस्तेमाल

समीक्षा में होने वाली एक आम चूक यह है कि इनपुट को पार्सर से मान्य करने के बाद **मूल कच्ची स्ट्रिंग** का शेल कमांड में दोबारा इस्तेमाल किया जाता है:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

डेटा को पार्स करने से मूल स्ट्रिंग **सुरक्षित नहीं** हो जाती। अगर निष्पादन `system()`, `popen()`, `execl("/bin/sh", ...)` या ऐसे ही शेल-आधारित हेल्पर तक पहुँचता है, तो मूल इनपुट में मौजूद मेटाकैरेक्टर अब भी **कमांड इंजेक्शन / RCE** का कारण बन सकते हैं।

समीक्षा के दौरान, इस क्रम की जाँच करें:

1. इनपुट को पार्स या सामान्यीकृत करके एक संरचित ऑब्जेक्ट में बदला जाता है।
2. पार्स किए गए रूप का उपयोग करके सुरक्षा-संबंधी फ़ैसला लिया जाता है।
3. बाद में मूल स्ट्रिंग शेल को दी जाती है।

अधिक सुरक्षित तरीके:

- शेल का बिल्कुल इस्तेमाल न करें
- एक निश्चित argv array के साथ `execve()`/`posix_spawn()` का इस्तेमाल करें
- निष्पादित किए जाने वाले आर्ग्युमेंट को मूल इनपुट के बजाय मान्य कैननिकल रूप से तैयार करें

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>उपयोगकर्ता-नियंत्रित रजिस्ट्री/कॉन्फ़िगरेशन स्रोत द्वारा कर्नेल के कंट्रोल फ़्लो को प्रभावित करना

Windows ड्राइवर कोड में, **उपयोगकर्ता द्वारा चुना गया रजिस्ट्री पाथ** या ऐसा ही कॉन्फ़िगरेशन स्रोत विशेषाधिकार-युक्त कंट्रोल फ़्लो को सीधे प्रभावित नहीं करना चाहिए। ऐसे पैटर्न की समीक्षा करें:

- `WdfRequestRetrieveInputBuffer` या रजिस्ट्री पथ देने वाला IOCTL इनपुट
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` द्वारा सीधे स्टैक/लोकल वेरिएबल में लिखना
- क्वेरी किए गए मान, जो कॉलबैक, ऑपरेशन मोड या अन्य सुरक्षा-संवेदनशील शाखाओं का चयन करते हैं

यदि हमलावर कुंजी पथ को नियंत्रित करता है, तो अक्सर वह केवल डेटा ही नहीं, बल्कि **मान के प्रकार, आकार और मौजूदगी/अनुपस्थिति के अर्थ** को भी नियंत्रित करता है। इससे “कॉन्फ़िगरेशन पढ़ें और कॉलबैक चुनें” वाला वर्कफ़्लो **विश्वसनीय DoS** और कभी-कभी **कर्नेल कोड निष्पादन का प्रिमिटिव** बन सकता है।

समीक्षा के दौरान ध्यान देने योग्य चेतावनी संकेत:

- यूज़र मोड से स्वीकार किए जाने वाले निरपेक्ष रजिस्ट्री पथ
- विश्वसनीय हाइव/कुंजियों की कोई अनुमति-सूची न होना
- पूर्णांकों/स्ट्रक्चर में कॉपी करने से पहले प्रकार/लंबाई का सख्त सत्यापन न होना
- रजिस्ट्री से प्राप्त मानों को वैश्विक रूप से संग्रहीत करना और बाद में उन्हें फ़ंक्शन पॉइंटर, डिस्पैच चयनकर्ता या क्षमता फ़्लैग के रूप में इस्तेमाल करना

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Windows पथ प्रबंधन की उन कमियों की जाँच करना चाहिए

Windows यूज़र-मोड समीक्षाओं में, इनकी स्पष्ट रूप से जाँच करें:<sup>[[1]](#references)[[2]](#references)</sup>

- `CreateProcess*` कॉल साइटों और सर्विस परिभाषाओं में **बिना उद्धरण वाले पथ** की समस्याएँ
- ANSI/वाइड-चार के बीच असंगतियाँ, जिनसे पथ का कैननिकलाइज़ेशन करते समय यूनिकोड वर्ण बदल सकते हैं
- **WorstFit / Best-Fit** शैली की समस्याएँ, जहाँ ANSI API यूनिकोड को सेपरेटर या ट्रैवर्सल प्रिमिटिव में पुनर्व्याख्यायित करते हैं<sup>[[3]](#references)</sup>

ये खास तौर पर तब प्रासंगिक हैं जब किसी पथ का सत्यापन वाइड-चार रूप में होता है, लेकिन बाद में उसे ANSI API या कमांड लाइन बिल्डर इस्तेमाल करता है।

## <span class="translation-source-anchor" id="multi-language-tools"></span>बहु-भाषा टूल

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - AI एजेंट](https://www.naxusai.com/)

PR की समीक्षा के लिए **एक मुफ़्त पैकेज उपलब्ध है**।

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>एजेंटिक SAST पाइपलाइनें

आधुनिक **AI-सहायता प्राप्त कोड समीक्षा** एकल `scan this repo` प्रॉम्प्ट के बजाय **चरणबद्ध पाइपलाइन** के रूप में बेहतर काम करती है। **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** जैसे टूल द्वारा अपनाया जाने वाला एक व्यावहारिक पैटर्न यह है:<sup>[[4]](#references)[[5]](#references)</sup>

Project Glasswing जैसी बड़े पैमाने की रक्षात्मक पहलें भी कमज़ोरियों की खोज के लिए अत्याधुनिक मॉडलों के बढ़ते उपयोग को दर्शाती हैं, लेकिन सुधारात्मक कार्रवाई से पहले मॉडल के आउटपुट को साक्ष्य-आधारित मानवीय सत्यापन की अभी भी आवश्यकता है।<sup>[[7]](#references)</sup>

1. **पहले खतरे का मॉडल बनाएँ**: गहन समीक्षा से पहले प्रवेश-बिंदुओं, परिसंपत्तियों, विश्वास सीमाओं, API सीमाओं, प्राधिकरण पथों, taint के संभावित स्रोतों और पहुँच योग्य घटकों की सूची बनाएँ। उपलब्ध हो तो इसमें CMDB / ज्ञात-CVE / नियंत्रण डेटा भी जोड़ें, ताकि मॉडल अलग-थलग कोड-स्मेल के बजाय वास्तविक हमले के रास्तों को प्राथमिकता दे।
2. **शोध को अलग-अलग दृष्टिकोणों में बाँटें**: एक सामान्य समीक्षा पर भरोसा करने के बजाय, एक्सेस कंट्रोल, बिज़नेस लॉजिक, क्रिप्टो, डीसिरियलाइज़ेशन, IaC, बैच/ETL या भाषा-विशिष्ट सिंक के लिए अलग-अलग चरण चलाएँ।
3. **नियतात्मक गेट लागू करें**: किसी निष्कर्ष को तभी आगे बढ़ाएँ जब वह साक्ष्य की पूर्णता, बहुमत मतदान या बार-बार की गई स्वतंत्र समीक्षा जैसी नीति-जाँचों में खरा उतरे।
4. **प्रतिकूल सत्यापन जोड़ें**: दूसरा चरण अनिवार्य करें, जो ट्रस्ट-बाउंड्री पार होने और शोषण-क्षमता को साबित करने की कोशिश करे: हमलावर के नियंत्रण वाला इनपुट, स्रोत से सिंक तक पहुँच, प्राधिकरण का अभाव, विशेषाधिकार सीमा का पार होना और वास्तविक प्रभाव।
5. **केवल अलग-अलग बग नहीं, उनकी शृंखलाएँ रिपोर्ट करें**: संबंधित निष्कर्षों को डुप्लिकेट से मुक्त करें, उन्हें **CWE/CVSS** से मैप करें और **SARIF** आउटपुट दें, ताकि कोड-स्कैनिंग और वल्नरेबिलिटी-मैनेजमेंट प्लेटफ़ॉर्म उसे ग्रहण कर सकें।

इससे आम तौर पर **अधिक उपयोगी ट्रायेज़ उम्मीदवार** कम संख्या में मिलते हैं। यह बड़े रिपॉज़िटरी में विशेष रूप से उपयोगी है, जहाँ बाधा कच्चे निष्कर्षों की संख्या नहीं, बल्कि विश्लेषकों का ट्रायेज़ समय होता है।

नियतात्मक फ़ाइल-दर-फ़ाइल कवरेज, मोबाइल एंट्री-पॉइंट टास्कफ़्लो, कर्नेल पैटर्न ऑडिट और किसी विशिष्ट टूल से आगे साक्ष्य-आधारित सत्यापन के लिए, [AI-सहायता प्राप्त स्रोत समीक्षा और वल्नरेबिलिटी सत्यापन](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review) देखें।

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>`vvaharness` के साथ त्वरित शुरुआत का उदाहरण

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

उपयोगी परिचालन विवरण:

- रुकावट के बाद `vvaharness scan --resume` पूरे हो चुके चेकपॉइंट को छोड़ देता है।
- प्रति-लक्ष्य आउटपुट `<target>/security-scan/` के अंतर्गत Markdown रिपोर्ट, `*.sarif` और `*_errors.jsonl` के रूप में लिखा जाता है।
- नतीजों को **ट्रायेज़ उम्मीदवार** मानें, पुष्ट वल्नरेबिलिटी नहीं: इस तरह की पाइपलाइन मैन्युअल समीक्षा को प्राथमिकता देने में सबसे अच्छी है, उसकी जगह लेने में नहीं।

### [**Semgrep**](https://github.com/returntocorp/semgrep)

यह एक **ओपन सोर्स टूल** है।

#### <span class="translation-source-anchor" id="supported-languages"></span>समर्थित भाषाएँ

| श्रेणी     | भाषाएँ                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| सामान्य उपलब्धता           | सी# · गो · जावा · जावास्क्रिप्ट · जेएसएक्स · जेएसओएन · पीएचपी · पाइथन · रूबी · स्काला · Terraform · टाइपस्क्रिप्ट · टीएसएक्स |
| बीटा         | कोटलिन · रस्ट                                                                                         |
| प्रायोगिक | बैश · सी · सी++ · क्लोज़र · डार्ट · Dockerfile · एलिक्सिर · एचटीएमएल · जूलिया · जेसननेट · लिस्प ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>त्वरित शुरुआत

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

निष्कर्ष सीधे VSCode में देखने के लिए आप [**semgrep VSCode एक्सटेंशन**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) का भी उपयोग कर सकते हैं।

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>प्रोजेक्ट-विशिष्ट पाथ के लिए लक्षित टेंट नियम

जब सामान्य स्कैन किसी एप्लिकेशन-विशिष्ट स्रोत या सिंक को नहीं पकड़ता, तो एक स्थानीय टaint नियम लिखें और संदिग्ध स्रोत-से-सिंक पथ का परीक्षण करें। उदाहरण के लिए, Flask क्वेरी पैरामीटर हमलावर के नियंत्रण में होते हैं, जबकि `os.system()` शेल के ज़रिए कमांड चलाता है। यह नियम `request.args.get()` से उस सिंक तक सीधे और फ़ंक्शन के भीतर होने वाले प्रवाह का पता लगाता है।<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

इसे `flask-shell.yml` के रूप में सहेजें:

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

`semgrep scan --config flask-shell.yml /path/to/repo` चलाएँ। दोनों पैटर्न को लक्ष्य एप्लिकेशन के वास्तविक इनपुट और निष्पादन API से बदलें, फिर पहुँच-योग्यता और वास्तविक सत्यापन के लिए प्रत्येक परिणाम की जाँच करें। Semgrep Community Edition फ़ाइलों के पार ट्रेस नहीं करता, इसलिए साफ़ परिणाम से यह साबित नहीं होता कि किसी दूसरी फ़ाइल के रैपर के ज़रिए प्रवाह नहीं हो रहा है; उनकी अलग से समीक्षा करें या इंटरफ़ाइल एनालाइज़र का उपयोग करें।<sup>[[17]](#references)[[20]](#references)</sup> किसी सिंक की पुष्टि करने के बाद पेलोड के व्यवहार के लिए, [कमांड इंजेक्शन](../pentesting-web/command-injection.md) देखें।

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

इसका **मुफ़्त संस्करण** इंस्टॉल किया जा सकता है।

#### <span class="translation-source-anchor" id="quick-start-1"></span>त्वरित शुरुआत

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

CodeQL CLI शोध और ओपन-सोर्स उपयोग के लिए उपलब्ध है; निजी या व्यावसायिक विश्लेषण के लिए इसका उपयोग करने से पहले GitHub CodeQL की मौजूदा शर्तें देखें।

#### <span class="translation-source-anchor" id="install"></span>इंस्टॉल करें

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>त्वरित शुरुआत - डेटाबेस तैयार करें

> [!TIP]
> सबसे पहले आपको **डेटाबेस तैयार** करना होगा (कोड ट्री बनाना होगा), ताकि बाद में उस पर क्वेरी चलाई जा सकें।

- आप codeql को रिपॉज़िटरी की भाषा अपने-आप पहचानने और डेटाबेस बनाने दे सकते हैं।

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> एक से अधिक भाषाएँ निर्दिष्ट या अपने-आप पहचाने जाने पर त्रुटि दिखाई दे सकती है। निम्न विकल्पों में से किसी एक का उपयोग करें।

- आप **मैन्युअल रूप से निर्दिष्ट** कर सकते हैं कि कौन-सा **रिपॉज़िटरी** और कौन-सी **भाषा** है ([भाषाओं की सूची](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- यदि आपकी रिपॉज़िटरी में **एक से अधिक भाषा** हैं, तो आप प्रत्येक भाषा निर्दिष्ट करके **हर भाषा के लिए एक डेटाबेस** भी बना सकते हैं।

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- आप `codeql` को आपके लिए **सभी भाषाएँ पहचानने** और हर भाषा के लिए एक डेटाबेस बनाने भी दे सकते हैं। इसके लिए आपको **GITHUB_TOKEN** देना होगा।

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>त्वरित शुरुआत - कोड का विश्लेषण करें

> [!TIP]
> अब आखिरकार कोड का विश्लेषण करने का समय आ गया है।

यदि आपने कई भाषाएँ चुनी हैं, तो CodeQL निर्दिष्ट पथ के अंतर्गत **हर भाषा के लिए एक डेटाबेस** बनाता है।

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>त्वरित शुरुआत - स्क्रिप्ट के ज़रिए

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

आप निष्कर्षों को [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) में या VSCode एक्सटेंशन [**SARIF व्यूअर**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer) का उपयोग करके देख सकते हैं।

VSCode के भीतर निष्कर्ष देखने के लिए आप [**VSCode एक्सटेंशन**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) का भी उपयोग कर सकते हैं। आपको अभी भी मैन्युअल रूप से डेटाबेस बनाना होगा, लेकिन फिर आप कोई भी फ़ाइलें चुन सकते हैं और `Right Click` -> `CodeQL: Run Queries in Selected Files` पर क्लिक कर सकते हैं।

### [**Snyk**](https://snyk.io/product/snyk-code/)

इसका **इंस्टॉल किया जा सकने वाला मुफ़्त संस्करण** उपलब्ध है। Snyk Code के लिए `snyk code test` का उपयोग करें; `snyk test` इसके बजाय निर्भरताओं को स्कैन करता है।<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>त्वरित शुरुआत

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

VSCode के भीतर निष्कर्ष देखने के लिए आप [**snyk VSCode एक्सटेंशन**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) का भी उपयोग कर सकते हैं।

### <span class="translation-source-anchor" id="insider"></span>[इनसाइडर](https://github.com/insidersec/insider)

यह **ओपन सोर्स** है, लेकिन लगता है कि इसका **रखरखाव नहीं हो रहा**।

#### <span class="translation-source-anchor" id="supported-languages-1"></span>समर्थित भाषाएँ

Java (Maven और Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# और Javascript (Node.js)।

#### <span class="translation-source-anchor" id="quick-start-3"></span>त्वरित शुरुआत

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

**सार्वजनिक रिपॉज़िटरी** के लिए मुफ़्त।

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): [libsast](https://github.com/ajinabraham/libsast) और [semgrep](https://github.com/returntocorp/semgrep) द्वारा संचालित Node.js अनुप्रयोगों के लिए स्थैतिक सुरक्षा कोड स्कैनर (SAST)।

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Retire.js का उद्देश्य ज्ञात कमज़ोरियों वाले JS-लाइब्रेरी संस्करणों के उपयोग का पता लगाने में आपकी मदद करना है।

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): यह Electron-आधारित अनुप्रयोगों में गलत कॉन्फ़िगरेशन और सुरक्षा के विपरीत पैटर्न की पहचान करने वाला एक टूल है।

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit एक ऐसा टूल है जिसे Python कोड में आम सुरक्षा समस्याओं का पता लगाने के लिए बनाया गया है। ऐसा करने के लिए Bandit हर फ़ाइल को प्रोसेस करता है, उससे एक AST बनाता है और AST नोड्स पर उपयुक्त प्लगइन चलाता है। सभी फ़ाइलों को स्कैन करने के बाद Bandit एक रिपोर्ट तैयार करता है।

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety Python निर्भरताओं में ज्ञात सुरक्षा कमज़ोरियों की जाँच करता है और पाई गई कमज़ोरियों के लिए उचित समाधान सुझाता है। Safety को डेवलपर मशीनों, CI/CD पाइपलाइनों और प्रोडक्शन सिस्टम पर चलाया जा सकता है।

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): रखरखाव नहीं हो रहा।

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

असुरक्षित कोड की समीक्षा और दोहराए जा सकने वाले Miri जाँचों के लिए, [Rust की मूल बातें](rust-basics.md#unsafe-code--memory-safety) देखें।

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

| कार्य            | कमांड                                                   |
| --------------- | --------------------------------------------------------- |
| Jar निष्पादित करें     | java -jar \[JAR फ़ाइल]                                          |
| Jar अनज़िप करें       | unzip -d \[आउटपुट डायरेक्टरी] \[jar]                       |
| Jar बनाएँ      | jar -cmf META-INF/MANIFEST.MF \[आउटपुट jar] \*            |
| Base64 SHA256   | नीचे दिए गए कमांड का उपयोग करें                                     |
| साइनिंग हटाएँ  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Jar से हटाएँ | zip -d \[jar] \[हटाने के लिए फ़ाइल]                           |
| क्लास डीकंपाइल करें | procyon -o . \[क्लास का पाथ]                             |
| Jar डीकंपाइल करें   | procyon -jar \[jar] -o \[आउटपुट डायरेक्टरी]                |
| क्लास कंपाइल करें   | javac \[.java फ़ाइल का पाथ]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>जाएँ

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) और [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html)।

### <span class="translation-source-anchor" id="wordpress-plugins"></span>WordPress प्लगइन्स

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>खोज

1. Burp:
   - कंटेंट को क्रॉल करें और खोजें
   - साइटमैप > फ़िल्टर
   - साइटमैप > डोमेन पर राइट-क्लिक करें > एंगेजमेंट टूल्स > स्क्रिप्ट खोजें
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls)]:
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>स्थैतिक विश्लेषण

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS JavaScript कोड को सुंदर बनाने वाला](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- 'Deobfuscate/Unpack' में नीचे बताए गए कुछ टूल भी देखें।

#### Deobfuscate/Unpack

**ध्यान दें**: हो सकता है कि अस्पष्टता पूरी तरह दूर करना संभव न हो।<sup>[[6]](#references)</sup>

1. .map फ़ाइलें खोजें और उनका उपयोग करें:
   - अगर .map फ़ाइलें सामने उपलब्ध हों, तो उनसे आसानी से अस्पष्टता दूर की जा सकती है।
   - आमतौर पर, foo.js.map का मैप foo.js से होता है। उन्हें मैन्युअल रूप से खोजें।
   - उन्हें खोजने के लिए [JS Miner](https://github.com/PortSwigger/js-miner) का उपयोग करें।
   - सुनिश्चित करें कि सक्रिय स्कैन किया जाए।
   - '[सुझाव/नोट्स](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)' पढ़ें
   - मिलने पर, अस्पष्टता दूर करने के लिए [Maximize](https://www.npmjs.com/package/maximize) का उपयोग करें।
   - webpack chunk संरचना, runtime injection, React/Vue/Angular internals और DevTools वर्कफ़्लो के लिए, webpack रिवर्स-इंजीनियरिंग नोट्स और संबंधित JavaScript शोध gists देखें।<sup>[[11]](#references)[[12]](#references)</sup>
2. .map फ़ाइलें न हों, तो JSnice आज़माएँ:
   - संदर्भ: [http://jsnice.org/](http://jsnice.org/) और [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - jsnice.org का उपयोग करते समय, "Nicify JavaScript" बटन के बगल में मौजूद विकल्प बटन पर क्लिक करें और कोड में टिप्पणियों की भरमार कम करने के लिए "Infer types" को अनचेक करें।
     - स्क्रिप्ट से पहले कोई खाली पंक्ति न छोड़ें, क्योंकि इससे अस्पष्टता दूर करने की प्रक्रिया प्रभावित हो सकती है और नतीजे गलत हो सकते हैं।
3. JSNice के कुछ और आधुनिक विकल्पों के लिए, आप निम्नलिखित देख सकते हैं:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > JavaScript decompiler, unpacker और unminify टूलकिट Wakaru आधुनिक फ्रंटएंड के लिए JavaScript decompiler है। यह bundled और transpiled source से मूल कोड वापस लाता है।
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > obfuscator.io को deobfuscate करें, bundled JavaScript को unminify और unpack करें
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > LLM का उपयोग करके JavaScript कोड को unminify करें। मॉडल variable और function के नाम सुझाता है, जबकि Babel समकक्ष कोड को सुरक्षित रखने के लिए संरचनात्मक रूपांतरण करता है।
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > JavaScript variable नामों के minification को उलटने के लिए LLM का उपयोग

4. `console.log()` का उपयोग करें:
   - अंत में return value ढूँढें और उसे `console.log(<packerReturnVariable>);` में बदलें, ताकि deobfuscated JavaScript निष्पादित होने के बजाय प्रिंट हो जाए।
   - फिर, संशोधित (और अब भी obfuscated) js को [https://jsconsole.com/](https://jsconsole.com/) में पेस्ट करें, ताकि deobfuscated js कंसोल में लॉग होता दिखे।
   - अंत में, deobfuscated आउटपुट को [https://prettier.io/playground/](https://prettier.io/playground/) में पेस्ट करें, ताकि विश्लेषण के लिए उसे सुंदर स्वरूप दिया जा सके।
   - **ध्यान दें**: अगर आपको अब भी packed (लेकिन अलग) js दिखाई दे रहा है, तो हो सकता है कि उसे बार-बार pack किया गया हो। यह प्रक्रिया दोहराएँ।

#### <span class="translation-source-anchor" id="tools"></span>टूल

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- डायनेमिक-विश्लेषण की चरण-दर-चरण मार्गदर्शिका: DAST JavaScript Dynamic Analysis।<sup>[[8]](#references)</sup>
- Angular-विशिष्ट समीक्षा की पृष्ठभूमि: संग्रहित “Angular for Pentesters” भाग 1 और 2।<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) कैप्चर किए गए bundle डेटा को decode, decompress और transform करने के लिए उपयोगी है।<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) और उसका source repository JavaScript गुणवत्ता और static जाँच के हल्के विकल्प प्रदान करते हैं।<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Trail of Bits ब्लॉग: हमारी नई Testing Handbook के अध्याय के साथ C और C++ में महारत हासिल करें](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [ट्रेल ऑफ बिट्स परीक्षण पुस्तिका: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit - Windows ANSI में छिपे Transformers का खुलासा](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Visa की भेद्यता के लिए एजेंट-आधारित परीक्षण ढाँचा](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [VVAH आर्किटेक्चर](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – Obfuscated Web App Code को Deobfuscate / Unminify करना (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [एंथ्रोपिक प्रोजेक्ट ग्लासविंग](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST - JavaScript डायनेमिक विश्लेषण](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [nVisium ब्लॉग: Pentesters के लिए Angular – भाग 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisium ब्लॉग: पेंटेस्टर्स के लिए Angular – भाग 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Webpack ऐप्स की रिवर्स इंजीनियरिंग (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – JavaScript से संबंधित अन्य GitHub Gists (खोज)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS JavaScript फ़ॉर्मैटर](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (GitHub रिपॉज़िटरी)](https://github.com/jshint/jshint/)
- [17] [Semgrep: टेंट विश्लेषण का अवलोकन](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: क्विकस्टार्ट](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: स्थिर विश्लेषण और नियम-लेखन शब्दावली](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: कोड परीक्षण](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: परीक्षण](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
