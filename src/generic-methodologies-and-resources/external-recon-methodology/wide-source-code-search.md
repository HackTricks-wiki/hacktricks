# <span class="translation-source-anchor" id="wide-source-code-search"></span>व्यापक स्रोत कोड खोज

{{#include ../../banners/hacktricks-training.md}}

इस पृष्ठ का उद्देश्य **ऐसे प्लेटफ़ॉर्मों की सूची देना है जो आपको कोड खोजने की सुविधा देते हैं** (शाब्दिक, रेगेक्स, सिंबल-जागरूक या पाथ-सीमित खोज) और यह खोज **हज़ारों/लाखों रिपॉज़िटरी** में कर सकते हैं।

यह इन कामों में उपयोगी है:

- **लीक हुई जानकारी खोजना**
- **कमज़ोरियों वाले पैटर्न खोजना**
- **तकनीकों, आंतरिक होस्टों, CI/CD और इन्फ्रास्ट्रक्चर-एज़-कोड का नक्शा बनाना**
- **कंपनी/संगठन के नाम से रिपॉज़िटरी, ब्रांच और अहम संकेत देने वाली फ़ाइलों तक पहुँचना**

- [**Sourcebot**](https://www.sourcebot.dev/): ओपन-सोर्स/स्व-होस्टेड कोड खोज, जिसमें रिपॉज़िटरी में रेगेक्स, सिंबल और फ़िल्टर के आधार पर खोज शामिल है। अतिरिक्त ब्रांच/टैग कॉन्फ़िगर करें और जहाँ ब्रांच कवरेज महत्वपूर्ण हो, उन्हें `rev:` से क्वेरी करें।<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): रेगेक्स, बूलियन, सिंबल, रिपॉज़िटरी/फ़ाइल/भाषा, ब्रांच/कमिट, डिफ़ और कमिट-संदेश क्वेरी के साथ कोड खोज।<sup>[[8]](#references)[[10]](#references)</sup> स्ट्रक्चरल खोज वैकल्पिक है, क्योंकि मौजूदा दस्तावेज़ों के अनुसार यह डिफ़ॉल्ट रूप से बंद है और इसकी प्रदर्शन-क्षमता सीमित है।<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): रेगेक्स, बूलियन लॉजिक और `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:` जैसे क्वालिफ़ायर का समर्थन करता है, साथ ही `content:` और `is:` का भी।<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): Zoekt द्वारा संचालित कोड खोज, जिसमें सटीक और रेगेक्स मोड तथा `file:`, `lang:`, `repo:` और `sym:` जैसे फ़िल्टर हैं।<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) एक व्यापक विकल्प है, क्योंकि इससे कोड, टिप्पणियाँ, कमिट, मर्ज रिक्वेस्ट और विकी खोजे जा सकते हैं।<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): कोड-इंटेलिजेंस सेवा, जिसमें बूलियन/रेगेक्स/स्ट्रक्चरल कोड खोज के साथ फ़ाइल और सिंबल प्राप्त करने की सुविधा है।<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): दस लाख GitHub रिपॉज़िटरी में सार्वजनिक कोड खोज, जिसमें सामग्री, फ़ाइल और पाथ खोज शामिल है।<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>उपयोगी खोज सुविधाएँ

बग बाउंटी/रेड टीम के संदर्भ में किसी संगठन का ऑडिट करते समय, आम तौर पर ये सुविधाएँ सबसे उपयोगी होती हैं:

- टोकन फ़ॉर्मैट, URL स्कीम, जोखिमपूर्ण फ़ंक्शन नाम या कई पंक्तियों वाले अंश खोजने के लिए **रेगेक्स** समर्थन।
- **पाथ फ़िल्टर** , जिनसे सीधे अधिक महत्व वाली फ़ाइलों, जैसे `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` या `nginx.conf` तक पहुँचा जा सकता है।
- ऐप्लिकेशन कोड को IaC और पाइपलाइनों से अलग करने के लिए **भाषा फ़िल्टर**।
- हैंडलर, ऑथ मिडलवेयर, वेबहुक उपभोक्ता, जोखिमपूर्ण हेल्पर फ़ंक्शन या विशिष्ट क्लास/मेथड की सूची बनाने के लिए **सिंबल-जागरूक खोज**।
- अनावश्यक परिणाम कम करने के लिए **बूलियन ऑपरेटर** : `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`।
- **संशोधन/डिफ़ खोज** उपलब्ध होने पर, ताकि आप सब कुछ पहले क्लोन किए बिना **हटाई गई स्ट्रिंग्स** वापस पा सकें, **सुरक्षा-संबंधी बदलावों** पर नज़र रख सकें, या **गैर-डिफ़ॉल्ट ब्रांच/टैग** का निरीक्षण कर सकें।

## <span class="translation-source-anchor" id="practical-methodology"></span>व्यावहारिक कार्यप्रणाली

1. **अनुक्रमित प्लेटफ़ॉर्म से शुरुआत करें** ताकि रिपॉज़िटरी, मालिकों, पथों और कोड परिवारों की तुरंत पहचान की जा सके।
2. **सिर्फ़ सामान्य `password`/`secret` स्ट्रिंग खोजने के बजाय, उच्च-संकेत वाले स्थानों पर जाएँ**।
3. **केवल क्रेडेंशियल नहीं, बल्कि अटैक सरफ़ेस खोजें**:
   - CI/CD वर्कफ़्लो, पुनः इस्तेमाल किए जा सकने वाले वर्कफ़्लो, कंपोज़िट ऐक्शन और डिप्लॉयमेंट स्क्रिप्ट
   - Dev Containers / Codespaces की बूटस्ट्रैप फ़ाइलें और कस्टम फ़ीचर
   - Terraform/Helm/Kubernetes मेनिफ़ेस्ट
   - SSO/OIDC/SAML इंटीग्रेशन
   - आंतरिक URL, स्टेजिंग होस्ट, एडमिन पैनल, मैसेज ब्रोकर और कॉलबैक एंडपॉइंट
   - खतरनाक कोड पथ (`exec`, टेम्पलेट रेंडरिंग, SSRF फ़ेचर, डीसीरियलाइज़र, ZIP निष्कर्षण, YAML लोडर आदि)
4. **जब गैर-डिफ़ॉल्ट ब्रांच, पूरा इतिहास, बेहतर रेगेक्स सपोर्ट या बल्क ऑटोमेशन की ज़रूरत हो, तो क्लोन करके स्थानीय रूप से खोजें**।
5. **जब लक्ष्य सीक्रेट्स की छँटाई या पुष्टि करना हो, तो विशिष्ट स्कैनर का उपयोग करें** (उदाहरण के लिए, नीचे दिया गया विशिष्ट पेज देखें)।

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>उच्च-संकेत वाले क्वेरी विचार

ये जानबूझकर व्यापक रखे गए हैं, ताकि आप इन्हें GitHub, GitLab, Sourcegraph या Sourcebot के सिंटैक्स के अनुसार ढाल सकें:

```text
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "ACTIONS_STEP_DEBUG")
org:target (path:terraform OR path:helm OR language:HCL OR language:YAML) ("role_arn" OR "assume_role" OR "client_secret" OR "access_key")
org:target ("BEGIN PRIVATE KEY" OR "ghp_" OR "github_pat_" OR "AIza" OR "xoxb-")
org:target (path:.env OR path:values.yaml OR path:application-prod OR path:credentials)
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "workflow_call" OR "secrets: inherit" OR "id-token: write" OR "self-hosted")
org:target path:.github/workflows ("uses:" AND NOT /@[0-9a-f]{40}/)
org:target (path:.devcontainer OR path:devcontainer.json) ("remoteEnv" OR "containerEnv" OR "initializeCommand" OR "postCreateCommand" OR "mounts")
org:target ("devcontainer-feature.json" OR "install.sh") ("curl " OR "wget " OR "docker.sock" OR "sudo ")
org:target ("internal" OR "corp" OR "staging") ("https://" OR "ssh://") NOT path:test
```

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>प्राथमिकता देने योग्य नए उच्च-संकेत वाली फ़ाइलें

- **`.github/workflows/*.yml`**: विशेषाधिकार प्राप्त `pull_request_target` और `workflow_run` ट्रिगर की समीक्षा करें, साथ ही ऐसे तृतीय-पक्ष `uses:` निर्देशों की भी, जो पूर्ण कमिट SHA के बजाय केवल टैग/ब्रांच पर पिन किए गए हों।<sup>[[3]](#references)</sup> इसके अलावा `workflow_call`, `secrets: inherit`, `id-token: write` और `runs-on: self-hosted` खोजें।
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** और **`.devcontainer.json`**: `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts` खोजें, और वातावरण के मान, बूटस्ट्रैप कमांड, माउंट और संबंधित फ़ाइलें खोजने के लिए संदर्भित Dockerfile/स्क्रिप्ट देखें।<sup>[[4]](#references)</sup>
- **Dev Container फ़ीचर** (`devcontainer-feature.json`, `install.sh`): दोनों फ़ाइलों का निरीक्षण करें, क्योंकि फ़ीचर के न्यूनतम लेआउट में मेटाडेटा और `install.sh` एंट्रीपॉइंट स्क्रिप्ट शामिल होती है।<sup>[[14]](#references)</sup>
- **अन्य CI/कंट्रोल-प्लेन फ़ाइलें**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>जब अनुक्रमित खोज पर्याप्त न हो, तो स्थानीय स्तर पर व्यापक खोज

```bash
gh repo list TARGET_ORG --limit 1000 --json nameWithOwner,sshUrl \
| jq -r '.[].sshUrl' \
| while read -r repo; do
    dst="repos/$(basename "$repo" .git)"
    git clone --depth 1 "$repo" "$dst" 2>/dev/null || true
  done

rg -n --pcre2 \
  -g '!{.git,node_modules,vendor,dist,build,coverage}' \
  '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|AIza[0-9A-Za-z\-_]{35}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)' \
  repos/
```

स्थानीय खोज का उपयोग तब करें जब आपको:

- **गैर-डिफ़ॉल्ट ब्रांच** या **टैग** खोजें
- **Git इतिहास** खोजें
- **PCRE2/मल्टीलाइन** क्वेरी ज़्यादा आक्रामक तरीके से चलाएँ
- UI की सीमाओं के बिना कई रिपॉज़िटरी का बैच में विश्लेषण करें

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>इतिहास, ब्रांच और डिफ़ खोजें

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

यह तब विशेष रूप से उपयोगी है, जब दिलचस्प स्ट्रिंग केवल **रिलीज़ ब्रांच**, **टैग** या **हटाए गए कमिट** में मौजूद थी। यदि आपका Sourcegraph डिप्लॉयमेंट इसका समर्थन करता है, तो `type:diff` और `type:commit` खोजें उसी समस्या के लिए क्लोन किए बिना खोज करने का एक बेहतरीन विकल्प हैं।<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>आम तौर पर छूट जाने वाली चीज़ें

- **केवल डिफ़ॉल्ट ब्रांच को इंडेक्स करना** आम है। यह न मानें कि कोड खोज में सभी ब्रांच/टैग/इतिहास शामिल हैं।
- **बड़ी फ़ाइलें, वेंडर किया गया कोड, जनरेट किया गया कोड या आर्काइव** छोड़े जा सकते हैं या उनसे बहुत शोर मिल सकता है।
- **टिप्पणियाँ, इश्यू, PR, गिस्ट और विकी** अक्सर सामान्य कोड खोज के दायरे से बाहर होते हैं और इनके लिए प्लेटफ़ॉर्म-विशिष्ट टूल की ज़रूरत पड़ सकती है।
- **Codespaces / devcontainer कॉन्फ़िगरेशन किसी खास ब्रांच के लिए हो सकते हैं**। वे कई `.devcontainer/<variant>/devcontainer.json` पाथ पर हो सकते हैं, इसलिए डिफ़ॉल्ट ब्रांच साफ़ होने का मतलब यह नहीं कि हर जगह डेवलपमेंट एनवायरनमेंट भी साफ़ है।<sup>[[4]](#references)</sup>
- **दोबारा इस्तेमाल किए जा सकने वाले वर्कफ़्लो/ऐक्शन और devcontainer फ़ीचर स्पष्ट दिखने वाली फ़ाइल के बाहर हो सकते हैं**। केवल शीर्ष-स्तर की वर्कफ़्लो फ़ाइल ही नहीं, बल्कि `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` और `install.sh` भी खोजें।
- **खोज का सिंटैक्स हर प्लेटफ़ॉर्म पर अलग होता है**। GitHub Code Search में काम करने वाली डॉर्क को GitLab, Sourcegraph या Sourcebot के लिए थोड़ा बदलना पड़ सकता है।

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>प्लेटफ़ॉर्म-विशिष्ट सावधानियाँ

- **GitHub Code Search** तेज़ी से शुरुआती पड़ताल करने के लिए उपयोगी है, लेकिन यह केवल **डिफ़ॉल्ट ब्रांच** खोजता है। फ़ीचर ब्रांच, हटाए गए सीक्रेट या पुराने कोड चाहिए हों, तो रिपॉज़िटरी क्लोन करके उसे स्थानीय रूप से खोजें।<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** की एक **डिफ़ॉल्ट-ब्रांच** सीमा है और यह केवल 1 MB से छोटी तथा 20,000 से कम ट्रिग्राम वाली फ़ाइलों को इंडेक्स करता है।<sup>[[2]](#references)</sup> **Advanced Search** फिर भी टिप्पणियों, कमिट और विकी को खोज सकता है।<sup>[[11]](#references)</sup>
- **Sourcebot** डिफ़ॉल्ट रूप से **डिफ़ॉल्ट ब्रांच** को इंडेक्स करता है, लेकिन जब इंडेक्स पर आपका नियंत्रण हो, तो इसे अतिरिक्त ब्रांच/टैग इंडेक्स करने के लिए कॉन्फ़िगर किया जा सकता है और फिर `rev:` फ़िल्टर से खोजा जा सकता है।<sup>[[7]](#references)</sup>
- **Sourcegraph** रेगेक्स, सिंबल, डिफ़ और कमिट क्वेरी का समर्थन करता है; स्ट्रक्चरल सर्च का उपयोग केवल वहाँ करें जहाँ यह सक्षम हो, और इसकी दस्तावेज़ित प्रदर्शन सीमाओं का ध्यान रखें।<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> जब आप किसी रिपो में लीक खोजें और `git log -p` जैसा कुछ चलाएँ, तो यह न भूलें कि अन्य कमिट वाली **दूसरी ब्रांचों** में भी सीक्रेट हो सकते हैं!

समर्पित सीक्रेट खोज, पूरे संगठन के GitHub डॉर्क और TruffleHog/Gitleaks जैसे टूल के लिए [GitHub लीक हुए सीक्रेट का पेज](github-leaked-secrets.md) देखें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [GitHub Code Search का सिंटैक्स](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [GitLab की सटीक कोड खोज](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [GitHub Actions के सुरक्षित उपयोग का संदर्भ](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Dev Container मेटाडेटा संदर्भ](https://containers.dev/implementors/json_reference/)
- [5] [सोर्सबॉट](https://www.sourcebot.dev/)
- [6] [Sourcebot खोज API](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Sourcebot बहु-शाखा अनुक्रमण](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Sourcegraph कोड खोज](https://sourcegraph.com/docs/code-search)
- [9] [Sourcegraph संरचनात्मक खोज](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sourcegraph खोज क्वेरी सिंटैक्स](https://sourcegraph.com/docs/code-search/queries)
- [11] [GitLab उन्नत खोज](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [सर्चकोड](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Dev Container फ़ीचर बनाना](https://containers.dev/guide/author-a-feature)
- [15] [सुरक्षा घटनाओं के लिए जाँच उपकरण](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
