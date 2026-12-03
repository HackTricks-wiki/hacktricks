# <span class="translation-source-anchor" id="wide-source-code-search"></span>Geniş Kapsamlı Kaynak Kod Araması

{{#include ../../banners/hacktricks-training.md}}

Bu sayfanın amacı, **kod aramanıza olanak tanıyan platformları** (literal, regex, sembol duyarlı veya yol kapsamlı) **binlerce/milyonlarca depo genelinde** listelemektir.

Bu şu amaçlarla kullanışlıdır:

- **Sızdırılmış bilgileri arama**
- **Güvenlik açığına yol açan örüntüleri arama**
- **Teknolojileri, dahili ana makineleri, CI/CD'yi ve kod olarak altyapıyı haritalama**
- **Bir şirket/kuruluş adından depolara, dallara ve yüksek sinyal değerine sahip dosyalara geçiş yapma**

- [**Sourcebot**](https://www.sourcebot.dev/): Depolar arasında regex, sembol ve filtreli arama sunan açık kaynaklı/kendi sunucunuzda barındırabileceğiniz kod arama aracı. Ek dalları/etiketleri yapılandırın ve dal kapsamının önemli olduğu durumlarda bunları `rev:` ile sorgulayın.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): Regex, Boole, sembol, depo/dosya/dil, dal/işleme, fark ve işleme mesajı sorgularıyla kod arama.<sup>[[8]](#references)[[10]](#references)</sup> Yapısal arama isteğe bağlıdır; çünkü güncel belgelerde varsayılan olarak devre dışı olduğu ve performans kısıtlamalarına tabi olduğu belirtilir.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): Regex, Boole mantığını ve `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` ve `is:` gibi niteleyicileri destekler.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): Zoekt destekli kod arama; exact ve regex modlarıyla `file:`, `lang:`, `repo:` ve `sym:` gibi filtreler sunar.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) daha kapsamlı bir alternatiftir; kod, yorumlar, işlemeler, birleştirme istekleri ve vikilerde arama yapabilir.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): Boole/regex/yapısal kod aramasının yanı sıra dosya ve sembol getirme özellikleri sunan bir kod zekâsı hizmeti.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): Bir milyon GitHub deposunda içerik, dosya ve yol araması sunan herkese açık kod arama hizmeti.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Kullanışlı arama özellikleri

Bir hata ödülü/kırmızı takım çalışması kapsamında bir kuruluşu denetlerken genellikle en kullanışlı özellikler şunlardır:

- Token biçimlerini, URL şemalarını, tehlikeli işlev adlarını veya çok satırlı parçaları aramak için **regex** desteği.
- **Yol filtreleri** , `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*` gibi yüksek değerli dosyalara doğrudan gitmenizi sağlar; `credentials.*`, `Dockerfile`, `Jenkinsfile` veya `nginx.conf`.
- Uygulama kodunu kod olarak altyapıdan ve işlem hatlarından ayırmak için **dil filtreleri** .
- İşleyicileri, kimlik doğrulama ara yazılımlarını, webhook tüketicilerini, tehlikeli yardımcı işlevleri veya belirli sınıfları/metotları listelemek için **sembol duyarlı arama** .
- Gereksiz sonuçları azaltmak için **Boole işleçleri** : `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Revizyon/diff araması** varsa, her şeyi önce klonlamadan **silinmiş dizeleri** kurtarabilir, **güvenlikle ilgili değişiklikleri** takip edebilir veya **varsayılan olmayan dalları/etiketleri** inceleyebilirsiniz.

## <span class="translation-source-anchor" id="practical-methodology"></span>Uygulamalı yöntem

1. Depoları, sahipleri, yolları ve kod ailelerini hızla belirlemek için **önce dizine eklenmiş platformlarla başlayın** .
2. Yalnızca genel `password`/`secret` dizelerini aramak yerine **yüksek sinyalli konumlara yönelin** .
3. **Yalnızca kimlik bilgilerini değil, saldırı yüzeyini arayın**:
   - CI/CD iş akışları, yeniden kullanılabilir iş akışları, bileşik eylemler ve dağıtım betikleri
   - Dev Containers / Codespaces başlangıç dosyaları ve özel özellikler
   - Terraform/Helm/Kubernetes bildirim dosyaları
   - SSO/OIDC/SAML entegrasyonları
   - Dahili URL'ler, hazırlık ortamı ana makineleri, yönetici panelleri, ileti arac brokers ve geri çağırma uç noktaları
   - Tehlikeli kod yolları (`exec`, şablon işleme, SSRF getiricileri, serileştirme çözümleyicileri, ZIP ayıklama, YAML yükleyicileri vb.)
4. Varsayılan olmayan dallara, tüm geçmişe, daha iyi regex desteğine veya toplu otomasyona ihtiyaç duyduğunuzda **depoyu klonlayıp yerel olarak arama yapın** .
5. Amaç gizli bilgileri önceliklendirmek veya doğrulamak olduğunda **özel tarayıcılara başvurun** (örneğin, aşağıdaki özel sayfaya bakın).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Yüksek sinyalli sorgu fikirleri

Bunlar, GitHub, GitLab, Sourcegraph veya Sourcebot sözdizimine uyarlayabilmeniz için bilerek geniş kapsamlı tutulmuştur:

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Öncelik verilmeye değer, yeni ve yüksek sinyalli dosyalar

- **`.github/workflows/*.yml`**: Ayrıcalıklı `pull_request_target` ve `workflow_run` tetikleyicilerini ve tam commit SHA'leri yerine yalnızca etiketlere/dallara sabitlenmiş üçüncü taraf `uses:` satırlarını inceleyin.<sup>[[3]](#references)</sup> Ayrıca `workflow_call` için arama yapın, `secrets: inherit`, `id-token: write` ve `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** ve **`.devcontainer.json`**: Ortam değerlerini, başlangıç komutlarını, bağlamaları ve ilgili dosyaları bulmak için `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, ve başvurulan Dockerfile'larda/betiklerde arama yapın.<sup>[[4]](#references)</sup>
- **Dev Container Özellikleri** (`devcontainer-feature.json`, `install.sh`): Her iki dosyayı da inceleyin; çünkü bir Özelliğin asgari dosya düzeni meta verileri ve `install.sh` giriş betiğini içerir.<sup>[[14]](#references)</sup>
- **Diğer CI/kontrol düzlemi dosyaları**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Dizine eklenmiş arama yetersiz kaldığında yerel olarak toplu arama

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

Şu durumlarda yerel aramayı kullanın:

- **Varsayılan olmayan dallarda** veya **etiketlerde** ara
- **Git geçmişinde** ara
- **PCRE2/çok satırlı** sorguları daha agresif biçimde çalıştır
- Kullanıcı arayüzü sınırlarına takılmadan çok sayıda depoda toplu inceleme yapın

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Geçmişi, dalları ve farkları açıkça arayın

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Bu, özellikle aradığınız dizenin yalnızca bir **sürüm dalında**, **etikette** veya **silinmiş commit'te** bulunmuş olması durumunda çok işe yarar. Sourcegraph dağıtımınız destekliyorsa, `type:diff` ve `type:commit` aramaları aynı sorun için depoyu klonlamadan ilerlemek adına mükemmel bir seçenektir.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Sık karşılaşılan kör noktalar

- **Yalnızca varsayılan dalı indekslemek** yaygındır. Kod aramasının tüm dalları/etiketleri/geçmişi kapsadığını varsaymayın.
- **Büyük dosyalar, satıcı kodu, oluşturulmuş kod veya arşivler** atlanabilir ya da gürültülü sonuçlara yol açabilir.
- **Yorumlar, sorunlar, PR'lar, gist'ler ve wikiler** genellikle genel kod aramasının kapsamı dışındadır ve platforma özel araçlar gerektirebilir.
- **Codespaces/devcontainer yapılandırmaları dala özel olabilir**. Birden çok `.devcontainer/<variant>/devcontainer.json` yolda bulunabilirler; bu nedenle varsayılan dalın temiz olması, geliştirme ortamının her yerde temiz olduğu anlamına gelmez.<sup>[[4]](#references)</sup>
- **Yeniden kullanılabilir iş akışları/eylemler ve devcontainer özellikleri, görünürdeki dosyanın dışında bulunabilir**. Yalnızca üst düzey iş akışı dosyasını değil, `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` ve `install.sh` yollarını da arayın.
- **Arama söz dizimi platformdan platforma farklılık gösterir**. GitHub Code Search'te çalışan bir arama sorgusunun GitLab, Sourcegraph veya Sourcebot için küçük değişikliklere ihtiyacı olabilir.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Platforma özel dikkat edilmesi gerekenler

- **GitHub Code Search** hızlı keşif için kullanışlıdır, ancak yalnızca **varsayılan dalda** arama yapar. Özellik dallarına, silinmiş gizli bilgilere veya geçmiş koda ihtiyacınız varsa depoyu klonlayıp yerel olarak arayın.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** için **varsayılan dal** kısıtlaması vardır ve yalnızca 1 MB'tan küçük, 20.000'den az trigram içeren dosyaları indeksler.<sup>[[2]](#references)</sup> **Advanced Search** yine de yorumları, commit'leri ve wikileri kapsayabilir.<sup>[[11]](#references)</sup>
- **Sourcebot** varsayılan olarak **varsayılan dalı** indeksler; ancak daha fazla dalı/etiketi indeksleyecek şekilde yapılandırılabilir ve dizini kontrol ediyorsanız bu dallarda `rev:` filtreleriyle arama yapılabilir.<sup>[[7]](#references)</sup>
- **Sourcegraph** regex, sembol, fark ve commit sorgularını destekler; yapısal aramayı yalnızca etkin olduğu yerlerde kullanın ve belgelenmiş performans kısıtlarını dikkate alın.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Bir depoda sızıntı ararken `git log -p` gibi bir komut çalıştırıyorsanız, sır içeren **başka commit'lerin bulunduğu başka dallar** olabileceğini unutmayın!

Özel sır avcılığı, kuruluş genelinde GitHub arama sorguları ve TruffleHog/Gitleaks gibi araçlar için [GitHub'ın sızdırılmış sırlar sayfasına](github-leaked-secrets.md) bakın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [GitHub Code Search söz dizimi](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [GitLab Tam Kod Arama](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [GitHub Actions güvenli kullanım başvuru kaynağı](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Dev Container meta verileri referansı](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [Sourcebot arama API'si](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Sourcebot çoklu dal indeksleme](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Sourcegraph Kod Arama](https://sourcegraph.com/docs/code-search)
- [9] [Sourcegraph Yapısal Arama](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sourcegraph Arama Sorgusu Sözdizimi](https://sourcegraph.com/docs/code-search/queries)
- [11] [GitLab Gelişmiş Arama](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Dev Container Özelliği Yazma](https://containers.dev/guide/author-a-feature)
- [15] [Güvenlik olaylarını inceleme araçları](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
