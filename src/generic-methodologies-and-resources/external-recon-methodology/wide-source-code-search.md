# <span class="translation-source-anchor" id="wide-source-code-search"></span>Utafutaji wa Msimbo Chanzo kwa Upana

{{#include ../../banners/hacktricks-training.md}}

Lengo la ukurasa huu ni kuorodhesha **majukwaa yanayokuwezesha kutafuta msimbo** (kwa maandishi halisi, regex, alama, au njia maalum) katika **maelfu/mamilioni ya hazina za msimbo**.

Hii ni muhimu kwa:

- **Kutafuta taarifa zilizovuja**
- **Kutafuta mifumo iliyo hatarini**
- **Kuchora ramani ya teknolojia, seva za ndani, CI/CD, na miundombinu kama msimbo**
- **Kutoka kwenye jina la kampuni/shirika hadi kwenye hazina za msimbo, matawi, na faili zenye taarifa muhimu**

- [**Sourcebot**](https://www.sourcebot.dev/): Zana huria/inayopangishwa binafsi ya kutafuta msimbo kwa regex, alama, na vichujio katika hazina za msimbo. Sanidi matawi/lebo za ziada na utafute ndani yake kwa kutumia `rev:` inapohitajika kufunika matawi yote.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): Utafutaji wa msimbo kwa regex, mantiki ya Boolean, alama, hazina/faili/lugha, tawi/commit, tofauti za msimbo, na utafutaji wa ujumbe wa commit.<sup>[[8]](#references)[[10]](#references)</sup> Utafutaji wa kimuundo ni wa hiari kwa sababu nyaraka za sasa zinaeleza kuwa umezimwa kwa chaguomsingi na utendaji wake una vikwazo.<sup>[[9]](#references)</sup>
- [**Utafutaji wa Msimbo wa GitHub**](https://github.com/search): Unaunga mkono regex, mantiki ya Boolean na viainishi kama vile `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` na `is:`.<sup>[[1]](#references)</sup>
- [**Utafutaji Sahihi wa Msimbo wa GitLab**](https://docs.gitlab.com/user/search/exact_code_search/): Utafutaji wa msimbo unaotumia Zoekt, wenye hali za utafutaji sahihi na regex na vichujio kama vile `file:`, `lang:`, `repo:` na `sym:`.<sup>[[2]](#references)</sup>
  - [**Utafutaji wa Kina wa GitLab**](https://docs.gitlab.com/user/search/advanced_search/) ni mbadala mpana zaidi kwa sababu unaweza kutafuta msimbo, maoni, commit, maombi ya kuunganisha na wiki.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): Huduma ya akili ya msimbo yenye utafutaji wa msimbo kwa mantiki ya Boolean/regex/kimuundo, pamoja na upataji wa faili na alama.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): Utafutaji wa msimbo wa umma katika hazina milioni moja za GitHub, unaotafuta maudhui, faili na njia.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Uwezo muhimu wa utafutaji

Wakati wa kukagua shirika katika muktadha wa zawadi kwa kutafuta hitilafu/usimamizi wa timu nyekundu, uwezo unaofaa zaidi kwa kawaida ni:

- Usaidizi wa **regex** ili kutafuta miundo ya tokeni, mifumo ya URL, majina ya vitendaji hatari au vipande vya mistari mingi.
- **Vichujio vya njia** ili kuelekea moja kwa moja kwenye faili zenye thamani kubwa kama vile `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile`, au `nginx.conf`.
- **Vichujio vya lugha** ili kutenganisha msimbo wa programu na miundombinu kama msimbo pamoja na mabomba ya CI/CD.
- **Utafutaji unaotambua alama** ili kuorodhesha vidhibiti, programu za kati za uthibitishaji, vichakataji vya webhook, vitendaji saidizi hatari au madarasa/mbinu mahususi.
- **Viendeshaji vya Boolean** ili kupunguza matokeo yasiyohusika: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Tafuta marekebisho/tofauti** inapowezekana, ili uweze kurejesha **mifuatano iliyofutwa**, kufuatilia **mabadiliko yanayohusu usalama**, au kukagua **matawi/lebo zisizo chaguomsingi** bila kwanza kuiga hazina yote.

## <span class="translation-source-anchor" id="practical-methodology"></span>Mbinu za vitendo

1. **Anza na mifumo iliyoorodheshwa** ili utambue haraka hazina, wamiliki, njia na familia za msimbo.
2. **Elekeza utafutaji kwenye maeneo yenye ishara nyingi** badala ya kutafuta tu mifuatano ya jumla kama `password`/`secret`.
3. **Tafuta sehemu zinazoweza kushambuliwa, si vitambulisho pekee**:
   - Mtiririko wa kazi wa CI/CD, mtiririko wa kazi unaoweza kutumiwa tena, vitendo mchanganyiko na hati za uwekaji
   - Faili za uanzishaji za Dev Containers / Codespaces na vipengele maalum
   - Manifesti za Terraform/Helm/Kubernetes
   - Miunganisho ya SSO/OIDC/SAML
   - URL za ndani, seva pangishi za majaribio, paneli za msimamizi, madalali wa ujumbe na sehemu za mwisho za kurudisha matokeo
   - Njia hatari za msimbo (`exec`, uwasilishaji wa violezo, vipakuzi vya SSRF, deserializers, uchimbaji wa ZIP, vipakiaji vya YAML, n.k.)
4. **Igiza hazina na utafute ndani ya kompyuta** unapohitaji matawi yasiyo chaguomsingi, historia kamili, usaidizi bora wa regex au uwekaji otomatiki wa kundi.
5. **Hamishia kazi kwa vichanganuzi maalumu** lengo linapokuwa kupanga au kuthibitisha siri (kwa mfano, tazama ukurasa maalumu hapa chini).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Mawazo ya hoja za utafutaji zenye ishara nyingi

Hizi zimekusudiwa kuwa pana ili uweze kuzirekebisha kulingana na sintaksia ya GitHub, GitLab, Sourcegraph au Sourcebot:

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Faili mpya zaidi zenye ishara nyingi zinazofaa kupewa kipaumbele

- **`.github/workflows/*.yml`**: Kagua vichochezi vyenye ruhusa za juu vya `pull_request_target` na `workflow_run` pamoja na mistari ya `uses:` ya wahusika wengine iliyofungwa kwenye lebo/matawi pekee badala ya SHA kamili za commit.<sup>[[3]](#references)</sup> Pia tafuta `workflow_call`, `secrets: inherit`, `id-token: write`, na `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`**, na **`.devcontainer.json`**: Tafuta `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, na Dockerfile/hati zilizorejelewa ili kugundua thamani za mazingira, amri za uanzishaji, sehemu zilizopachikwa na faili zinazohusiana.<sup>[[4]](#references)</sup>
- **Vipengele vya Dev Container** (`devcontainer-feature.json`, `install.sh`): Kagua faili zote mbili kwa sababu muundo wa chini kabisa wa Kipengele unajumuisha metadata na hati ya sehemu ya kuingilia ya `install.sh`.<sup>[[14]](#references)</sup>
- **Faili nyingine za CI/udhibiti wa mfumo**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Utafutaji mkubwa wa ndani pale utafutaji wa faharasa hautoshi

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

Tumia utafutaji wa ndani unapohitaji:

- Tafuta **matawi yasiyo chaguomsingi** au **lebo**
- Tafuta **historia ya git**
- Endesha maswali ya **PCRE2/mistari mingi** kwa ukali zaidi
- Chunguza hazina nyingi kwa makundi bila vikwazo vya UI

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Tafuta historia, matawi na tofauti za msimbo moja kwa moja

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Hili ni muhimu hasa pale ambapo mfuatano unaotafutwa ulipatikana tu katika **tawi la toleo**, **lebo** au **commit iliyofutwa**. Ikiwa usakinishaji wako wa Sourcegraph unaitumia, utafutaji wa `type:diff` na `type:commit` ni njia bora ya kuchunguza tatizo hilo hilo bila kunakili hazina.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Maeneo yanayoweza kukosekana kwa urahisi

- **Kuorodhesha tawi chaguomsingi pekee** ni jambo la kawaida. Usidhani kuwa utafutaji wa msimbo unajumuisha matawi/lebo/historia zote.
- **Faili kubwa, msimbo uliowekwa pamoja na hazina, msimbo uliotengenezwa kiotomatiki au hifadhi za kumbukumbu** zinaweza kurukwa au kutoa kelele nyingi.
- **Maoni, masuala, PR, gist na wiki** mara nyingi havijumuishwi katika utafutaji wa jumla wa msimbo na vinaweza kuhitaji zana mahususi za jukwaa.
- **Sanidi za Codespaces/devcontainer zinaweza kutofautiana kulingana na tawi**. Zinaweza kuwa katika njia kadhaa za `.devcontainer/<variant>/devcontainer.json`, kwa hiyo tawi chaguomsingi lililo safi halimaanishi kuwa mazingira ya uendelezaji ni safi kila mahali.<sup>[[4]](#references)</sup>
- **Mitiririko/vitendo vinavyoweza kutumika tena na vipengele vya devcontainer vinaweza kuwa nje ya faili inayoonekana dhahiri**. Tafuta `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` na `install.sh`, si faili ya mtiririko ya kiwango cha juu pekee.
- **Sintaksia ya utafutaji hutofautiana kulingana na jukwaa**. Dork inayofanya kazi katika GitHub Code Search inaweza kuhitaji marekebisho madogo kwa GitLab, Sourcegraph au Sourcebot.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Mambo ya kuzingatia kwa kila jukwaa

- **GitHub Code Search** ni muhimu kwa uchunguzi wa haraka, lakini hutafuta **tawi chaguomsingi** pekee. Ikiwa unahitaji matawi ya vipengele, siri zilizofutwa au msimbo wa zamani, nakili hazina na utafute ndani yake kwenye kompyuta yako.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** ina kizuizi cha **tawi chaguomsingi** na huorodhesha tu faili ndogo kuliko MB 1 zenye trigramu zisizozidi 20,000.<sup>[[2]](#references)</sup> **Advanced Search** bado inaweza kujumuisha maoni, commit na wiki.<sup>[[11]](#references)</sup>
- **Sourcebot** huorodhesha **tawi chaguomsingi** kwa chaguomsingi, lakini inaweza kusanidiwa kuorodhesha matawi/lebo za ziada, kisha kutafutwa kwa kutumia vichujio vya `rev:` ikiwa unadhibiti faharasa hiyo.<sup>[[7]](#references)</sup>
- **Sourcegraph** inasaidia maswali ya regex, alama, tofauti za msimbo na commit; tumia utafutaji wa kimuundo pale tu unapowezeshwa, na zingatia mipaka yake ya utendaji iliyoandikwa.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Unapotafuta uvujaji katika hazina na kuendesha kitu kama `git log -p`, usisahau kuwa kunaweza kuwa na **matawi mengine yenye commit nyingine** zilizo na siri!

Kwa ajili ya kutafuta siri mahsusi, dork za GitHub katika shirika zima na zana kama TruffleHog/Gitleaks, angalia [ukurasa wa GitHub wa siri zilizovuja](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Sintaksia ya GitHub Code Search](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [Utafutaji Halisi wa Msimbo wa GitLab](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Mwongozo wa matumizi salama ya GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Marejeo ya metadata ya Dev Container](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [API ya utafutaji ya Sourcebot](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Uorodheshaji wa matawi mengi wa Sourcebot](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Utafutaji wa msimbo wa Sourcegraph](https://sourcegraph.com/docs/code-search)
- [9] [Utafutaji wa kimuundo wa Sourcegraph](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sintaksia ya hoja za utafutaji ya Sourcegraph](https://sourcegraph.com/docs/code-search/queries)
- [11] [Utafutaji wa kina wa GitLab](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Kuandika kipengele cha Dev Container](https://containers.dev/guide/author-a-feature)
- [15] [Zana za kuchunguza matukio ya usalama](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
