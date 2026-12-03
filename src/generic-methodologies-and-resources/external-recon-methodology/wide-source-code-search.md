# <span class="translation-source-anchor" id="wide-source-code-search"></span>Wye bronkodesoektog

{{#include ../../banners/hacktricks-training.md}}

Die doel van hierdie bladsy is om **platforms te lys waarmee jy kode kan deursoek** (letterlik, met regex, simboolbewus of beperk tot ’n pad) oor **duisende/miljoene repos**.

Dit is nuttig om:

- **na uitgelekte inligting te soek**
- **na kwesbare patrone te soek**
- **tegnologieë, interne gashere, CI/CD en infrastruktuur-as-kode in kaart te bring**
- **van ’n maatskappy-/organisasienaam af te lei na repos, takke en lêers met sterk seine**

- [**Sourcebot**](https://www.sourcebot.dev/): Oopbron-/selfgehoste kodesoektog met regex-, simbool- en gefiltreerde soektog oor repos. Stel bykomende takke/etikette op en soek daarin met `rev:` wanneer takdekking belangrik is.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): Kodesoektog met regex-, Booleaanse, simbool-, repo-/lêer-/taal-, tak-/commit-, diff-, en commitboodskapsoektogte.<sup>[[8]](#references)[[10]](#references)</sup> Strukturele soektog is opsioneel omdat die huidige dokumentasie beskryf dat dit by verstek gedeaktiveer is en deur werkverrigting beperk word.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): Ondersteun regex, Booleaanse logika en kwalifiseerders soos `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` en `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): Kodesoektog aangedryf deur Zoekt, met presiese en regex-modusse en filters soos `file:`, `lang:`, `repo:` en `sym:`.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) is ’n breër terugvalopsie omdat dit kode, opmerkings, commits, samevoegversoeke en wiki’s kan deursoek.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): Kode-intelligensiediens met Booleaanse/regex/strukturele kodesoektog, plus die opsporing van lêers en simbole.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): Openbare kodesoektog oor ’n miljoen GitHub-repos, met inhouds-, lêer- en padsoektog.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Nuttige soekfunksies

Wanneer jy ’n organisasie in ’n gogobuit-/rooispan-konteks oudit, is die nuttigste funksies gewoonlik:

- **Regex** -ondersteuning om na tokenformate, URL-skemas, gevaarlike funksiename of fragmente oor verskeie reëls te soek.
- **Padfilters** om direk na waardevolle lêers te spring, soos `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` of `nginx.conf`.
- **Taalfilters** om toepassingkode van IaC en pyplyne te skei.
- **Simboolbewuste soektog** om hanteerders, stawing-middelware, webhaakverbruikers, gevaarlike hulpfunksies of spesifieke klasse/metodes te lys.
- **Booleaanse operatore** om geraas te verminder: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Hersiening-/diff-soektog** waar beskikbaar, sodat jy **geskrapte stringe** kan terugvind, **sekuriteitsrelevante veranderinge** kan volg, of **nie-verstekvertakkings/-etikette** kan ondersoek sonder om eers alles te kloon.

## <span class="translation-source-anchor" id="practical-methodology"></span>Praktiese metodologie

1. **Begin met die geïndekseerde platforms** om vinnig bewaarplekke, eienaars, paaie en kodefamilies te identifiseer.
2. **Beweeg van daar na liggings met sterk seine** in plaas daarvan om net na generiese `password`/`secret`-stringe te soek.
3. **Soek na aanvalsvlak, nie net na geloofsbriewe nie**:
   - CI/CD-werkvloeie, herbruikbare werkvloeie, saamgestelde aksies en ontplooiingskripte
   - Dev Containers-/Codespaces-inisialiseringslêers en pasgemaakte kenmerke
   - Terraform-/Helm-/Kubernetes-manifeste
   - SSO-/OIDC-/SAML-integrasies
   - Interne URL's, toetsomgewingsgashere, administrasiepanele, boodskapmakelaars en terugbel-eindpunte
   - Gevaarlike kodepaaie (`exec`, sjabloonweergawe, SSRF-opvragers, deserialiseerders, ZIP-onttrekking, YAML-laaiers, ens.)
4. **Kloon en soek plaaslik** wanneer jy nie-verstekvertakkings, die volledige geskiedenis, beter regex-ondersteuning of massa-outomatisering nodig het.
5. **Skakel oor na toegewyde skandeerders** wanneer die doel is om geheime te triageer of te verifieer (sien byvoorbeeld die toegewyde bladsy hieronder).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Soekidees met sterk seine

Dit is doelbewus breed geformuleer sodat jy dit by GitHub-, GitLab-, Sourcegraph- of Sourcebot-sintaksis kan aanpas:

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

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Nuwe lêers met sterk seine wat voorrang verdien

- **`.github/workflows/*.yml`**: Hersien bevoorregte `pull_request_target`- en `workflow_run`-snellers, asook derdeparty-`uses:`-reëls wat slegs aan etikette/vertakkings vasgemaak is, eerder as aan volledige commit-SHA's.<sup>[[3]](#references)</sup> Soek ook na `workflow_call`, `secrets: inherit`, `id-token: write` en `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** en **`.devcontainer.json`**: Soek na `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, en verwysde Docker-lêers/-skripte om omgewingswaardes, inisialiseringsopdragte, koppelings en verwante lêers te ontdek.<sup>[[4]](#references)</sup>
- **Dev Container-kenmerke** (`devcontainer-feature.json`, `install.sh`): Ondersoek albei lêers, want die minimum uitleg van 'n Feature sluit metadata en 'n `install.sh`-ingangskrip in.<sup>[[14]](#references)</sup>
- **Ander CI-/beheervlaklêers**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Massa-soektog plaaslik wanneer geïndekseerde soektog nie genoeg is nie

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

Gebruik plaaslike soektogte wanneer jy moet:

- Soek **nie-standaardtakke** of **merkers**
- Soek **Git-geskiedenis**
- Voer **PCRE2-/multilyn** -navrae meer aggressief uit
- Triageer baie bewaarplekke in bondels, sonder UI-limiete

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Soek uitdruklik in geskiedenis, takke en verskille

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Dit is veral nuttig wanneer die interessante string slegs in ’n **vrystellingstak**, **merker** of **verwyderde commit** voorgekom het. As jou Sourcegraph-ontplooiing dit ondersteun, is `type:diff`- en `type:commit`-soektogte ’n uitstekende manier om dieselfde probleem aan te pak sonder om die bewaarplek te kloon.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Algemene blinde kolle

- **Indeksering van slegs die verstektak** is algemeen. Moenie aanvaar dat kodesoektog alle takke/merkers/geskiedenis dek nie.
- **Groot lêers, ingesluit kode, gegenereerde kode of argiewe** kan oorgeslaan word of raserige resultate oplewer.
- **Opmerkings, kwessies, PR’s, gists en wiki’s** val dikwels buite die bestek van algemene kodesoektog en kan platformspesifieke nutsmiddels vereis.
- **Codespaces-/devcontainer-konfigurasies kan takspesifiek wees**. Hulle kan in verskeie `.devcontainer/<variant>/devcontainer.json` paaie voorkom, dus beteken ’n skoon verstektak nie dat die ontwikkelingsomgewing oral skoon is nie.<sup>[[4]](#references)</sup>
- **Herbruikbare werkvloeie/-aksies en devcontainer-kenmerke kan buite die voor die hand liggende lêer voorkom**. Soek in `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` en `install.sh`, nie net in die werkvloeilêer op die boonste vlak nie.
- **Soeksintaksis verskil per platform**. ’n Soeknavraag wat in GitHub Code Search werk, kan klein aanpassings vir GitLab, Sourcegraph of Sourcebot vereis.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Platformspesifieke slaggate

- **GitHub Code Search** is nuttig vir vinnige verkenning, maar soek slegs die **verstektak** . As jy kenmerktakke, verwyderde geheime of historiese kode nodig het, kloon die bewaarplek en soek plaaslik daarin.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search** het ’n **verstektak** -beperking en indekseer slegs lêers kleiner as 1 MB met minder as 20 000 trigramme.<sup>[[2]](#references)</sup> **Advanced Search** kan steeds opmerkings, commits en wiki’s dek.<sup>[[11]](#references)</sup>
- **Sourcebot** indekseer by verstek die **verstektak** , maar dit kan ingestel word om bykomende takke/merkers te indekseer en dan met `rev:`-filters deursoek word wanneer jy die indeks beheer.<sup>[[7]](#references)</sup>
- **Sourcegraph** ondersteun regex-, simbool-, verskil- en commit-navrae; gebruik strukturele soektog slegs waar dit geaktiveer is, en hou rekening met die gedokumenteerde prestasielimiete daarvan.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Wanneer jy na lekkasies in ’n bewaarplek soek en iets soos `git log -p` uitvoer, moenie vergeet dat daar dalk **ander takke met ander commits** is wat geheime bevat nie!

Vir doelgerigte soektogte na geheime, GitHub-soeknavrae vir die hele organisasie en nutsmiddels soos TruffleHog/Gitleaks, kyk na [die GitHub-bladsy oor uitgelekte geheime](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [GitHub Code Search-sintaksis](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [GitLab Presiese Kodesoektog](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Verwysing vir veilige gebruik van GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Verwysing vir Dev Container-metadata](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [Sourcebot-soek-API](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Sourcebot-meertak-indeksering](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Sourcegraph-kodesoektog](https://sourcegraph.com/docs/code-search)
- [9] [Sourcegraph-strukturele soektog](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sourcegraph-soeknavraagsintaks](https://sourcegraph.com/docs/code-search/queries)
- [11] [GitLab-gevorderde soektog](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Die skryf van ’n Dev Container-funksie](https://containers.dev/guide/author-a-feature)
- [15] [Ondersoeknutsmiddels vir sekuriteitsvoorvalle](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
