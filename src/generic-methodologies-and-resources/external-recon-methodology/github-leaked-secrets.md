# <span class="translation-source-anchor" id="github-dorks--leaks"></span>Dork e fughe di dati su GitHub

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="tools-to-find-secrets-in-git-repos-and-file-system"></span>Strumenti per trovare segreti nei repository Git e nei file system

- [TruffleHog](https://github.com/dxa4481/truffleHog)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [Nosey Parker](https://github.com/praetorian-inc/noseyparker) (archiviato; sostituito da [Titus](https://github.com/praetorian-inc/titus))
- [ggshield](https://github.com/GitGuardian/ggshield)
- [RExpository](https://github.com/JaimePolop/RExpository)
- [detect-secrets](https://github.com/Yelp/detect-secrets)
- [gitGraber](https://github.com/hisxo/gitGraber)
- [shhgit](https://github.com/eth0izzle/shhgit) (non più mantenuto)
- [github-dorks](https://github.com/techgaun/github-dorks)
- [gitrob](https://github.com/michenriksen/gitrob) (archiviato)
- [git-all-secrets](https://github.com/anshumanbh/git-all-secrets) (archiviato)
- [git-secrets](https://github.com/awslabs/git-secrets)
- [gittyleaks](https://github.com/kootenpv/gittyleaks)
- [GitDorker](https://github.com/obheda12/GitDorker)

> Note
> - TruffleHog v3 può verificare in tempo reale molte credenziali e analizzare organizzazioni GitHub, issue/PR, gist e wiki. Esempio: `trufflehog github --org <ORG> --results=verified`.<sup>[[2]](#references)[[13]](#references)</sup>
> - Gitleaks analizza repository Git, directory e archivi. Usa `gitleaks git -v --log-opts="--all" <repo>` per la cronologia, `gitleaks dir -v <path>` per le directory e `--max-archive-depth 1` per esaminare gli archivi.<sup>[[6]](#references)</sup>
> - Nosey Parker è archiviato e sostituito da Titus. Le installazioni esistenti supportano ancora `noseyparker scan --datastore np.db <path|repo>` seguito da `noseyparker report --datastore np.db`.<sup>[[7]](#references)[[8]](#references)</sup>
> - ggshield (CLI di GitGuardian) analizza file, repository e immagini Docker e si integra con flussi di lavoro locali o CI: `ggshield secret scan repo <path-or-url>`.<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="where-secrets-commonly-leak-in-github"></span>Dove si verificano comunemente fughe di segreti su GitHub

- GitHub Code Search indicizza solo il branch predefinito; esamina direttamente i branch non predefiniti oppure clonali.<sup>[[4]](#references)</sup>
- Cronologia completa di Git e altri branch/tag (clona e analizza con gitleaks/trufflehog; la ricerca di GitHub copre solo i contenuti indicizzati).<sup>[[4]](#references)[[6]](#references)</sup>
- Problemi, richieste pull, commenti e descrizioni (il codice sorgente di TruffleHog su GitHub supporta queste funzionalità tramite flag come `--issue-comments` e `--pr-comments`).<sup>[[2]](#references)</sup>
- Log e artefatti dei workflow di Actions (l’accesso in lettura consente di visualizzarli o scaricarli e la redazione dei segreti non è garantita).<sup>[[11]](#references)[[12]](#references)</sup>
- Wiki e risorse delle release.
- Gist (esegui ricerche con strumenti o tramite l’interfaccia; alcuni strumenti possono includere i Gist).<sup>[[2]](#references)[[13]](#references)</sup>

> Aspetti da tenere presenti
> - L’interfaccia di ricerca del codice di GitHub supporta le espressioni regolari, mentre il percorso REST/API (incluso `gh search code`) usa il motore legacy e non espone funzionalità per le espressioni regolari. Per le query con espressioni regolari, preferisci l’interfaccia.<sup>[[3]](#references)[[5]](#references)</sup>
> - La ricerca di GitHub esclude i file che superano il limite di dimensione documentato e non è esaustiva. Per un controllo approfondito, clona i repository ed esegui la scansione in locale con uno scanner di segreti.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="programmatic-org-wide-scanning"></span>Scansione programmatica a livello di organizzazione

- TruffleHog (codice sorgente GitHub).<sup>[[2]](#references)[[13]](#references)</sup>
```bash
export GITHUB_TOKEN=<token>
trufflehog github --org Target --results=verified \
  --include-wikis --issue-comments --pr-comments --gist-comments
```
- Usa Gitleaks su tutti i repository dell’organizzazione (clona in modalità shallow ed esegui la scansione con `gitleaks dir`).<sup>[[6]](#references)</sup>
```bash
gh repo list Target --limit 1000 --json nameWithOwner,url \
| jq -r '.[].url' | while read -r r; do
  tmp=$(mktemp -d); git clone --depth 1 "$r" "$tmp" && \
  gitleaks dir -v "$tmp" || true; rm -rf "$tmp";
done
```
- Nosey Parker su un checkout monolitico (per le installazioni esistenti).<sup>[[7]](#references)</sup>
```bash
# after cloning many repos beneath ./org
noseyparker scan --datastore np.db org/ && noseyparker report --datastore np.db
```
- Scansioni rapide con ggshield.<sup>[[9]](#references)</sup>
```bash
# current working tree
ggshield secret scan path -r .
# full git history of a repo
ggshield secret scan repo <path-or-url>
```

> Suggerimento: per la cronologia Git, preferisci gli scanner che analizzano `git log -p --all` per individuare i segreti rimossi.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="pull-request-refs-and-gist-revision-history"></span>Riferimenti delle richieste pull e cronologia delle revisioni dei Gist

I cloni normali non recuperano i riferimenti `refs/pull/<number>/head` di GitHub, quindi `git log --all` non mostra i commit raggiungibili solo tramite questi riferimenti, finché non li recuperi.<sup>[[14]](#references)[[17]](#references)</sup> I riferimenti delle richieste pull possono esporre commit non uniti anche dopo che un collaboratore ha eliminato il proprio fork.<sup>[[15]](#references)</sup> La sola riscrittura della cronologia dei branch può lasciare commit sensibili raggiungibili tramite i riferimenti delle richieste pull.<sup>[[16]](#references)</sup>

In un clone completo, recupera la head di una richiesta pull selezionata prima della scansione oppure usa la refspec jolly per tutte le head delle richieste pull annunciate, se il download aggiuntivo è giustificato.<sup>[[17]](#references)[[18]](#references)</sup> Gitleaks analizza le patch dei commit locali con `git log -p`, quindi eseguilo di nuovo dopo aver recuperato i riferimenti.<sup>[[6]](#references)</sup>

```bash
git fetch origin 'refs/pull/123/head:refs/remotes/origin/pr/123'
# Or fetch every advertised PR head:
git fetch origin '+refs/pull/*/head:refs/remotes/origin/pr/*'
gitleaks git -v --log-opts="--all" .
```

Anche un Gist ha una cronologia Git, quindi controllare solo i file attuali può far sfuggire una credenziale rimossa in una revisione successiva.<sup>[[19]](#references)</sup> Per un Gist pubblico incluso nell’ambito, clona il suo repository Git ed esegui la scansione delle revisioni.<sup>[[19]](#references)[[6]](#references)</sup>

```bash
git clone https://gist.github.com/GIST_ID.git
gitleaks git -v --log-opts="--all" GIST_ID
```

### <span class="translation-source-anchor" id="updated-dorks-for-modern-tokens"></span>Dork aggiornati per i token moderni

- Token GitHub: `ghp_` `gho_` `ghu_` `ghs_` `ghr_` `github_pat_`.<sup>[[10]](#references)</sup>
- Token Slack: `xoxb-` `xoxp-` `xoxa-` `xoxs-` `xoxc-` `xoxe-`
- Cloud e generali:
  - `AWS_ACCESS_KEY_ID` `AWS_SECRET_ACCESS_KEY` `aws_session_token`
  - `GOOGLE_API_KEY` `AZURE_TENANT_ID` `AZURE_CLIENT_SECRET`
  - `OPENAI_API_KEY` `ANTHROPIC_API_KEY`

### <span class="translation-source-anchor" id="dorks"></span>**Dork**

```bash
".mlab.com password"
"access_key"
"access_token"
"amazonaws"
"api.googlemaps AIza"
"api_key"
"api_secret"
"apidocs"
"apikey"
"apiSecret"
"app_key"
"app_secret"
"appkey"
"appkeysecret"
"application_key"
"appsecret"
"appspot"
"auth"
"auth_token"
"authorizationToken"
"aws_access"
"aws_access_key_id"
"aws_key"
"aws_secret"
"aws_token"
"AWSSecretKey"
"bashrc password"
"bucket_password"
"client_secret"
"cloudfront"
"codecov_token"
"config"
"conn.login"
"connectionstring"
"consumer_key"
"credentials"
"database_password"
"db_password"
"db_username"
"dbpasswd"
"dbpassword"
"dbuser"
"dot-files"
"dotfiles"
"encryption_key"
"fabricApiSecret"
"fb_secret"
"firebase"
"ftp"
"gh_token"
"github_key"
"github_token"
"gitlab"
"gmail_password"
"gmail_username"
"herokuapp"
"internal"
"irc_pass"
"JEKYLL_GITHUB_TOKEN"
"key"
"keyPassword"
"ldap_password"
"ldap_username"
"login"
"mailchimp"
"mailgun"
"master_key"
"mydotfiles"
"mysql"
"node_env"
"npmrc _auth"
"oauth_token"
"pass"
"passwd"
"password"
"passwords"
"pem private"
"preprod"
"private_key"
"prod"
"pwd"
"pwds"
"rds.amazonaws.com password"
"redis_password"
"root_password"
"secret"
"secret.password"
"secret_access_key"
"secret_key"
"secret_token"
"secrets"
"secure"
"security_credentials"
"send.keys"
"send_keys"
"sendkeys"
"SF_USERNAME salesforce"
"sf_username"
"site.com" FIREBASE_API_JSON=
"site.com" vim_settings.xml
"slack_api"
"slack_token"
"sql_password"
"ssh"
"ssh2_auth_password"
"sshpass"
"staging"
"stg"
"storePassword"
"stripe"
"swagger"
"testuser"
"token"
"x-api-key"
"xoxb "
"xoxp"
[WFClient] Password= extension:ica
extension:avastlic "support.avast.com"
extension:bat
extension:cfg
extension:env
extension:exs
extension:ini
extension:json api.forecast.io
extension:json googleusercontent client_secret
extension:json mongolab.com
extension:pem
extension:pem private
extension:ppk
extension:ppk private
extension:properties
extension:sh
extension:sls
extension:sql
extension:sql mysql dump
extension:sql mysql dump password
extension:yaml mongolab.com
extension:zsh
filename:.bash_history
filename:.bash_history DOMAIN-NAME
filename:.bash_profile aws
filename:.bashrc mailchimp
filename:.bashrc password
filename:.cshrc
filename:.dockercfg auth
filename:.env DB_USERNAME NOT homestead
filename:.env MAIL_HOST=smtp.gmail.com
filename:.esmtprc password
filename:.ftpconfig
filename:.git-credentials
filename:.history
filename:.htpasswd
filename:.netrc password
filename:.npmrc _auth
filename:.pgpass
filename:.remote-sync.json
filename:.s3cfg
filename:.sh_history
filename:.tugboat NOT _tugboat
filename:_netrc password
filename:apikey
filename:bash
filename:bash_history
filename:bash_profile
filename:bashrc
filename:beanstalkd.yml
filename:CCCam.cfg
filename:composer.json
filename:config
filename:config irc_pass
filename:config.json auths
filename:config.php dbpasswd
filename:configuration.php JConfig password
filename:connections
filename:connections.xml
filename:constants
filename:credentials
filename:credentials aws_access_key_id
filename:cshrc
filename:database
filename:dbeaver-data-sources.xml
filename:deployment-config.json
filename:dhcpd.conf
filename:dockercfg
filename:environment
filename:express.conf
filename:express.conf path:.openshift
filename:filezilla.xml
filename:filezilla.xml Pass
filename:git-credentials
filename:gitconfig
filename:global
filename:history
filename:htpasswd
filename:hub oauth_token
filename:id_dsa
filename:id_rsa
filename:id_rsa or filename:id_dsa
filename:idea14.key
filename:known_hosts
filename:logins.json
filename:makefile
filename:master.key path:config
filename:netrc
filename:npmrc
filename:pass
filename:passwd path:etc
filename:pgpass
filename:prod.exs
filename:prod.exs NOT prod.secret.exs
filename:prod.secret.exs
filename:proftpdpasswd
filename:recentservers.xml
filename:recentservers.xml Pass
filename:robomongo.json
filename:s3cfg
filename:secrets.yml password
filename:server.cfg
filename:server.cfg rcon password
filename:settings
filename:settings.py SECRET_KEY
filename:sftp-config.json
filename:sftp-config.json password
filename:sftp.json path:.vscode
filename:shadow
filename:shadow path:etc
filename:spec
filename:sshd_config
filename:token
filename:tugboat
filename:ventrilo_srv.ini
filename:WebServers.xml
filename:wp-config
filename:wp-config.php
filename:zhrc
HEROKU_API_KEY language:json
HEROKU_API_KEY language:shell
HOMEBREW_GITHUB_API_TOKEN language:shell
jsforce extension:js conn.login
language:yaml -filename:travis
msg nickserv identify filename:config
org:Target "AWS_ACCESS_KEY_ID"
org:Target "list_aws_accounts"
org:Target "aws_access_key"
org:Target "aws_secret_key"
org:Target "bucket_name"
org:Target "S3_ACCESS_KEY_ID"
org:Target "S3_BUCKET"
org:Target "S3_ENDPOINT"
org:Target "S3_SECRET_ACCESS_KEY"
path:sites databases password
private -language:java
PT_TOKEN language:bash
SECRET_KEY_BASE=
shodan_api_key language:python
WORDPRESS_DB_PASSWORD=
xoxp OR xoxb OR xoxa
s3.yml
.exs
beanstalkd.yml
deploy.rake
.sls
AWS_SECRET_ACCESS_KEY
API KEY
API SECRET
API TOKEN
ROOT PASSWORD
ADMIN PASSWORD
GCP SECRET
AWS SECRET
"private" extension:pgp
```

Per ulteriori flussi di lavoro per la ricerca nel codice, consulta [Ricerca estesa nel codice sorgente](wide-source-code-search.md).



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Mantenere i segreti fuori dai repository pubblici (blog di GitHub, 29 febbraio 2024)](https://github.blog/news-insights/product-news/keeping-secrets-out-of-public-repositories/)
- [2] [TruffleHog v3 – Trova, verifica e analizza le credenziali divulgate](https://github.com/trufflesecurity/trufflehog)
- [3] [Comprendere la sintassi di GitHub Code Search](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [4] [Ricerca nel codice (versione precedente)](https://docs.github.com/en/search-github/searching-on-github/searching-code)
- [5] [gh search code](https://cli.github.com/manual/gh_search_code)
- [6] [README di Gitleaks](https://github.com/gitleaks/gitleaks/blob/master/README.md)
- [7] [README di Nosey Parker](https://github.com/praetorian-inc/noseyparker#readme)
- [8] [README di Titus](https://github.com/praetorian-inc/titus#readme)
- [9] [README di ggshield](https://github.com/GitGuardian/ggshield#readme)
- [10] [Riferimento sui segreti (GitHub Actions)](https://docs.github.com/en/actions/reference/security/secrets)
- [11] [Segreti (GitHub Actions)](https://docs.github.com/en/actions/concepts/security/secrets)
- [12] [Usare i log di esecuzione dei flussi di lavoro (GitHub Actions)](https://docs.github.com/en/actions/how-tos/monitor-workflows/use-workflow-run-logs)
- [13] [Codice sorgente di TruffleHog su GitHub](https://github.com/trufflesecurity/trufflehog/blob/main/main.go)
- [14] [Riferimenti delle richieste pull e branch di merge (documentazione GitHub)](https://docs.github.com/en/pull-requests/reference/pull-requests)
- [15] [Estrarre localmente le richieste pull (documentazione GitHub)](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/checking-out-pull-requests-locally)
- [16] [Rimuovere dati sensibili da un repository (documentazione GitHub)](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
- [17] [git-fetch documentation](https://git-scm.com/docs/git-fetch)
- [18] [Scansione di una richiesta pull (betterleaks)](https://github.com/betterleaks/betterleaks/blob/main/docs/scanning.md)
- [19] [Endpoint dell'API REST per i Gist (documentazione GitHub)](https://docs.github.com/en/rest/gists/gists)
{{#include ../../banners/hacktricks-training.md}}
