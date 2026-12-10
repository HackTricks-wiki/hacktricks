# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Revue du code source / outils SAST

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Conseils et listes d’outils

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Pièges de la revue manuelle du C/C++

Lors de la revue manuelle de **C/C++** , recherchez les API et les modèles qui semblent sûrs isolément, mais qui deviennent exploitables lorsque leurs résultats sont réutilisés plus tard dans le flux de contrôle.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Les tampons de retour non réentrants de libc peuvent compromettre les contrôles de sécurité

Certaines anciennes fonctions d’assistance réseau ou de manipulation de chaînes renvoient des pointeurs vers un **espace de stockage interne statique**. `inet_ntoa()` en est un exemple classique : stocker le pointeur renvoyé puis rappeler la fonction signifie généralement que le second appel écrase le même tampon.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Ce type de code peut neutraliser silencieusement une **vérification par liste d’autorisation / égalité** , car les deux pointeurs peuvent référencer la même chaîne finale. Lors de la revue, considérez ces API comme suspectes dès lors que le pointeur renvoyé est :

- stocké en vue d’une comparaison ultérieure
- réutilisé dans différentes branches
- utilisé pour prendre des décisions de politique, par exemple pour prévenir les SSRF ou appliquer des listes d’autorisation d’hôtes

Préférez les API qui écrivent dans un tampon fourni par l’appelant (`inet_ntop`, `snprintf`, copies explicites avec des limites fixes).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Entrée validée réutilisée plus tard dans `system()` / des commandes shell

Une erreur fréquente lors des revues consiste à valider une entrée avec un analyseur, puis à réutiliser plus tard la **chaîne brute d’origine** dans une commande shell :

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Analyser les données ne rend **pas** la chaîne d’origine sûre. Si l’exécution atteint `system()`, `popen()`, `execl("/bin/sh", ...)` ou des fonctions similaires reposant sur un shell, les métacaractères de l’entrée d’origine peuvent toujours entraîner une **injection de commande / exécution de code à distance (RCE)**.

Lors de la revue, vérifiez la séquence suivante :

1. L’entrée est analysée ou normalisée sous la forme d’un objet structuré.
2. Une décision de sécurité est prise à partir de la forme analysée.
3. La chaîne d’origine est ensuite transmise à un shell.

Approches plus sûres :

- éviter complètement le shell
- utiliser `execve()`/`posix_spawn()` avec un tableau argv fixe
- générer l’argument exécuté à partir de la forme canonique validée plutôt que de l’entrée d’origine

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Une source de registre ou de configuration contrôlée par l’utilisateur oriente le flux de contrôle du noyau

Dans le code des pilotes Windows, un **chemin de registre choisi par l’utilisateur** ou une source de configuration similaire ne doit pas influer directement sur le flux de contrôle privilégié. Examinez notamment les modèles suivants :

- `WdfRequestRetrieveInputBuffer` ou entrée IOCTL fournissant un chemin de registre
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` écrivant directement dans des variables locales ou de pile
- valeurs interrogées déterminant les rappels, les modes de fonctionnement ou d’autres branches sensibles du point de vue de la sécurité

Si l’attaquant contrôle le chemin de la clé, il contrôle souvent non seulement les données, mais aussi la **sémantique du type, de la taille et de la présence ou de l’absence de la valeur**. Un flux de travail consistant à « lire la configuration et choisir un rappel » peut ainsi devenir un **déni de service fiable** et parfois une **primitive d’exécution de code dans le noyau**.

Signaux d’alerte lors de l’examen :

- chemins de registre absolus acceptés depuis le mode utilisateur
- absence de liste d’autorisation des ruches et clés approuvées
- absence de validation stricte du type et de la longueur avant la copie dans des entiers ou des structures
- valeurs issues du registre stockées globalement puis utilisées ultérieurement comme pointeurs de fonction, sélecteurs de distribution ou indicateurs de capacité

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Pièges à vérifier dans la gestion des chemins sous Windows

Lors des audits d’applications Windows en mode utilisateur, recherchez explicitement :<sup>[[1]](#references)[[2]](#references)</sup>

- problèmes de **chemins non placés entre guillemets** dans les appels à `CreateProcess*` et les définitions de services
- incompatibilités entre ANSI et caractères larges permettant aux caractères Unicode de se transformer lors de la canonicalisation des chemins
- problèmes de type **WorstFit / Best-Fit** , où les API ANSI réinterprètent l’Unicode en séparateurs ou en éléments permettant la traversée de répertoires<sup>[[3]](#references)</sup>

Ces problèmes sont particulièrement pertinents lorsqu’un chemin est validé sous forme de caractères larges, puis traité par une API ANSI ou un générateur de ligne de commande.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Outils multilingues

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - Agents d’IA](https://www.naxusai.com/)

Il existe un **forfait gratuit pour examiner les PR**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Pipelines SAST agentiques

L’**examen de code assisté par l’IA** moderne fonctionne mieux sous la forme d’un **pipeline par étapes** que d’une seule instruction `scan this repo`. Une approche pratique utilisée par des outils tels que **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** consiste à :<sup>[[4]](#references)[[5]](#references)</sup>

Les grandes initiatives défensives, comme Project Glasswing, illustrent également le recours croissant aux modèles de pointe pour la découverte de vulnérabilités, mais leurs résultats doivent toujours être validés par des humains, sur la base de preuves, avant toute correction.<sup>[[7]](#references)</sup>

1. **Commencer par le modèle de menace** : inventorier les points d’entrée, les actifs, les frontières de confiance, les frontières des API, les parcours d’autorisation, les candidats à la contamination et les composants accessibles avant d’entamer un examen approfondi. Si ces données sont disponibles, les enrichir avec des informations de CMDB, de CVE connues et de contrôles afin que le modèle privilégie des chemins d’attaque réalistes plutôt que des anomalies de code isolées.
2. **Répartir la recherche selon différents axes** : effectuer des analyses distinctes portant sur le contrôle d’accès, la logique métier, la cryptographie, la désérialisation, l’IaC, le traitement par lots/ETL ou les points sensibles propres à chaque langage, plutôt que de se fier à un examen générique unique.
3. **Exiger des critères déterministes** : ne promouvoir un résultat que s’il satisfait aux contrôles de politique, tels que l’exhaustivité des preuves, le vote majoritaire ou plusieurs examens indépendants.
4. **Ajouter une vérification contradictoire** : imposer un second passage visant à démontrer le franchissement de la frontière de confiance et l’exploitabilité : entrée contrôlée par un attaquant, cheminement possible de la source à la destination, absence d’autorisation, franchissement d’une limite de privilèges et impact réaliste.
5. **Signaler les chaînes, pas seulement les bogues isolés** : dédupliquer les résultats associés, les associer à **CWE/CVSS** et générer du **SARIF** afin que les plateformes d’analyse de code et de gestion des vulnérabilités puissent ingérer les résultats.

Cela produit généralement moins de **candidats au triage plus pertinents** et s’avère particulièrement utile dans les grands dépôts, où le principal goulot d’étranglement est le temps consacré au triage par les analystes, plutôt que le nombre brut de résultats.

Pour une couverture déterministe fichier par fichier, des flux de tâches axés sur les points d’entrée mobiles, des audits de motifs dans le noyau et une validation fondée sur des preuves au-delà d’un outil spécifique, consultez [l’analyse de code source assistée par l’IA et la validation des vulnérabilités](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Exemple de démarrage rapide avec `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Quelques détails opérationnels utiles :

- `vvaharness scan --resume` ignore les points de contrôle terminés après une interruption.
- Les résultats de chaque cible sont enregistrés sous `<target>/security-scan/` sous forme de rapports Markdown, de fichiers `*.sarif` et de fichiers `*_errors.jsonl`.
- Considérez les résultats comme des **candidats au triage**, et non comme des vulnérabilités confirmées : ce type de processus est surtout utile pour prioriser l’examen manuel, pas pour le remplacer.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

C’est un **outil open source**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Langages pris en charge

| Catégorie     | Langages                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Disponibilité générale           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Bêta         | Kotlin · Rust                                                                                         |
| Expérimental | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Démarrage rapide

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Vous pouvez également utiliser l’[**extension Semgrep pour VSCode**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) pour afficher les résultats dans VSCode.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Règle de suivi de taint ciblée sur un chemin propre au projet

Lorsqu’une analyse générique ne détecte pas une source ou un puits propre à l’application, écrivez une règle de taint locale et testez le chemin suspect de la source au puits. Par exemple, les paramètres de requête Flask sont contrôlés par un attaquant, tandis que `os.system()` exécute une commande via un shell. La règle suivante détecte les flux directs et intrafonctionnels de `request.args.get()` vers ce puits.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Enregistrez ceci sous `flask-shell.yml` :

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

Exécutez `semgrep scan --config flask-shell.yml /path/to/repo`. Remplacez les deux motifs par les véritables API d’entrée et d’exécution de l’application cible, puis examinez chaque résultat pour vérifier l’accessibilité du chemin et la validation réelle. Semgrep Community Edition ne suit pas les flux entre fichiers ; un résultat sans détection n’exclut donc pas un flux passant par des wrappers dans un autre fichier ; examinez-les séparément ou utilisez un analyseur inter-fichiers.<sup>[[17]](#references)[[20]](#references)</sup> Pour le comportement des charges utiles après avoir confirmé un point de terminaison, consultez [l’injection de commandes](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Une **version gratuite** est disponible à l’installation.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Démarrage rapide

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

La CLI CodeQL est disponible pour la recherche et les projets open source ; consultez les conditions d’utilisation actuelles de GitHub CodeQL avant de l’utiliser pour des analyses privées ou commerciales.

#### <span class="translation-source-anchor" id="install"></span>Installation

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

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Démarrage rapide - Préparer la base de données

> [!TIP]
> La première chose à faire est de **préparer la base de données** (créer l’arborescence du code) afin que les requêtes puissent ensuite être exécutées dessus.

- Vous pouvez laisser codeql détecter automatiquement le langage du dépôt et créer la base de données

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Une erreur peut s’afficher lorsque plusieurs langages sont spécifiés ou détectés automatiquement. Utilisez l’une des options suivantes.

- Vous pouvez le faire en **indiquant manuellement** le **dépôt** et le **langage** ([liste des langages](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Si votre dépôt utilise **plus d’un langage**, vous pouvez également créer **une base de données par langage** en indiquant chaque langage.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Vous pouvez aussi laisser `codeql` **détecter tous les langages** à votre place et créer une base de données par langage. Vous devez lui fournir un **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Démarrage rapide - Analyser le code

> [!TIP]
> Il est enfin temps d’analyser le code

Si vous avez sélectionné plusieurs langages, CodeQL crée **une base de données par langage** dans le chemin indiqué.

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

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Démarrage rapide - Avec script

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

Vous pouvez visualiser les résultats dans [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) ou à l’aide de l’extension VSCode [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer).

Vous pouvez également utiliser l’[**extension VSCode**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) pour afficher les résultats dans VSCode. Vous devrez tout de même créer une base de données manuellement, mais vous pourrez ensuite sélectionner les fichiers de votre choix et cliquer sur `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

Il existe une **version gratuite installable**. Pour Snyk Code, utilisez `snyk code test` ; `snyk test` analyse plutôt les dépendances.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Démarrage rapide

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

Vous pouvez également utiliser l’[**extension VSCode de Snyk**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) pour afficher les résultats dans VSCode.

### [Insider](https://github.com/insidersec/insider)

C’est un logiciel **Open Source**, mais il semble **ne plus être maintenu**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Langages pris en charge

Java (Maven et Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# et JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Démarrage rapide

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Gratuit pour les **dépôts publics**.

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

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan) : analyseur statique de code pour la sécurité (SAST) des applications Node.js, basé sur [libsast](https://github.com/ajinabraham/libsast) et [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js) : Retire.js a pour objectif de vous aider à détecter l’utilisation de versions de bibliothèques JS présentant des vulnérabilités connues.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity) : outil permettant d’identifier les erreurs de configuration et les anti-modèles de sécurité dans les applications basées sur Electron.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit) : Bandit est un outil conçu pour détecter les problèmes de sécurité courants dans le code Python. Pour ce faire, Bandit traite chaque fichier, en construit un AST, puis exécute les plugins appropriés sur les nœuds de l’AST. Une fois l’analyse de tous les fichiers terminée, Bandit génère un rapport.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety) : Safety vérifie si les dépendances Python présentent des vulnérabilités de sécurité connues et suggère les mesures correctives adaptées aux vulnérabilités détectées. Safety peut être exécuté sur les machines des développeurs, dans des pipelines CI/CD et sur des systèmes de production.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt) : n’est plus maintenu.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Pour examiner le code non sécurisé et effectuer des vérifications Miri reproductibles, consultez [Les bases de Rust](rust-basics.md#unsafe-code--memory-safety).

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

| Tâche            | Commande                                                   |
| --------------- | --------------------------------------------------------- |
| Exécuter le JAR     | java -jar \[JAR]                                          |
| Décompresser le JAR       | unzip -d \[répertoire de sortie] \[JAR]                       |
| Créer un JAR      | jar -cmf META-INF/MANIFEST.MF \[JAR de sortie] \*            |
| SHA-256 en Base64   | Utilisez la commande ci-dessous                                     |
| Supprimer la signature  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Supprimer du JAR | zip -d \[JAR] \[fichier à supprimer]                           |
| Décompiler une classe | procyon -o . \[chemin vers la classe]                             |
| Décompiler un JAR   | procyon -jar \[JAR] -o \[répertoire de sortie]                |
| Compiler une classe   | javac \[chemin vers le fichier .java]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Aller

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) et [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>Extensions WordPress

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Détection

1. Burp:
   - Explorer et découvrir le contenu
   - Plan du site > filtrer
   - Plan du site > clic droit sur le domaine > Outils d’engagement > Trouver des scripts
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls) :
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Analyse statique

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS, formateur JavaScript](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Consultez également certains des outils mentionnés dans la section « Déobfuscation/Dépaquetage » ci-dessous.

#### Deobfuscate/Unpack

**Remarque** : il peut être impossible de déobfusquer entièrement.<sup>[[6]](#references)</sup>

1. Trouver et utiliser les fichiers .map :
   - Si les fichiers .map sont exposés, ils peuvent être utilisés pour déobfusquer facilement.
   - En général, foo.js.map correspond à foo.js. Recherchez-les manuellement.
   - Utilisez [JS Miner](https://github.com/PortSwigger/js-miner) pour les rechercher.
   - Veillez à effectuer une analyse active.
   - Lisez « [Conseils/Notes](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes) »
   - Si vous en trouvez, utilisez [Maximize](https://www.npmjs.com/package/maximize) pour déobfusquer.
   - Pour la structure des fragments webpack, l’injection à l’exécution, les composants internes de React/Vue/Angular et les workflows DevTools, consultez les notes de rétro-ingénierie de webpack et les gists de recherche JavaScript associés.<sup>[[11]](#references)[[12]](#references)</sup>
2. Sans fichiers .map, essayez JSnice :
   - Références : [http://jsnice.org/](http://jsnice.org/) et [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Si vous utilisez jsnice.org, cliquez sur le bouton des options à côté du bouton « Nicify JavaScript », puis décochez « Infer types » pour éviter d’encombrer le code de commentaires.
     - Veillez à ne laisser aucune ligne vide avant le script, car cela pourrait affecter le processus de déobfuscation et produire des résultats inexacts.
3. Pour découvrir quelques alternatives plus modernes à JSNice, vous pouvez consulter les ressources suivantes :

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru, un outil de décompilation, de dépaquetage et de déminification de JavaScript, est le décompilateur JavaScript destiné aux interfaces frontales modernes. Il reconstitue le code d’origine à partir d’une source regroupée et transpilée.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Désobfusquer obfuscator.io, déminifier et dépaqueter du JavaScript regroupé
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Déminifier du code JavaScript à l’aide d’un LLM. Le modèle suggère des noms de variables et de fonctions, tandis que Babel effectue les transformations structurelles afin de préserver un code équivalent.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Utiliser des LLM pour retrouver les noms de variables JavaScript supprimés lors de la minification

4. Utilisez `console.log()` :
   - Trouvez la valeur de retour à la fin et remplacez-la par `console.log(<packerReturnVariable>);` afin d’afficher le JavaScript désobfusqué au lieu de l’exécuter.
   - Collez ensuite le code js modifié (et toujours obfusqué) dans [https://jsconsole.com/](https://jsconsole.com/) pour voir le js désobfusqué s’afficher dans la console.
   - Enfin, collez le résultat désobfusqué dans [https://prettier.io/playground/](https://prettier.io/playground/) pour le mettre en forme et l’analyser.
   - **Remarque** : si vous voyez toujours du js empaqueté (mais différent), il est peut-être empaqueté de façon récursive. Répétez le processus.

#### <span class="translation-source-anchor" id="tools"></span>Outils

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Présentation de l’analyse dynamique : analyse dynamique JavaScript DAST.<sup>[[8]](#references)</sup>
- Contexte d’examen propre à Angular : les parties 1 et 2 archivées de « Angular for Pentesters ».<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) est utile pour décoder, décompresser et transformer les données de bundles capturés.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) et son dépôt de code source fournissent des vérifications légères de la qualité et des analyses statiques JavaScript.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Blog de Trail of Bits : maîtriser le C et le C++ avec le nouveau chapitre de notre manuel de test](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Manuel de test de Trail of Bits : C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE : WorstFit – dévoiler les transformateurs cachés dans Windows ANSI](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Dispositif de test agentique des vulnérabilités Visa](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Architecture de VVAH](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – désobfuscation / déminification du code obfusqué d’applications Web (Gist GitHub)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Projet Glasswing d’Anthropic](https://www.anthropic.com/glasswing)
- [8] [YouTube : DAST – analyse dynamique JavaScript](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Blog de nVisium : Angular for Pentesters – partie 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [Blog nVisium : Angular pour les pentesters – Partie 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Rétro-ingénierie des applications Webpack (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – autres Gists GitHub liés à JavaScript (recherche)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS : embellisseur de code JavaScript](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (dépôt GitHub)](https://github.com/jshint/jshint/)
- [17] [Semgrep : aperçu de l’analyse de taint](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask : démarrage rapide](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python : os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep : glossaire de l’analyse statique et de la rédaction de règles](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [CLI Snyk : test du code](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI : Test](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
