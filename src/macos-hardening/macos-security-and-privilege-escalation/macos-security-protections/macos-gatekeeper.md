# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>Gatekeeper / Quarantaine / XProtect de macOS

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper** est une fonctionnalité de sécurité développée pour les systèmes d’exploitation Mac, conçue pour garantir que les utilisateurs **n’exécutent que des logiciels fiables** sur leurs systèmes. Elle fonctionne en **validant les logiciels** qu’un utilisateur télécharge et tente d’ouvrir depuis des **sources extérieures à l’App Store**, comme une application, un plug-in ou un paquet d’installation.

Le mécanisme essentiel de Gatekeeper repose sur son processus de **vérification** . Il vérifie si le logiciel téléchargé est **signé par un développeur reconnu**, afin d’en garantir l’authenticité. Il vérifie également si le logiciel a été **notarié par Apple**, confirmant qu’il ne contient aucun contenu malveillant connu et qu’il n’a pas été altéré après la notarisation.

En outre, Gatekeeper renforce le contrôle de l’utilisateur et la sécurité en **demandant aux utilisateurs d’approuver l’ouverture** d’un logiciel téléchargé lors de sa première ouverture. Cette mesure de protection aide à empêcher les utilisateurs d’exécuter par inadvertance du code exécutable potentiellement dangereux qu’ils auraient pu prendre pour un fichier de données inoffensif.

### <span class="translation-source-anchor" id="application-signatures"></span>Signatures des applications

Les signatures d’application, également appelées signatures de code, sont un élément essentiel de l’infrastructure de sécurité d’Apple. Elles servent à **vérifier l’identité de l’auteur du logiciel** (le développeur) et à garantir que le code n’a pas été altéré depuis sa dernière signature.

Voici comment cela fonctionne :

1. **Signature de l’application :** Lorsqu’un développeur est prêt à distribuer son application, il **signe l’application à l’aide d’une clé privée**. Cette clé privée est associée à un **certificat qu’Apple délivre au développeur** lorsque celui-ci s’inscrit au programme Apple Developer. Le processus de signature consiste à créer une empreinte cryptographique de toutes les parties de l’application et à la chiffrer avec la clé privée du développeur.
2. **Distribution de l’application :** L’application signée est ensuite distribuée aux utilisateurs avec le certificat du développeur, qui contient la clé publique correspondante.
3. **Vérification de l’application :** Lorsqu’un utilisateur télécharge l’application et tente de l’exécuter, le système d’exploitation de son Mac utilise la clé publique du certificat du développeur pour déchiffrer l’empreinte. Il recalcule ensuite l’empreinte à partir de l’état actuel de l’application et la compare à l’empreinte déchiffrée. Si elles correspondent, cela signifie que **l’application n’a pas été modifiée** depuis sa signature par le développeur, et le système autorise son exécution.

Les signatures d’application sont un élément essentiel de la technologie Gatekeeper d’Apple. Lorsqu’un utilisateur tente d’**ouvrir une application téléchargée depuis Internet**, Gatekeeper vérifie sa signature. Si elle est signée avec un certificat délivré par Apple à un développeur reconnu et que le code n’a pas été altéré, Gatekeeper autorise l’exécution de l’application. Dans le cas contraire, il bloque l’application et alerte l’utilisateur.

Depuis macOS Catalina, **Gatekeeper vérifie également si l’application a été notariée** par Apple, ajoutant ainsi une couche de sécurité supplémentaire. Le processus de notarisation recherche les problèmes de sécurité connus et les codes malveillants dans l’application. Si ces vérifications sont concluantes, Apple ajoute à l’application un ticket que Gatekeeper peut vérifier.

#### <span class="translation-source-anchor" id="check-signatures"></span>Vérifier les signatures

Lors de l’examen d’un **échantillon de logiciel malveillant** , vous devriez toujours **vérifier la signature** du binaire, car le **développeur** qui l’a signé peut déjà être **lié** à des **logiciels malveillants.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Notarisation

Le processus de notarisation d’Apple constitue une protection supplémentaire pour protéger les utilisateurs contre les logiciels potentiellement dangereux. Il consiste à **soumettre l’application du développeur à un examen** par le **service de notarisation d’Apple**, à ne pas confondre avec l’examen des apps. Ce service est un **système automatisé** qui examine les logiciels soumis afin d’y détecter la présence de **contenu malveillant** et tout problème potentiel lié à la signature du code.

Si le logiciel **réussit** cette inspection sans susciter de préoccupations, le service de notarisation génère un ticket de notarisation. Le développeur doit alors **joindre ce ticket à son logiciel**, processus appelé « agrafage ». De plus, le ticket de notarisation est également publié en ligne, où Gatekeeper, la technologie de sécurité d’Apple, peut y accéder.

Lors de la première installation ou exécution du logiciel par l’utilisateur, la présence du ticket de notarisation — qu’il soit agrafé à l’exécutable ou disponible en ligne — **indique à Gatekeeper que le logiciel a été notarié par Apple**. Gatekeeper affiche ainsi un message descriptif dans la fenêtre de lancement initiale, indiquant que le logiciel a fait l’objet de vérifications par Apple afin d’y détecter du contenu malveillant. Ce processus renforce ainsi la confiance des utilisateurs dans la sécurité des logiciels qu’ils installent ou exécutent sur leurs systèmes.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl et syspolicyd

> [!CAUTION]
> Notez qu’à partir de Sequoia, **`spctl`** ne permet plus de modifier la configuration de Gatekeeper.

**`spctl`** est l’outil en ligne de commande permettant d’énumérer les éléments de Gatekeeper et d’interagir avec eux (avec le démon `syspolicyd` via des messages XPC). Par exemple, on peut voir l’**état** de Gatekeeper avec :

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Notez que les vérifications de signature de Gatekeeper s’appliquent uniquement aux **fichiers dotés de l’attribut Quarantine**, et non à tous les fichiers.

Gatekeeper vérifie si, selon les **préférences et la signature** , un binaire peut être exécuté :

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** est le démon principal chargé de faire respecter les règles de Gatekeeper. Il gère une base de données située dans `/var/db/SystemPolicy` et le code permettant de prendre en charge la [base de données se trouve ici](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) et le [modèle SQL se trouve ici](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Notez que la base de données n’est pas protégée par SIP et qu’elle est accessible en écriture par root. La base de données `/var/db/.SystemPolicy-default` sert de sauvegarde d’origine au cas où l’autre serait corrompue.

De plus, les bundles **`/var/db/gke.bundle`** et **`/var/db/gkopaque.bundle`** contiennent des fichiers avec des règles insérées dans la base de données. Vous pouvez consulter cette base de données en tant que root avec :

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** expose également un serveur XPC proposant différentes opérations telles que `assess`, `update`, `record` et `cancel`, également accessibles via les API **`Security.framework` de `SecAssessment*`** , et **`spctl`** communique en fait avec **`syspolicyd`** via XPC.

Notez que la première règle se terminait par « **App Store** » et la deuxième par « **Developer ID** », et que, dans l’image précédente, l’option **autorisait l’exécution des apps de l’App Store et des développeurs identifiés**.\
Si vous **modifiez** ce réglage pour choisir App Store, les règles « **Developer ID notarisé » disparaîtront**.

Il existe aussi des milliers de règles de **type GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Il s’agit de hachages provenant de :

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Vous pouvez aussi afficher les informations précédentes avec :

```bash
sudo spctl --list
```

Les options **`--master-disable`** et **`--global-disable`** de **`spctl`** désactivent complètement **les vérifications de signature** :

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Lorsqu’elle est complètement activée, une nouvelle option apparaît :

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Il est possible de **vérifier si Gatekeeper autorisera une app** avec :

```bash
spctl --assess -v /Applications/App.app
```

Sous macOS 14 et les versions ultérieures, **`syspolicy_check`** constitue un outil de vérification préalable utile et de haut niveau, avant la distribution d’un bundle d’application. Il fournit des diagnostics plus exploitables sur l’exécution fiable qu’un simple résultat de `spctl`, bien qu’Apple recommande toujours de tester le parcours réel de téléchargement, d’extraction et de premier lancement, car cela permet également de vérifier la propagation de la quarantaine.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

Il est possible d’ajouter de nouvelles règles à Gatekeeper pour autoriser l’exécution de certaines apps avec :

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

Concernant les **extensions du noyau**, le dossier `/var/db/SystemPolicyConfiguration` contient des fichiers répertoriant les kexts autorisées à être chargées. De plus, `spctl` possède le droit `com.apple.private.iokit.nvram-csr`, car il peut ajouter de nouvelles extensions du noyau préapprouvées, qui doivent également être enregistrées dans la NVRAM sous la clé `kext-allowed-teams`.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Gérer Gatekeeper sous macOS 15 (Sequoia) et les versions ultérieures

- La méthode de contournement de longue date dans le Finder, **Ctrl+Ouvrir / clic droit → Ouvrir** , a été supprimée ; les utilisateurs doivent explicitement autoriser une app bloquée dans **Réglages système → Confidentialité et sécurité → Ouvrir quand même** , après l’affichage du premier avertissement de blocage.<sup>[[4]](#references)</sup>
- `spctl --master-disable/--global-disable` ne sont plus acceptées comme modifications de politique sans intervention de l’utilisateur. Les opérations qui modifient la base de données des règles ou l’état global d’évaluation sont obsolètes ; utilisez donc `spctl` pour l’évaluation et configurez l’application des règles via l’interface ou un MDM.

Depuis macOS 15 Sequoia, les utilisateurs finaux ne peuvent plus modifier la politique de Gatekeeper avec `spctl`. La gestion s’effectue via Réglages système ou en déployant un profil de configuration MDM contenant la charge utile `com.apple.systempolicy.control`. Exemple d’extrait de profil autorisant l’App Store et les développeurs identifiés (mais pas « N’importe où ») :

<details>
<summary>Profil MDM autorisant l’App Store et les développeurs identifiés</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Fichiers en quarantaine

Lors du **téléchargement** d’une application ou d’un fichier, certaines **applications** macOS, comme les navigateurs Web ou les clients de messagerie, **ajoutent un attribut de fichier étendu**, communément appelé « **indicateur de quarantaine** », au fichier téléchargé. Cet attribut sert de mesure de sécurité pour **marquer le fichier** comme provenant d’une source non fiable (Internet) et comme étant potentiellement risqué. Cependant, toutes les applications ne définissent pas cet attribut ; par exemple, les clients BitTorrent courants contournent généralement ce processus.

**La présence d’un indicateur de quarantaine signale la fonctionnalité de sécurité Gatekeeper de macOS lorsqu’un utilisateur tente d’exécuter le fichier**.

Lorsque **l’indicateur de quarantaine est absent** (comme pour les fichiers téléchargés avec certains clients BitTorrent), les **vérifications de Gatekeeper peuvent ne pas être effectuées**. Les utilisateurs doivent donc faire preuve de prudence lorsqu’ils ouvrent des fichiers téléchargés depuis des sources moins sûres ou inconnues.

> [!NOTE] > **Vérifier** la **validité** des signatures de code est un processus **gourmand en ressources** , qui consiste notamment à générer des **hachages** cryptographiques du code et de toutes les ressources qui lui sont associées. En outre, vérifier la validité du certificat implique d’effectuer une **vérification en ligne** auprès des serveurs d’Apple afin de déterminer s’il a été révoqué depuis sa délivrance. Pour ces raisons, il est **impossible en pratique d’effectuer une vérification complète de la signature du code et de la notarisation à chaque lancement d’une application**.
>
> Par conséquent, ces vérifications sont **effectuées uniquement lors de l’exécution d’applications dotées de l’attribut de quarantaine.**

> [!WARNING]
> Cet attribut doit être **défini par l’application qui crée ou télécharge** le fichier.
>
> Cependant, les fichiers créés par les applications en bac à sable auront tous cet attribut. Et les applications hors bac à sable peuvent le définir elles-mêmes ou spécifier la [**clé LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) dans le **fichier Info.plist** , ce qui amènera le système à définir l’attribut étendu `com.apple.quarantine` sur les fichiers créés,

De plus, tous les fichiers créés par un processus qui appelle **`qtn_proc_apply_to_self`** sont mis en quarantaine. L’API **`qtn_file_apply_to_path`** ajoute également l’attribut de quarantaine au chemin d’accès d’un fichier donné.

Il est possible de **vérifier son état et de l’activer ou de le désactiver** (droits root requis) avec :

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

Vous pouvez également **vérifier si un fichier possède l’attribut étendu de quarantaine** avec :

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Vérifiez la **valeur** des **attributs** **étendus** et déterminez quelle application a écrit l’attribut de quarantaine avec :

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

En fait, un processus « pourrait définir des indicateurs de quarantaine sur les fichiers qu’il crée » (j’ai déjà essayé d’appliquer l’indicateur USER_APPROVED à un fichier créé, mais cela ne fonctionne pas) :

<details>

<summary>Code source : appliquer les indicateurs de quarantaine</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

Et **supprimez** cet attribut avec :

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

Et trouvez tous les fichiers mis en quarantaine avec :

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Les informations de quarantaine sont également stockées dans une base de données centrale gérée par LaunchServices dans **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** , ce qui permet à l’interface graphique d’obtenir des données sur la provenance du fichier. De plus, ces informations peuvent être écrasées par des applications qui souhaitent masquer leur provenance. De plus, cela peut être fait depuis les API de LaunchServices.

#### **libquarantine.dylib**

Cette bibliothèque exporte plusieurs fonctions permettant de manipuler les champs d’attributs étendus.

Les API `qtn_file_*` concernent les politiques de mise en quarantaine des fichiers, tandis que les API `qtn_proc_*` s’appliquent aux processus (aux fichiers créés par le processus). Les fonctions non exportées `__qtn_syscall_quarantine*` appliquent les politiques en appelant `mac_syscall` avec « Quarantine » comme premier argument, ce qui transmet les requêtes à `Quarantine.kext`.

#### **Quarantine.kext**

L’extension de noyau est uniquement accessible via le **cache du noyau sur le système** ; toutefois, vous _pouvez_ télécharger le **Kernel Debug Kit depuis** [**https://developer.apple.com/**](https://developer.apple.com/), qui contiendra une version de l’extension avec symboles.

Cette extension de noyau intercepte, via MACF, plusieurs appels afin de capturer tous les événements du cycle de vie des fichiers : création, ouverture, renommage, création de liens physiques… et même `setxattr`, pour empêcher la définition de l’attribut étendu `com.apple.quarantine`.

Elle utilise également quelques MIB :

- `security.mac.qtn.sandbox_enforce` : appliquer la mise en quarantaine dans le cadre du bac à sable
- `security.mac.qtn.user_approved_exec` : les processus mis en quarantaine ne peuvent exécuter que les fichiers approuvés

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Attribut étendu de provenance (Ventura et versions ultérieures)

macOS 13 Ventura a introduit un mécanisme de provenance distinct, renseigné la première fois qu’une app mise en quarantaine est autorisée à s’exécuter.<sup>[[2]](#references)</sup> Deux artefacts sont créés :

- L’attribut étendu `com.apple.provenance` sur le répertoire de l’ensemble `.app` (valeur binaire de taille fixe contenant une clé primaire et des indicateurs).
- Une ligne dans la table `provenance_tracking` de la base de données ExecPolicy, située à `/var/db/SystemPolicyConfiguration/ExecPolicy/`, qui stocke le cdhash de l’app et ses métadonnées.

Utilisation pratique :

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect est une fonctionnalité **anti-logiciels malveillants** intégrée à macOS. XProtect **vérifie chaque application lors de son premier lancement ou après sa modification, en la comparant à sa base de données** de logiciels malveillants connus et de types de fichiers dangereux. Lorsque vous téléchargez un fichier avec certaines apps, comme Safari, Mail ou Messages, XProtect analyse automatiquement le fichier. S’il correspond à un logiciel malveillant connu figurant dans sa base de données, XProtect **empêche l’exécution du fichier** et vous avertit de la menace.

Apple **met régulièrement à jour** la base de données XProtect avec de nouvelles définitions de logiciels malveillants ; ces mises à jour sont automatiquement téléchargées et installées sur votre Mac. XProtect dispose ainsi toujours des informations les plus récentes sur les menaces connues.

Il convient toutefois de noter que **XProtect n’est pas une solution antivirus complète**. Il recherche uniquement une liste précise de menaces connues et n’effectue pas d’analyse à l’accès comme la plupart des logiciels antivirus.

Vous pouvez obtenir des informations sur la dernière mise à jour de XProtect en exécutant :

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect se trouve dans un emplacement protégé par SIP, à l’adresse **/Library/Apple/System/Library/CoreServices/XProtect.bundle** . Dans cet ensemble, vous trouverez les informations utilisées par XProtect :

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`** : autorise le code correspondant à ces cdhashes à utiliser les droits d’accès hérités.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`** : liste des plug-ins et extensions dont le chargement est interdit, définis par BundleID et TeamID, ou indication d’une version minimale.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`** : règles Yara de détection des logiciels malveillants.
- **`XProtect.bundle/Contents/Resources/gk.db`** : base de données SQLite3 contenant les hachages des applications bloquées et leurs TeamIDs.

Notez qu’il existe une autre app dans **`/Library/Apple/System/Library/CoreServices/XProtect.app`** , liée à XProtect, qui n’intervient pas dans le processus Gatekeeper.

> XProtect Remediator : sur les versions récentes de macOS, Apple fournit des scanners à la demande (XProtect Remediator) qui s’exécutent périodiquement via launchd pour détecter et éliminer des familles de logiciels malveillants. Vous pouvez observer ces analyses dans les journaux unifiés :
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Pas Gatekeeper

> [!CAUTION]
> Notez que Gatekeeper **n’est pas exécuté à chaque fois** que vous lancez une application ; seul _**AppleMobileFileIntegrity**_ (AMFI) **vérifie les signatures du code exécutable** lorsque vous lancez une app qui a déjà été lancée et vérifiée par Gatekeeper.

Par conséquent, il était auparavant possible de lancer une app afin que Gatekeeper la mette en cache, puis de **modifier des fichiers non exécutables de l’application** (comme les fichiers asar ou NIB d’Electron) et, en l’absence d’autres protections, l’application était **exécutée** avec les ajouts **malveillants** .

Cependant, cela n’est désormais plus possible, car macOS **empêche la modification des fichiers** à l’intérieur des bundles d’applications. Ainsi, si vous tentez l’attaque [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md), vous constaterez qu’il n’est plus possible d’en tirer parti, car après avoir lancé l’app pour que Gatekeeper la mette en cache, vous ne pourrez pas modifier le bundle. Et si vous renommez, par exemple, le répertoire Contents en NotCon (comme indiqué dans l’exploit), puis lancez le binaire principal de l’app afin que Gatekeeper le mette en cache, une erreur se produira et l’app ne s’exécutera pas.

Pour un test de détournement de dylib d’une application téléchargée qui dépend de la préservation des chemins relatifs externes, consultez [les exécutables symboliques et App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Contournements de Gatekeeper

Toute méthode permettant de contourner Gatekeeper (amener l’utilisateur à télécharger quelque chose et à l’exécuter alors que Gatekeeper devrait l’en empêcher) est considérée comme une vulnérabilité de macOS. Voici quelques CVE attribués à des techniques ayant permis de contourner Gatekeeper par le passé :

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Il a été observé que lorsque **Utilitaire d’archive** est utilisé pour l’extraction, les fichiers dont les **chemins dépassent 886 caractères** ne reçoivent pas l’attribut étendu com.apple.quarantine. Cette situation permet involontairement à ces fichiers de **contourner les contrôles de sécurité de Gatekeeper** .<sup>[[5]](#references)</sup>

Consultez le [**rapport d’origine**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810) pour plus d’informations.<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Lorsqu’une application est créée avec **Automator**, les informations sur ce qu’elle doit exécuter se trouvent dans `application.app/Contents/document.wflow`, et non dans l’exécutable. L’exécutable est simplement un binaire générique d’Automator appelé **Automator Application Stub**.

Par conséquent, vous pouviez faire en sorte que `application.app/Contents/MacOS/Automator\ Application\ Stub` **pointe par lien symbolique vers un autre Automator Application Stub situé dans le système** , et il exécuterait le contenu de `document.wflow` (votre script) **sans déclencher Gatekeeper** , car l’exécutable réel ne possède pas l’attribut étendu quarantine.<sup>[[6]](#references)</sup>

Exemple d’emplacement attendu : `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Consultez le [**rapport d’origine**](https://ronmasas.com/posts/bypass-macos-gatekeeper) pour plus d’informations.<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

Dans ce contournement, un fichier zip était créé en commençant la compression à partir de `application.app/Contents` plutôt que de `application.app`. Par conséquent, l’**attribut quarantine** était appliqué à tous les **fichiers de `application.app/Contents`** , mais **pas à `application.app`**, que Gatekeeper vérifiait, le contournement de Gatekeeper était donc possible, car lorsque `application.app` était lancé, il **ne possédait pas l’attribut quarantine.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Consultez le [**rapport original**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/) pour plus d’informations.<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Même si les composants sont différents, l’exploitation de cette vulnérabilité est très similaire à celle de la précédente. Dans ce cas, nous allons créer une archive Apple Archive à partir de **`application.app/Contents`** , afin que **`application.app` ne reçoive pas l’attribut de quarantaine** lors de sa décompression par **Utilitaire d’archive**.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Consultez le [**rapport original**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/) pour plus d’informations.<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

L’ACL **`writeextattr`** peut être utilisée pour empêcher quiconque d’écrire un attribut dans un fichier :

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

Pour le mécanisme `com.apple.acl.text`/AppleDouble et la reproduction complète du fichier annexe, consultez [Reproduction du contournement de la quarantaine par une ACL AppleDouble](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). La variante ZIP de l’application Gatekeeper utilise la séquence suivante :

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Consultez le [**rapport original**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/) pour plus d’informations.<sup>[[9]](#references)</sup>

Notez que cette vulnérabilité pouvait également être exploitée avec AppleArchives :

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Il a été découvert que **Google Chrome ne définissait pas l’attribut de quarantaine** sur les fichiers téléchargés en raison de problèmes internes à macOS.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble stocke les attributs d’un fichier dans un fichier distinct dont le nom commence par `._` ; cela facilite la copie des attributs de fichiers **d’un Mac à l’autre**. Toutefois, après la décompression d’un fichier AppleDouble, le fichier commençant par `._` **ne recevait pas l’attribut de quarantaine**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

La possibilité de créer un fichier auquel l’attribut de quarantaine ne sera pas attribué, permettait de **contourner Gatekeeper.** L’astuce consistait à **créer une application dans un fichier DMG** en utilisant la convention de nommage AppleDouble (commencer par `._`) et à créer un **fichier visible sous forme de lien symbolique vers ce fichier caché** , sans attribut de quarantaine.\
Lorsque le **fichier DMG est exécuté**, comme il ne possède pas d’attribut de quarantaine, il **contourne Gatekeeper**.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple a corrigé une erreur de logique de LaunchServices dans macOS Sonoma 14.0 en améliorant les vérifications. L’avis public indique seulement qu’une app pouvait contourner Gatekeeper ; ne déduisez donc pas de format de fichier vecteur ni de chaîne d’exploitation spécifique à partir de la seule entrée CVE.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Un contournement de Gatekeeper dans macOS 14.4 (publié en mars 2024), dû à la gestion des ZIP malveillants par `libarchive`, permettait à des apps d’échapper à l’évaluation. Effectuez la mise à jour vers la version 14.4 ou ultérieure, dans laquelle Apple a corrigé le problème.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

Un **workflow d’action rapide Automator** intégré à une app téléchargée pouvait se déclencher sans évaluation par Gatekeeper, car les workflows étaient considérés comme des données et exécutés par l’assistant Automator en dehors du parcours normal d’invite de notarisation. Un fichier `.app` conçu spécialement, intégrant une action rapide qui exécute un script shell (par exemple dans `Contents/PlugIns/*.workflow/Contents/document.wflow`), pouvait donc s’exécuter immédiatement au lancement. Apple a ajouté une boîte de dialogue de consentement supplémentaire et corrigé le parcours d’évaluation dans Ventura **13.7**, Sonoma **14.7** et Sequoia **15**.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Échecs de propagation de la quarantaine lors de l’extraction et aux limites de copie

Une étude de 2024 a relevé des lacunes de propagation dans les versions testées d’iZip (ZIP/TAR/7Z), d’Archiver (ARCHIVER/ZIP/TAR/7Z), de BetterZip (ZIP/TAR/7Z), de WinRAR (ZIP/TAR/7Z) et de 7z Utility (DMG/ZIP/7Z) ; elle a également constaté la perte de l’attribut lors de copies de l’hôte vers l’invité avec VMware Tools. Plusieurs éditeurs ont ensuite annoncé des correctifs : considérez donc ces noms comme des pistes pour des **tests de nouveau propres à chaque version**, et non comme une liste permanente de logiciels vulnérables. Le même problème de frontière de confiance concerne les flux de travail Unix natifs : `curl`/`scp` n’ajoutent pas de quarantaine, et les commandes `tar`/`unzip` n’en héritent pas automatiquement depuis une archive conteneur.<sup>[[15]](#references)</sup>

Pour les tests offensifs, comparez l’archive conteneur et l’application finale après **chaque** transition entre navigateur, client de messagerie, archive, image disque, synchronisation cloud, dossier partagé et copie de VM. Un refus explicite de `spctl` ne répare pas un attribut xattr manquant : en l’absence de quarantaine, le parcours normal de Gatekeeper au premier lancement peut ne jamais demander cette évaluation.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (issu de cette [présentation](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Créez un répertoire contenant une application.
- Ajoutez uchg à l’application.
- Compressez l’application dans un fichier tar.gz.
- Envoyez le fichier tar.gz à une victime.
- La victime ouvre le fichier tar.gz et lance l’application.
- Gatekeeper ne vérifie pas l’application.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Empêcher l’attribut xattr de quarantaine

Dans un bundle « .app », si l’attribut xattr de quarantaine ne lui est pas ajouté, Gatekeeper **ne sera pas déclenché** lors de son exécution.

Consultez [macOS FS Tricks](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks) pour découvrir des primitives fondées sur le système de fichiers, les indicateurs, les ACL et AppleDouble qui peuvent empêcher ou supprimer les attributs étendus.





## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Sécurité des plateformes Apple : à propos du contenu de sécurité de macOS Sonoma 14.4 (inclut CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light : comment macOS suit désormais la provenance des applications](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple : à propos du contenu de sécurité de macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors : macOS 15 Sequoia supprime le contournement de Gatekeeper par clic droit avec la touche Contrôle sur « Ouvrir »](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs : la découverte de CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990 : contourner Gatekeeper de macOS](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs découvre une vulnérabilité de Safari permettant de contourner Gatekeeper](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs identifie une vulnérabilité de l’Utilitaire d’archive de macOS permettant de contourner Gatekeeper (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Le talon d’Achille de Gatekeeper : découverte d’une vulnérabilité de macOS](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure : découverte d’un contournement de Gatekeeper (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Découvrir et signaler un exploit permettant de contourner Gatekeeper avec l’aide de Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023 : contournement des mécanismes de sécurité et de confidentialité de macOS — de Gatekeeper à la protection de l’intégrité du système (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple : contenu de sécurité de macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Forums des développeurs Apple : tester un produit notarié](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42 : contournement de Gatekeeper — révéler les faiblesses d’un mécanisme de sécurité de macOS](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
