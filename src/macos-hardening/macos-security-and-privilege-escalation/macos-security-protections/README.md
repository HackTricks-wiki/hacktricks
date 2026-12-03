# <span class="translation-source-anchor" id="macos-security-protections"></span>Protections de sécurité de macOS

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper désigne généralement la combinaison de **Quarantaine + Gatekeeper + XProtect**, trois modules de sécurité de macOS qui tentent d’**empêcher les utilisateurs d’exécuter des logiciels potentiellement malveillants téléchargés**.

Plus d’informations dans :


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Processus de limitation

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - Protection de l’intégrité du système


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>Bac à sable

La Sandbox de macOS **limite les applications** qui s’exécutent dans son environnement aux **actions autorisées spécifiées dans le profil Sandbox** utilisé par l’application. Cela permet de garantir que **l’application n’accède qu’aux ressources attendues**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **Transparence, consentement et contrôle**

**TCC (Transparence, consentement et contrôle)** est un framework de sécurité. Il est conçu pour **gérer les autorisations** des applications, notamment en réglementant leur accès aux fonctionnalités sensibles. Cela comprend des éléments tels que les **services de localisation, les contacts, les photos, le microphone, l’appareil photo, l’accessibilité et l’accès complet au disque**. TCC veille à ce que les applications ne puissent accéder à ces fonctionnalités qu’après avoir obtenu le consentement explicite de l’utilisateur, renforçant ainsi la confidentialité et le contrôle des données personnelles.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Contraintes de lancement/d’environnement et cache de confiance

Les contraintes de lancement de macOS sont une fonctionnalité de sécurité qui vise à **réglementer le démarrage des processus** en définissant **qui peut lancer** un processus, **comment** et **depuis où**. Introduites dans macOS Ventura, elles classent les binaires système dans des catégories de contraintes au sein d’un **cache de confiance**. Chaque binaire exécutable est soumis à des **règles** de **lancement**, notamment des contraintes **self**, **parent** et **responsible** . Étendues aux applications tierces sous le nom de contraintes d’**environnement** dans macOS Sonoma, ces fonctionnalités contribuent à limiter les risques d’exploitation du système en régissant les conditions de lancement des processus.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - Outil de suppression des logiciels malveillants

L’outil de suppression des logiciels malveillants (MRT) est un autre élément de l’infrastructure de sécurité de macOS. Comme son nom l’indique, la principale fonction de MRT est de **supprimer les logiciels malveillants connus des systèmes infectés**.

Lorsqu’un logiciel malveillant est détecté sur un Mac (par XProtect ou par tout autre moyen), MRT peut être utilisé pour **supprimer automatiquement le logiciel malveillant**. MRT fonctionne discrètement en arrière-plan et s’exécute généralement à chaque mise à jour du système ou au téléchargement d’une nouvelle définition de logiciel malveillant (il semble que les règles utilisées par MRT pour détecter les logiciels malveillants soient intégrées au binaire).

Bien que XProtect et MRT fassent tous deux partie des mesures de sécurité de macOS, ils remplissent des fonctions différentes :

- **XProtect** est un outil préventif. Il **vérifie les fichiers au moment de leur téléchargement** (via certaines applications) et, s’il détecte un type de logiciel malveillant connu, il **empêche l’ouverture du fichier**, empêchant ainsi le logiciel malveillant d’infecter votre système dès le départ.
- **MRT**, en revanche, est un **outil réactif**. Il intervient après la détection d’un logiciel malveillant sur un système, dans le but de supprimer le logiciel incriminé afin de nettoyer le système.

L’application MRT se trouve dans **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Gestion des tâches en arrière-plan

**macOS** **avertit** désormais l’utilisateur chaque fois qu’un outil utilise une **technique bien connue pour maintenir l’exécution du code** (comme les éléments d’ouverture, les daemons…), afin qu’il sache mieux **quel logiciel assure sa persistance**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Cela fonctionne avec un **daemon** situé dans `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` et l’**agent** dans `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

**`backgroundtaskmanagementd`** détecte qu’un élément est installé dans un dossier persistant en **récupérant les FSEvents** et en créant des **gestionnaires** pour ceux-ci.<sup>[[1]](#references)</sup>

De plus, un fichier plist situé dans `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup> contient une liste d’**applications bien connues** qui assurent fréquemment leur persistance et que maintient Apple.

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Énumération

Il est possible d’**énumérer tous** les éléments d’arrière-plan configurés à l’aide de l’outil CLI d’Apple :<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

De plus, il est également possible de répertorier ces informations avec [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Ces informations sont stockées dans **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** et le Terminal nécessite un accès complet au disque (FDA).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Manipuler BTM

Lorsqu’une nouvelle persistance est détectée, un événement de type **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`**. Ainsi, tout moyen d’**empêcher** l’envoi de cet **événement** ou d’empêcher l’**agent d’alerter** l’utilisateur aidera un attaquant à _**contourner**_ BTM.<sup>[[1]](#references)</sup>

- **Réinitialiser la base de données** : l’exécution de la commande suivante réinitialise la base de données (qui devrait être reconstruite à partir de zéro). Cependant, après cette opération, **aucune nouvelle alerte de persistance n’apparaît avant le redémarrage du système**.<sup>[[1]](#references)</sup>
  - Les droits **root** sont nécessaires.

```bash
# Reset the database
sfltool resettbtm
```

- **Arrêter l’agent** : il est possible d’envoyer un signal d’arrêt à l’agent afin qu’il **n’alerte pas l’utilisateur** lorsque de nouvelles détections sont effectuées.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Bogue** : si le **processus qui a créé la persistance se termine immédiatement après**, le daemon tente d’**obtenir des informations** à son sujet, **échoue**, **ne peut pas envoyer l’événement** indiquant qu’un nouvel élément assure sa persistance.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [OBTS v6.0 : « Démystifier (et contourner) la gestion des tâches en arrière-plan de macOS » - Patrick Wardle et Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Nouvel outil pour développeurs : « DumpBTM » - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Gérer les éléments d’ouverture et les tâches en arrière-plan sur Mac - Déploiement des plateformes Apple](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
