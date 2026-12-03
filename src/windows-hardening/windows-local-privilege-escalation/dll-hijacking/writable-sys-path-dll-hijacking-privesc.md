# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Élévation de privilèges par détournement de DLL via un PATH système accessible en écriture

{{#include ../../../banners/hacktricks-training.md}}

## Introduction

Si vous pouvez **écrire dans un répertoire du `PATH` à l’échelle du système** (et pas seulement dans votre `PATH` utilisateur), vous pourriez **élever vos privilèges** sur le système.

Cette situation peut être exploitée par **détournement de DLL** lorsqu’un service ou processus disposant de privilèges supérieurs tente de charger une DLL absente des emplacements précédents dans l’ordre de recherche et finit par rechercher dans le répertoire accessible en écriture du `PATH` système.

Une entrée `PATH` de la machine accessible en écriture n’est qu’une **possibilité d’exploitation**, pas une preuve d’exécution de code. Pour une application non empaquetée qui utilise l’ordre de recherche standard, le `PATH` est consulté après la redirection, les API sets, SxS, la liste des modules chargés, KnownDLLs, les répertoires de l’application et de Windows, ainsi que le répertoire courant. Un chemin complet ou une stratégie `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` peut exclure complètement le `PATH`.<sup>[[4]](#references)</sup>

Pour en savoir plus sur le **détournement de DLL**, consultez :

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Élévation de privilèges par détournement de DLL

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Trouver une DLL manquante

Commencez par **identifier un processus** qui s’exécute avec des **privilèges supérieurs** et tente de **charger une DLL depuis un répertoire accessible en écriture du `PATH` système**.

N’oubliez pas que cette technique dépend d’une entrée **PATH de la machine/système** , et pas uniquement de votre **PATH utilisateur**. Il est donc utile, avant de consacrer du temps à Procmon, d’énumérer les entrées du **PATH de la machine** et de vérifier lesquelles sont accessibles en écriture :<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

Le texte des ACL peut être trompeur, car l’appartenance à des groupes, les ACE de refus et les autorisations héritées influent sur le résultat. Dans le cadre d’un test autorisé, une tentative de création puis de suppression vérifie les **droits effectifs du jeton actuel** (cette opération est intrusive et peut déclencher des alertes) :<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Confirmer le `PATH` effectif de la cible

Le `PATH` de la machine lu dans le registre correspond à des données de configuration ; le chargeur utilise le bloc d’environnement du **processus cible**. Chaque processus possède un bloc d’environnement, et un processus enfant hérite normalement d’une copie de celui de son parent. Par conséquent, un service de longue durée peut conserver une ancienne valeur, et l’environnement personnalisé d’un service peut différer de la valeur observée dans votre interpréteur de commandes. Considérez comme référence fiable une vérification Procmon observée du répertoire exact par le PID cible ; après avoir modifié le `PATH` dans un labo, redémarrez l’arborescence de processus concernée ou redémarrez l’ordinateur avant de conclure que la recherche n’a pas lieu.<sup>[[5]](#references)</sup>

Dans ces cas, le problème est que ces processus sont probablement déjà en cours d’exécution. Pour identifier les DLL que les services tentent de charger sans y parvenir, lancez Procmon le plus tôt possible (avant le démarrage des processus), puis :

> [!WARNING]
> L’ajout d’un répertoire accessible en écriture par un utilisateur au `PATH` de la machine **crée la situation vulnérable**. Faites-le uniquement dans une machine virtuelle de recherche isolée afin de voir quels processus privilégiés consultent le `PATH` ; sur une machine faisant l’objet d’une évaluation, surveillez l’entrée accessible en écriture existante sans modifier la configuration système.<sup>[[1]](#references)</sup>

- **Créez** le dossier `C:\privesc_hijacking` et ajoutez le chemin `C:\privesc_hijacking` à la **variable d’environnement Path système**. Vous pouvez le faire **manuellement** ou avec **PS** :

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- Lancez **`procmon`** , puis allez dans **`Options`** --> **`Enable boot logging`** et cliquez sur **`OK`** dans l’invite.
- Ensuite, **redémarrez**. Une fois l’ordinateur redémarré, **`procmon`** commencera à **enregistrer** les événements dès que possible.
- Une fois que **Windows** a **démarré, exécutez de nouveau `procmon`** ; il vous indiquera qu’il a déjà été lancé et vous **demandera si vous souhaitez enregistrer** les événements dans un fichier. Répondez **oui** et **enregistrez les événements dans un fichier**.
- **Une fois** le **fichier** **généré**, **fermez** la fenêtre **`procmon`** ouverte et **ouvrez le fichier d’événements**.
- Ajoutez ces **filtres** pour trouver toutes les DLL qu’un **processus a tenté de charger** depuis le dossier inscriptible du chemin système :

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **La journalisation du démarrage n’est nécessaire que pour les services qui démarrent trop tôt** pour être observés autrement. Si vous pouvez **déclencher le service/programme cible à la demande** (par exemple, en interagissant avec son interface COM, en redémarrant le service ou en relançant une tâche planifiée), il est généralement plus rapide de conserver une capture Procmon normale avec des filtres tels que **`Path contains .dll`**, **`Result is NAME NOT FOUND`** et **`Path begins with <writable_machine_path>`**.

### <span class="translation-source-anchor" id="missed-dlls"></span>DLL manquantes

En exécutant ceci sur une **machine virtuelle Windows 11 gratuite (VMware)** , j’ai obtenu les résultats suivants :

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

Dans ce cas, ignorez les résultats `.exe`. Les tentatives de chargement de DLL manquantes provenaient de :

| Service                         | DLL                | Ligne de commande                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Planificateur de tâches (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Service de stratégie de diagnostic (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

L’exemple suivant utilise la technique décrite dans cet article sur [**l’exploitation de `WptsExtensions.dll` à des fins d’élévation de privilèges**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Autres candidats à examiner

`WptsExtensions.dll` en est un bon exemple, mais ce n’est pas la seule **DLL fantôme** récurrente dans les services privilégiés. Les règles de recherche modernes et les catalogues publics de détournement recensent toujours des noms tels que :<sup>[[2]](#references)</sup>

| Service / Scénario | DLL manquante | Remarques |
| --- | --- | --- |
| Planificateur de tâches (`Schedule`) | `WptsExtensions.dll` | Candidat classique pour **SYSTEM** sur les systèmes clients. Intéressant lorsque le répertoire inscriptible figure dans le **PATH de la machine** et que le service recherche la DLL au démarrage. |
| NetMan sur Windows Server | `wlanhlp.dll` / `wlanapi.dll` | Intéressant dans les éditions **serveur** , car le service s’exécute en tant que **SYSTEM** et peut être **déclenché à la demande par un utilisateur normal** dans certaines versions, ce qui est préférable aux cas où un redémarrage est nécessaire. |
| Service de plateforme des appareils connectés (`CDPSvc`) | `cdpsgshims.dll` | Renvoie généralement d’abord **`NT AUTHORITY\LOCAL SERVICE`** . Cela suffit souvent encore, car le jeton possède **`SeImpersonatePrivilege`** ; vous pouvez donc enchaîner avec [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md). |

Considérez ces noms comme des **indices de triage**, et non comme des résultats garantis : ils dépendent de la **version et de la build**, et Microsoft peut modifier le comportement d’une version à l’autre. L’essentiel est de rechercher des **DLL manquantes dans les services privilégiés qui parcourent le PATH de la machine**, en particulier si le service peut être **déclenché à nouveau sans redémarrage**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Valider une candidate avant de l’exploiter

Un événement `NAME NOT FOUND` ne suffit pas à lui seul. Avant de déposer une charge utile, vérifiez toute la chaîne :<sup>[[1]](#references)[[4]](#references)</sup>

1. L’événement correspond au **PID, à la ligne de commande, au compte de service et au niveau d’intégrité** attendus, et le chemin manquant est bien le répertoire exact du `PATH` de la machine dans lequel l’écriture est possible.
2. Pour le même nom de base de DLL, aucun répertoire précédent ne renvoie `SUCCESS`, et le module n’est pas fourni par la liste des modules chargés, KnownDLLs, la redirection ou un manifeste SxS.
3. La vérification se répète lorsqu’un utilisateur à faibles privilèges déclenche l’action prévue. Une recherche effectuée uniquement au démarrage est exploitable, mais bien moins pratique qu’une recherche à la demande.
4. L’architecture de la charge utile correspond à celle du processus. Si l’application résout ensuite des exports, créez un proxy de la DLL légitime ou exportez les symboles attendus ; voir [Créer et compiler des DLL](README.md#creating-and-compiling-dlls).
5. Commencez par utiliser une DLL témoin inoffensive qui consigne le PID, l’identité et l’horodatage. Dans Procmon, exigez un **`Load Image`** réussi depuis le chemin où elle a été placée, plutôt que de supposer qu’une vérification de fichier précédente a entraîné son exécution.

### Exploitation

Pour **élever les privilèges**, détournez **`WptsExtensions.dll`**. Une fois le **chemin** et le **nom** connus, générez la DLL malveillante.

Vous pouvez [**essayer d’utiliser l’un de ces exemples**](README.md#creating-and-compiling-dlls). Vous pourriez exécuter des charges utiles telles que : obtenir un shell inversé, ajouter un utilisateur, lancer un beacon…

> [!WARNING]
> Notez que **les services ne s’exécutent pas tous** en tant que **`NT AUTHORITY\SYSTEM`**. Certains s’exécutent en tant que **`NT AUTHORITY\LOCAL SERVICE`**, qui dispose de **moins de privilèges** ; abuser de l’un de ces services peut donc ne pas vous permettre de créer un nouvel utilisateur.\
> Cependant, ce compte dispose du droit utilisateur **`SeImpersonatePrivilege`** , vous pouvez donc utiliser la [**suite Potato pour élever les privilèges**](../roguepotato-and-printspoofer.md). Dans ce cas, un shell inversé est une meilleure option que d’essayer de créer un utilisateur.

Le service **Planificateur de tâches** s’exécute normalement en tant que **`NT AUTHORITY\SYSTEM`**, mais vérifiez le déploiement réel et ne déduisez pas l’identité d’exécution du seul nom du service :<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Après avoir **généré la DLL malveillante** (_dans mon cas, j’ai utilisé un shell inversé x64 et j’ai obtenu un shell, mais Defender l’a tué parce qu’il provenait de msfvenom_), enregistrez-la dans le chemin système accessible en écriture sous le nom **WptsExtensions.dll** , puis **redémarrez** l’ordinateur (ou redémarrez le service, ou faites le nécessaire pour relancer le service ou le programme concerné).

Lorsque le service redémarre, la **DLL devrait être chargée et exécutée** (vous pouvez **réutiliser** l’astuce de **Procmon** pour vérifier si la **bibliothèque a été chargée comme prévu**).

> [!NOTE]
> Planifiez le nettoyage avant de déclencher l’action. Un service peut garder la DLL mappée et verrouiller le fichier jusqu’à son arrêt ; pour `WptsExtensions.dll`, l’arrêt du Planificateur de tâches nécessite des droits élevés. Après avoir obtenu le contexte voulu, arrêtez la cible en toute sécurité, supprimez la charge utile et restaurez toute modification de `PATH` effectuée uniquement pour le laboratoire.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Correction / détection

Supprimez les autorisations d’écriture trop permissives de tous les répertoires de `PATH` de la machine et supprimez les entrées obsolètes. Les développeurs devraient charger les bibliothèques de confiance en indiquant leur chemin complet ou limiter la résolution à l’aide des indicateurs de recherche de `SetDefaultDllDirectories` / `LoadLibraryEx`. Les défenseurs peuvent corréler les modifications de `PATH` de la machine avec le chargement de DLL, par des processus privilégiés, depuis des répertoires non système accessibles en écriture aux utilisateurs.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Détournement de DLL sous Windows (on l’espère) expliqué clairement](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [DLL suspecte chargée à des fins de persistance ou d’élévation de privilèges](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [Détournement de DLL – Élévation de privilèges sous Windows](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Ordre de recherche des bibliothèques de liens dynamiques](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Variables d’environnement](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
