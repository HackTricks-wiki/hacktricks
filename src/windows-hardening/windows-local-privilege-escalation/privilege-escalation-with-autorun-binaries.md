# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>Élévation de privilèges avec Autoruns

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic** peut servir à lancer des programmes au **démarrage**. Pour voir quels binaires sont configurés pour se lancer au démarrage, utilisez :

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>Tâches planifiées

Les **tâches** peuvent être planifiées selon une **fréquence précise**. Utilisez les commandes suivantes pour voir quels binaires sont planifiés pour s’exécuter :

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

Une tâche créée avec `/sc ONLOGON /rl HIGHEST` demande le niveau d’exécution le plus élevé **disponible pour le principal auquel elle est enregistrée** ; cette option, à elle seule, ne modifie pas ce principal et ne contourne pas l’UAC. Un processus à faibles privilèges ne peut ni enregistrer une tâche avec le niveau d’exécution le plus élevé ni choisir SYSTEM comme identité de la tâche. Considérez l’exemple ci-dessus comme une action effectuée par un appelant déjà élevé, et non comme un moyen de passer d’un utilisateur standard à SYSTEM.<sup>[[8]](#references)</sup>

Une tâche activée qui s’exécute en tant que SYSTEM mérite d’être examinée, même si sa définition et son fichier d’action sont protégés. [Le Planificateur de tâches exige que la tâche dispose de l’autorisation d’exécution pour être lancée à la demande](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks). Si un utilisateur à faibles privilèges dispose de cette autorisation, examinez l’action exacte, en particulier les scripts PowerShell qui modifient les ACL d’Active Directory ou réinitialisent les paramètres de protection des comptes. Vérifiez le paramètre `AllowDemandStart` de la tâche, ainsi que les entrées et les effets du script ; l’autorisation de lancer une tâche fixe ne donne pas, à elle seule, la possibilité d’exécuter du code arbitraire.

## <span class="translation-source-anchor" id="folders"></span>Dossiers

Tous les binaires situés dans les **dossiers de démarrage sont exécutés au démarrage**. Les dossiers de démarrage courants sont ceux énumérés dans la suite, mais l’emplacement du dossier de démarrage est indiqué dans le Registre. [Consultez cette page pour savoir où.](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

Une entrée de démarrage d’un utilisateur disposant de privilèges plus élevés peut lancer un script protégé qui ouvre à répétition des fichiers depuis un répertoire dans lequel un autre utilisateur peut écrire. Avant de considérer ce répertoire comme un vecteur d’élévation de privilèges, vérifiez la **véritable identité utilisée à l’ouverture de session** pour l’entrée, le répertoire d’entrée du script et ses ACL, ainsi que l’action exacte. En particulier, [`hh.exe` ouvre les fichiers d’aide HTML compilés (`.chm`](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program) ; un script qui lui transmet des fichiers fournis par l’appelant franchit une limite de confiance du contenu, même s’il vérifie le nom du fichier ou ses premiers octets. [Les stratégies HTML Help peuvent restreindre les raccourcis exécutables](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands) ; vérifiez donc la stratégie installée et le comportement du contenu accessible. Une extension `.chm` ou des octets magiques ne prouvent pas, à eux seuls, qu’une exécution de code avec des privilèges supérieurs est possible. Examinez l’exécution automatique, la ligne de commande du processus et les autorisations sur le chemin sans ouvrir le fichier non fiable pendant l’inventaire.

La même limite de confiance du contenu s’applique lorsqu’une personne disposant de privilèges plus élevés **ouvre manuellement** un fichier `.chm` depuis un dossier de documentation qu’un autre utilisateur peut remplacer. Vérifiez les droits d’écriture sur le fichier exact et son répertoire parent, l’identité réelle de l’utilisateur de la visionneuse et l’événement d’ouverture, ainsi que la stratégie HTML Help effective. Un dossier accessible en écriture ou une demande d’examen de la documentation ne prouve pas que l’utilisateur disposant de privilèges plus élevés a ouvert un contenu contrôlé par un attaquant.

> **Pour info** : Les vulnérabilités de type *traversée de répertoires* lors de l’extraction d’archives (comme celle exploitée dans WinRAR avant la version 7.13 – CVE-2025-8088) peuvent être utilisées pour **déposer des charges utiles directement dans ces dossiers de démarrage lors de la décompression**, ce qui entraîne l’exécution de code à la prochaine ouverture de session de l’utilisateur. Pour une analyse approfondie de cette technique, voir :


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>Registre

> [!TIP]
> [Remarque à partir d’ici](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f) : l’entrée de registre **Wow6432Node** indique que vous utilisez une version 64 bits de Windows. Le système d’exploitation utilise cette clé pour afficher une vue distincte de HKEY_LOCAL_MACHINE\SOFTWARE destinée aux applications 32 bits exécutées sur des versions 64 bits de Windows.

### <span class="translation-source-anchor" id="runs"></span>Exécution

Registre d’exécution automatique **couramment utilisé** :

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

Les clés de registre appelées **Run** et **RunOnce** sont conçues pour exécuter automatiquement des programmes chaque fois qu’un utilisateur ouvre une session sur le système. La ligne de commande définie comme valeur de données d’une clé est limitée à 260 caractères maximum.<sup>[[2]](#references)</sup>

**Exécutions de services** (permet de contrôler le démarrage automatique des services au démarrage du système) :

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**RunOnceEx :**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

Dans Windows Vista et les versions ultérieures, les clés de registre **Run** et **RunOnce** ne sont pas générées automatiquement. Les entrées de ces clés peuvent soit démarrer directement des programmes, soit les définir comme dépendances. Par exemple, pour charger un fichier DLL à l’ouverture de session, on peut utiliser la clé de registre **RunOnceEx** avec une clé « Depend ». Ceci est illustré par l’ajout d’une entrée de registre permettant d’exécuter « C:\temp\evil.dll » au démarrage du système :<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **Exploitation 1** : si vous pouvez écrire dans l’une des clés de registre mentionnées sous **HKLM** , vous pouvez élever vos privilèges lorsqu’un autre utilisateur se connecte.

> [!TIP]
> **Exploitation 2** : si vous pouvez écraser l’un des fichiers binaires indiqués dans une des clés de registre sous **HKLM** , vous pouvez modifier ce fichier binaire en y ajoutant une porte dérobée, qui sera exécutée lorsqu’un autre utilisateur se connectera, et ainsi élever vos privilèges.

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>Chemin de démarrage

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

Les raccourcis placés dans le dossier **Startup** déclenchent automatiquement le lancement de services ou d’applications à l’ouverture de session de l’utilisateur ou au redémarrage du système. L’emplacement du dossier **Startup** est défini dans le registre, à la fois pour les portées **ordinateur local** et **utilisateur actuel** . Cela signifie que tout raccourci ajouté à ces emplacements **Startup** spécifiés garantit le démarrage du service ou du programme associé après l’ouverture de session ou le redémarrage, ce qui constitue une méthode simple pour planifier l’exécution automatique de programmes.<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
> Si vous pouvez remplacer un dossier \[User] Shell sous **HKLM**, vous pourrez le rediriger vers un dossier sous votre contrôle et y placer une porte dérobée, qui sera exécutée chaque fois qu’un utilisateur ouvrira une session sur le système, ce qui permettra d’élever vos privilèges.

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### UserInitMprLogonScript

- `HKCU\Environment\UserInitMprLogonScript`

Cette valeur de registre propre à chaque utilisateur peut pointer vers un script ou une commande exécuté(e) lorsque cet utilisateur ouvre une session. Il s’agit principalement d’un mécanisme de **persistance** , car il ne s’exécute que dans le contexte de l’utilisateur concerné, mais il mérite tout de même d’être vérifié lors des analyses post-exploitation et de démarrage automatique.<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> Si vous pouvez modifier cette valeur pour l’utilisateur actuel, vous pouvez relancer l’exécution à la prochaine ouverture de session interactive, sans avoir besoin de droits d’administrateur. Si vous pouvez la modifier dans la ruche d’un autre utilisateur, vous pourrez peut-être exécuter du code lorsque celui-ci ouvrira une session.

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- Privilégiez les chemins complets vers des fichiers de lancement `.bat`, `.cmd`, `.ps1` ou autres, déjà accessibles en lecture pour l’utilisateur cible.
- Ce mécanisme persiste après la fermeture de session et le redémarrage, jusqu’à la suppression de la valeur.
- Contrairement à `HKLM\...\Run`, cela ne **confère pas** de privilèges élevés à lui seul ; il s’agit d’un mécanisme de persistance à l’échelle de l’utilisateur.

### <span class="translation-source-anchor" id="winlogon-keys"></span>Clés Winlogon

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

En général, la clé **Userinit** est définie sur **userinit.exe**. Toutefois, si cette clé est modifiée, l’exécutable spécifié sera également lancé par **Winlogon** à l’ouverture de session de l’utilisateur. De même, la clé **Shell** est censée pointer vers **explorer.exe**, qui est l’interpréteur de commandes par défaut de Windows.<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> Si vous pouvez remplacer la valeur du registre ou le binaire, vous pourrez élever vos privilèges.

### <span class="translation-source-anchor" id="policy-settings"></span>Paramètres de stratégie

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

Vérifiez la clé **Run** .

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### <span class="translation-source-anchor" id="alternateshell"></span>Shell alternatif

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>Modifier l’invite de commandes du mode sans échec

Dans le registre Windows, sous `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot`, la valeur **`AlternateShell`** est définie par défaut sur `cmd.exe`. Cela signifie que lorsque vous choisissez « Mode sans échec avec invite de commandes » au démarrage (en appuyant sur F8), c’est `cmd.exe` qui est utilisé. Cependant, il est possible de configurer votre ordinateur pour qu’il démarre automatiquement dans ce mode, sans avoir à appuyer sur F8 ni à le sélectionner manuellement.

Étapes pour créer une option de démarrage lançant automatiquement le « Mode sans échec avec invite de commandes » :<sup>[[5]](#references)</sup>

1. Modifiez les attributs du fichier `boot.ini` pour supprimer les attributs lecture seule, système et masqué : `attrib c:\boot.ini -r -s -h`
2. Ouvrez `boot.ini` pour le modifier.
3. Insérez une ligne telle que : `multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. Enregistrez les modifications apportées à `boot.ini`.
5. Rétablissez les attributs de fichier d’origine : `attrib c:\boot.ini +r +s +h`

- **Exploitation 1 :** La modification de la clé de registre **AlternateShell** permet de configurer un interpréteur de commandes personnalisé, ce qui peut servir à obtenir un accès non autorisé.
- **Exploit 2 (autorisations d’écriture sur PATH) :** Des autorisations d’écriture sur n’importe quelle partie de la variable système **PATH** , en particulier avant `C:\Windows\system32`, permettent d’exécuter un `cmd.exe` personnalisé, qui pourrait servir de porte dérobée si le système démarre en mode sans échec.
- **Exploit 3 (autorisations d’écriture sur PATH et boot.ini) :** Un accès en écriture à `boot.ini` permet un démarrage automatique en mode sans échec, facilitant un accès non autorisé au prochain redémarrage.

Pour vérifier le paramètre **AlternateShell** actuel, utilisez les commandes suivantes :

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>Composant installé

Active Setup est une fonctionnalité de Windows qui **s’exécute avant le chargement complet de l’environnement de bureau**. Elle donne la priorité à l’exécution de certaines commandes, qui doivent être terminées avant que la connexion de l’utilisateur ne se poursuive. Ce processus a lieu avant même le déclenchement d’autres entrées de démarrage, telles que celles des sections Run ou RunOnce du registre.

Active Setup est géré à l’aide des clés de registre suivantes :

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

Ces clés contiennent divers sous-clés, chacune correspondant à un composant particulier. Les valeurs de clé présentant un intérêt particulier sont les suivantes :

- **IsInstalled :**
  - `0` indique que la commande du composant ne sera pas exécutée.
  - `1` signifie que la commande sera exécutée une fois pour chaque utilisateur. C’est le comportement par défaut si la valeur `IsInstalled` est absente.
- **StubPath :** définit la commande à exécuter par Active Setup. Il peut s’agir de n’importe quelle ligne de commande valide, par exemple pour lancer `notepad`.

**Informations sur la sécurité :**

- Modifier ou écrire dans une clé où **`IsInstalled`** est défini sur `"1"`, avec un **`StubPath`** spécifique, peut entraîner l’exécution de commandes non autorisée, potentiellement à des fins d’élévation de privilèges.
- Modifier le fichier binaire référencé par une valeur **`StubPath`** peut également permettre une élévation de privilèges, si les autorisations sont suffisantes.

Pour examiner les configurations **`StubPath`** des composants Active Setup, vous pouvez utiliser les commandes suivantes :

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>Objets d’aide du navigateur

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>Présentation des objets d’aide du navigateur (BHO)

Les objets d’aide du navigateur (BHO) sont des modules DLL qui ajoutent des fonctionnalités à Internet Explorer de Microsoft. Ils se chargent dans Internet Explorer et l’Explorateur Windows à chaque démarrage. Toutefois, leur exécution peut être bloquée en définissant la clé **NoExplorer** sur 1, ce qui les empêche de se charger avec les instances de l’Explorateur Windows.<sup>[[1]](#references)</sup>

Les BHO sont compatibles avec Windows 10 via Internet Explorer 11, mais ne sont pas pris en charge dans Microsoft Edge, le navigateur par défaut des versions plus récentes de Windows.

Pour rechercher les BHO enregistrés sur un système, vous pouvez examiner les clés de registre suivantes :

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

Chaque BHO est représenté dans le Registre par son **CLSID** , qui sert d’identifiant unique. Vous trouverez des informations détaillées sur chaque CLSID sous `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`.

Pour rechercher des BHO dans le Registre, vous pouvez utiliser les commandes suivantes :

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Extensions d’Internet Explorer

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

Notez que le Registre contiendra une nouvelle entrée pour chaque DLL, représentée par le **CLSID**. Vous trouverez les informations sur le CLSID dans `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`

### <span class="translation-source-anchor" id="font-drivers"></span>Pilotes de polices

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>Commande Ouvrir

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>Gestionnaires COM du menu contextuel

Les gestionnaires du menu contextuel de l’Explorateur sont des extensions du shell enregistrées sous des clés telles que `HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers` et `HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers`. La valeur par défaut d’un gestionnaire, ou parfois le nom de sa clé, correspond à un CLSID. Suivez ce CLSID jusqu’à `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32` ; sa valeur par défaut indique le nom de la DLL chargée lors de l’appel du gestionnaire.

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

Vérifiez les vues du Registre 32 bits et 64 bits. `HKCR` fusionne les inscriptions de classes par utilisateur et à l’échelle de la machine ; vérifiez donc quelle clé sous-jacente un processus va résoudre. Une identité à faibles privilèges pouvant modifier une valeur `InprocServer32` à l’échelle de la machine peut rediriger un processus plus privilégié vers une autre DLL, mais cette élévation de privilèges nécessite que le processus appelle le gestionnaire. Un chemin d’accès à une DLL modifiable peut présenter un risque similaire, même si la valeur du Registre elle-même est protégée.

### <span class="translation-source-anchor" id="image-file-execution-options"></span>Options d’exécution des fichiers image

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## Sysinternals

Notez que tous les emplacements où vous pouvez trouver des programmes à démarrage automatique sont **déjà analysés par**[ **winpeas.exe**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe). Cependant, pour obtenir une **liste plus exhaustive des fichiers à exécution automatique** , vous pouvez utiliser [autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)de Sysinternals :

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>En savoir plus

**Trouver d’autres programmes à exécution automatique, comme ceux dans le Registre, dans** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Mécanismes courants de persistance des logiciels malveillants](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 – Exécution automatique au démarrage ou à l’ouverture de session : clés d’exécution du Registre / dossier de démarrage](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 – Scripts d’initialisation au démarrage ou à l’ouverture de session : script d’ouverture de session (Windows)](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns – Catégories de démarrage automatique (Dépannage avec les outils Windows Sysinternals, 2e édition)](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [Comment ajouter une option de démarrage qui lance un autre interpréteur de commandes ?](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Récapitulatif de Metasploit 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [PR Metasploit n° 21032 – windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn – Contextes de sécurité des tâches](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
