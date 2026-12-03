# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Liste de contrôle – élévation de privilèges locale sous Windows

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Meilleur outil pour rechercher des vecteurs d’élévation de privilèges locaux sous Windows :** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Informations système](windows-local-privilege-escalation/index.html#system-info)

- [ ] Obtenir les [**informations système**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Rechercher des [**exploits à l’aide de scripts**](windows-local-privilege-escalation/index.html#version-exploits) pour le **noyau**
- [ ] Utiliser **Google pour rechercher** des **exploits** du noyau
- [ ] Utiliser **searchsploit pour rechercher** des **exploits** du noyau
- [ ] Des informations intéressantes dans les [**variables d’environnement**](windows-local-privilege-escalation/index.html#environment) ?
- [ ] Des mots de passe dans l’[**historique PowerShell**](windows-local-privilege-escalation/index.html#powershell-history) ?
- [ ] Des informations intéressantes dans les [**paramètres Internet**](windows-local-privilege-escalation/index.html#internet-settings) ?
- [ ] [**Lecteurs**](windows-local-privilege-escalation/index.html#drives) ?
- [ ] [**Exploit WSUS**](windows-local-privilege-escalation/index.html#wsus) ?
- [ ] [**Programmes de mise à jour automatique d’agents tiers / abus d’IPC**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated) ?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Énumération de la journalisation et des antivirus](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Vérifier les paramètres [**d’audit** ](windows-local-privilege-escalation/index.html#audit-settings)et [**WEF** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Vérifier [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Vérifier si [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)est actif
- [ ] [**Protection LSA**](windows-local-privilege-escalation/index.html#lsa-protection) ?
- [ ] [**Credential Guard**](windows-local-privilege-escalation/index.html#credentials-guard)[ ?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Informations d’identification mises en cache**](windows-local-privilege-escalation/index.html#cached-credentials) ?
- [ ] Vérifier la présence d’un [**antivirus**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] [**Stratégie AppLocker**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy) ?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Protection de l’administration / élévation silencieuse via UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Propagation du Registre d’accessibilité du Bureau sécurisé (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Privilèges utilisateur**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Vérifier les [**privilèges de l’** utilisateur **actuel**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Êtes-vous [**membre d’un groupe privilégié**](windows-local-privilege-escalation/index.html#privileged-groups) ?
- [ ] Vérifier si ces [privilèges sont présents dans le jeton actuel](windows-local-privilege-escalation/access-tokens.md), même s’ils sont indiqués comme **Désactivés** : **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Un privilège désactivé ne peut être activé que s’il figure déjà dans le jeton.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Vérifier la présence de [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md), un droit de maintenance des volumes. À lui seul, ce privilège ne donne pas accès à la lecture des volumes bruts ; l’ouverture d’un disque ou d’un volume est également soumise à des exigences d’accès distinctes.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Sessions utilisateur**](windows-local-privilege-escalation/index.html#logged-users-sessions) ?
- [ ] Vérifier l’accès aux [**dossiers personnels des utilisateurs**](windows-local-privilege-escalation/index.html#home-folders)
- [ ] Vérifier la [**stratégie de mot de passe**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] Que contient le [**presse-papiers**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard) ?

### <span class="translation-source-anchor" id="network"></span>[Réseau](windows-local-privilege-escalation/index.html#network)

- [ ] Vérifier les **informations** [**réseau** **actuelles**](windows-local-privilege-escalation/index.html#network)
- [ ] Vérifier les **services locaux cachés** auxquels l’accès depuis l’extérieur est restreint

### <span class="translation-source-anchor" id="running-processes"></span>[Processus en cours d’exécution](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Fichiers binaires des processus : [**autorisations sur les fichiers et dossiers**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**Extraction de mots de passe en mémoire**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Applications d’interface graphique non sécurisées**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Voler des identifiants avec **des processus intéressants** via `ProcDump.exe` ? (Firefox, Chrome, etc.)

### [Services](windows-local-privilege-escalation/index.html#services)

- [ ] [Pouvez-vous **modifier un service quelconque** ?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Peux-tu **modifier** le **binaire** **exécuté** par un **service** quelconque ?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Peux-tu **modifier** le **registre** d’un **service** quelconque ?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Peux-tu tirer parti du **chemin** d’un binaire de **service sans guillemets** ?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Déclencheurs de service : énumérer et déclencher des services privilégiés](windows-local-privilege-escalation/service-triggers.md)

### [**Applications**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Autorisations d’écriture** [**sur les applications installées**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Applications au démarrage**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Pilotes** [**vulnérables**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[Détournement de DLL](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Peux-tu **écrire dans un dossier du PATH** ?
- [ ] Existe-t-il un binaire de service connu qui **tente de charger une DLL inexistante** ?
- [ ] Peux-tu **écrire** dans un **dossier de binaires** quelconque ?

### <span class="translation-source-anchor" id="network-1"></span>[Réseau](windows-local-privilege-escalation/index.html#network)

- [ ] Énumérer le réseau (partages, interfaces, routes, voisins, ...)
- [ ] Examiner en particulier les services réseau à l’écoute sur localhost (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Identifiants Windows](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)identifiants
- [ ] Identifiants de [**Windows Vault**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) que vous pourriez utiliser ?
- [ ] [**Identifiants DPAPI**](windows-local-privilege-escalation/index.html#dpapi) intéressants ?
- [ ] Mots de passe des [**réseaux Wi-Fi enregistrés**](windows-local-privilege-escalation/index.html#wifi) ?
- [ ] Informations intéressantes dans les [**connexions RDP enregistrées**](windows-local-privilege-escalation/index.html#saved-rdp-connections) ?
- [ ] Mots de passe dans les [**commandes récemment exécutées**](windows-local-privilege-escalation/index.html#recently-run-commands) ?
- [ ] Mots de passe du [**Gestionnaire d’identifiants du Bureau à distance**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager) ?
- [ ] [**AppCmd.exe** existe](windows-local-privilege-escalation/index.html#appcmd-exe) ? Identifiants ?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm) ? Chargement latéral de DLL ?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Fichiers et registre (identifiants)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty :** [**Identifiants**](windows-local-privilege-escalation/index.html#putty-creds) **et** [**Clés d’hôte SSH**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**Clés SSH dans le registre**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry) ?
- [ ] Mots de passe dans les [**fichiers d’installation sans assistance**](windows-local-privilege-escalation/index.html#unattended-files) ?
- [ ] Une sauvegarde de [**SAM et SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups) ?
- [ ] Si un accès lisible à un handle de volume brut est autorisé indépendamment, évaluez l’exposition éventuelle de `SAM`, `SYSTEM`, des données DPAPI et de `MachineKeys` ; ne déduisez pas cet accès du seul privilège **SeManageVolumePrivilege** .<sup>[[5]](#references)</sup>
- [ ] [**Identifiants cloud**](windows-local-privilege-escalation/index.html#cloud-credentials) ?
- [ ] Fichier [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml) ?
- [ ] [**Mot de passe GPP mis en cache**](windows-local-privilege-escalation/index.html#cached-gpp-pasword) ?
- [ ] Mot de passe dans le [**fichier de configuration Web IIS**](windows-local-privilege-escalation/index.html#iis-web-config) ?
- [ ] Informations intéressantes dans les [**journaux** **Web**](windows-local-privilege-escalation/index.html#logs) ?
- [ ] Voulez-vous [**demander ses identifiants**](windows-local-privilege-escalation/index.html#ask-for-credentials) à l’utilisateur ?
- [ ] Des [**fichiers intéressants dans la Corbeille**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin) ?
- [ ] D’autres [**clés de registre contenant des identifiants**](windows-local-privilege-escalation/index.html#inside-the-registry) ?
- [ ] Dans les [**données du navigateur**](windows-local-privilege-escalation/index.html#browsers-history) (bases de données, historique, favoris, ...) ?
- [ ] [**Recherche générique de mots de passe**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) dans les fichiers et le registre
- [ ] [**Outils**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) de recherche automatique de mots de passe

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Handles divulgués](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Avez-vous accès à un handle quelconque d’un processus exécuté par un administrateur ?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Usurpation d’identité par un client de canal nommé](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Vérifiez si vous pouvez en abuser



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Project Zero - Contourner la protection administrateur en exploitant l’accès à l’interface utilisateur](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Privilèges](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Modification des privilèges dans un jeton](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile pour les disques physiques et les volumes](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Gestion des privilèges dans un système de fichiers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
