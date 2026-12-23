# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Clés intéressantes du Registre Windows

{{#include ../../../banners/hacktricks-training.md}}

Les ruches du Registre Windows sont l’un des moyens les plus rapides de passer de _que s’est-il passé ?_ à _quel utilisateur, quand et depuis où ?_. Pour l’analyse en direct, privilégiez `CurrentControlSet` ; pour l’analyse hors ligne d’une ruche, déterminez d’abord quel `ControlSet00x` était actif au lieu de coder en dur `ControlSet001`.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Version de Windows et informations sur le propriétaire

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion` : édition et version de Windows, heure d’installation, propriétaire enregistré, nom du produit et autres métadonnées de version.
- `SYSTEM\Select` : associe `Current`, `Default` et `LastKnownGood` aux valeurs réelles de `ControlSet00x` utilisées par le système.

### <span class="translation-source-anchor" id="computer-name"></span>Nom de l’ordinateur

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName` : nom d’hôte actuel.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Paramètre de fuseau horaire

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation` : fuseau horaire configuré et valeurs liées à l’heure d’été.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Suivi des heures d’accès

- `SYSTEM\CurrentControlSet\Control\FileSystem` : `NtfsDisableLastAccessUpdate` indique si les horodatages du dernier accès NTFS sont mis à jour.
- Pour l’activer, utilisez : `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Détails de l’arrêt

- `SYSTEM\CurrentControlSet\Control\Windows` : heure du dernier arrêt.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display` : les systèmes plus anciens peuvent également exposer des compteurs d’arrêt.

### <span class="translation-source-anchor" id="network-configuration"></span>Configuration réseau

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}` : adresses IP des interfaces, baux DHCP, passerelle et données DNS.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}` : nom/SSID du profil réseau et heures de première et de dernière connexion.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` et `...\Unmanaged\{GUID}` : données de corrélation des profils, telles que l’adresse MAC de la passerelle et le suffixe DNS.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares` : dossiers partagés locaux publiés par l’hôte.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Historique des accès à distance et des partages réseau

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default` : liste MRU des connexions RDP sortantes (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>` : historique des connexions RDP sortantes par hôte. Les sous-clés stockent souvent `UsernameHint`, et l’heure `LastWrite` de la clé constitue un point de pivot utile.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2` : lecteurs réseau mappés, partages UNC et points de montage de supports amovibles associés à un utilisateur précis.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Programmes lancés automatiquement et persistance planifiée

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` et `...\Tasks\{GUID}` : métadonnées des tâches planifiées. Si une tâche existe ici, mais que la valeur `SD` est absente de `Tree\<TaskName>`, suspectez une altération de tâche dissimulée de type Tarrask et recoupez avec `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Recherches, chemins saisis et MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery` : termes de recherche de l’Explorateur de fichiers.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths` : chemins saisis manuellement dans l’Explorateur.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` : les 26 dernières commandes `Win + R`. `MRUList` en conserve l’ordre.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs` : documents et dossiers récemment ouverts.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU` : fichiers récents d’Office.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Suivi de l’activité utilisateur

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` : historique des exécutions lancées via l’interface graphique. Les noms des valeurs sont encodés en ROT13 et les données binaires contiennent les compteurs d’exécution ainsi que l’heure de la dernière exécution.<sup>[[1]](#references)</sup>
- Considérez `UserAssist` comme un indice complémentaire solide, et non comme une preuve à lui seul : il suit principalement les applications ou les fichiers `.lnk` lancés via l’Explorateur et peut manquer les exécutions en ligne de commande ou par service. Sous Windows 10 et versions ultérieures, certaines entrées ne signifient pas nécessairement que le processus s’est entièrement exécuté.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` et `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}` : traces d’exécution des versions modernes de Windows 10/11, avec attribution au SID et heure de la dernière exécution. Ces traces sont particulièrement utiles pour les binaires exécutés localement, mais les anciennes entrées peuvent disparaître rapidement et les exécutions depuis des partages réseau ou des supports amovibles sont moins fiables.
- Pour consulter des artefacts d’exécution plus généraux, tels que Prefetch, Amcache, ShimCache et SRUM, voir la [vue d’ensemble de l’analyse forensique Windows](./#programs-executed) principale.

### <span class="translation-source-anchor" id="shellbags"></span>Dossiers Shell

- Les Shellbags sont stockés à la fois dans `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` et dans `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- Les entrées de `NTUSER.DAT` sont particulièrement utiles pour la navigation UNC/réseau, tandis que `UsrClass.dat` est l’emplacement où Windows Vista et les versions ultérieures stockent généralement les Shellbags des dossiers locaux et amovibles.
- Elles peuvent révéler l’existence de dossiers, leur parcours et les préférences d’affichage des dossiers, même après leur suppression. L’accès aux archives via l’Explorateur ou un outil similaire peut également laisser des traces Shellbag.<sup>[[1]](#references)</sup>
- Les Shellbags ne prouvent pas toujours qu’un dossier a été consulté avec succès ; recoupez-les donc avec les fichiers LNK, les listes de raccourcis, les horodatages ou les mappages de volumes.
- Utilisez **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** ou **SBECmd** pour les analyser.

### <span class="translation-source-anchor" id="usb-information"></span>Informations sur les périphériques USB

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` : inventaire principal des périphériques de stockage de masse USB (fabricant, produit, révision, numéro de série/instance de périphérique).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB` : inventaire plus général des périphériques USB, y compris ceux qui ne sont pas des périphériques de stockage.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}` : dans les versions récentes de Windows 10/11, cet emplacement est particulièrement précieux pour trouver les horodatages du cycle de vie de chaque périphérique, tels que l’installation, la première installation, la dernière connexion et la dernière déconnexion.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices` : associe les volumes et les identifiants d’appareil aux lettres de lecteur et aux GUID de volume. Seule la dernière association pour une lettre de lecteur donnée peut subsister.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt` : point de pivot utile pour les numéros de série des volumes et les métadonnées des supports précédemment utilisés.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2` : historique des interactions de l’utilisateur avec les lettres de lecteur et les partages.<sup>[[2]](#references)</sup>
- Les téléphones et tablettes récents connectés via MTP/PTP peuvent **ne pas** apparaître sous `USBSTOR`. Vérifiez également `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` et `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Pour associer un appareil à un utilisateur, partez des identifiants de l’appareil ou du volume et examinez les artefacts propres à chaque utilisateur, tels que les shellbags, les fichiers LNK, les listes de raccourcis, `RecentDocs` et `MountPoints2`.<sup>[[2]](#references)</sup>

Pour établir une corrélation avec les enregistrements de journal propres au fournisseur, consultez [les événements de suivi des appareils USB](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Aide-mémoire 2026 sur l’analyse forensique du Registre Windows - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Analyse forensique des périphériques USB sous Windows 10 et 11 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
