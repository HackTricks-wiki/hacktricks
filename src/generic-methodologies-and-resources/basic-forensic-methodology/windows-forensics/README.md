# <span class="translation-source-anchor" id="windows-artifacts"></span>Artefacts Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Artefacts Windows génériques

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Notifications de Windows 10

La base de données des notifications par utilisateur se trouve dans `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (par exemple, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Les premières versions de Windows 10 utilisaient `appdb.dat` ; la mise à jour anniversaire (1607) a introduit `wpndatabase.db`. La base de données SQLite comprend une table `Notification` avec les charges utiles des notifications et des champs de date et d’heure, bien que la conservation et les données disponibles varient selon la version et la stratégie de nettoyage.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Chronologie

La chronologie Windows est une fonctionnalité d’historique des activités qui peut contenir des enregistrements concernant les applications prises en charge, les documents et d’autres activités de l’utilisateur ; sa couverture dépend de l’application et de la version de Windows.<sup>[[4]](#references)</sup>

La base de données se trouve à l’emplacement `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Elle peut être ouverte avec SQLite ou analysée avec [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd), dont la sortie peut être examinée avec [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Captures de Windows Recall (PC Copilot+)

Recall est une fonctionnalité à activation facultative sur les PC Copilot+ compatibles sous Windows 11. Les versions actuelles chiffrent les captures et leur index à l’aide de clés liées à Windows Hello et à un enclave VBS. Ne considérez pas une copie hors ligne du magasin comme une base de données SQLite en clair ; la version préliminaire de 2024 et la conception publiée présentent des propriétés d’accès différentes.<sup>[[77]](#references)</sup>

Pour une **session Recall active et activée**, le processus de rendu `AIXHost.exe` du même utilisateur constitue une autre surface d’accès. La preuve de concept TotalRecall Reloaded injecte une DLL dans ce processus et appelle ses interfaces COM Recall. L’extraction de l’historique complet nécessite toujours que l’utilisateur s’authentifie avec Windows Hello ; il ne s’agit ni d’un déchiffrement hors ligne ni d’un contournement de Hello. Le chercheur a documenté l’outil sous Windows 11 ARM64 ; vérifiez donc sa compatibilité avec la version cible avant de vous y fier.<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` utilise `GetRecentCaptureThumbnail` pour demander une grande version du dernier élément capturé sans utiliser Hello. Après autorisation, `--wait` peut extraire les captures d’écran, le texte OCR et les métadonnées de chaque capture, notamment le contexte de l’application et de la fenêtre. Les résultats sont enregistrés dans un répertoire `extraction_*` portant un horodatage. Ces constats dépendent de la version et proviennent de la preuve de concept ; ils ne garantissent ni que Recall est activé ni que chaque écran a été capturé.<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>État de session du Bloc-notes Windows 11 (texte non enregistré)

Dans les versions de Windows 11 où la restauration des onglets et des sessions est activée, le Bloc-notes empaqueté conserve l’état de chaque utilisateur dans `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` peut contenir le texte d’un onglet non enregistré ou des modifications non enregistrées d’un onglet associé à un fichier, même si ce texte ne figure pas dans le fichier enregistré. `WindowState` indique l’ordre des onglets ouverts et l’onglet actif. Cela fait des fichiers d’état une source utile après l’accès pour récupérer des notes de brouillon, des scripts et des secrets collés par inadvertance ; ce n’est pas la même chose que l’ancienne [extraction de vidage mémoire de Notepad](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text).<sup>[[79]](#references)</sup>

Copiez les répertoires **entiers** `TabState` et `WindowState` avant d’ouvrir, de fermer ou de modifier Notepad : ces actions peuvent vider ou supprimer des fragments de modification non enregistrés.<sup>[[79]](#references)</sup> Analysez ensuite les copies hors ligne avec [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), qui génère des fichiers CSV pour les onglets et l’état des fenêtres et, dans sa version non minimale, des visualisations des fragments de modification.<sup>[[80]](#references)</sup> Examinez à la fois le contenu des onglets récupérés et les fragments de modification : le texte supprimé peut subsister dans ces derniers même si l’onglet actuel semble inoffensif.<sup>[[79]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Vérifiez la **version de l’application et les paramètres** de Notepad avant de conclure à une absence : le stockage de l’état de session peut être désactivé.<sup>[[79]](#references)</sup> Dans les onglets au format Markdown, le contenu actuel est stocké sans les anciens fragments non enregistrés correspondant à chaque frappe, ce qui rend impossible la relecture des modifications.<sup>[[82]](#references)</sup> Des recherches sur Notepad 11.2508.38.0 ont également révélé que les onglets de fichiers enregistrés n’exposent plus les anciens champs `file_content`, de hachage et de date de dernière écriture ; ne supposez pas que toutes les versions conservent le fichier enregistré complet.<sup>[[81]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (flux de données alternatifs)

Les fichiers téléchargés depuis l’extérieur du périmètre de confiance local peuvent contenir le **flux de données alternatif `Zone.Identifier`**, qui enregistre des informations de zone et peut inclure des métadonnées d’origine, comme une URL. Sa présence et ses champs dépendent du logiciel à l’origine du fichier et de la stratégie système.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Sauvegardes de fichiers**

### <span class="translation-source-anchor" id="recycle-bin"></span>Corbeille

Sous Vista et les versions ultérieures, la **Corbeille** se trouve dans le dossier **`$Recycle.bin`** à la racine du lecteur (par exemple, `C:\$Recycle.bin`).\
Lorsqu’un fichier est supprimé dans ce dossier, deux fichiers précis sont créés :

- `$I{id}` : informations sur le fichier, notamment l’heure de suppression et le chemin d’origine
- `$R{id}` : contenu du fichier

![Sauvegardes de fichiers - Corbeille : $R{id} : contenu du fichier](<../../../images/image (1029).png>)

Avec ces fichiers, vous pouvez utiliser [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) pour extraire le chemin d’origine et l’heure de suppression (utilisez la version adaptée à la version de Windows visée).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Sauvegardes de fichiers - Corbeille : rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Clichés instantanés de volumes

Le service de clichés instantanés des volumes (VSS) peut créer des clichés instantanés des volumes à un instant donné, même lorsque des fichiers sont en cours d’utilisation ; un cliché instantané ne remplace pas une image forensique.<sup>[[8]](#references)</sup>

Les métadonnées des copies sont généralement associées à `\System Volume Information` à la racine du volume, avec des identifiants qui varient selon le système :

![Corbeille - Clichés instantanés de volumes : ces sauvegardes se trouvent généralement dans System Volume Information à la racine du système de fichiers et leur nom est composé d’UID affichés dans...](<../../../images/image (94).png>)

Après avoir monté une image à l’aide d’un outil de montage forensique adapté, [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) peut énumérer les clichés instantanés VSS disponibles et parcourir ou copier les fichiers qu’ils contiennent.<sup>[[9]](#references)</sup>

![Corbeille - Clichés instantanés de volumes : après avoir monté l’image forensique avec ArsenalImageMounter, l’outil ShadowCopyView permet d’examiner un cliché instantané et même d’en extraire les fichiers...](<../../../images/image (576).png>)

La configuration du rédacteur de registre VSS inclut `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, qui permet de spécifier les fichiers et les clés à exclure de la sauvegarde :<sup>[[10]](#references)[[11]](#references)</sup>

![Corbeille - clichés instantanés de volume : l’entrée de registre HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore contient les fichiers et les clés à ne pas sauvegarder](<../../../images/image (254).png>)

La clé `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` contient également la configuration du service VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Fichiers enregistrés automatiquement par Office

Les emplacements de récupération automatique varient selon l’application Office, la version et la configuration. Pour Word, Microsoft indique `%APPDATA%\Microsoft\Word` comme emplacement par défaut ; vérifiez les paramètres de l’application pour connaître le chemin actif.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Éléments du shell

Un élément du shell est un élément qui contient des informations sur la manière d’accéder à un autre fichier.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Documents récents (LNK)

Windows crée couramment des raccourcis vers les éléments récents lorsqu’un utilisateur ouvre ou accède autrement à un élément :

- Win7-Win10 : `%APPDATA%\Microsoft\Windows\Recent\`
- Office : `%APPDATA%\Microsoft\Office\Recent\`

L’accès à un dossier peut également créer des liens vers ce dossier et les dossiers parents associés.

Ces fichiers de lien peuvent contenir le type de cible, les horodatages MAC de la cible, des informations sur le volume et le chemin de la cible. Ces métadonnées peuvent aider à identifier une cible supprimée, mais l’artefact ne prouve pas à lui seul que la cible a été ouverte par un utilisateur en particulier.<sup>[[13]](#references)[[14]](#references)</sup>

Les horodatages du système de fichiers propres au fichier LNK et les horodatages de la cible qu’il intègre sont distincts. N’interprétez pas la création du lien comme la première utilisation ni sa modification comme la dernière utilisation sans corroboration par d’autres artefacts ; le format stocke les horodatages de la cible séparément de ceux du fichier de lien.<sup>[[13]](#references)[[14]](#references)</sup>

Le lien existant [**LinkParser**](http://4discovery.com/our-tools/) est conservé comme option historique, mais sa documentation n’était pas disponible lors de l’examen. Pour un analyseur en ligne de commande documenté, utilisez [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Ces outils exposent généralement deux ensembles d’horodatages :

- **Horodatages de la cible :**
  1. Date de modification du fichier
  2. Date d’accès au fichier
  3. Date de création du fichier
- **Horodatages du fichier de lien :**
  1. Date de modification du lien
  2. Date d’accès au lien
  3. LinkCreationDate.

Le premier ensemble fait référence à la cible ; le second, au fichier LNK lui-même. Interprétez les deux à l’aide de la documentation de l’analyseur et du contexte du système de fichiers.<sup>[[14]](#references)[[15]](#references)</sup>

Vous pouvez obtenir les mêmes informations en exécutant l’outil CLI Windows : [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

Dans ce cas, les informations seront enregistrées dans un fichier CSV.

### <span class="translation-source-anchor" id="jumplists"></span>Listes de raccourcis

Les listes de raccourcis sont des listes par application d’éléments récents ou associés à des tâches spécifiques. Elles peuvent être automatiques ou personnalisées.<sup>[[13]](#references)</sup>

Les listes de raccourcis automatiques sont stockées dans `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` et utilisent des noms tels que `{id}.automaticDestinations-ms`, où l’ID identifie l’application.

Les listes de raccourcis personnalisées sont stockées dans `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\` ; l’application détermine les entrées de tâches ou d’éléments qu’elle crée.

Les dates de création et de modification du système de fichiers décrivent le fichier de la liste de raccourcis, et non, automatiquement, le premier et le dernier accès à chaque cible répertoriée. Mettez en corrélation les entrées analysées avec les horodatages du fichier et d’autres artefacts.<sup>[[13]](#references)</sup>

Vous pouvez examiner les listes de raccourcis avec [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Documents récents (LNK) - Listes de raccourcis : vous pouvez examiner les listes de raccourcis avec JumplistExplorer](<../../../images/image (168).png>)

(_Notez que les horodatages fournis par JumplistExplorer se rapportent au fichier de la liste de raccourcis lui-même_)

### Shellbags

[**Suivez ce lien pour découvrir ce que sont les shellbags.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Utilisation de périphériques USB sous Windows

L’utilisation d’un périphérique USB peut parfois être corroborée par des artefacts créés lors de l’accès à des fichiers depuis un support amovible, notamment :

- Dossier Windows des éléments récents
- Dossier des éléments récents de Microsoft Office
- Listes de raccourcis

Des outils tels que [**USBDetective**](https://usbdetective.com) mettent ces artefacts en corrélation avec les enregistrements des périphériques USB, mais la disponibilité des artefacts dépend de la version de Windows et de l’application.<sup>[[18]](#references)</sup>

Lors de tests documentés portant sur des flux de travail MTP sous Windows XP et Windows 7, certains fichiers LNK pointaient vers un dossier `WPDNSE` plutôt que vers le chemin d’origine.<sup>[[16]](#references)</sup>

![Shellbags - Utilisation de périphériques USB sous Windows : notez que certains fichiers LNK pointent vers le dossier WPDNSE au lieu de pointer vers le chemin d’origine](<../../../images/image (218).png>)

Cette étude a observé des copies dans `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}` ; dans ses tests, le contenu temporaire ne persistait pas après un redémarrage, et le GUID pouvait être mis en corrélation avec les données des shellbags. Considérez ce comportement comme dépendant du système d’exploitation, du périphérique et de l’application, et non comme une règle universelle.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Informations du Registre

[Consultez cette page pour découvrir](interesting-windows-registry-keys.md#usb-information) quelles clés de registre contiennent des informations intéressantes sur les périphériques connectés par USB.

### setupapi

Sous Vista et les versions ultérieures, examinez `C:\Windows\inf\setupapi.dev.log` pour repérer l’activité d’installation des périphériques. Les en-têtes de section comprennent des horodatages `Section start` ; ils documentent le traitement de l’installation et doivent être mis en corrélation avec d’autres éléments indiquant une connexion, plutôt que d’être considérés comme l’heure exacte du branchement physique.<sup>[[17]](#references)</sup>

![Informations du registre - setupapi : consultez le fichier C: Windows inf setupapi.dev.log pour connaître les horodatages des connexions USB (recherchez Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) permet d’obtenir des informations sur les périphériques USB qui ont été connectés à une image.<sup>[[18]](#references)</sup>

![setupapi - USB Detective : USBDetective permet d’obtenir des informations sur les périphériques USB qui ont été connectés à une image](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Nettoyage Plug-and-Play

La tâche planifiée appelée `Plug and Play Cleanup` supprime les anciennes versions des pilotes. Une définition de tâche Windows 10 documentée par Adam Harrison cible également les pilotes inactifs depuis 30 jours ; les éléments relatifs aux pilotes de périphériques amovibles peuvent donc être supprimés. Vérifiez la définition de tâche locale et la version de Windows avant de généraliser ce comportement.<sup>[[1]](#references)</sup>

La tâche se trouve à l’emplacement suivant : `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Définition XML de la tâche planifiée de nettoyage Plug-and-Play de Windows](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Composants et paramètres clés de la tâche :**

- **pnpclean.dll** : cette DLL est responsable du processus de nettoyage proprement dit.
- **UseUnifiedSchedulingEngine** : défini sur `TRUE`, ce qui indique l’utilisation du moteur générique de planification des tâches.
- **MaintenanceSettings** :
  - **Period ('P1M')** : demande au Planificateur de tâches de lancer la tâche de nettoyage chaque mois, lors de la maintenance automatique régulière.
  - **Deadline ('P2M')** : demande au Planificateur de tâches, si la tâche échoue pendant deux mois consécutifs, de l’exécuter lors de la maintenance automatique d’urgence.

Cette configuration planifie une maintenance régulière et des tentatives après des échecs consécutifs ; le XML exact et le comportement varient selon la version.<sup>[[1]](#references)</sup>

**Pour en savoir plus, consultez :** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>E-mails

Les e-mails comportent **2 parties intéressantes : les en-têtes et le contenu** . Dans les **en-têtes** , vous pouvez trouver des informations telles que :

- **Qui** a envoyé les e-mails (adresse e-mail, adresse IP, serveurs de messagerie ayant relayé l’e-mail)
- **Quand** l’e-mail a-t-il été envoyé

De plus, les en-têtes `References` et `In-Reply-To` peuvent contenir des identifiants de message utilisés pour associer les réponses à une conversation.<sup>[[76]](#references)</sup>

![Nettoyage Plug and Play - E-mails : quand l’e-mail a-t-il été envoyé](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Application Courrier de Windows

Cette application enregistre le contenu des e-mails dans des fichiers texte ou HTML auxiliaires, sous des chemins tels que `\Users\<username>\AppData\Local\Comms\Unistore\data\3\` ; la structure exacte des dossiers et fichiers numérotés peut varier selon l’artefact.<sup>[[75]](#references)</sup>

Les **métadonnées** des e-mails et des **contacts** se trouvent dans la **base de données ESE** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[75]](#references)</sup>

`store.vol` utilise le format Extensible Storage Engine (ESE). Travaillez sur une copie et utilisez un analyseur ESE tel que [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html) ; si un outil exige le suffixe `.edb`, renommez uniquement la copie, et vérifiez le schéma des tables avant de vous fier à une table `Message`.<sup>[[19]](#references)[[75]](#references)</sup>

### Microsoft Outlook

Lors de l’examen des propriétés MAPI d’Outlook, les propriétés canoniques comprennent :

- `PidTagClientSubmitTime` : l’heure UTC à laquelle le client a soumis le message.
- `PidTagConversationIndex` : la position relative du message dans un fil de conversation.
- `PidTagEntryId` : un identifiant de l’objet message.
- `PidTagMessageFlags` : indicateurs d’état tels que soumis, lu, non lu ou comportant des pièces jointes.
- `PidTagLastVerbExecuted` : la dernière opération enregistrée pour le message, comme l’ouverture, la réponse ou le transfert.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

L’emplacement des fichiers de données Outlook varie selon la version et le type de compte. Microsoft indique les emplacements courants suivants pour les fichiers PST/OST :

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Le chemin d’accès au registre `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` peut indiquer le profil Outlook et la configuration des fichiers de données associés.

Les fichiers PST peuvent contenir des messages, des contacts, des données de calendrier et d’autres éléments Outlook. Vous pouvez examiner une copie avec [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[67]](#references)</sup>

![Application Courrier de Windows - Microsoft Outlook : vous pouvez ouvrir le fichier PST à l’aide de l’outil Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Fichiers OST de Microsoft Outlook

Un **fichier OST** est un cache local pour les comptes Exchange ou Microsoft 365 ; le mode Exchange en cache ne s’applique pas aux comptes POP ou IMAP. La période hors connexion est configurable et est souvent de 12 mois par défaut, tandis que les limites de taille des fichiers PST/OST sont des paramètres configurables distincts. Pour afficher un fichier OST, vous pouvez utiliser [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html).<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Récupération des pièces jointes

Les pièces jointes perdues peuvent parfois être récupérées à partir des emplacements suivants :

- Pour les anciennes configurations Outlook/IE : `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Pour les configurations plus récentes d’Outlook/IE11 : `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Fichiers MBOX de Thunderbird

**Thunderbird** stocke les données de profil dans `%APPDATA%\Thunderbird\Profiles` ; les dossiers de courrier utilisent généralement des fichiers mbox sans extension, dans les répertoires `Mail` ou `ImapMail` propres à chaque compte.<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>Vignettes d’images

- **Windows XP** : les aperçus miniatures étaient généralement stockés dans des fichiers `thumbs.db` propres à chaque dossier.
- **Dossiers réseau** : un fichier `thumbs.db` peut encore être créé pour un dossier UNC lorsque le comportement correspondant des vignettes est activé ; ne partez pas du principe que toutes les versions de Windows ou toutes les stratégies en créent un.
- **Windows Vista et versions ultérieures** : le cache système des vignettes est centralisé dans `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` et contient notamment des fichiers tels que **thumbcache_xxx.db**. [**Thumbsviewer**](https://thumbsviewer.github.io) peut analyser les anciens fichiers `Thumbs.db`, tandis que [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) peut analyser les bases de données modernes du cache des vignettes.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Informations sur le Registre Windows

Le Registre Windows, qui stocke les données de configuration du système et de l’utilisateur, se trouve dans des fichiers de ruche aux emplacements suivants :

- `%WINDIR%\System32\Config` pour les ruches de l’ordinateur correspondant à différentes sous-clés de `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` pour la ruche `HKEY_CURRENT_USER` d’un utilisateur.
- Certaines anciennes installations de Windows contiennent des copies dans `%WINDIR%\System32\Config\RegBack\` ; à partir de Windows 10 version 1803, ce répertoire n’est plus alimenté automatiquement, sauf si la sauvegarde périodique est activée.<sup>[[34]](#references)[[35]](#references)</sup>
- Sous les versions modernes de Windows, les données de l’interpréteur de commandes et d’inscription des classes propres à chaque utilisateur sont également couramment stockées dans `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`.<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Outils

Certains outils sont utiles pour analyser les ruches du Registre ; vérifiez les formats de ruche et les versions pris en charge par chaque outil avant de vous fier à ses résultats :

- **Éditeur du Registre** : il est installé dans Windows. Cette interface graphique permet de parcourir le Registre Windows de la session en cours.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md) : il permet de charger un fichier du Registre et de le parcourir à l’aide d’une interface graphique. Il contient également des signets qui mettent en évidence les clés contenant des informations intéressantes.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0) : il dispose également d’une interface graphique qui permet de parcourir le Registre chargé, ainsi que de plug-ins mettant en évidence les informations intéressantes qu’il contient.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html) : une autre application dotée d’une interface graphique, capable d’extraire des informations d’une ruche du Registre chargée.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Récupération d’éléments supprimés

Les cellules de ruche supprimées peuvent subsister jusqu’à ce que leur espace soit réutilisé, mais la récupération dépend de l’état de la ruche et de l’analyseur ; les clés supprimées récupérées doivent être considérées comme des éléments de preuve à valider, et non comme des enregistrements garantis.

### <span class="translation-source-anchor" id="last-write-time"></span>Heure de dernière écriture

Les clés du Registre portent un horodatage de dernière écriture ; Windows l’expose pour la clé ou pour chacune de ses entrées de valeur, de sorte qu’une valeur ne dispose pas nécessairement de son propre horodatage de modification indépendant.<sup>[[69]](#references)</sup>

### SAM

La ruche **SAM** contient les données des comptes d’utilisateurs et de groupes locaux, notamment les hachages de mots de passe protégés par le matériel de clé d’amorçage du système.<sup>[[38]](#references)[[39]](#references)</sup>

Dans `SAM\Domains\Account\Users`, vous pouvez obtenir les identifiants des comptes ainsi que certains champs de connexion et de stratégie. L’extraction hors ligne des hachages nécessite également la ruche `SYSTEM` pour récupérer le matériel de clé d’amorçage correspondant.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Entrées intéressantes dans le Registre Windows


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Programmes exécutés

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Processus Windows de base

Un [article sur les processus Windows courants](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) est conservé comme lecture complémentaire ; vérifiez toute affirmation concernant le comportement des processus à l’aide de la documentation Windows actuelle et des éléments locaux.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Applications récentes de Windows

Dans les versions de Windows 10 où il est disponible, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` contient des sous-clés par application avec des champs tels que l’heure de dernière utilisation et le nombre de lancements ; cet artefact a été supprimé dans les versions ultérieures, vérifiez donc la version cible.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Gestionnaire d’activité en arrière-plan)

Sur les systèmes où le Gestionnaire d’activité en arrière-plan est disponible, examinez `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` ou le chemin plus récent `...\bam\State\UserSettings\{SID}`. Les valeurs sont indexées par SID utilisateur et peuvent contenir des chemins d’exécutables suivis ainsi que des données d’exécution de type FILETIME ; cet artefact dépend de la version et doit être corroboré par d’autres éléments de preuve.<sup>[[63]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Prefetch de Windows

La prélecture met en cache les ressources et les métadonnées de lancement afin d’accélérer le démarrage des programmes.

Les fichiers Prefetch sont stockés sous forme de fichiers `.pf` dans `C:\Windows\Prefetch` ; le format, la durée de conservation et les limites du nombre de fichiers varient selon la version de Windows. Microsoft indique que Windows 8 et les versions ultérieures conservent les huit dernières heures d’exécution et jusqu’à 1 024 fichiers ; les résumés plus anciens fondés sur des limites fixes ne doivent donc pas être généralisés.<sup>[[13]](#references)</sup>

Le nom de fichier suit généralement le modèle `{program_name}-{hash}.pf`, le hachage étant dérivé du contexte d’exécution, comme le chemin et les arguments ; Windows 10 et les versions ultérieures peuvent compresser le fichier. La présence constitue un indice utile d’exécution, mais ne prouve pas à elle seule qu’un utilisateur a exécuté le programme et doit être mise en corrélation avec d’autres artefacts.<sup>[[13]](#references)</sup>

Pour examiner ces fichiers, vous pouvez utiliser [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), qui prend en charge l’analyse des répertoires, la sortie CSV/HTML et la décompression des fichiers Prefetch concernés de Windows 10.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Gestionnaire d’activité en arrière-plan) - Prefetch de Windows : PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

**Superfetch/SysMain** complète Prefetch en s’appuyant sur les habitudes d’utilisation historiques pour améliorer le chargement. Sur les systèmes qui les génèrent, ses fichiers de base de données se trouvent généralement sous `C:\Windows\Prefetch\Ag*.db` ; leur format et leur présence varient selon la version.<sup>[[41]](#references)</sup>

Ces bases de données peuvent contenir des noms d’applications, des nombres d’utilisations, des fichiers ou volumes consultés, des chemins et des plages horaires, mais elles ne doivent pas être considérées comme un journal d’exécution exact.<sup>[[41]](#references)</sup>

Le lien [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) existant est conservé comme analyseur possible ; vérifiez sa disponibilité actuelle et les formats de sortie pris en charge dans la documentation de l’outil avant de l’utiliser.

### SRUM

**System Resource Usage Monitor** (SRUM) enregistre l’utilisation des ressources par les applications et les utilisateurs. Introduit dans Windows 8, il stocke les données dans la base ESE `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Il fournit les informations suivantes :

- AppID et chemin
- Utilisateur/SID associé à l’enregistrement
- Octets envoyés
- Octets reçus
- Interface réseau
- Durée de la connexion
- Durée du processus

La fréquence de collecte et la durée de conservation dépendent de l’implémentation ; ne partez pas du principe que chaque enregistrement correspond à un intervalle d’exécution exact de 60 minutes.<sup>[[13]](#references)</sup>

Vous pouvez extraire et examiner les données avec [**srum_dump**](https://github.com/MarkBaggett/srum-dump), en utilisant les options documentées pour la version actuelle de l’outil.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

L’**AppCompatCache**, également appelé **ShimCache**, fait partie de l’infrastructure de compatibilité des applications de Windows et enregistre les métadonnées des fichiers pour les décisions de compatibilité. Le chemin de la ruche, le format des enregistrements, la capacité de conservation et les champs varient selon la version de Windows ; sur les versions modernes de Windows, ShimCache à lui seul ne peut pas prouver qu’un utilisateur a exécuté un fichier. Analysez la ruche `SYSTEM` concernée à l’aide de l’outil [**AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) et recoupez ses résultats avec les artefacts d’exécution.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache) : pour analyser les informations stockées, l’utilisation de l’outil AppCompatCacheParser est recommandée](<../../../images/image (75).png>)

### Amcache

Le fichier **Amcache.hve** est une ruche de registre qui répertorie les applications et fichiers observés par Windows. Il se trouve généralement à l’emplacement `C:\Windows\AppCompat\Programs\Amcache.hve`.

Il peut contenir des entrées de fichiers associés ou non, des chemins et des valeurs SHA1, mais sa présence constitue une preuve d’inventaire et ne prouve pas à elle seule qu’un processus a été exécuté.<sup>[[13]](#references)[[44]](#references)</sup>

Pour extraire et analyser **Amcache.hve**, utilisez l’outil [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Cette commande analyse la ruche et génère un fichier CSV.<sup>[[44]](#references)</sup>

Par exemple :

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Parmi les fichiers CSV générés, `Amcache_Unassociated file entries` peut être utile lors de l’examen de fichiers qui ne sont associés à aucun programme reconnu.<sup>[[44]](#references)</sup>

### RecentFileCache

Sur les systèmes Windows 7, `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` peut contenir des informations sur les fichiers binaires observés récemment ; sa disponibilité et sa sémantique dépendent de la version.

Vous pouvez utiliser [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) pour analyser le fichier.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Tâches planifiées

Les éléments relatifs aux tâches planifiées peuvent se trouver dans `C:\Windows\System32\Tasks` pour les tâches récentes et dans `C:\Windows\Tasks` avec des fichiers `.job` pour les tâches héritées ; examinez le format de définition de tâche adapté au système d’exploitation.<sup>[[73]](#references)[[74]](#references)</sup>

### Services

La base de données du gestionnaire de contrôle des services se trouve sous `SYSTEM\CurrentControlSet\Services` (pour une ruche SYSTEM hors ligne, examinez la clé de l’ensemble de contrôle correspondant) ; elle contient la configuration des services et des pilotes, notamment les chemins des exécutables et les types de démarrage.<sup>[[72]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Microsoft Store**

Les applications Microsoft Store installées peuvent être représentées sous `\ProgramData\Microsoft\Windows\AppRepository\`, notamment dans la base de données **`StateRepository-Machine.srd`**. Le schéma et les chemins varient selon la version de Windows.<sup>[[71]](#references)</sup>

La base de données peut contenir des identifiants d’applications, des numéros de package et des noms d’affichage. Des lacunes dans les identifiants ne prouvent pas, à elles seules, qu’une application a été désinstallée ; recoupez ces informations avec l’état des packages et du registre.

Les enregistrements de packages peuvent également apparaître sous `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. Microsoft documente une sous-clé `Deprovisioned` propre à certaines versions pour les applications provisionnées supprimées ; ne supposez pas qu’une sous-clé `Deleted` existe sur toutes les versions.<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Événements Windows

Selon le fournisseur, les événements Windows peuvent contenir :

- Ce qui s’est passé
- Un horodatage `TimeCreated`, à interpréter en fonction du schéma de l’événement et du contexte temporel de l’hôte
- Utilisateurs concernés
- Hôtes concernés (nom d’hôte, adresse IP)
- Ressources consultées (fichiers, dossiers, imprimantes ou services).<sup>[[49]](#references)</sup>

Avant Windows Vista, les journaux d’événements utilisaient généralement l’ancien format binaire, sous `C:\Windows\System32\config` ; à partir de Vista, ils utilisent le format Windows Event Log, généralement sous `C:\Windows\System32\winevt\Logs`, avec des fichiers `.evtx` contenant les données d’événement rendues en XML.<sup>[[46]](#references)[[47]](#references)</sup>

Le registre SYSTEM stocke la configuration des canaux sous **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, notamment le chemin du fichier configuré et les paramètres de conservation.<sup>[[47]](#references)</sup>

Ils peuvent être consultés avec l’Observateur d’événements Windows (**`eventvwr.msc`**) ou avec des outils tels que [**Event Log Explorer**](https://eventlogxp.com) et [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Comprendre la journalisation des événements de sécurité Windows

Sous Vista et les versions ultérieures, le canal Security est généralement stocké dans `C:\Windows\System32\winevt\Logs\Security.evtx`. Sa taille maximale et sa stratégie de rétention sont configurables ; avec la journalisation circulaire, les anciens enregistrements peuvent être écrasés lorsque le fichier atteint sa limite. Le canal peut enregistrer des événements d’authentification, de fermeture de session, de privilèges, de stratégie d’audit et d’accès aux objets lorsque l’audit correspondant est activé.<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Principaux ID d’événement pour l’authentification des utilisateurs :

- **ID d’événement 4624** : ouverture de session réussie.<sup>[[50]](#references)</sup>
- **ID d’événement 4625** : échec de l’ouverture de session.<sup>[[51]](#references)</sup>
- **ID d’événement 4634** : une session d’ouverture de session a été terminée.<sup>[[52]](#references)</sup>
- **ID d’événement 4647** : un utilisateur a lancé une fermeture de session.<sup>[[53]](#references)</sup>
- **ID d’événement 4672** : des privilèges spéciaux ont été attribués à une nouvelle ouverture de session ; cela est courant pour les comptes système et administrateur et ne constitue donc pas, à lui seul, une preuve d’activité malveillante.<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Types d’ouverture de session couramment consignés dans les événements 4624, 4625, 4634 et 4647 :

- **Interactive (2)** : ouverture de session locale interactive.
- **Network (3)** : accès à une ressource partagée.
- **Batch (4)** : ouverture de session d’un processus par lots.
- **Service (5)** : ouverture de session d’un service.
- **Unlock (7)** : déverrouillage d’un poste de travail.
- **NetworkCleartext (8)** : ouverture de session réseau qui transmet les identifiants en clair au package d’authentification.
- **NewCredentials (9)** : ouverture de session utilisant d’autres identifiants fournis pour les connexions sortantes.
- **RemoteInteractive (10)** : ouverture de session via le Bureau à distance ou les Services Terminal Server.
- **CachedInteractive (11)** : ouverture de session interactive utilisant des identifiants de domaine mis en cache.
- **CachedRemoteInteractive (12)** : ouverture de session interactive à distance mise en cache.
- **CachedUnlock (13)** : déverrouillage utilisant des identifiants mis en cache.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Codes d’état et de sous-état pour l’événement 4625 :

- **0xC0000064** : utilisateur inexistant.
- **0xC000006A** : Nom d’utilisateur correct, mais mot de passe incorrect.
- **0xC0000234** : Compte verrouillé.
- **0xC0000072** : Compte désactivé.
- **0xC000006F** : Connexion en dehors des heures autorisées.
- **0xC0000070** : Violation d’une restriction de poste de travail.
- **0xC0000193** : Compte expiré.
- **0xC0000071** : Mot de passe expiré.
- **0xC0000133** : L’écart entre l’heure du client et celle du serveur est trop important.
- **0xC0000224** : Le compte doit changer son mot de passe.
- **0xC0000225** : `STATUS_NOT_FOUND` ; le code seul ne permet pas d’identifier un bogue système ou une attaque.
- **0xC000015B** : Le type de connexion demandé n’est pas autorisé pour ce compte.<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>ID d’événement 4616 :

- **Changement d’heure** : L’heure système a été modifiée. De nombreux événements correspondent à une correction habituelle par le service de temps ; corrélez donc l’auteur et la source de temps avant de conclure à une falsification.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>ID d’événement 12, 13, 1074, 6005, 6006, 6008 et 6009 :

- **Contexte d’alimentation et de service** : L’événement 12 enregistre le démarrage du système d’exploitation, le 13 son arrêt, le 1074 un arrêt ou redémarrage planifié, le 6008 signale un arrêt inattendu et le 6009 enregistre la version de Windows au démarrage. Les événements 6005 et 6006 indiquent respectivement le démarrage et l’arrêt du service Journaux des événements ; ils ne prouvent pas à eux seuls le démarrage et l’arrêt du système d’exploitation.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>ID d’événement 1102 :

- **Suppression du journal** : L’événement 1102 indique que le journal d’audit Sécurité a été effacé ; examinez l’auteur et les événements environnants au lieu de présumer de l’intention sur la seule base de cet événement.<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>ID d’événement pour le suivi des périphériques USB :

- **20001 / 20003** : événements d’installation de périphérique `UserPnp` qui peuvent aider à établir une première utilisation ou une activité d’installation.
- **10000 / 10100** : événements `DriverFrameworks-UserMode` pouvant accompagner l’activité d’un périphérique.
- **ID d’événement 112** : activité `DeviceSetupManager/Admin` pouvant fournir des horodatages liés à l’insertion.
- Le fournisseur, le canal et la signification des événements varient selon la version de Windows ; vérifiez le nom du fournisseur et la charge utile de l’événement avant de lui attribuer une signification.<sup>[[59]](#references)</sup>

Pour des exemples pratiques sur les types de connexion et les éléments d’identification associés, consultez [le guide détaillé d’Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[60]](#references)</sup>

Les détails de l’événement, notamment le type d’ouverture de session, l’état, le sous-état, l’adresse source et les champs de processus, fournissent le contexte de l’ID d’événement 4625 ; un code d’état ou une série d’échecs répétés constitue une piste d’enquête, et non une conclusion.<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Récupération des événements Windows

Les journaux d’événements étant généralement circulaires, les enregistrements écrasés par le journaliseur peuvent être irrécupérables. Préservez une image forensique ou une copie de travail avant d’interagir avec un système en fonctionnement ; utilisez un analyseur ou un outil de récupération validé, tel que **Bulk_extractor** , uniquement après avoir confirmé que la version de l’outil prend en charge les données `.evtx` visées, et ne débranchez pas un système en fonctionnement dans le seul but de tenter de récupérer des événements.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Repérer les attaques courantes à l’aide des événements Windows

Pour consulter une référence pratique des ID d’événement, reportez-vous au lien existant [Red Team Recipe](https://redteamrecipe.com/event-codes/) et vérifiez ses exemples à l’aide de la documentation du fournisseur ci-dessus.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Attaques par force brute

Mettez en corrélation les échecs répétés associés à l’ID d’événement 4625 avec une éventuelle réussite ultérieure associée à l’ID 4624, le type d’ouverture de session, l’état, la source et le contexte du compte ; cette séquence est un indice à examiner, et non la preuve d’une attaque.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Modification de l’heure

L’ID d’événement 4616 consigne les modifications de l’heure système, qui peuvent compliquer l’analyse chronologique ; comparez-le aux données du service de temps et de l’hôte.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Suivi des périphériques USB

Les ID d’événement USB dépendent du fournisseur ; mettez en corrélation `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 et `DeviceSetupManager/Admin` 112 avec les artefacts SetupAPI et du registre.<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Événements d’alimentation du système

Utilisez les événements 12/13/1074/6008/6009 pour contextualiser le démarrage, l’arrêt et le redémarrage du système d’exploitation, ainsi que les coupures de courant inattendues ; les événements 6005/6006 marquent le démarrage et l’arrêt du service Journal des événements.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Suppression du journal

L’ID d’événement de sécurité 1102 indique que le journal d’audit de sécurité a été effacé ; il convient de le mettre en corrélation avec le compte et le processus responsables.<sup>[[62]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Nettoyage de Windows Plug and Play](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Analyse des processus Windows courants](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Les notifications de Windows 10 sous l’angle de la criminalistique numérique](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Outils forensiques d’Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier et flux de données alternatifs](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Service de cliché instantané des volumes](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Opérations de sauvegarde et de restauration du Registre sous VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Clés du Registre pour la sauvegarde et la restauration](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Problème de performance de Word lié à l’emplacement de récupération automatique](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Guide de réponse aux incidents](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK : format de fichier binaire Shell Link](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [Analyse forensique USB MTP : identification des artefacts d’exfiltration de données](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Entrées du journal d’installation des périphériques SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID et types associés](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Rechercher et transférer des fichiers de données Outlook](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Activer le mode Exchange mis en cache](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Seul un sous-ensemble des éléments est synchronisé](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Configurer les limites de taille des fichiers de données Outlook](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Profils - Où Thunderbird stocke les données utilisateur](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Paramètres des comptes Thunderbird et répertoires mbox](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Interface IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Visionneuse de miniatures](https://thumbsviewer.github.io)
- [33] [Visionneuse du cache de miniatures](https://thumbcacheviewer.github.io)
- [34] [Ruches du Registre](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Registre système non sauvegardé dans RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Récupération du Registre Windows](https://www.mitec.cz/wrr.html)
- [38] [Modifier le Registre à distance](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Aperçu technique des mots de passe](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Éléments de preuve Superfetch](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Format des fichiers journaux d’événements](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Clé de Registre Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [Propriété d’événement TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [Événement 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [Événement 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [Événement 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [Événement 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [Événement 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF : valeurs NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [Événement 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [Résoudre les redémarrages inattendus à l’aide des journaux d’événements système](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [Résoudre le problème d’arrêt en cours](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Analyse forensique des périphériques de stockage USB sous Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [Les types de connexion à Windows, c’est fantastique](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [Explorateur du journal des événements](https://eventlogxp.com)
- [62] [Événement 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [Modérateur de l’activité en arrière-plan](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [Registre - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [65] [L’impression rapide cesse d’imprimer les pièces jointes PDF dans Outlook pour ordinateur](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [Fichiers du Registre Windows](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Visionneuse Kernel PST](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Visionneuse Kernel OST](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [Empêcher le retour des applications supprimées lors d’une mise à jour](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT : résultats des tests de FTK et Registry Viewer](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [Base de données des services installés](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [Tâches](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [Échec des tâches planifiées avec l’erreur « Le service du Planificateur de tâches n’est pas disponible »](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [Parcourir la base de données de Windows Mail](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322 : format des messages Internet](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [Gérer Recall pour les clients Windows](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [79] [Cette fenêtre du Bloc-notes Windows est-elle vraiment vide ?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [80] [État du Bloc-notes et WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [81] [Exploration des artefacts Windows : fichiers du Bloc-notes](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [82] [Prise en charge de Markdown dans le Bloc-notes Windows](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
