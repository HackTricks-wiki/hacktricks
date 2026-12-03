# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>S’échapper des bornes KIOSK

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Examiner l’appareil physique

| Composant         | Action                                                                  |
| ----------------- | ----------------------------------------------------------------------- |
| Bouton d’alimentation | Éteindre puis rallumer l’appareil peut faire apparaître l’écran d’accueil |
| Câble d’alimentation | Vérifier si l’appareil redémarre après une brève coupure de courant      |
| Ports USB         | Brancher un clavier physique pour disposer de davantage de raccourcis   |
| Ethernet          | Une analyse du réseau ou la capture du trafic peuvent permettre d’aller plus loin dans l’exploitation |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Vérifier les actions possibles dans l’application graphique

Les **boîtes de dialogue courantes** correspondent notamment aux options permettant **d’enregistrer un fichier**, **d’ouvrir un fichier**, ou de choisir une police ou une couleur... La plupart **offrent toutes les fonctionnalités de l’Explorateur**. Cela signifie que vous pourrez accéder aux fonctionnalités de l’Explorateur si vous pouvez utiliser ces options :

- Fermer/Fermer sous
- Ouvrir/Ouvrir avec
- Imprimer
- Exporter/Importer
- Rechercher
- Numériser

Vérifiez si vous pouvez :

- Modifier ou créer des fichiers
- Créer des liens symboliques
- Accéder à des zones dont l’accès est restreint
- Exécuter d’autres applications

### <span class="translation-source-anchor" id="command-execution"></span>Exécution de commandes

Vous pouvez peut-être ouvrir ou exécuter un shell **à l’aide d’une option `Open with`**.

#### Windows

Par exemple, _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ Vous trouverez ici d’autres binaires utilisables pour exécuter des commandes (et effectuer des actions inattendues) : [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Plus d’informations ici : [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Contourner les restrictions sur les chemins d’accès

- **Variables d’environnement** : De nombreuses variables d’environnement pointent vers un chemin d’accès
- **Autres protocoles** : _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Liens symboliques**
- **Raccourcis** : CTRL+N (ouvrir une nouvelle session), CTRL+R (exécuter des commandes), CTRL+SHIFT+ESC (Gestionnaire des tâches), Windows+E (ouvrir l’Explorateur), CTRL-B, CTRL-I (Favoris), CTRL-H (Historique), CTRL-L, CTRL-O (boîte de dialogue Ouvrir un fichier), CTRL-P (boîte de dialogue Imprimer), CTRL-S (Enregistrer sous)
  - Menu d’administration masqué : CTRL-ALT-F8, CTRL-ESC-F9
- **URI du shell** : _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **Chemins UNC** : Chemins permettant de se connecter à des dossiers partagés. Essayez de vous connecter au partage C$ de la machine locale ("\\\127.0.0.1\c$\Windows\System32")
  - **Autres chemins UNC :**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Sortir d’un bureau restreint (Citrix/RDS/VDI)

- **Utiliser les boîtes de dialogue comme point de rebond** : Utilisez les boîtes de dialogue *Ouvrir/Enregistrer/Imprimer dans un fichier* comme un Explorateur simplifié. Essayez `*.*` / `*.exe` dans le champ du nom de fichier, faites un clic droit sur les dossiers pour choisir **Ouvrir dans une nouvelle fenêtre**, puis utilisez **Propriétés → Ouvrir l’emplacement du fichier** pour élargir les possibilités de navigation.<sup>[[1]](#references)</sup>
- **Créer des chemins d’exécution à partir des boîtes de dialogue** : Créez un fichier et renommez-le en `.CMD` ou `.BAT`, ou créez un raccourci pointant vers `%WINDIR%\System32` (ou vers un binaire précis comme `%WINDIR%\System32\cmd.exe`).
- **Points de rebond pour lancer un shell** : Si vous pouvez accéder à `cmd.exe`, essayez d’y **glisser-déposer** n’importe quel fichier pour ouvrir une invite de commandes. Si le Gestionnaire des tâches est accessible (`CTRL+SHIFT+ESC`), utilisez **Exécuter une nouvelle tâche**.
- **Contournement à l’aide du Planificateur de tâches** : Si les shells interactifs sont bloqués mais que la planification est autorisée, créez une tâche pour exécuter `cmd.exe` (interface graphique `taskschd.msc` ou `schtasks.exe`).
- **Listes d’autorisation insuffisantes** : Si l’exécution est autorisée selon le **nom ou l’extension du fichier**, renommez votre payload avec un nom autorisé. Si elle est autorisée selon le **répertoire**, copiez le payload dans un dossier de programmes autorisé et exécutez-le depuis celui-ci.
- **Trouver des emplacements de préparation accessibles en écriture** : Commencez par `%TEMP%` et recensez les dossiers accessibles en écriture avec Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Étape suivante** : si vous obtenez un shell, passez à la liste de contrôle LPE pour Windows :
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Télécharger vos exécutables

Console : [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Explorateur : [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Éditeur du registre : [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Accéder au système de fichiers depuis le navigateur

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Raccourcis

- Touches rémanentes – Appuyer 5 fois sur SHIFT
- Touches souris – SHIFT+ALT+NUMLOCK
- Contraste élevé – SHIFT+ALT+PRINTSCN
- Touches bascules – Maintenir NUMLOCK enfoncée pendant 5 secondes
- Touches filtres – Maintenir la touche SHIFT droite enfoncée pendant 12 secondes
- WINDOWS+F1 – Recherche Windows
- WINDOWS+D – Afficher le Bureau
- WINDOWS+E – Lancer l’Explorateur Windows
- WINDOWS+R – Exécuter
- WINDOWS+U – Options d’ergonomie
- WINDOWS+F – Rechercher
- SHIFT+F10 – Menu contextuel
- CTRL+SHIFT+ESC – Gestionnaire des tâches
- CTRL+ALT+DEL – Écran d’accueil sur les versions récentes de Windows
- F1 – Aide F3 – Rechercher
- F6 – Barre d’adresse
- F11 – Activer ou désactiver le plein écran dans Internet Explorer
- CTRL+H – Historique d’Internet Explorer
- CTRL+T – Internet Explorer – Nouvel onglet
- CTRL+N – Internet Explorer – Nouvelle page
- CTRL+O – Ouvrir un fichier
- CTRL+S – Enregistrer CTRL+N – Nouvelle session RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Gestes de balayage

- Balayez de gauche à droite pour voir toutes les fenêtres ouvertes, réduire l’application KIOSK et accéder directement à l’ensemble du système d’exploitation ;
- Balayez de droite à gauche pour ouvrir le Centre de notifications, réduire l’application KIOSK et accéder directement à l’ensemble du système d’exploitation ;
- Balayez depuis le bord supérieur pour afficher la barre de titre d’une application ouverte en mode plein écran ;
- Balayez vers le haut depuis le bord inférieur pour afficher la barre des tâches dans une application en plein écran.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Astuces pour Internet Explorer

#### <span class="translation-source-anchor" id="image-toolbar"></span>« Barre d’outils Image »

Il s’agit d’une barre d’outils qui apparaît en haut à gauche d’une image lorsque vous cliquez dessus. Vous pourrez enregistrer, imprimer, envoyer par e-mail et ouvrir « Mes images » dans l’Explorateur. Le kiosque doit utiliser Internet Explorer.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Protocole Shell

Saisissez ces URL pour obtenir une vue de l’Explorateur :

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Panneau de configuration
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Poste de travail
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Favoris réseau
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Afficher les extensions de fichiers

Consultez cette page pour plus d’informations : [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Astuces pour les navigateurs

Versions de sauvegarde d’iKat :

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Créez une boîte de dialogue standard à l’aide de JavaScript et accédez à l’explorateur de fichiers : `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Source : https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Gestes et boutons

- Balayez vers le haut avec quatre (ou cinq) doigts / Appuyez deux fois sur le bouton Home : pour afficher la vue multitâche et changer d’application
- Balayez dans un sens ou dans l’autre avec quatre ou cinq doigts : pour passer à l’application suivante ou précédente
- Pincez l’écran avec cinq doigts / Touchez le bouton Home / Balayez rapidement vers le haut avec un doigt depuis le bas de l’écran : pour accéder à l’écran d’accueil
- Balayez lentement vers le haut avec un doigt sur seulement 1 à 2 pouces depuis le bas de l’écran : le Dock apparaîtra
- Balayez vers le bas avec un doigt depuis le haut de l’écran : pour afficher vos notifications
- Balayez vers le bas avec un doigt depuis le coin supérieur droit de l’écran : pour afficher le centre de contrôle de l’iPad Pro
- Balayez sur 1 à 2 pouces avec un doigt depuis le bord gauche de l’écran : pour afficher la vue Aujourd’hui
- Balayez rapidement avec un doigt depuis le centre de l’écran vers la droite ou la gauche : pour passer à l’application suivante ou précédente
- Maintenez enfoncé le bouton Marche/**Arrêt**/Veille situé dans le coin supérieur droit de l’**iPad +** Déplacez le curseur « Faire glisser pour **éteindre** » complètement vers la droite : pour éteindre l’appareil
- Appuyez sur le bouton Marche/**Arrêt**/Veille situé dans le coin supérieur droit de l’**iPad et sur le bouton Home pendant quelques secondes** : pour forcer l’arrêt de l’appareil
- Appuyez rapidement sur le bouton Marche/**Arrêt**/Veille situé dans le coin supérieur droit de l’**iPad et sur le bouton Home** : pour prendre une capture d’écran qui apparaîtra en bas à gauche de l’écran. Appuyez très brièvement sur les deux boutons en même temps, car si vous les maintenez enfoncés pendant quelques secondes, l’appareil sera forcé de s’éteindre.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Raccourcis

Vous devez disposer d’un clavier pour iPad ou d’un adaptateur pour clavier USB. Seuls les raccourcis susceptibles de vous aider à quitter l’application sont présentés ici.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Touche | Nom          |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Flèche gauche |
| →   | Flèche droite |
| ↑   | Flèche haut  |
| ↓   | Flèche bas   |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Raccourcis système

Ces raccourcis permettent de régler l’affichage et le son, selon l’utilisation de l’iPad.

| Raccourci | Action                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Diminuer la luminosité de l’écran                                              |
| F2       | Augmenter la luminosité de l’écran                                              |
| F7       | Revenir au morceau précédent                                                   |
| F8       | Lecture/pause                                                                  |
| F9       | Passer au morceau suivant                                                      |
| F10      | Couper le son                                                                  |
| F11      | Diminuer le volume                                                             |
| F12      | Augmenter le volume                                                            |
| ⌘ Space  | Afficher la liste des langues disponibles ; pour en choisir une, appuyez à nouveau sur la barre d’espace. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Navigation sur l’iPad

| Raccourci                                          | Action                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Accéder à l’écran d’accueil                             |
| ⌘⇧H (Command-Shift-H)                              | Accéder à l’écran d’accueil                             |
| ⌘ (Space)                                          | Ouvrir Spotlight                                        |
| ⌘⇥ (Command-Tab)                                   | Lister les dix dernières applications utilisées         |
| ⌘\~                                                | Accéder à la dernière application                       |
| ⌘⇧3 (Command-Shift-3)                              | Capture d’écran (elle apparaît en bas à gauche pour être enregistrée ou utilisée) |
| ⌘⇧4                                                | Faire une capture d’écran et l’ouvrir dans l’éditeur    |
| Maintenir ⌘ enfoncée                               | Liste des raccourcis disponibles pour l’application     |
| ⌘⌥D (Command-Option/Alt-D)                         | Afficher le Dock                                        |
| ^⌥H (Control-Option-H)                             | Bouton Home                                             |
| ^⌥H H (Control-Option-H-H)                         | Afficher la barre multitâche                            |
| ^⌥I (Control-Option-i)                             | Sélecteur d’éléments                                    |
| Escape                                             | Bouton Retour                                           |
| → (Right arrow)                                    | Élément suivant                                         |
| ← (Left arrow)                                     | Élément précédent                                       |
| ↑↓ (Up arrow, Down arrow)                          | Toucher simultanément l’élément sélectionné             |
| ⌥ ↓ (Option-Down arrow)                            | Faire défiler vers le bas                               |
| ⌥↑ (Option-Up arrow)                               | Faire défiler vers le haut                              |
| ⌥← or ⌥→ (Option-Left arrow or Option-Right arrow) | Faire défiler vers la gauche ou vers la droite          |
| ^⌥S (Control-Option-S)                             | Activer ou désactiver la voix de VoiceOver              |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Passer à l’application précédente                       |
| ⌘⇥ (Command-Tab)                                   | Revenir à l’application initiale                        |
| ←+→, then Option + ← or Option+→                   | Parcourir le Dock                                       |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Raccourcis Safari

| Raccourci               | Action                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Ouvrir l’emplacement                             |
| ⌘T                      | Ouvrir un nouvel onglet                          |
| ⌘W                      | Fermer l’onglet actuel                           |
| ⌘R                      | Actualiser l’onglet actuel                       |
| ⌘.                      | Arrêter le chargement de l’onglet actuel         |
| ^⇥                      | Passer à l’onglet suivant                        |
| ^⇧⇥ (Control-Shift-Tab) | Passer à l’onglet précédent                      |
| ⌘L                      | Sélectionner le champ de saisie de texte/URL pour le modifier |
| ⌘⇧T (Command-Shift-T)   | Rouvrir le dernier onglet fermé (peut être utilisé plusieurs fois) |
| ⌘\[                     | Reculer d’une page dans l’historique de navigation |
| ⌘]                      | Avancer d’une page dans l’historique de navigation |
| ⌘⇧R                     | Activer le mode Lecteur                          |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Raccourcis Mail

| Raccourci                  | Action                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Ouvrir l’emplacement         |
| ⌘T                         | Ouvrir un nouvel onglet      |
| ⌘W                         | Fermer l’onglet actuel       |
| ⌘R                         | Actualiser l’onglet actuel   |
| ⌘.                         | Arrêter le chargement de l’onglet actuel |
| ⌘⌥F (Command-Option/Alt-F) | Rechercher dans votre boîte aux lettres |

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Sortir de Citrix et d’autres environnements de bureau restreints](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Donnez-moi un navigateur, je vous donnerai un shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 gestes propres à l’iPad à connaître](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Guide des raccourcis de l’iPad](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Les meilleurs raccourcis clavier pour iPad](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Raccourcis clavier pour iPad](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Afficher les extensions de fichiers dans l’Explorateur Windows](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
