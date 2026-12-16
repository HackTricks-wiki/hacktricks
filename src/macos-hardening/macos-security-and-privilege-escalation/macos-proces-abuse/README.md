# <span class="translation-source-anchor" id="macos-process-abuse"></span>Abus des processus macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Informations de base sur les processus

Un processus est une instance d’un exécutable en cours d’exécution. Toutefois, les processus n’exécutent pas de code : ce sont les threads qui s’en chargent. Par conséquent, **les processus ne sont que des conteneurs pour les threads en cours d’exécution** , auxquels ils fournissent la mémoire, les descripteurs, les ports, les autorisations…

Traditionnellement, les processus étaient lancés depuis d’autres processus (à l’exception du PID 1) en appelant **`fork`** , qui créait une copie exacte du processus courant. Le **processus enfant** appelait ensuite généralement **`execve`** pour charger le nouvel exécutable et l’exécuter. Puis **`vfork`** a été introduit afin d’accélérer ce processus sans copie de mémoire.\
Puis **`posix_spawn`** a été introduit pour combiner **`vfork`** et **`execve`** en un seul appel et accepter des indicateurs :

- `POSIX_SPAWN_RESETIDS` : réinitialiser les identifiants effectifs aux identifiants réels
- `POSIX_SPAWN_SETPGROUP` : définir l’appartenance au groupe de processus
- `POSUX_SPAWN_SETSIGDEF` : définir le comportement par défaut des signaux
- `POSIX_SPAWN_SETSIGMASK` : définir le masque de signaux
- `POSIX_SPAWN_SETEXEC` : exécuter dans le même processus (comme `execve`, avec davantage d’options)
- `POSIX_SPAWN_START_SUSPENDED` : démarrer en état suspendu
- `_POSIX_SPAWN_DISABLE_ASLR` : démarrer sans ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` utiliser l’allocateur Nano de libmalloc
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` autoriser `rwx` sur les segments de données
- `POSIX_SPAWN_CLOEXEC_DEFAULT` : fermer par défaut tous les descripteurs de fichiers lors de exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` randomiser les bits de poids fort du décalage ASLR

En outre, `posix_spawn` accepte des paramètres **`posix_spawnattr`** qui contrôlent certains aspects du processus lancé, ainsi que des entrées **`posix_spawn_file_actions`** qui modifient les descripteurs de fichiers.

Lorsqu’un processus se termine, il envoie son **code de retour au processus parent** (si le parent est mort, le nouveau parent est le PID 1) avec le signal `SIGCHLD`. Le parent doit récupérer cette valeur en appelant `wait4()` ou `waitid()` ; tant que cela n’a pas été fait, le processus enfant reste à l’état zombie : il apparaît toujours dans la liste, mais ne consomme pas de ressources.

### <span class="translation-source-anchor" id="pids"></span>PID

Les PID, ou identifiants de processus, identifient un processus unique. Dans XNU, les **PID** sont des nombres de **64 bits** qui augmentent de façon monotone et **ne rebouclent jamais** (afin d’éviter les abus).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Groupes de processus, sessions et coalitions

Les **processus** peuvent être placés dans des **groupes** pour en faciliter la gestion. Par exemple, les commandes d’un script shell appartiennent au même groupe de processus ; il est donc possible de les **signaler ensemble** à l’aide de la commande kill, par exemple.\
Il est également possible de **regrouper les processus en sessions**. Lorsqu’un processus démarre une session (`setsid(2)`), ses processus enfants sont placés dans cette session, sauf s’ils démarrent leur propre session.

Les coalitions sont une autre façon de regrouper les processus dans Darwin. Un processus qui rejoint une coalition peut accéder à des ressources communes, partager un registre ou être soumis à Jetsam. Les coalitions ont différents rôles : leader, service XPC, extension.

### <span class="translation-source-anchor" id="credentials--personae"></span>Identifiants et personnalités

Chaque processus possède des **identifiants** qui **déterminent ses privilèges** dans le système. Chaque processus possède un `uid` principal et un `gid` principal (bien qu’il puisse appartenir à plusieurs groupes).\
Il est également possible de modifier l’ID utilisateur et l’ID de groupe si le binaire possède le bit `setuid/setgid`.\
Il existe plusieurs fonctions pour **définir de nouveaux uid/gid**.

L’appel système **`persona`** fournit un ensemble **alternatif** d’**identifiants**. Adopter une personnalité implique d’adopter simultanément son uid, son gid et ses appartenances à des groupes **d’un seul coup**. Dans le [**code source**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h), il est possible de trouver la structure :

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>Informations de base sur les threads

1. **Threads POSIX (pthreads) :** macOS prend en charge les threads POSIX (`pthreads`), qui font partie d’une API standard de gestion des threads pour C/C++. L’implémentation des pthreads dans macOS se trouve dans `/usr/lib/system/libsystem_pthread.dylib`, qui provient du projet `libpthread` disponible publiquement. Cette bibliothèque fournit les fonctions nécessaires pour créer et gérer des threads.
2. **Création de threads :** La fonction `pthread_create()` sert à créer de nouveaux threads. En interne, cette fonction appelle `bsdthread_create()`, un appel système de plus bas niveau propre au noyau XNU (le noyau sur lequel repose macOS). Cet appel système prend différents indicateurs dérivés de `pthread_attr` (attributs), qui définissent le comportement du thread, notamment les politiques d’ordonnancement et la taille de la pile.
   - **Taille de pile par défaut :** la taille de pile par défaut des nouveaux threads est de 512 Ko, ce qui suffit pour les opérations courantes, mais peut être ajustée à l’aide des attributs du thread si davantage ou moins d’espace est nécessaire.
3. **Initialisation des threads :** la fonction `__pthread_init()` joue un rôle essentiel lors de la configuration d’un thread. Elle utilise l’argument `env[]` pour analyser les variables d’environnement, qui peuvent contenir des informations sur l’emplacement et la taille de la pile.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Terminaison des threads dans macOS

1. **Fin des threads :** les threads sont généralement terminés par un appel à `pthread_exit()`. Cette fonction permet à un thread de se terminer proprement, d’effectuer le nettoyage nécessaire et de renvoyer une valeur aux threads qui le rejoignent.
2. **Nettoyage des threads :** lors de l’appel à `pthread_exit()`, la fonction `pthread_terminate()` est invoquée pour supprimer toutes les structures associées au thread. Elle libère les ports de thread Mach (Mach est le sous-système de communication du noyau XNU) et appelle `bsdthread_terminate`, un appel système qui supprime les structures du noyau associées au thread.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Mécanismes de synchronisation

Pour gérer l’accès aux ressources partagées et éviter les conditions de concurrence, macOS fournit plusieurs primitives de synchronisation. Celles-ci sont essentielles dans les environnements multithreads pour garantir l’intégrité des données et la stabilité du système :

1. **Mutex :**
   - **Mutex standard (signature : 0x4D555458) :** Mutex standard occupant 60 octets (56 octets pour le mutex et 4 octets pour la signature).
   - **Mutex rapide (signature : 0x4d55545A) :** Similaire à un mutex standard, mais optimisé pour des opérations plus rapides ; il occupe également 60 octets.
2. **Variables de condition :**
   - Utilisées pour attendre que certaines conditions soient remplies, elles occupent 44 octets (40 octets plus une signature de 4 octets).
   - **Attributs des variables de condition (signature : 0x434e4441) :** Attributs de configuration des variables de condition, occupant 12 octets.
3. **Variable Once (signature : 0x4f4e4345) :**
   - Garantit qu’un bloc de code d’initialisation ne s’exécute qu’une seule fois. Sa taille est de 12 octets.
4. **Verrous en lecture-écriture :**
   - Permettent à plusieurs lecteurs ou à un seul rédacteur d’accéder aux données à la fois, facilitant ainsi l’accès efficace aux données partagées.
   - **Verrou en lecture-écriture (signature : 0x52574c4b) :** Taille : 196 octets.
   - **Attributs du verrou en lecture-écriture (signature : 0x52574c41) :** Attributs des verrous en lecture-écriture, occupant 20 octets.

> [!TIP]
> Les 4 derniers octets de ces objets servent à détecter les dépassements de capacité.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Variables locales aux threads (TLV)

Les **variables locales aux threads (TLV)** dans le contexte des fichiers Mach-O (le format des exécutables sous macOS) servent à déclarer des variables propres à **chaque thread** dans une application multithread. Ainsi, chaque thread possède sa propre instance d’une variable, ce qui permet d’éviter les conflits et de préserver l’intégrité des données sans recourir à des mécanismes de synchronisation explicites comme les mutex.

En C et dans les langages apparentés, vous pouvez déclarer une variable locale à un thread à l’aide du mot-clé **`__thread`** . Voici comment cela fonctionne dans votre exemple :

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Cet extrait définit `tlv_var` comme une variable locale à un thread. Chaque thread exécutant ce code possède sa propre variable `tlv_var`, et les modifications apportées à `tlv_var` par un thread n’affectent pas `tlv_var` dans un autre thread.

Dans le binaire Mach-O, les données liées aux variables locales aux threads sont réparties dans des sections spécifiques :

- **`__DATA.__thread_vars`** : cette section contient les métadonnées des variables locales aux threads, comme leur type et leur état d’initialisation.
- **`__DATA.__thread_bss`** : cette section est utilisée pour les variables locales aux threads qui ne sont pas initialisées explicitement. Il s’agit d’une partie de la mémoire réservée aux données initialisées à zéro.

Mach-O fournit également une API spécifique, appelée **`tlv_atexit`** , pour gérer les variables locales aux threads lorsqu’un thread se termine. Cette API permet d’**enregistrer des destructeurs**, c’est-à-dire des fonctions spéciales qui nettoient les données locales au thread à sa terminaison.

### <span class="translation-source-anchor" id="threading-priorities"></span>Priorités des threads

Comprendre les priorités des threads implique d’examiner comment le système d’exploitation décide quels threads exécuter et à quel moment. Cette décision dépend du niveau de priorité attribué à chaque thread. Dans macOS et les systèmes de type Unix, cela s’appuie sur des notions comme `nice`, `renice` et les classes de qualité de service (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice et renice

1. **Nice :**
   - La valeur `nice` d’un processus est un nombre qui influe sur sa priorité. Chaque processus possède une valeur nice comprise entre -20 (priorité la plus élevée) et 19 (priorité la plus faible). Lorsqu’un processus est créé, sa valeur nice par défaut est généralement 0.
   - Une valeur nice plus faible (plus proche de -20) rend un processus plus « égoïste » : il obtient davantage de temps CPU que les autres processus dont la valeur nice est plus élevée.
2. **Renice :**
   - `renice` est une commande qui permet de modifier la valeur nice d’un processus déjà en cours d’exécution. Elle permet d’ajuster dynamiquement la priorité des processus, en augmentant ou en réduisant le temps CPU qui leur est alloué selon leur nouvelle valeur nice.
   - Par exemple, si un processus a temporairement besoin de davantage de ressources CPU, vous pouvez réduire sa valeur nice à l’aide de `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Classes de qualité de service (QoS)

Les classes QoS constituent une approche plus moderne de la gestion des priorités des threads, notamment dans des systèmes comme macOS qui prennent en charge **Grand Central Dispatch (GCD)**. Les classes QoS permettent aux développeurs de **classer** les tâches selon différents niveaux d’importance ou d’urgence. macOS gère automatiquement la priorité des threads en fonction de ces classes QoS :

1. **Interaction avec l’utilisateur :**
   - Cette classe concerne les tâches qui interagissent directement avec l’utilisateur ou qui nécessitent un résultat immédiat afin de garantir une bonne expérience. Ces tâches bénéficient de la priorité la plus élevée pour que l’interface reste réactive (par exemple, les animations ou la gestion des événements).
2. **Initiée par l’utilisateur :**
   - Il s’agit des tâches lancées par l’utilisateur pour lesquelles celui-ci attend un résultat immédiat, comme l’ouverture d’un document ou le clic sur un bouton qui déclenche des calculs. Elles ont une priorité élevée, mais inférieure à celle des tâches d’interaction avec l’utilisateur.
3. **Utilitaire :**
   - Ces tâches sont de longue durée et affichent généralement un indicateur de progression (par exemple, le téléchargement de fichiers ou l’importation de données). Leur priorité est inférieure à celle des tâches initiées par l’utilisateur, et elles n’ont pas besoin de se terminer immédiatement.
4. **Arrière-plan :**
   - Cette classe concerne les tâches exécutées en arrière-plan et invisibles pour l’utilisateur. Il peut s’agir, par exemple, de l’indexation, de la synchronisation ou des sauvegardes. Elles ont la priorité la plus faible et ont un impact minimal sur les performances du système.

Avec les classes QoS, les développeurs n’ont pas à gérer les valeurs exactes de priorité : ils peuvent plutôt se concentrer sur la nature de la tâche, tandis que le système optimise les ressources CPU en conséquence.

En outre, différentes **politiques d’ordonnancement des threads** permettent de définir un ensemble de paramètres d’ordonnancement que l’ordonnanceur prendra en compte. Cela peut se faire à l’aide de `thread_policy_[set/get]`. Ces politiques peuvent être utiles dans le cadre d’attaques exploitant des conditions de concurrence.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Abus des processus macOS

macOS fournit de nombreux mécanismes permettant aux **processus d’interagir, de communiquer et de partager des données**. Bien que ces mécanismes soient essentiels au fonctionnement normal du système, des attaquants peuvent les détourner pour injecter du code, en exécuter ou accéder à des données.

### <span class="translation-source-anchor" id="library-injection"></span>Injection de bibliothèque

L’injection de bibliothèque est une technique par laquelle un attaquant **force un processus à charger une bibliothèque malveillante**. Une fois injectée, la bibliothèque s’exécute dans le contexte du processus cible, donnant à l’attaquant les mêmes autorisations et le même accès que ce processus.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Chargement réfléchissant de Mach-O

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Hooking de fonctions

Le hooking de fonctions consiste à **intercepter les appels de fonction** ou les messages dans le code d’un logiciel. En hookant des fonctions, un attaquant peut **modifier le comportement** d’un processus, observer des données sensibles, voire prendre le contrôle du flux d’exécution.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Usurpation de la pile d’appels ARM64/ARM64e

Cette page traite des métadonnées de déroulement de pile ARM64, des contraintes PAC d’arm64e et des chaînes d’appels synthétiques.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Communication interprocessus

La communication interprocessus (IPC) désigne les différentes méthodes permettant à des processus distincts de **partager et d’échanger des données**. Bien que l’IPC soit fondamentale pour de nombreuses applications légitimes, elle peut aussi être détournée pour contourner l’isolation des processus, divulguer des informations sensibles ou effectuer des actions non autorisées.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Injection dans les applications Electron

Les applications Electron exécutées avec certaines variables d’environnement peuvent être vulnérables à l’injection de processus :


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Injection dans Chromium

Il est possible d’utiliser les options `--load-extension` et `--use-fake-ui-for-media-stream` pour mener une **attaque de l’homme au milieu dans le navigateur** , permettant de voler les frappes au clavier, le trafic et les cookies, et d’injecter des scripts dans les pages… :


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>NIB malveillant

Les fichiers NIB **définissent les éléments de l’interface utilisateur (UI)** et leurs interactions au sein d’une application. Cependant, ils peuvent **exécuter des commandes arbitraires** et **Gatekeeper n’empêche pas** l’exécution d’une application déjà lancée si un **fichier NIB est modifié**. Ils pourraient donc être utilisés pour faire exécuter des commandes arbitraires à des programmes arbitraires :


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Injection dans les applications Java

Il est possible d’injecter des options JVM via **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** ou **`JDK_JAVA_OPTIONS`** , et de charger un agent Java ou natif avant le démarrage de l’application.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Injection dans Node.js

**`NODE_OPTIONS`** précharge le JavaScript de l’attaquant via `--require` (fichier) ou `--import data:text/javascript,…` (sans fichier, Node ≥ 20.6) ; **`NODE_REPL_EXTERNAL_MODULE`** charge un module dans un REPL interactif, et **`ELECTRON_RUN_AS_NODE`** réactive toutes ces possibilités dans les binaires Electron.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Injection dans les applications .NET

Il est possible d’injecter du code dans les applications .NET via **`DOTNET_STARTUP_HOOKS`** avant `Main`, ou en détournant la fonctionnalité de débogage de .NET lorsque ses prérequis sont réunis.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Injection de commandes shell

Bash non interactif lit **`BASH_ENV`** ; les shells POSIX interactifs lisent **`ENV`** ; zsh lit **`$ZDOTDIR/.zshenv`** ; et fish lit sa configuration dans **`XDG_CONFIG_HOME`** ou **`XDG_DATA_DIRS`**. Chacun peut exécuter un fichier de démarrage contrôlé avant la commande prévue. Bash exécute également une substitution de commande placée dans **`PS4`** lorsque le traçage xtrace est activé (par exemple, avec **`SHELLOPTS=xtrace`** hérité) :

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Si un service privilégié insère un chemin d’événement de système de fichiers dans une commande shell, consultez [les chemins de système de fichiers transmis à un shell root](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). Il s’agit d’un problème distinct de l’injection dans un fichier de démarrage du shell.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Dissimulation de commandes dans l’entrée standard du shell

Lancer `/bin/zsh -s` fait lire au shell un programme depuis l’entrée standard. Par conséquent, un téléchargeur qui copie un document structuré non fiable dans l’entrée standard du processus enfant sans l’analyser au préalable transforme tout le document en code source shell. Un chargeur observé a transmis ligne par ligne un fichier iCalendar public par un tube anonyme. Les métadonnées du calendrier n’ont pas été interprétées comme des commandes, mais zsh a continué jusqu’à atteindre des lignes exécutables placées après `DESCRIPTION:`. Ces lignes ont téléchargé et lancé le bundle d’application suivant. Le type de contenu attendu du support et son hébergement de confiance ne rendaient pas cette méthode sûre ; la frontière dangereuse consistait à transmettre ses octets à un interpréteur.<sup>[[5]](#references)</sup>

Les étapes connexes sont décrites dans [les surcouches Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper et la mise en quarantaine](../macos-security-protections/macos-gatekeeper.md), et [les emplacements de démarrage automatique de macOS](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>Injection PHP

**`PHPRC`** ou **`PHP_INI_SCAN_DIR`** peut charger une configuration PHP contrôlée dont **`auto_prepend_file`** s’exécute avant le script cible.

[Injection au démarrage via la configuration PHP et `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Injection Lua

L’interpréteur Lua autonome exécute du code ou un `@file` provenant de **`LUA_INIT`** (ou de sa variante propre à la version) avant de traiter le script cible.

[Injection au démarrage de Lua via `LUA_INIT` (fichier et code intégré)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>Injection R

**`R_PROFILE_USER`** et **`R_PROFILE`** redirigent vers des profils de démarrage contenant du code R. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** , combinés à un chemin de bibliothèque R, peuvent plutôt charger automatiquement un package installé.

[Profils de démarrage R et chargement de packages](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Injection Julia

**`JULIA_DEPOT_PATH`** redirige le dépôt dont le fichier `config/startup.jl` est exécuté automatiquement.

[Injection via Julia `JULIA_DEPOT_PATH` et `startup.jl`](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Injection dans Erlang et Elixir

**`ERL_AFLAGS`**, **`ERL_FLAGS`** ou **`ERL_ZFLAGS`** peuvent injecter une expression **`-eval`** dans une VM Erlang sans nécessiter de fichier de charge utile ; les charges de travail Elixir démarrent couramment la même VM.

[Injection de drapeaux dans une VM Erlang/Elixir](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Injection dans GNU Octave

**`OCTAVE_SITE_INITFILE`** et **`OCTAVE_VERSION_INITFILE`** redirigent les scripts de démarrage d’Octave.

[Injection de fichier de démarrage dans GNU Octave](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Injection dans PowerShell

`pwsh` est une application .NET multiplateforme ; plusieurs variables d’environnement permettent donc une exécution avant la commande : **`XDG_CONFIG_HOME`** redirige les scripts de profil exécutés au démarrage, **`PSModulePath`** détourne le chargement automatique des modules (un fichier `.psm1` placé à cet effet s’exécute à l’importation et peut masquer les applets de commande intégrées), et les variables .NET **`CORECLR_PROFILER`**/**`COR_PROFILER`** et **`DOTNET_STARTUP_HOOKS`** chargent le code de l’attaquant dans le processus avant `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Injection dans Perl

Examinez différentes options permettant à un script Perl d’exécuter du code arbitraire dans :


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Injection dans Ruby

Il est également possible d’exploiter les variables d’environnement de Ruby (**`RUBYOPT`**, **`RUBYLIB`**) pour faire exécuter du code arbitraire par des scripts arbitraires :


[Options de chargement Ruby `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Injection dans Python

La chaîne de la bibliothèque standard **`PYTHONWARNINGS`** et **`BROWSER`** peut exécuter une commande lors de l’analyse des filtres d’avertissement. Une autre méthode reposant sur un fichier consiste à placer `sitecustomize.py` dans **`PYTHONPATH`** afin que l’initialisation normale de `site` l’importe avant le script cible. **`PYTHONBREAKPOINT`** exécute un appelable/module choisi lorsque le code atteint `breakpoint()`.

Sous CPython 3.13+, **`PYTHONINSPECT`** peut également exécuter un fichier **`PYTHONSTARTUP`** après un script, lorsque PyREPL démarre dans un terminal.<sup>[[6]](#references)</sup>

Notez que les exécutables compilés avec **`pyinstaller`** n’utilisent pas ces variables d’environnement, même s’ils s’exécutent avec un Python embarqué.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Injection dans Vim/Neovim

**`VIMINIT`** (et son recours à `EXINIT`) sont exécutées comme des commandes Ex au démarrage normal. Ainsi, `:!cmd` / `:call system(...)` permettent l’exécution de code lorsqu’une victime ouvre Vim/Neovim avec un environnement contrôlé :

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Par ailleurs, Homebrew installe souvent Python sous `/opt/homebrew`, où les membres du groupe local `admin` peuvent être en mesure de remplacer le lanceur. Il s’agit d’un détournement de binaire inscriptible, et non d’une injection par variable d’environnement ; vérifiez le propriétaire et les ACL avant de considérer cela comme exploitable.


## <span class="translation-source-anchor" id="detection"></span>Détection

### <span class="translation-source-anchor" id="shield"></span>Bouclier

[**Shield**](https://github.com/theevilbit/Shield) est une application open source basée sur **EndpointSecurity** qui détecte et bloque l’injection de processus. C’est une bonne référence pour savoir quels signaux sont observables via Endpoint Security, car elle émet des alertes sur :<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Variables d’environnement d’injection** lors de l’exécution d’un processus : `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` et `ELECTRON_RUN_AS_NODE`.
- Appels à **`task_for_pid`** — un processus demande le port de tâche d’un autre, ce qui est un prérequis à l’injection de code dans celui-ci.
- **Arguments de débogage d’Electron** — `--inspect`, `--inspect-brk` et `--remote-debugging-port`, qui démarrent une application Electron en mode débogage et permettent à n’importe qui de s’y connecter et d’y exécuter du code.<sup>[[3]](#references)</sup>
- **Création de liens symboliques/physiques entre différents niveaux de privilèges** — le mécanisme classique qui consiste à « créer un lien en tant qu’utilisateur normal et le faire pointer vers un emplacement privilégié ». Notez que **les liens symboliques peuvent déclencher une alerte, mais pas être bloqués** : EndpointSecurity n’expose pas la destination du lien avant sa création.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Appels effectués par d’autres processus

Dans [**cet article de blog**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html), vous trouverez comment utiliser la fonction **`task_name_for_pid`** pour obtenir des informations sur d’autres **processus qui injectent du code dans un processus** , puis obtenir des informations sur cet autre processus.<sup>[[4]](#references)</sup>

Notez que pour appeler cette fonction, vous devez avoir **le même UID** que le processus concerné ou être **root** (elle renvoie des informations sur le processus, mais ne permet pas d’y injecter du code).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Shield — détection open source de l’injection dans les processus macOS (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — framework EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew — Pourquoi les applications Electron ne peuvent pas stocker vos secrets de manière confidentielle : option --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight — Détection des modifications de tâches](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist — Une nouvelle version du voleur macOS MacSync cible les adeptes des cryptomonnaies et les développeurs](https://securelist.com/macsync-new-version/121383/)
- [6] [Ligne de commande et environnement Python — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
