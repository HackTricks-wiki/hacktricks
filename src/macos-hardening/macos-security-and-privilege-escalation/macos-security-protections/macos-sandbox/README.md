# <span class="translation-source-anchor" id="macos-sandbox"></span>Sandbox macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

Le Sandbox macOS (initialement appelé Seatbelt) **limite les applications** exécutées dans le bac à sable aux **actions autorisées spécifiées dans le profil Sandbox** utilisé par l’application. Cela permet de garantir que **l’application n’accède qu’aux ressources attendues**.

Toute application disposant du **droit** **`com.apple.security.app-sandbox`** est exécutée dans le bac à sable. Les **binaires Apple** sont généralement exécutés dans un bac à sable, et toutes les applications de l’**App Store disposent de ce droit**. Plusieurs applications seront donc exécutées dans le bac à sable.<sup>[[4]](#references)</sup>

Pour contrôler ce qu’un processus peut ou ne peut pas faire, le **bac à sable dispose de points d’interception** dans presque toutes les opérations qu’un processus peut tenter (y compris la plupart des appels système) grâce à **MACF**. Toutefois, s**elon** les **droits** de l’application, le bac à sable peut se montrer plus permissif envers le processus.

Voici quelques composants importants du bac à sable :

- L’**extension du noyau** `/System/Library/Extensions/Sandbox.kext`
- Le **framework privé** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- Un **démon** exécuté en espace utilisateur `/usr/libexec/sandboxd`
- Les **conteneurs** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Conteneurs

Chaque application exécutée dans un bac à sable dispose de son propre conteneur dans `~/Library/Containers/{CFBundleIdentifier}` :

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

Dans chaque dossier d’identifiant de bundle, vous trouverez le **fichier plist** et le **répertoire Data** de l’application, dont la structure imite celle du dossier de départ :

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> Notez que même si les liens symboliques sont là pour « s’échapper » du bac à sable et accéder à d’autres dossiers, l’application doit tout de même **avoir les autorisations** nécessaires pour y accéder. Ces autorisations figurent dans le **`.plist`** , sous `RedirectablePaths`.

**`SandboxProfileData`** correspond aux données CFData du profil de bac à sable compilé et encodées en B64.

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> Tout ce qui est créé ou modifié par une application exécutée dans un bac à sable reçoit l’**attribut de quarantaine**. Cela peut empêcher une évasion du bac à sable en déclenchant Gatekeeper si l’application tente d’exécuter quelque chose avec **`open`**.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Profils Sandbox

Les profils Sandbox sont des fichiers de configuration qui indiquent ce qui sera **autorisé ou interdit** dans ce **bac à sable**. Ils utilisent le **langage de profil Sandbox (SBPL)**, fondé sur le langage de programmation [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>).

Vous trouverez ici un exemple :

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> Consultez cette [**étude**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) **pour découvrir d’autres actions susceptibles d’être autorisées ou refusées.**<sup>[[5]](#references)</sup>
>
> Notez que dans la version compilée d’un profil, les noms des opérations sont remplacés par leurs entrées dans un tableau connu de la dylib et du kext, ce qui rend la version compilée plus courte et plus difficile à lire.

D’importants **services système** s’exécutent également dans leur propre **bac à sable** personnalisé, comme le service `mdnsresponder`. Vous pouvez consulter ces **profils Sandbox** personnalisés dans :

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- D’autres profils de sandbox peuvent être consultés dans [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- Sous iOS, le profil de plateforme se trouve dans le sandbox `.kext`, à l’intérieur de `_platform_profile_data`, dans le binaire.

Les apps de **l’App Store** utilisent le **profil** **`/System/Library/Sandbox/Profiles/application.sb`**. Vous pouvez vérifier dans ce profil comment des droits tels que **`com.apple.security.network.server`** permettent à un processus d’utiliser le réseau.

Ensuite, certains **services démons d’Apple** utilisent différents profils situés dans `/System/Library/Sandbox/Profiles/*.sb` ou `/usr/share/sandbox/*.sb`. Ces sandboxes sont appliqués dans la fonction principale qui appelle l’API `sandbox_init_XXX`.<sup>[[3]](#references)</sup>

**SIP** est un profil de sandbox appelé platform_profile dans `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Exemples de profils de sandbox

Pour lancer une application avec un **profil de sandbox spécifique** , vous pouvez utiliser :

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> Notez que les **logiciels** **créés par Apple** qui s’exécutent sous **Windows** ne bénéficient **d’aucune mesure de sécurité supplémentaire**, comme le sandboxing des applications.

Exemples de contournement :

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (ils peuvent écrire des fichiers en dehors du sandbox dont le nom commence par `~$`).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Traçage du sandbox

#### <span class="translation-source-anchor" id="via-profile"></span>Via un profil

Il est possible de tracer toutes les vérifications effectuées par le sandbox à chaque contrôle d’une action. Pour cela, il suffit de créer le profil suivant :

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Ensuite, il suffit d’exécuter un programme avec ce profil :

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

Dans `/tmp/trace.out`, vous pourrez voir chaque vérification du sandbox effectuée à chaque appel (il y aura donc de nombreux doublons).

Il est également possible de tracer le sandbox à l’aide du paramètre **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>Via l’API

La fonction `sandbox_set_trace_path` exportée par `libsystem_sandbox.dylib` permet de spécifier le nom d’un fichier de trace dans lequel les vérifications du sandbox seront écrites.\
Il est également possible de faire quelque chose de similaire en appelant `sandbox_vtrace_enable()`, puis en récupérant les messages d’erreur dans le tampon en appelant `sandbox_vtrace_report()`.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Inspection du sandbox

`libsandbox.dylib` exporte une fonction appelée sandbox_inspect_pid qui fournit une liste des états du sandbox d’un processus (y compris ses extensions). Cependant, seuls les binaires de la plateforme peuvent utiliser cette fonction.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Profils de sandbox de macOS et iOS

macOS stocke les profils de sandbox système à deux emplacements : **/usr/share/sandbox/** et **/System/Library/Sandbox/Profiles**.

Et si une application tierce possède le droit _**com.apple.security.app-sandbox**_ , le système applique le profil **/System/Library/Sandbox/Profiles/application.sb** à ce processus.

Sous iOS, le profil par défaut s’appelle **container** et nous ne disposons pas de sa représentation textuelle SBPL. En mémoire, ce sandbox est représenté par un arbre binaire d’autorisations et d’interdictions pour chaque autorisation du sandbox.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>SBPL personnalisé dans les apps de l’App Store

Il est possible que des entreprises fassent fonctionner leurs apps **avec des profils Sandbox personnalisés** (au lieu du profil par défaut). Elles doivent utiliser l’entitlement **`com.apple.security.temporary-exception.sbpl`** , qui doit être autorisé par Apple.

Il est possible de vérifier la définition de cet entitlement dans **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Cela va **évaluer la chaîne qui suit cet entitlement** comme un profil Sandbox.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Compiler et décompiler un profil Sandbox

L’outil **`sandbox-exec`** utilise les fonctions `sandbox_compile_*` de `libsandbox.dylib`. Les principales fonctions exportées sont : `sandbox_compile_file` (attend un chemin de fichier, paramètre `-f`), `sandbox_compile_string` (attend une chaîne, paramètre `-p`), `sandbox_compile_name` (attend le nom d’un container, paramètre `-n`), `sandbox_compile_entitlements` (attend un fichier plist d’entitlements).

Cette version rétroconçue et [**open source de l’outil sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) permet à **`sandbox-exec`** d’écrire le profil sandbox compilé dans un fichier.

De plus, pour confiner un processus dans un container, celui-ci peut appeler `sandbox_spawnattrs_set[container/profilename]` et transmettre un container ou un profil existant.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Déboguer et contourner le Sandbox

Sous macOS, contrairement à iOS où les processus sont sandboxés par le noyau dès leur lancement, **les processus doivent eux-mêmes choisir d’entrer dans le sandbox**. Cela signifie que sous macOS, un processus n’est pas restreint par le sandbox tant qu’il ne décide pas activement d’y entrer, bien que les apps de l’App Store soient toujours sandboxées.

Les processus sont automatiquement sandboxés depuis l’espace utilisateur au démarrage s’ils possèdent l’entitlement : `com.apple.security.app-sandbox`. Pour une explication détaillée de ce processus, consultez :


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Extensions du Sandbox**

Les extensions permettent d’accorder des privilèges supplémentaires à un objet et sont accordées par l’appel de l’une des fonctions suivantes :

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Les extensions sont stockées dans le deuxième emplacement de label MACF, accessible depuis les identifiants du processus. L’outil **`sbtool`** suivant permet d’accéder à ces informations.

Notez que les extensions sont généralement accordées par des processus autorisés. Par exemple, `tccd` accordera le jeton d’extension `com.apple.tcc.kTCCServicePhotos` lorsqu’un processus tente d’accéder aux photos et y est autorisé dans un message XPC. Ensuite, le processus devra consommer le jeton d’extension pour qu’il lui soit ajouté.\
Notez que les jetons d’extension sont de longues chaînes hexadécimales qui encodent les autorisations accordées. Cependant, le PID autorisé n’y est pas codé en dur, ce qui signifie que tout processus ayant accès au jeton peut être **consommé par plusieurs processus**.

Notez que les extensions sont également étroitement liées aux entitlements ; ainsi, certains entitlements peuvent accorder automatiquement certaines extensions.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Vérifier les privilèges d’un PID**

[**Selon cette source**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), les fonctions **`sandbox_check`** (il s’agit d’un `__mac_syscall`) peuvent vérifier **si le sandbox autorise ou non une opération** pour un PID donné, un jeton d’audit ou un identifiant unique.<sup>[[8]](#references)</sup>

L’[**outil sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (vous pouvez le trouver [compilé ici](https://newosxbook.com/articles/hitsb.html)) permet de vérifier si un PID peut effectuer certaines actions :

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[suspendre]reprendre

Il est également possible de suspendre et de réactiver le bac à sable à l’aide des fonctions `sandbox_suspend` et `sandbox_unsuspend` de `libsystem_sandbox.dylib`.

Notez que, pour appeler la fonction de suspension, certaines habilitations sont vérifiées afin d’autoriser l’appelant à l’utiliser, par exemple :

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Cet appel système (#381) attend une chaîne en premier argument, qui indique le module à exécuter, puis un code en deuxième argument, qui indique la fonction à exécuter. Le troisième argument dépend ensuite de la fonction exécutée.<sup>[[2]](#references)</sup>

L’appel de la fonction `___sandbox_ms` encapsule `mac_syscall` en indiquant `"Sandbox"` dans le premier argument, tout comme `___sandbox_msp` encapsule `mac_set_proc` (#387). Certains des codes pris en charge par `___sandbox_ms` sont répertoriés dans ce tableau :

- **set_profile (#0)** : Appliquer un profil compilé ou nommé à un processus.
- **platform_policy (#1)** : Appliquer les vérifications de politique propres à la plateforme (elles varient entre macOS et iOS).
- **check_sandbox (#2)** : Effectuer une vérification manuelle d’une opération spécifique du bac à sable.
- **note (#3)** : Ajouter une annotation à un bac à sable.
- **container (#4)** : Associer une annotation à un bac à sable, généralement à des fins de débogage ou d’identification.
- **extension_issue (#5)** : Générer une nouvelle extension pour un processus.
- **extension_consume (#6)** : Consommer une extension donnée.
- **extension_release (#7)** : Libérer la mémoire associée à une extension consommée.
- **extension_update_file (#8)** : Modifier les paramètres d’une extension de fichier existante dans le bac à sable.
- **extension_twiddle (#9)** : Ajuster ou modifier une extension de fichier existante (par exemple, TextEdit, rtf, rtfd).
- **suspend (#10)** : Suspendre temporairement toutes les vérifications du bac à sable (des habilitations appropriées sont requises).
- **unsuspend (#11)** : Reprendre toutes les vérifications du bac à sable précédemment suspendues.
- **passthrough_access (#12)** : Autoriser l’accès direct à une ressource, en contournant les vérifications du bac à sable.
- **set_container_path (#13)** : (iOS uniquement) Définir le chemin d’un conteneur pour un groupe d’apps ou un identifiant de signature.
- **container_map (#14)** : (iOS uniquement) Récupérer un chemin de conteneur depuis `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)** : (iOS 10 et versions ultérieures) Définir les métadonnées du mode utilisateur dans le bac à sable.
- **inspect (#16)** : Fournir des informations de débogage sur un processus exécuté dans le bac à sable.
- **dump (#18)** : (macOS 11) Extraire le profil actuel d’un bac à sable à des fins d’analyse.
- **vtrace (#19)** : Tracer les opérations du bac à sable pour la surveillance ou le débogage.
- **builtin_profile_deactivate (#20)** : (macOS < 11) Désactiver les profils nommés (p. ex. `pe_i_can_has_debugger`).
- **check_bulk (#21)** : Effectuer plusieurs opérations `sandbox_check` en un seul appel.
- **reference_retain_by_audit_token (#28)** : Créer une référence à un jeton d’audit à utiliser dans les vérifications du bac à sable.
- **reference_release (#29)** : Libérer une référence à un jeton d’audit précédemment conservée.
- **rootless_allows_task_for_pid (#30)** : Vérifier si `task_for_pid` est autorisé (comme lors des vérifications `csr`).
- **rootless_whitelist_push (#31)** : (macOS) Appliquer un fichier manifeste de protection de l’intégrité du système (SIP).
- **rootless_whitelist_check (preflight) (#32)** : Vérifier le fichier manifeste SIP avant l’exécution.
- **rootless_protected_volume (#33)** : (macOS) Appliquer les protections SIP à un disque ou à une partition.
- **rootless_mkdir_protected (#34)** : Appliquer les protections SIP/DataVault à la création d’un répertoire.

## Sandbox.kext

Notez que dans iOS, l’extension du noyau contient **tous les profils codés en dur** dans le segment `__TEXT.__const` afin d’éviter qu’ils soient modifiés. Voici quelques fonctions intéressantes de l’extension du noyau :

- **`hook_policy_init`** : Elle intercepte `mpo_policy_init` et est appelée après `mac_policy_register`. Elle effectue la plupart des initialisations du bac à sable. Elle initialise également SIP.
- **`hook_policy_initbsd`** : Elle configure l’interface sysctl en enregistrant `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` et `security.mac.sandbox.debug_mode` (si le démarrage a lieu avec `PE_i_can_has_debugger`).
- **`hook_policy_syscall`** : Elle est appelée par `mac_syscall`, avec « Sandbox » comme premier argument et un code indiquant l’opération comme second argument. Un commutateur permet de trouver le code à exécuter en fonction du code demandé.

### <span class="translation-source-anchor" id="macf-hooks"></span>Intercepteurs MACF

**`Sandbox.kext`** utilise plus d’une centaine d’intercepteurs via MACF. La plupart des intercepteurs vérifient simplement quelques cas élémentaires qui autorisent l’action lorsque ce n’est pas le cas, ils appellent **`cred_sb_evalutate`** avec les **informations d’identification** de MACF, un nombre correspondant à l’**opération** à effectuer et un **tampon** pour la sortie.<sup>[[1]](#references)</sup>

Un bon exemple est la fonction **`_mpo_file_check_mmap`** , qui intercepte **`mmap`** et commence par vérifier si la nouvelle mémoire est inscriptible (et, si elle ne l’est pas, autorise l’exécution), puis elle vérifie si elle est utilisée pour le cache partagé dyld et, si c’est le cas, autorise l’exécution. Enfin, elle appelle **`sb_evaluate_internal`** (ou l’un de ses wrappers) pour effectuer d’autres vérifications d’autorisation.

De plus, parmi la centaine (ou plus) d’intercepteurs utilisés par Sandbox, trois sont particulièrement intéressants :

- `mpo_proc_check_for` : Applique le profil si nécessaire et s’il ne l’a pas déjà été.
- `mpo_vnode_check_exec` : Appelée lorsqu’un processus charge le binaire correspondant ; une vérification du profil est alors effectuée, ainsi qu’une vérification visant à interdire les exécutions SUID/SGID.
- `mpo_cred_label_update_execve` : Cette fonction est appelée lors de l’attribution de l’étiquette. C’est la plus longue, car elle est appelée lorsque le binaire est entièrement chargé, mais pas encore exécuté. Elle effectue des opérations telles que la création de l’objet du bac à sable, l’attachement de la structure sandbox aux informations d’identification kauth et la suppression de l’accès aux ports Mach…

Notez que **`_cred_sb_evalutate`** est un wrapper autour de **`sb_evaluate_internal`** et que cette fonction récupère les identifiants transmis, puis effectue l’évaluation à l’aide de la fonction **`eval`** , qui évalue généralement le **profil de la plateforme** , appliqué par défaut à tous les processus, puis le **profil spécifique au processus**. Notez que le profil de la plateforme est l’un des principaux composants de **SIP** sous macOS.

## Sandboxd

Sandbox dispose également d’un démon utilisateur qui expose le service XPC Mach `com.apple.sandboxd` et lie le port spécial 14 (`HOST_SEATBELT_PORT`), utilisé par l’extension du noyau pour communiquer avec lui. Il expose certaines fonctions à l’aide de MIG.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [XNU — `security/mac_policy.h` (hooks MACF enregistrés par l’extension kext de Sandbox)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, le point d’entrée derrière `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [Page de manuel de `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — Bac à sable des apps](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Guide Apple Sandbox v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Évasion du bac à sable sur Mac](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Évasion du bac à sable de macOS Office 365](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - Le bac à sable Apple : au cœur du bourbier - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
