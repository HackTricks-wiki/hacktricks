# <span class="translation-source-anchor" id="macos-sandbox"></span>Sandbox di macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Sandbox di macOS (inizialmente chiamato Seatbelt) **limita le applicazioni** eseguite al suo interno alle **azioni consentite specificate nel profilo Sandbox** con cui viene eseguita l’app. Questo aiuta a garantire che **l’applicazione acceda solo alle risorse previste**.

Qualsiasi app con il **diritto** **`com.apple.security.app-sandbox`** verrà eseguita all’interno della sandbox. I **binari Apple** vengono generalmente eseguiti in una sandbox e tutte le applicazioni dell’**App Store dispongono di tale diritto**. Quindi diverse applicazioni verranno eseguite all’interno della sandbox.<sup>[[4]](#references)</sup>

Per controllare ciò che un processo può o non può fare, la **sandbox dispone di hook** per quasi tutte le operazioni che un processo potrebbe tentare (inclusa la maggior parte delle chiamate di sistema), tramite **MACF**. Tuttavia, a **seconda** dei **diritti** dell’app, la sandbox potrebbe essere più permissiva nei confronti del processo.

Alcuni componenti importanti della sandbox sono:

- L’**estensione del kernel** `/System/Library/Extensions/Sandbox.kext`
- Il **framework privato** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- Un **daemon** in esecuzione nello spazio utente `/usr/libexec/sandboxd`
- I **contenitori** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Contenitori

Ogni applicazione in sandbox avrà un proprio contenitore in `~/Library/Containers/{CFBundleIdentifier}` :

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

All’interno di ogni cartella con l’ID del bundle si trovano il **plist** e la **directory Data** dell’app, con una struttura che riproduce quella della cartella Home:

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
> Nota che, anche se i collegamenti simbolici permettono di «uscire» dalla sandbox e accedere ad altre cartelle, l’app deve comunque **disporre delle autorizzazioni** per accedervi. Queste autorizzazioni si trovano nel **`.plist`** , in `RedirectablePaths`.

**`SandboxProfileData`** è il profilo Sandbox compilato, CFData codificato in B64.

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
> Tutto ciò che viene creato o modificato da un’applicazione in sandbox riceve l’**attributo di quarantena**. Questo può impedire un’evasione dalla sandbox attivando Gatekeeper, se l’applicazione in sandbox tenta di eseguire qualcosa con **`open`**.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Profili Sandbox

I profili Sandbox sono file di configurazione che indicano cosa è **consentito/vietato** in quella **sandbox**. Utilizzano il **Sandbox Profile Language (SBPL)**, che si basa sul linguaggio di programmazione [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>).

Qui puoi trovare un esempio:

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
> Consulta questa [**ricerca**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) **per scoprire altre azioni che potrebbero essere consentite o negate.**<sup>[[5]](#references)</sup>
>
> Nota che nella versione compilata di un profilo, i nomi delle operazioni vengono sostituiti dalle relative voci in un array noto alla dylib e alla kext, rendendo la versione compilata più breve e difficile da leggere.

Anche importanti **servizi di sistema** vengono eseguiti all’interno di una **sandbox** personalizzata, come il servizio `mdnsresponder`. Puoi consultare questi **profili Sandbox** personalizzati in:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Altri profili sandbox possono essere consultati in [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- In iOS, il profilo della piattaforma si trova nel file `.kext` della sandbox, all'interno di `_platform_profile_data` nel binario.

Le app dell'**App Store** usano il **profilo** **`/System/Library/Sandbox/Profiles/application.sb`**. In questo profilo puoi verificare in che modo i diritti, come **`com.apple.security.network.server`** , consentono a un processo di usare la rete.

Alcuni **servizi daemon di Apple** usano profili diversi, che si trovano in `/System/Library/Sandbox/Profiles/*.sb` o `/usr/share/sandbox/*.sb`. Queste sandbox vengono applicate nella funzione principale tramite una chiamata all'API `sandbox_init_XXX`.<sup>[[3]](#references)</sup>

**SIP** è un profilo sandbox chiamato platform_profile, definito in `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Esempi di profili sandbox

Per avviare un'applicazione con un **profilo sandbox specifico** , puoi usare:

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
> Nota che il **software** **realizzato da Apple** in esecuzione su **Windows** **non dispone di ulteriori misure di sicurezza**, come la sandbox delle applicazioni.

Esempi di elusioni:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (possono scrivere file al di fuori della sandbox il cui nome inizia con `~$`).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Tracciamento della sandbox

#### <span class="translation-source-anchor" id="via-profile"></span>Tramite profilo

È possibile tracciare tutti i controlli eseguiti dalla sandbox ogni volta che viene verificata un'azione. Per farlo, basta creare il seguente profilo:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Quindi basta eseguire un programma usando quel profilo:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

In `/tmp/trace.out` potrai vedere ogni controllo della sandbox eseguito ogni volta che è stato chiamato (quindi, molti duplicati).

È anche possibile tracciare la sandbox usando il parametro **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>Tramite API

La funzione `sandbox_set_trace_path`, esportata da `libsystem_sandbox.dylib`, consente di specificare il nome di un file in cui verranno scritti i controlli della sandbox.\
È anche possibile ottenere un risultato simile chiamando `sandbox_vtrace_enable()` e recuperando poi gli errori dai log nel buffer tramite la chiamata a `sandbox_vtrace_report()`.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Ispezione della sandbox

`libsandbox.dylib` esporta una funzione chiamata sandbox_inspect_pid che restituisce un elenco dello stato della sandbox di un processo (incluse le estensioni). Tuttavia, solo i binari della piattaforma possono usare questa funzione.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Profili sandbox di macOS e iOS

macOS memorizza i profili sandbox di sistema in due posizioni: **/usr/share/sandbox/** e **/System/Library/Sandbox/Profiles**.

Se un'applicazione di terze parti include il diritto _**com.apple.security.app-sandbox**_ , il sistema applica a quel processo il profilo **/System/Library/Sandbox/Profiles/application.sb** .

In iOS, il profilo predefinito si chiama **container** e non disponiamo della rappresentazione testuale SBPL. In memoria, questa sandbox è rappresentata come un albero binario Allow/Deny per ciascun permesso della sandbox.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>SBPL personalizzato nelle app dell’App Store

È possibile che le aziende facciano funzionare le proprie app **con profili Sandbox personalizzati** (anziché con quello predefinito). Devono usare l’entitlement **`com.apple.security.temporary-exception.sbpl`** , che deve essere autorizzato da Apple.

È possibile verificare la definizione di questo entitlement in **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Questo esegue **la valutazione della stringa successiva a questo entitlement** come profilo Sandbox.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Compilazione e decompilazione di un profilo Sandbox

Lo strumento **`sandbox-exec`** usa le funzioni `sandbox_compile_*` di `libsandbox.dylib`. Le funzioni principali esportate sono: `sandbox_compile_file` (si aspetta un percorso di file, parametro `-f`), `sandbox_compile_string` (si aspetta una stringa, parametro `-p`), `sandbox_compile_name` (si aspetta il nome di un container, parametro `-n`), `sandbox_compile_entitlements` (si aspetta un plist di entitlement).

Questa versione sottoposta a reverse engineering e [**open source dello strumento sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) consente a **`sandbox-exec`** di scrivere in un file il profilo sandbox compilato.

Inoltre, per confinare un processo all’interno di un container, potrebbe chiamare `sandbox_spawnattrs_set[container/profilename]` e passare un container o un profilo esistente.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Debug e aggiramento della Sandbox

Su macOS, a differenza di iOS, dove i processi vengono sottoposti a sandbox dal kernel fin dall’avvio, **i processi devono scegliere autonomamente di attivare la sandbox**. Ciò significa che su macOS un processo non è limitato dalla sandbox finché non decide attivamente di entrarvi, anche se le app dell’App Store sono sempre sottoposte a sandbox.

I processi vengono automaticamente sottoposti a sandbox dallo userland all’avvio se dispongono dell’entitlement: `com.apple.security.app-sandbox`. Per una spiegazione dettagliata di questo processo, consulta:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Estensioni della Sandbox**

Le estensioni consentono di concedere ulteriori privilegi a un oggetto e vengono rilasciate chiamando una delle funzioni:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Le estensioni sono memorizzate nel secondo slot di etichetta MACF, accessibile dalle credenziali del processo. Il seguente strumento **`sbtool`** può accedere a queste informazioni.

Si noti che le estensioni vengono solitamente concesse da processi autorizzati; per esempio, `tccd` concederà il token di estensione `com.apple.tcc.kTCCServicePhotos` quando un processo tenta di accedere alle foto e viene autorizzato tramite un messaggio XPC. In seguito, il processo dovrà consumare il token di estensione perché venga aggiunto al processo.\
Si noti che i token di estensione sono lunghe stringhe esadecimali che codificano i permessi concessi. Tuttavia, non contengono l’ID del processo autorizzato, il che significa che qualsiasi processo che abbia accesso al token può essere **usato da più processi**.

Si noti che le estensioni sono strettamente correlate anche agli entitlement, quindi il possesso di determinati entitlement può concedere automaticamente determinate estensioni.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Verifica dei privilegi del PID**

[**Secondo questa fonte**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), le funzioni **`sandbox_check`** (si tratta di una `__mac_syscall`) possono verificare **se un’operazione è consentita o meno** dalla sandbox per un determinato PID, token di audit o ID univoco.<sup>[[8]](#references)</sup>

L’[**strumento sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (lo trovi [compilato qui](https://newosxbook.com/articles/hitsb.html)) può verificare se un PID può eseguire determinate azioni:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[sospendere e ]riattivare

È anche possibile sospendere e riattivare la sandbox usando le funzioni `sandbox_suspend` e `sandbox_unsuspend` da `libsystem_sandbox.dylib`.

Nota che, per chiamare la funzione di sospensione, vengono verificati alcuni entitlement per autorizzare il chiamante a invocarla, ad esempio:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Questa chiamata di sistema (#381) si aspetta come primo argomento una stringa che indica il modulo da eseguire e, come secondo argomento, un codice che indica la funzione da eseguire. Il terzo argomento dipende dalla funzione eseguita.<sup>[[2]](#references)</sup>

La chiamata alla funzione `___sandbox_ms` avvolge `mac_syscall`, indicando `"Sandbox"` come primo argomento, proprio come `___sandbox_msp` è un wrapper di `mac_set_proc` (#387). I codici supportati da `___sandbox_ms` sono elencati in questa tabella:

- **set_profile (#0)**: applica a un processo un profilo compilato o identificato tramite nome.
- **platform_policy (#1)**: applica i controlli delle policy specifiche della piattaforma (variano tra macOS e iOS).
- **check_sandbox (#2)**: esegue un controllo manuale di una specifica operazione della sandbox.
- **note (#3)**: aggiunge una notazione a una sandbox.
- **container (#4)**: associa un’annotazione a una sandbox, in genere a fini di debug o identificazione.
- **extension_issue (#5)**: genera una nuova estensione per un processo.
- **extension_consume (#6)**: utilizza una determinata estensione.
- **extension_release (#7)**: libera la memoria associata a un’estensione utilizzata.
- **extension_update_file (#8)**: modifica i parametri di un’estensione di file esistente all’interno della sandbox.
- **extension_twiddle (#9)**: regola o modifica un’estensione di file esistente (ad es. TextEdit, rtf, rtfd).
- **suspend (#10)**: sospende temporaneamente tutti i controlli della sandbox (richiede gli entitlement appropriati).
- **unsuspend (#11)**: riprende tutti i controlli della sandbox sospesi in precedenza.
- **passthrough_access (#12)**: consente l’accesso diretto a una risorsa, ignorando i controlli della sandbox.
- **set_container_path (#13)**: (solo iOS) imposta un percorso del contenitore per un gruppo di app o un ID di firma.
- **container_map (#14)**: (solo iOS) recupera un percorso del contenitore da `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) imposta i metadati della modalità utente nella sandbox.
- **inspect (#16)**: fornisce informazioni di debug su un processo in sandbox.
- **dump (#18)**: (macOS 11) scarica il profilo corrente di una sandbox per analizzarlo.
- **vtrace (#19)**: Traccia le operazioni della sandbox per il monitoraggio o il debug.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Disattiva i profili specificati (ad es. `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Esegue più operazioni `sandbox_check` in una singola chiamata.
- **reference_retain_by_audit_token (#28)**: Crea un riferimento per un token di audit da usare nei controlli della sandbox.
- **reference_release (#29)**: Rilascia un riferimento a un token di audit conservato in precedenza.
- **rootless_allows_task_for_pid (#30)**: Verifica se `task_for_pid` è consentito (in modo analogo ai controlli `csr`).
- **rootless_whitelist_push (#31)**: (macOS) Applica un file manifesto di System Integrity Protection (SIP).
- **rootless_whitelist_check (preflight) (#32)**: Controlla il file manifesto SIP prima dell'esecuzione.
- **rootless_protected_volume (#33)**: (macOS) Applica le protezioni SIP a un disco o a una partizione.
- **rootless_mkdir_protected (#34)**: Applica le protezioni SIP/DataVault alla creazione di una directory.

## Sandbox.kext

Si noti che in iOS l'estensione del kernel contiene **tutti i profili codificati direttamente** nel segmento `__TEXT.__const` per evitare che vengano modificati. Di seguito sono riportate alcune funzioni interessanti dell'estensione del kernel:

- **`hook_policy_init`**: Intercetta `mpo_policy_init` e viene chiamata dopo `mac_policy_register`. Esegue la maggior parte delle inizializzazioni della Sandbox. Inizializza anche SIP.
- **`hook_policy_initbsd`**: Configura l'interfaccia sysctl registrando `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` e `security.mac.sandbox.debug_mode` (se avviato con `PE_i_can_has_debugger`).
- **`hook_policy_syscall`**: Viene chiamata da `mac_syscall` con "Sandbox" come primo argomento e un codice che indica l'operazione come secondo argomento. Viene usato uno switch per individuare il codice da eseguire in base al codice richiesto.

### <span class="translation-source-anchor" id="macf-hooks"></span>Hook MACF

**`Sandbox.kext`** usa oltre un centinaio di hook tramite MACF. La maggior parte degli hook si limita a verificare alcuni casi semplici che consentono di eseguire l'azione; in caso contrario, chiamano **`cred_sb_evalutate`** passando le **credenziali** provenienti da MACF, un numero corrispondente all'**operazione** da eseguire e un **buffer** per l'output.<sup>[[1]](#references)</sup>

Un buon esempio è la funzione **`_mpo_file_check_mmap`** , che intercetta **`mmap`** e inizia verificando se la nuova memoria sarà scrivibile (e, in caso contrario, ne consente l'esecuzione), poi controlla se viene usata per la cache condivisa dyld e, in tal caso, ne consente l'esecuzione; infine, chiama **`sb_evaluate_internal`** (o una delle sue funzioni wrapper) per eseguire ulteriori controlli di autorizzazione.

Inoltre, tra le centinaia di hook usati da Sandbox, ce ne sono tre particolarmente interessanti:

- `mpo_proc_check_for`: Applica il profilo, se necessario e se non è già stato applicato.
- `mpo_vnode_check_exec`: Viene chiamata quando un processo carica il binario associato; quindi viene controllato il profilo e viene inoltre verificata l'eventuale presenza di esecuzioni SUID/SGID, che vengono vietate.
- `mpo_cred_label_update_execve`: Viene chiamata quando viene assegnata l'etichetta. È la più lunga, poiché viene chiamata quando il binario è stato caricato completamente ma non è ancora stato eseguito. Esegue operazioni quali la creazione dell'oggetto sandbox, l'associazione della struttura sandbox alle credenziali kauth e la revoca dell'accesso alle porte mach...

Si noti che **`_cred_sb_evalutate`** è un wrapper di **`sb_evaluate_internal`** e che questa funzione riceve le credenziali passate, quindi esegue la valutazione usando la funzione **`eval`** , che solitamente valuta il **profilo della piattaforma** , applicato per impostazione predefinita a tutti i processi, e poi il **profilo specifico del processo**. Si noti che il profilo della piattaforma è uno dei componenti principali di **SIP** in macOS.

## Sandboxd

Sandbox dispone anche di un demone utente in esecuzione che espone il servizio XPC Mach `com.apple.sandboxd` e associa la porta speciale 14 (`HOST_SEATBELT_PORT`), usata dall'estensione del kernel per comunicare con esso. Espone alcune funzioni tramite MIG.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [XNU — `security/mac_policy.h` (hook MACF registrati dall'estensione del kernel Sandbox)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, il punto d'ingresso alla base di `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [pagina man di `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — Sandbox delle app](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Guida Sandbox di Apple v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Fuga dalla sandbox di Mac](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Fuga dalla sandbox di Mac di Office365](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - La sandbox di Apple: più a fondo nel pantano - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
