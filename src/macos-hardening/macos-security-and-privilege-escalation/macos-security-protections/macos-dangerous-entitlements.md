# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Entitlement pericolosi e permessi TCC di macOS

{{#include ../../../banners/hacktricks-training.md}}

Gli entitlement dichiarano funzionalità ed eccezioni di sicurezza che il sistema operativo concede al codice firmato. Le voci riportate di seguito si concentrano su quelle particolarmente utili durante un’analisi offensiva.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` non è uno spazio dei nomi riservato esclusivamente ad Apple.** Su macOS, le autorizzazioni pubbliche di App Sandbox e Hardened Runtime, tra cui `com.apple.security.get-task-allow`, possono essere dichiarate senza un profilo di provisioning. Le autorizzazioni con restrizioni devono essere autorizzate dall'elenco delle autorizzazioni consentite del profilo. La firma Enterprise non autorizza di per sé autorizzazioni con restrizioni arbitrarie. Distingui le autorizzazioni dichiarate in una firma da quelle autorizzate dal provisioning.<sup>[[15]](#references)</sup>

Per informazioni sull'ispezione dei profili, consulta [Profili di provisioning AMFI](macos-amfi-applemobilefileintegrity.md#provisioning-profiles).

## <span class="translation-source-anchor" id="high"></span>Alto

### `com.apple.rootless.install.heritable`

L’entitlement **`com.apple.rootless.install.heritable`** consente a un processo di **aggirare SIP**. Consulta [questo approfondimento](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

L’entitlement **`com.apple.rootless.install`** consente a un processo di **aggirare SIP**. Consulta [questo approfondimento](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (precedentemente denominato `task_for_pid-allow`)**

Questo entitlement consente a un processo di ottenere la **porta task di qualsiasi** processo, eccetto il kernel. Consulta [**questo approfondimento**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Questa è l'**opzione di debug sul lato del processo di destinazione**. Consente a un debugger autorizzato di ottenere la porta dei task del processo, anche quando Hardened Runtime altrimenti impedirebbe l'aggancio. L'aggancio riuscito consente l'accesso alla memoria e l'iniezione di codice nel contesto di sicurezza del processo di destinazione. L'autorizzazione del chiamante e le restrizioni della sandbox restano importanti; questa autorizzazione non concede accesso incondizionato a ogni processo.<sup>[[16]](#references)</sup>

Vedi [Individuazione dei processi sottoposti a debug e iniezione tramite porta dei task](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) e [IPC Mach](../macos-proces-abuse/macos-ipc-inter-process-communication/).

### `com.apple.security.cs.debugger`

Questa è l'**autorizzazione sul lato del debugger**, non il permesso di eseguire il debug di ogni processo. Consente di usare `task_for_pid()` per le destinazioni idonee, come il codice non firmato e le app di terze parti con `get-task-allow`. Apple documenta una richiesta di autorizzazione per gli Strumenti per sviluppatori destinata ai debugger non root e una sessione di autorizzazione di 10 ore.<sup>[[3]](#references)</sup>

La ricerca dimostra inoltre l'aggancio a destinazioni non protette da Hardened Runtime e, nella configurazione testata, l'aggancio senza richiesta di autorizzazione a destinazioni con `get-task-allow`. **L'assenza di `get-task-allow` non implica la protezione SIP**: per diagnosticare un errore, distingui Hardened Runtime, SIP e l'autorizzazione del debugger.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Questo entitlement consente a un’applicazione di **caricare framework, plug-in o librerie senza richiedere che siano firmati da Apple o con lo stesso Team ID** dell’eseguibile principale, perciò un aggressore potrebbe sfruttare il caricamento di una libreria arbitraria per iniettare codice. Consulta [**questo approfondimento**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Questo entitlement è molto simile a **`com.apple.security.cs.disable-library-validation`** , ma **anziché** **disabilitare direttamente** la convalida delle librerie, consente al processo di **chiamare una system call `csops` per disabilitarla** durante l’esecuzione.

Il nome dell’entitlement è codificato in XNU accanto all’operazione `csops` che lo utilizza:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Il gestore del kernel per `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) mostra con esattezza quanto sia limitata questa primitiva:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Quindi l’operazione:

- È disponibile **solo su macOS** (`ENOTSUP` su tutte le altre piattaforme).
- Funziona solo su **se stessa** (`forself == 1`): non è possibile rimuovere la convalida delle librerie da un altro processo.
- Richiede che il processo **disponga effettivamente dell’entitlement** e rifiuta l’operazione se il processo è contrassegnato come `CS_INSTALLER` o viene eseguito sotto un percorso root del sottosistema.
- Rimuove **`CS_REQUIRE_LV | CS_FORCED_LV`** dai flag di firma del codice del processo.

Il commento in XNU spiega il caso d’uso previsto e anche perché è interessante per un aggressore:

> Questa opzione viene usata per rimuovere la convalida delle librerie da un processo in esecuzione. È utile nelle architetture a plug-in, quando un programma deve caricare librerie non attendibili. [...] Una volta che un processo ha caricato la libreria non attendibile, fare affidamento sulla convalida delle librerie in seguito non sarà efficace.

In altre parole, **qualsiasi binario che possieda questo entitlement è un bersaglio per l’iniezione di dylib**: esegui codice al suo interno (o convincilo a caricare il tuo plug-in) dopo che ha rimosso `CS_REQUIRE_LV`, e erediterai tutti i privilegi di cui è attendibile il processo host.

### `com.apple.security.cs.allow-dyld-environment-variables`

Questa eccezione del runtime hardened consente a `dyld` di leggere le variabili d’ambiente `DYLD_*`. **Non disabilita la convalida delle librerie**: per iniettare una libreria senza l’identità di firma prevista è necessario disabilitare anche la convalida delle librerie. Valutala insieme a `com.apple.security.cs.disable-library-validation`, non come meccanismo autonomo per iniettare librerie arbitrarie.<sup>[[5]](#references)</sup>

Consulta il [flusso di lavoro di iniezione con entitlement combinati](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) e le [restrizioni sull’iniezione DYLD](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries).

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` o `com.apple.rootless.storage`.`TCC`

[**Secondo questo blog**](https://objective-see.org/blog/blog_0x4C.html) **e** [**questo blog**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), questi entitlement consentono a un processo di **modificare** il database **TCC** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>I diritti di autorizzazione **`system.install.apple-software`** e **`system.install.apple-software.standard-user`**

Questi diritti di Authorization Services regolano l’installazione del software fornito da Apple. Un processo autorizzato a ottenerli può aggirare il consueto flusso di autorizzazione, cosa che può essere utile per l’**escalation dei privilegi**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Entitlement necessario per chiedere al **kernel di caricare un’estensione del kernel**.

### **`com.apple.private.icloud-account-access`**

L’entitlement **`com.apple.private.icloud-account-access`** consente di comunicare con il servizio XPC **`com.apple.iCloudHelper`** , che **fornirà i token iCloud**.

**iMovie** e **Garageband** disponevano di questo entitlement.

Per ulteriori **informazioni** sull’exploit che consente di **ottenere token iCloud** sfruttando questo entitlement, consulta l’intervento: [**#OBTS v5.0: "What Happens on your Mac, Stays on Apple's iCloud?!" - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: non so cosa consenta di fare

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**Questo rapporto**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) menziona che questo entitlement potrebbe essere usato per aggiornare i contenuti protetti da SSV dopo un riavvio. Se sai come fare, invia una PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**Lo stesso rapporto**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) menziona che la creazione di uno snapshot sigillato potrebbe essere usata per aggiornare i contenuti protetti da SSV dopo un riavvio. Se sai come fare, invia una PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Questo elenco di entitlement **keychain** indica i gruppi a cui l’applicazione può accedere:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Concede i permessi di **accesso completo al disco** , uno dei livelli di autorizzazione TCC più elevati disponibili.

### **`kTCCServiceAppleEvents`**

Consente all’app di inviare eventi ad altre applicazioni, comunemente usate per **automatizzare le attività**. Controllando altre app, può abusare dei permessi concessi a queste applicazioni.

Per esempio, facendole chiedere all’utente la password:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Oppure facendole eseguire **azioni arbitrarie**.

### **`kTCCServiceEndpointSecurityClient`**

Consente, tra le altre autorizzazioni, di **scrivere nel database TCC dell’utente**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Consente di **modificare** l’attributo **`NFSHomeDirectory`** di un utente, cambiando il percorso della sua cartella Inizio e consentendo quindi di **aggirare TCC**.

### **`kTCCServiceSystemPolicyAppBundles`**

Consente di modificare i file all’interno dei bundle delle app (all’interno di app.app), operazione **non consentita per impostazione predefinita**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

È possibile verificare chi dispone di questo accesso in _Impostazioni di Sistema_ > _Privacy e sicurezza_ > _Gestione app._

### `kTCCServiceAccessibility`

Il processo potrà **abusare delle funzionalità di accessibilità di macOS**, il che significa, ad esempio, che potrà premere tasti. Potrà quindi richiedere l’autorizzazione a controllare un’app come Finder e approvare la finestra di dialogo che richiede tale permesso.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Diritti relativi a Trustcache/CDhash

Alcuni diritti possono essere utilizzati per aggirare le protezioni Trustcache/CDhash, che impediscono l’esecuzione di versioni precedenti dei binari Apple.

## <span class="translation-source-anchor" id="medium"></span>Medio

### `com.apple.security.cs.allow-jit`

Questo diritto consente a un processo di **creare memoria scrivibile ed eseguibile** passando il flag `MAP_JIT` alla funzione di sistema `mmap()`. Consulta [**questo approfondimento**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Questo diritto consente di **sovrascrivere o correggere codice C**, di usare la funzione **`NSCreateObjectFileImageFromMemory`** , deprecata da molto tempo e fondamentalmente insicura, oppure di usare il framework **DVDPlayback** . Consulta [**questo approfondimento**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> L’inclusione di questo diritto espone l’app alle vulnerabilità comuni dei linguaggi di programmazione non sicuri per la memoria. Valuta attentamente se l’app necessita di questa eccezione.

### `com.apple.security.cs.disable-executable-page-protection`

Questo entitlement disabilita le protezioni di firma del codice per la memoria eseguibile, consentendo di modificare su disco i file eseguibili dell’app **senza la normale terminazione forzata**. Include anche `allow-unsigned-executable-memory`, ma **non disabilita la convalida delle librerie**. Considera la modifica del codice eseguibile e il caricamento di una dylib esterna come controlli separati.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Il diritto Disable Executable Memory Protection è un diritto estremo che rimuove una protezione di sicurezza fondamentale dall’app, consentendo a un aggressore di riscriverne il codice eseguibile senza essere rilevato. Se possibile, preferisci diritti più circoscritti.

### `com.apple.security.cs.allow-relative-library-loads`

DA FARE

### `com.apple.private.nullfs_allow`

Questo diritto consente di montare un file system nullfs, vietato per impostazione predefinita. Strumento: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Secondo questo post sul blog, questo permesso TCC si trova di solito nella forma:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Consente al processo di **richiedere tutti i permessi TCC**.

### **`kTCCServicePostEvent`**

Consente di **iniettare eventi sintetici di tastiera e mouse** a livello di sistema tramite `CGEventPost()`. Un processo con questo permesso può simulare pressioni di tasti, clic del mouse ed eventi di scorrimento in qualsiasi applicazione, ottenendo di fatto il **controllo remoto** del desktop.

È particolarmente pericoloso se combinato con `kTCCServiceAccessibility` o `kTCCServiceListenEvent`, poiché consente sia di leggere sia di iniettare input.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Consente di **intercettare tutti gli eventi di tastiera e mouse** a livello di sistema (monitoraggio dell’input/keylogging). Un processo può registrare un `CGEventTap` per acquisire ogni tasto premuto in qualsiasi applicazione, comprese password, numeri di carte di credito e messaggi privati.

Per tecniche di sfruttamento dettagliate, consulta:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Consente di **leggere il buffer dello schermo** , acquisendo schermate e registrando video dello schermo di qualsiasi applicazione, inclusi i campi di testo sicuri. Combinato con l’OCR, può estrarre automaticamente password e dati sensibili dallo schermo.

> [!WARNING]
> A partire da macOS Sonoma, l’acquisizione dello schermo mostra un indicatore persistente nella barra dei menu. Nelle versioni precedenti, la registrazione dello schermo può avvenire senza alcun segnale visibile.

### **`kTCCServiceCamera`**

Consente di **acquisire foto e video** dalla fotocamera integrata o da quelle USB collegate. L’iniezione di codice in un binario autorizzato ad accedere alla fotocamera consente una sorveglianza visiva silenziosa.

### **`kTCCServiceMicrophone`**

Consente di **registrare audio** da tutti i dispositivi di input. I daemon in background con accesso al microfono permettono una sorveglianza audio ambientale persistente, senza finestre dell’applicazione visibili.

### **`kTCCServiceLocation`**

Consente di interrogare la **posizione fisica** del dispositivo tramite triangolazione Wi-Fi o beacon Bluetooth. Il monitoraggio continuo rivela indirizzi di casa e di lavoro, spostamenti e abitudini quotidiane.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Accesso a **Contatti** (nomi, email, numeri di telefono — utili per il spear phishing), **Calendario** (orari delle riunioni, elenchi dei partecipanti) e **Foto** (foto personali, schermate che potrebbero contenere credenziali, metadati di posizione).

Per le tecniche complete di sfruttamento dei permessi TCC per il furto di credenziali, consulta:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Entitlement di sandbox e firma del codice

### `com.apple.security.temporary-exception.mach-lookup.global-name`

Le **eccezioni temporanee della sandbox** indeboliscono App Sandbox consentendo la comunicazione con servizi Mach/XPC a livello di sistema che la sandbox normalmente blocca. Questo è il **principale vettore per evadere la sandbox** : un'app compromessa e isolata in sandbox può usare le eccezioni mach-lookup per raggiungere daemon privilegiati e sfruttarne le interfacce XPC.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Per una catena di exploit dettagliata: app in sandbox → eccezione mach-lookup → daemon vulnerabile → evasione della sandbox, consulta:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Questa autorizzazione approvata da Apple consente a un'estensione di **funzionare come driver nello spazio utente**; non concede un accesso generalizzato al kernel o all'hardware.<sup>[[17]](#references)</sup>

Esamina le autorizzazioni separate per i trasporti USB e PCI e i relativi dizionari di corrispondenza dei dispositivi prima di dedurre che sia possibile accedere a hardware specifico.<sup>[[18]](#references)[[19]](#references)</sup>

Nella revisione della superficie di attacco, distingui il **driver** dalla sua **app client**. `com.apple.developer.driverkit.userclient-access` elenca i driver a cui un client può connettersi. Un driver con `com.apple.developer.driverkit.allow-any-userclient-access` consente a qualsiasi app di connettersi come client utente. La sola raggiungibilità non costituisce sfruttamento: esamina i selettori esposti e la convalida dei conteggi scalari, delle dimensioni delle strutture e delle callback nell'implementazione del client utente del driver. `IOConnectCallMethod` può raggiungere un driver DriverKit nello spazio utente, quindi la sua presenza non dimostra che una chiamata raggiunga codice del kernel.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Per informazioni dettagliate sugli exploit IOKit/DriverKit, consulta:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [XNU — `bsd/sys/codesign.h` (operazioni `CS_OPS_*` e `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (gestore di `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — Entitlement per gli strumenti di debug (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — Entitlement per disabilitare la convalida delle librerie](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — Entitlement per consentire le variabili d'ambiente DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: aggirare TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Riprodurre la musica e aggirare TCC, alias CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: "Ciò che accade sul tuo Mac, resta nell'iCloud di Apple?!" - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [L'incubo dell'aggiornamento OTA di Apple: aggirare la verifica della firma e compromettere il kernel](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — Entitlement per consentire l'esecuzione di codice compilato JIT (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — Entitlement per consentire memoria eseguibile non firmata](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — Entitlement per disabilitare la protezione della memoria eseguibile](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — Diritti](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Archivio Apple Developer — Guida alla programmazione dei servizi di autorizzazione](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: Dentro la firma del codice: profili di provisioning](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — Consentire o meno get-task-allow: analisi della sicurezza di macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — Diritto di DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — Diritto di trasporto USB di DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — Diritto di trasporto PCI di DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — Comunicazione tra un’estensione DriverKit e un’app client](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
