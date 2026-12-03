# <span class="translation-source-anchor" id="macos---amfi---applemobilefileintegrity"></span>macOS - AMFI - Integrità dei file Apple

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="applemobilefileintegritykext-and-amfid"></span>AppleMobileFileIntegrity.kext e amfid

Si concentra sull'applicazione dell'integrità del codice in esecuzione sul sistema, fornendo la logica alla base della verifica della firma del codice di XNU. È anche in grado di controllare gli entitlement e di gestire altre attività sensibili, come consentire il debugging o ottenere porte dei task.

Inoltre, per alcune operazioni, il kext preferisce contattare il daemon in esecuzione nello spazio utente `/usr/libexec/amfid`. Questa relazione di fiducia è stata sfruttata in diversi jailbreak.

Nelle versioni recenti di macOS, AMFI non è più comodamente esposto come kext autonomo su disco; pertanto, il reverse engineering di solito richiede di lavorare dal **kernelcache** o da un **KDK** , invece di esplorare `/System/Library/Extensions`.

AMFI usa le policy **MACF** e registra i propri hook non appena viene avviato. Inoltre, impedirne il caricamento o scaricarlo può causare un kernel panic. Tuttavia, esistono alcuni argomenti di avvio che consentono di indebolire AMFI:

- `amfi_unrestricted_task_for_pid`: consente di autorizzare task_for_pid senza gli entitlement richiesti
- `amfi_allow_any_signature`: consente qualsiasi firma del codice
- `cs_enforcement_disable`: argomento a livello di sistema usato per disabilitare l'applicazione della firma del codice
- `amfi_prevent_old_entitled_platform_binaries`: invalida i binari della piattaforma con entitlement
- `amfi_get_out_of_my_way`: disabilita completamente amfi

Ecco alcune delle policy MACF che registra:<sup>[[1]](#references)</sup>

- **`cred_check_label_update_execve:`** L'aggiornamento dell'etichetta verrà eseguito e restituirà 1
- **`cred_label_associate`**: aggiorna lo slot dell'etichetta MAC di AMFI con l'etichetta
- **`cred_label_destroy`**: rimuove lo slot dell'etichetta MAC di AMFI
- **`cred_label_init`**: inserisce 0 nello slot dell'etichetta MAC di AMFI
- **`cred_label_update_execve`:** controlla gli entitlement del processo per verificare se gli è consentito modificare le etichette.
- **`file_check_mmap`:** controlla se mmap sta acquisendo memoria e impostandola come eseguibile. In tal caso, verifica se è necessaria la convalida della libreria e, se lo è, richiama la funzione di convalida della libreria.
- **`file_check_library_validation`**: richiama la funzione di convalida della libreria, che verifica, tra le altre cose, se un binario della piattaforma sta caricando un altro binario della piattaforma oppure se il processo e il nuovo file caricato hanno lo stesso TeamID. Anche determinati entitlement consentono di caricare qualsiasi libreria.
- **`policy_initbsd`**: configura le chiavi NVRAM attendibili
- **`policy_syscall`**: controlla le policy DYLD, ad esempio se il binario ha segmenti senza restrizioni e se deve consentire le variabili d'ambiente... viene inoltre chiamata quando un processo viene avviato tramite `amfi_check_dyld_policy_self()`.
- **`proc_check_inherit_ipc_ports`**: controlla se, quando un processo esegue un nuovo binario, gli altri processi con diritti SEND sulla porta task del processo debbano conservarli o meno. I binari della piattaforma sono consentiti; l'entitlement `get-task-allow` li autorizza, gli entitlement `task_for_pid-allow` sono consentiti e lo stesso vale per i binari con lo stesso TeamID.
- **`proc_check_expose_task`**: applica gli entitlement
- **`amfi_exc_action_check_exception_send`**: Viene inviato un messaggio di eccezione al debugger
- **`amfi_exc_action_label_associate & amfi_exc_action_label_copy/populate & amfi_exc_action_label_destroy & amfi_exc_action_label_init & amfi_exc_action_label_update`**: Ciclo di vita delle etichette durante la gestione delle eccezioni (debugging)
- **`proc_check_get_task`**: Verifica autorizzazioni come `get-task-allow`, che consente ad altri processi di ottenere la porta task, e `task_for_pid-allow`, che consente al processo di ottenere le porte task di altri processi. Se nessuna delle due è presente, chiama `amfid permitunrestricteddebugging` per verificare se è consentito.
- **`proc_check_mprotect`**: Nega l'operazione se `mprotect` viene chiamato con il flag `VM_PROT_TRUSTED`, che indica che la regione deve essere trattata come se avesse una firma del codice valida.
- **`vnode_check_exec`**: Viene chiamato quando i file eseguibili vengono caricati in memoria e imposta `cs_hard | cs_kill`, che termina il processo se una delle pagine diventa non valida<sup>[[2]](#references)</sup>
- **`vnode_check_getextattr`**: macOS: verifica `com.apple.root.installed` e `isVnodeQuarantined()`
- **`vnode_check_setextattr`**: Come get, più le autorizzazioni com.apple.private.allow-bless e internal-installer-equivalent
- **`vnode_check_signature`**: Codice che chiama XNU per verificare la firma del codice usando le autorizzazioni, la cache di attendibilità e `amfid`<sup>[[3]](#references)</sup>
- **`proc_check_run_cs_invalid`**: Intercetta le chiamate a `ptrace()` (`PT_ATTACH` e `PT_TRACE_ME`). Verifica la presenza di una qualsiasi delle autorizzazioni `get-task-allow`, `run-invalid-allow` e `run-unsigned-code` e, se non ne trova nessuna, verifica se il debugging è consentito.
- **`proc_check_map_anon`**: Se mmap viene chiamato con il flag **`MAP_JIT`** , AMFI verifica l'autorizzazione `dynamic-codesigning`.

Anche `AMFI.kext` espone un'API per altre estensioni del kernel ed è possibile individuarne le dipendenze con:

```bash
kextstat | grep " 19 " | cut -c2-5,50- | cut -d '(' -f1
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
   8   com.apple.kec.corecrypto
  19   com.apple.driver.AppleMobileFileIntegrity
  22   com.apple.security.sandbox
  24   com.apple.AppleSystemPolicy
  67   com.apple.iokit.IOUSBHostFamily
  70   com.apple.driver.AppleUSBTDM
  71   com.apple.driver.AppleSEPKeyStore
  74   com.apple.iokit.EndpointSecurity
  81   com.apple.iokit.IOUserEthernet
 101   com.apple.iokit.IO80211Family
 102   com.apple.driver.AppleBCMWLANCore
 118   com.apple.driver.AppleEmbeddedUSBHost
 134   com.apple.iokit.IOGPUFamily
 135   com.apple.AGXG13X
 137   com.apple.iokit.IOMobileGraphicsFamily
 138   com.apple.iokit.IOMobileGraphicsFamily-DCP
 162   com.apple.iokit.IONVMeFamily
```

## amfid

È il demone in modalità utente che `AMFI.kext` usa per verificare le firme del codice in modalità utente.\
Per comunicare con il demone, `AMFI.kext` usa messaggi Mach tramite la porta `HOST_AMFID_PORT`, che è la porta speciale `18`.

Si noti che in macOS i processi root non possono più dirottare le porte speciali, poiché sono protette da `SIP` e solo launchd può ottenerle. In iOS viene verificato che il processo che invia la risposta abbia l'hash CDHash di `amfid` codificato staticamente.

È possibile osservare quando viene richiesto ad `amfid` di verificare un binario e la relativa risposta, eseguendo il debugging e impostando un breakpoint in `mach_msg`.

Una volta ricevuto un messaggio tramite la porta speciale, **MIG** viene usato per inoltrare ciascuna funzione alla funzione che deve chiamare. Le funzioni principali sono state sottoposte a reverse engineering e spiegate nel libro.

### <span class="translation-source-anchor" id="dyld-policy-and-library-validation"></span>Policy di DYLD e convalida delle librerie

Le versioni recenti di `dyld` chiamano `amfi_check_dyld_policy_self()` molto presto da `configureProcessRestrictions()` per chiedere ad AMFI se il processo può usare le variabili di percorso `DYLD_*`, l'interposizione, i percorsi di fallback, le variabili incorporate o tollerare il fallimento dell'inserimento di librerie. Pertanto, per analizzare una superficie di iniezione non basta esaminare solo i comandi di caricamento Mach-O: occorre anche esaminare le autorizzazioni e i flag di runtime che AMFI tradurrà nella policy di `dyld`.

Una procedura pratica di analisi è:

```bash
BIN=/path/to/app/Contents/MacOS/binary

# Interesting AMFI-related entitlements
codesign -d --entitlements :- "$BIN" 2>&1 | \
  egrep "disable-library-validation|clear-library-validation|allow-dyld-environment-variables|allow-jit|allow-unsigned-executable-memory|disable-executable-page-protection|get-task-allow"

# Runtime flags / TeamID / hardened-runtime metadata
codesign -dvvv "$BIN" 2>&1 | egrep "TeamIdentifier=|Runtime Version|flags="
```

Nelle versioni moderne di macOS, molti binari Apple non includono più direttamente `com.apple.security.cs.disable-library-validation`; includono invece `com.apple.private.security.clear-library-validation`. In tal caso, la convalida delle librerie non viene disabilitata al momento di `execve`: il processo deve chiamare `csops(..., CS_OPS_CLEAR_LV, ...)` su sé stesso e XNU consente questa operazione sul processo chiamante solo se è presente l'autorizzazione. Dal punto di vista offensivo, questo è importante perché un bersaglio potrebbe diventare iniettabile solo **dopo** aver raggiunto il percorso di codice che cancella esplicitamente LV (per esempio, poco prima di caricare plugin opzionali).<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="provisioning-profiles"></span>Profili di provisioning

Un profilo di provisioning può essere usato per firmare il codice. Esistono profili **Developer** , utilizzabili per firmare e testare il codice, e profili **Enterprise** , utilizzabili su tutti i dispositivi.

Dopo l'invio di un'app all'Apple Store, se viene approvata, Apple la firma e il profilo di provisioning non è più necessario.

Un profilo usa di solito l'estensione `.mobileprovision` o `.provisionprofile` e può essere decodificato con:

```bash
openssl asn1parse -inform der -in /path/to/profile

# Or

security cms -D -i /path/to/profile
```

Anche se a volte vengono definiti certificati, questi profili di provisioning contengono più di un certificato:

- **AppIDName:** L'identificatore dell'applicazione
- **AppleInternalProfile**: indica che si tratta di un profilo interno Apple
- **ApplicationIdentifierPrefix**: anteposto a AppIDName (uguale a TeamIdentifier)
- **CreationDate**: data nel formato `YYYY-MM-DDTHH:mm:ssZ`
- **DeveloperCertificates**: un array di certificati (solitamente uno), codificati come dati Base64
- **Entitlements**: i diritti consentiti dal profilo
- **ExpirationDate**: data di scadenza nel formato `YYYY-MM-DDTHH:mm:ssZ`
- **Name**: il nome dell'applicazione, uguale a AppIDName
- **ProvisionedDevices**: un array di UDID per i quali il profilo è valido (per i certificati sviluppatore)
- **ProvisionsAllDevices**: un valore booleano (true per i certificati Enterprise)
- **TeamIdentifier**: un array di stringhe alfanumeriche (solitamente una) usate per identificare lo sviluppatore ai fini dell'interazione tra app
- **TeamName**: un nome leggibile usato per identificare lo sviluppatore
- **TimeToLive**: validità del certificato (in giorni)
- **UUID**: un identificatore univoco universale per questo profilo
- **Version**: attualmente impostato su 1

Si noti che la voce entitlements conterrà un insieme limitato di diritti e che il profilo di provisioning potrà concedere solo quei diritti specifici, per evitare di concedere diritti privati di Apple.

Si noti che i profili si trovano solitamente in `/var/MobileDeviceProvisioningProfiles` e che è possibile esaminarli con **`security cms -D -i /path/to/profile`**

## **libmis.dylib**

Questa è la libreria esterna che `amfid` chiama per chiedere se deve consentire o meno un'operazione. In passato è stata spesso sfruttata nel jailbreak eseguendone una versione con una backdoor che consentiva qualsiasi operazione.

Su macOS si trova all'interno di `MobileDevice.framework`.

## <span class="translation-source-anchor" id="amfi-trust-caches"></span>Cache di attendibilità AMFI

Le cache di attendibilità non sono un concetto esclusivo di iOS. Nelle versioni moderne di macOS, soprattutto sui **chip Apple**, la cache di attendibilità statica e le cache di attendibilità caricabili fanno parte della catena di Avvio sicuro. Quando l'**hash CodeDirectory** di un Mach-O è presente al loro interno, AMFI può concedergli **privilegi di piattaforma** senza effettuare ulteriori verifiche di autenticità al momento dell'avvio. Questo significa anche che Apple può vincolare i binari della piattaforma a una specifica versione del sistema operativo e impedire che binari più vecchi firmati da Apple vengano riproposti su sistemi più recenti.<sup>[[6]](#references)</sup>

Nelle versioni recenti di macOS, i metadati delle cache di attendibilità sono inoltre associati ai **vincoli di avvio**, perciò le app di sistema copiate e i binari avviati da un processo padre o da una posizione non corretti possono essere rifiutati da AMFI anche se sono ancora firmati da Apple. Il flusso di lavoro dettagliato per l'estrazione e il reverse engineering è trattato in:

{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

Nella ricerca su iOS e sul jailbreak troverai ancora il modello tradizionale delle **cache di attendibilità caricabili** , usate per autorizzare i binari firmati ad hoc.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [XNU — `security/mac_policy.h` (operazioni delle policy MACF registrate da AMFI, inclusa `mpo_policy_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `osfmk/kern/cs_blobs.h` (flag di firma del codice `CS_*` impostati da AMFI)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [3] [XNU — `bsd/kern/ubc_subr.c` (analisi e convalida dei blob delle firme del codice)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/ubc_subr.c)
- [4] [XNU — `bsd/sys/codesign.h` (operazioni `CS_OPS_*` e `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [5] [XNU — `bsd/kern/kern_proc.c` (gestore di `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [6] [Guida alla sicurezza della piattaforma Apple — Cache di attendibilità](https://support.apple.com/guide/security/trust-caches-sec7d38fbf97/web)

{{#include ../../../banners/hacktricks-training.md}}
