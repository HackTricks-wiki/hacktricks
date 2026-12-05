# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>Estensioni del kernel e kernelcache di macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Le estensioni del kernel (kext) sono **pacchetti** con estensione **`.kext`** che vengono **caricati direttamente nello spazio del kernel di macOS**, fornendo funzionalità aggiuntive al sistema operativo principale.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Stato di deprecazione e DriverKit / System Extensions  
A partire da **macOS Catalina (10.15)** , Apple ha contrassegnato come *deprecate* la maggior parte delle KPI legacy e ha introdotto i framework **System Extensions e DriverKit** , che vengono eseguiti nello **spazio utente**. A partire da **macOS Big Sur (11)** , il sistema operativo *rifiuta di caricare* le kext di terze parti che si basano su KPI deprecate, a meno che il computer non venga avviato in modalità **Sicurezza ridotta** . Sui dispositivi Apple Silicon, per abilitare le kext l'utente deve anche:

1. Riavviare in **Recovery** → *Utility Sicurezza Avvio*.
2. Selezionare **Sicurezza ridotta** e spuntare **«Consenti la gestione delle estensioni del kernel da parte dell'utente per gli sviluppatori identificati»**.
3. Riavviare e approvare la kext da **Impostazioni di Sistema → Privacy e Sicurezza**.

I driver nello spazio utente scritti con DriverKit/System Extensions **riducono notevolmente la superficie di attacco** , perché gli arresti anomali o la corruzione della memoria restano confinati in un processo isolato, anziché nello spazio del kernel.<sup>[[1]](#references)</sup>  

> 📝 A partire da macOS Sequoia (15), Apple ha rimosso completamente diverse KPI legacy per la rete e le USB: per i fornitori, l'unica soluzione compatibile con le versioni future è migrare a System Extensions.

### <span class="translation-source-anchor" id="requirements"></span>Requisiti

È ovvio che una funzionalità così potente rende **complicato caricare un'estensione del kernel**. Ecco i **requisiti** che un'estensione del kernel deve soddisfare per poter essere caricata:

- Quando si **accede alla modalità Recovery**, è necessario **consentire il caricamento delle estensioni del kernel** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- L'estensione del kernel deve essere **firmata con un certificato di firma del codice del kernel**, che può essere **rilasciato solo da Apple**. Apple esaminerà nel dettaglio l'azienda e i motivi per cui il certificato è necessario.
- L'estensione del kernel deve anche essere **autenticata**, in modo che Apple possa controllare che non contenga malware.
- A quel punto, solo l'utente **root** può **caricare l'estensione del kernel** e i file all'interno del pacchetto devono **appartenere a root**.
- Durante il processo di caricamento, il pacchetto deve essere preparato in una **posizione protetta non accessibile a root**: `/Library/StagedExtensions` (richiede l'autorizzazione `com.apple.rootless.storage.KernelExtensionManagement`).
- Infine, quando si tenta di caricarla, l'utente [**riceverà una richiesta di conferma**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) e, se la accetta, sarà necessario **riavviare** il computer per caricarla.

### <span class="translation-source-anchor" id="loading-process"></span>Procedura di caricamento

In Catalina funzionava così: è interessante notare che il processo di **verifica** avviene nello **spazio utente**. Tuttavia, solo le applicazioni con l'autorizzazione **`com.apple.private.security.kext-management`** possono **richiedere al kernel di caricare un'estensione**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. L'interfaccia a riga di comando **`kextutil`** **avvia** il processo di **verifica** per caricare un'estensione
   - Parlerà con **`kextd`** inviando una richiesta tramite un **servizio Mach**.
2. **`kextd`** controllerà diversi elementi, come la **firma**
   - Parlerà con **`syspolicyd`** per **verificare** se l'estensione può essere **caricata**.
3. **`syspolicyd`** **chiederà conferma** all'**utente** se l'estensione non è stata caricata in precedenza.
   - **`syspolicyd`** comunicherà il risultato a **`kextd`**
4. **`kextd`** potrà infine **dire al kernel di caricare** l'estensione

Se **`kextd`** non è disponibile, **`kextutil`** può eseguire le stesse verifiche.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Enumerazione e gestione (kext caricati)

`kextstat` era lo strumento storico, ma è **obsoleto** nelle versioni recenti di macOS. L'interfaccia moderna è **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

La sintassi precedente è ancora disponibile come riferimento:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

È possibile usare anche `kmutil inspect` per **scaricare i contenuti di una Kernel Collection (KC)** o verificare che una kext risolva tutte le dipendenze dai simboli:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## Kernelcache

> [!CAUTION]
> Anche se ci si aspetta di trovare le estensioni del kernel in `/System/Library/Extensions/`, aprendo questa cartella **non troverete alcun file binario**. Questo è dovuto al **kernelcache** e, per sottoporre a reverse engineering una `.kext`, è necessario trovare un modo per ottenerla.

Il **kernelcache** è una **versione precompilata e precollegata del kernel XNU**, insieme ai **driver** e alle **estensioni del kernel** essenziali. È memorizzato in formato **compresso** e viene decompresso in memoria durante l'avvio. Il kernelcache consente un **avvio più rapido** mettendo a disposizione una versione del kernel pronta all'esecuzione e i driver essenziali, riducendo il tempo e le risorse che altrimenti verrebbero impiegati per caricare e collegare dinamicamente questi componenti all'avvio.

I principali vantaggi del kernelcache sono la **velocità di caricamento** e il fatto che tutti i moduli siano precollegati (senza ritardi durante il caricamento). Inoltre, una volta precollegati tutti i moduli, KXLD può essere rimosso dalla memoria, così **XNU non può caricare nuove KEXT.**

> [!TIP]
> Lo strumento [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) decritta i contenitori AEA di Apple (Apple Encrypted Archive / asset AEA), il formato di contenitore cifrato che Apple usa per gli asset OTA e alcune parti degli IPSW — e può generare l'archivio .dmg/asset sottostante, che è possibile estrarre con gli strumenti aastuff forniti.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Kernelcache locale
  
In iOS si trova in **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** ; in macOS è possibile trovarlo con: **`find / -name "kernelcache" 2>/dev/null`** \
Nel mio caso, in macOS l'ho trovato in:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Trovi qui anche il [**kernelcache della versione 14 con i simboli**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>Compresso IMG4 / BVX2 (LZFSE)

Il formato di file IMG4 è un formato contenitore usato da Apple sui suoi dispositivi iOS e macOS per **memorizzare e verificare** componenti del firmware, come il **kernelcache**. Il formato IMG4 include un'intestazione e diversi tag che racchiudono vari dati, tra cui il payload vero e proprio (come un kernel o un bootloader), una firma e un insieme di proprietà del manifest. Il formato supporta la verifica crittografica, consentendo al dispositivo di confermare l'autenticità e l'integrità del componente firmware prima di eseguirlo.

Di solito è composto dai seguenti componenti:

- **Carico utile (IM4P)**:
  - Spesso compresso (LZFSE4, LZSS, …)
  - Facoltativamente cifrato
- **Manifesto (IM4M)**:
  - Contiene la firma
  - Dizionario aggiuntivo chiave/valore
- **Informazioni di ripristino (IM4R)**:
  - Noto anche come APNonce
  - Impedisce la riproduzione di alcuni aggiornamenti
  - OPZIONALE: di solito non è presente

Decomprimere il Kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Disarm per i simboli del kernel

**`Disarm`** consente di simbolicare le funzioni del kernelcache usando dei matcher. Questi matcher sono semplici regole di pattern (righe di testo) che indicano a disarm come riconoscere e simbolicare automaticamente funzioni, argomenti e stringhe di panic/log all'interno di un binario.

In pratica, si indica la stringa usata da una funzione e disarm la individua e la **simbolica**.

Puoi trovare alcuni `xnu.matchers` in [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) nella sezione **`Matchers`** . Puoi anche creare i tuoi matcher.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Scarica

Un **IPSW (iPhone/iPad Software)** è il formato dei pacchetti firmware di Apple, usato per il ripristino dei dispositivi, gli aggiornamenti e i pacchetti firmware completi. Tra le altre cose, contiene il **kernelcache**.

- [**KernelDebugKit su GitHub**](https://github.com/dortania/KdkSupportPkg/releases)

In [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) è possibile trovare tutti i kit di debug del kernel. Puoi scaricarlo, montarlo, aprirlo con lo strumento [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), accedere alla cartella **`.kext`** ed **estrarlo**.

Verifica la presenza di simboli con:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

A volte Apple rilascia **kernelcache** con **simboli**. Puoi scaricare alcuni firmware con i simboli seguendo i link presenti in quelle pagine. I firmware conterranno il **kernelcache** insieme ad altri file.

Per **estrarre** la cache del kernel puoi procedere così:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Un altro modo per **estrarre** i file consiste nel cambiare l'estensione da `.ipsw` a `.zip` e **decomprimerlo** .

Dopo aver estratto il firmware otterrai un file del tipo: **`kernelcache.release.iphone14`**. È in formato **IMG4** ; puoi estrarre le informazioni di interesse con:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Analizzare il kernelcache

Verifica se il kernelcache contiene simboli con

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

A questo punto possiamo **estrarre tutte le estensioni** oppure **quella che ti interessa:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Vulnerabilità recenti e tecniche di exploit

| Anno | CVE | Riepilogo |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Un difetto logico in **`storagekitd`** consentiva a un utente malintenzionato con privilegi di *root* di registrare un bundle di file system dannoso che finiva per caricare un **kext non firmato**, **aggirando la protezione dell'integrità del sistema (SIP)** e consentendo rootkit persistenti. Corretto in macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Il demone di installazione con l'entitlement `com.apple.rootless.install` poteva essere sfruttato per eseguire script arbitrari post-installazione, disabilitare SIP e caricare kext arbitrari. <sup>[[3]](#references)</sup> |

**Considerazioni per i red teamer**

1. **Cerca demoni con entitlement (`codesign -dvv /path/bin | grep entitlements`) che interagiscono con Disk Arbitration, Installer o Kext Management.**  
2. **Sfruttare le vulnerabilità che aggirano SIP consente quasi sempre di caricare un kext → esecuzione di codice nel kernel**.

**Suggerimenti per la difesa**

*Mantieni SIP abilitata*, monitora le esecuzioni di `kmutil load`/`kmutil create -n aux` provenienti da binari non Apple e segnala qualsiasi scrittura in `/Library/Extensions`. Gli eventi Endpoint Security `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` offrono visibilità quasi in tempo reale.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Debug di kernel e kext in macOS

Il flusso di lavoro consigliato da Apple consiste nel creare un **Kernel Debug Kit (KDK)** corrispondente alla build in esecuzione e quindi collegare **LLDB** tramite una sessione di rete **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Debug locale una tantum di un panic

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Debug remoto in tempo reale da un altro Mac

1. Scarica e installa la versione esatta di **KDK** per il computer di destinazione.
2. Collega il Mac di destinazione e il Mac host con un **cavo USB-C o Thunderbolt**.
3. Sul **dispositivo di destinazione**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. Sul **dispositivo host**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Collegare LLDB a un kext caricato specifico

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP espone solo un'interfaccia **di sola lettura** . Per l'instrumentazione dinamica dovrai applicare patch al binario su disco, usare l'**hooking delle funzioni del kernel** (ad es. `mach_override`) oppure migrare il driver a un **hypervisor** per ottenere accesso completo in lettura/scrittura.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Sicurezza di DriverKit per macOS - Guida alla sicurezza delle piattaforme Apple](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Analisi di CVE-2024-44243, una vulnerabilità di macOS che consente di aggirare System Integrity Protection tramite le estensioni del kernel - Blog sulla sicurezza Microsoft](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft scopre una nuova vulnerabilità di macOS, Shrootless, che potrebbe aggirare System Integrity Protection - Blog sulla sicurezza Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
