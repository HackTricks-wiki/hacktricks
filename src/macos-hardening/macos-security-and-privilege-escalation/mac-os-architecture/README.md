# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>Kernel e System Extensions di macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>Kernel XNU

Il **nucleo di macOS è XNU**, acronimo di «X is Not Unix». È un kernel ibrido che combina Mach, componenti di BSD e I/O Kit, il framework per driver scritto in C++. Apple pubblica l’albero dei sorgenti di XNU, inclusi i sottosistemi `osfmk`, `bsd` e `iokit`. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Per chi si occupa di sicurezza o sviluppa per Unix, **macOS** può sembrare piuttosto **simile** a un sistema **FreeBSD** con un’interfaccia grafica elegante e molte applicazioni proprie. La maggior parte delle applicazioni sviluppate per BSD si compila e funziona su macOS senza modifiche, perché il sistema include gli strumenti a riga di comando familiari agli utenti Unix. Tuttavia, integrando Mach, il kernel XNU rende macOS diverso sotto aspetti importanti da un sistema Unix tradizionale. Queste differenze possono causare problemi o offrire vantaggi specifici.

Le versioni open source di XNU sono disponibili nel repository ufficiale di Apple. <sup>[[1]](#references)</sup>

### Mach

Mach è un **microkernel** progettato per essere **compatibile con UNIX**. Uno dei suoi principi di progettazione era **ridurre al minimo** la quantità di **codice** in esecuzione nello spazio del **kernel** e permettere a funzioni tipiche del kernel, come il file system, la rete e l’I/O, di **essere eseguite come task in spazio utente**.

In XNU, Mach è **responsabile di molte operazioni critiche a basso livello** normalmente gestite da un kernel, come lo scheduling del processore, il multitasking e la gestione della memoria virtuale.

### BSD

Il **kernel** XNU **incorpora** inoltre una quantità significativa di codice derivato dal progetto **FreeBSD**. Questo codice **viene eseguito come parte del kernel insieme a Mach**, nello stesso spazio degli indirizzi. Tuttavia, il codice FreeBSD all'interno di XNU può differire sostanzialmente dal codice FreeBSD originale, poiché sono state necessarie modifiche per garantirne la compatibilità con Mach. FreeBSD contribuisce a molte operazioni del kernel, tra cui:

- Gestione dei processi
- Gestione dei segnali
- Meccanismi di sicurezza di base, inclusa la gestione di utenti e gruppi
- Infrastruttura delle chiamate di sistema
- Stack TCP/IP e socket
- Firewall e filtraggio dei pacchetti

Comprendere l'interazione tra BSD e Mach può essere complesso, a causa dei loro diversi framework concettuali. Ad esempio, BSD utilizza i processi come unità fondamentale di esecuzione, mentre Mach opera sulla base dei thread. Questa discrepanza viene risolta in XNU **associando ogni processo BSD a un task Mach** che contiene esattamente un thread Mach. Quando viene utilizzata la system call fork() di BSD, il codice BSD all'interno del kernel usa funzioni Mach per creare una struttura task e una struttura thread.

Inoltre, **Mach e BSD seguono modelli di sicurezza diversi**. Il modello di Mach si basa sui diritti associati alle porte, mentre quello di BSD include le credenziali e la proprietà dei processi. In passato, le discrepanze al confine tra questi modelli hanno permesso escalation locali dei privilegi. Lo spazio utente interagisce con questi livelli tramite i trap di Mach e le chiamate di sistema di BSD. Insieme, questi elementi costituiscono l’architettura ibrida del kernel di macOS.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### I/O Kit - Drivers

I/O Kit è il framework open source e orientato agli oggetti che XNU usa per i driver di dispositivo. Storicamente, le estensioni del kernel lo usavano per caricare dinamicamente codice modulare nel kernel. Le versioni moderne di macOS trasferiscono sempre più driver compatibili nelle estensioni DriverKit in spazio utente. I/O Kit espone anche interfacce user-client attraverso le quali i processi comunicano con i driver. La pagina dedicata descrive il registro, il modello di corrispondenza, gli user client e la superficie di attacco.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span><span class="translation-source-anchor" id="coprocessori-nellarchitettura-di-macos"></span>Coprocessori e hardware di sicurezza dedicato

I Mac con Apple silicon o chip T2 includono un **Secure Enclave**, con Boot ROM e unità AES proprie. Supporta la generazione e la conservazione sicura delle chiavi, l’elaborazione biometrica e la gerarchia delle chiavi usata dalle funzioni di protezione dei dati. Le piattaforme Apple usano anche altri coprocessori per alleggerire i core principali della CPU dalle attività sensibili alla latenza e isolare le funzioni critiche per la sicurezza. Ruoli e interfacce variano con il modello e la versione del sistema operativo. I dettagli a basso livello del firmware e delle mailbox dipendono quindi dall’implementazione e vanno verificati sul dispositivo specifico. <sup>[[2]](#references)</sup>

Dal punto di vista di una verifica di sicurezza, la superficie di attacco di macOS va oltre i normali processi utente e il kernel XNU. Driver, parser del firmware, interfacce di memoria condivisa e user client di I/O Kit o DriverKit possono mediare l’accesso all’hardware dedicato. Verificare il componente, la generazione dell’hardware e il confine di fiducia prima di valutare l’impatto di un’eventuale compromissione.

La tabella raccoglie aspetti di basso livello da verificare, tenendo conto che la loro rilevanza cambia da un Mac all’altro. Apple documenta il Secure Enclave e il confine di sicurezza dell’hardware. Asahi Linux e `m1n1` forniscono riferimenti di reverse engineering sui dispositivi Apple silicon e sulle comunicazioni con i loro coprocessori. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Componente | Architettura e aspetti della superficie di attacco da verificare sul dispositivo | Possibile impatto di una compromissione |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Processore ARM dedicato con un proprio microkernel, Boot ROM e catena di avvio sicuro. Viene comunemente descritto come un processore che opera in un ambiente sicuro separato. L’uso preciso dei livelli di eccezione dipende dal SoC. Verificare gli aggiornamenti del firmware del SEP, i driver macOS che comunicano con le mailbox e gli intermediari in spazio utente come `seputil` e `securityd`. | Esposizione di materiale crittografico a lungo termine, aggiramento delle policy biometriche o indebolimento delle protezioni di FileVault e Apple Pay. |
| **System Management Controller (SMC)** | Firmware proprietario su un controller esterno al modello ordinario dei livelli di eccezione ARM del processore applicativo. macOS raggiunge i suoi servizi attraverso driver di piattaforma e I/O Kit. Verificare l’alimentazione USB-C, la gestione di ventole e batteria, le interfacce dei sensori e i meccanismi di aggiornamento del firmware. | Aggiramento dei limiti termici, manipolazione dell’alimentazione, dati falsi dei sensori, denial of service o persistenza nel firmware o nella NVRAM. |
| **Chip di sicurezza T1/T2** | SoC Apple separati che eseguono bridgeOS, con ambienti di esecuzione ARM e procedure di avvio sicuro propri. Comunicano con macOS attraverso canali spesso descritti come simili a PCIe o USB, mediati da driver I/O Kit. Verificare i percorsi di DFU e ripristino, l’IPC relativa a `tccd`, i flussi multimediali che attraversano il bridge e i servizi di input. | Indebolimento dell’avvio sicuro, esposizione delle chiavi dell’SSD, abuso dei controlli di accesso a fotocamera o microfono oppure emulazione di input HID. |
| **Display Coprocessor (DCP)** | Il reverse engineering descrive un firmware del display eseguito in un ambiente isolato, con buffer di descrittori condivisi, interfacce di servizio DCP e protezione della IOMMU DART. Cercare interfacce relative a `DCPAVService` e parser delle immagini del firmware. Verificare il SoC prima di attribuire al firmware uno specifico livello di eccezione. | Iniezione di fotogrammi arbitrari, esposizione del framebuffer o denial of service nell’elaborazione video. |
| **Apple Neural Engine (ANE)** | Cluster dedicato al machine learning, distinto da un core ARM generico. macOS lo raggiunge tramite Core ML, servizi di compilazione come `ANECompilerService`, modelli `.ane` compilati, interfacce I/O Kit e loader del firmware. | Esposizione di modelli o di dati audio e visivi elaborati, manomissione delle inferenze o escalation attraverso una falla di un parser o driver. |
| **GPU AGX** | Il firmware è eseguito su core GPU personalizzati con uno scheduler proprio. Le applicazioni in EL0 inviano comandi Metal e buffer condivisi attraverso interfacce convalidate dal kernel, tra cui componenti dei driver e del firmware AGX come `com.apple.AGXFirmware`. | Esposizione di memoria accessibile tramite DMA, evasione della sandbox tramite un driver GPU o compromissione persistente del firmware. |
| **Apple Video Encoder e motori multimediali** | Le analisi di reverse engineering descrivono il firmware multimediale in un ambiente isolato simile a EL1. Bitstream dei codec, set di parametri, buffer controllati dall’utente, VideoToolbox e famiglie di driver come `AppleAVE2` sono superfici rilevanti per l’analisi dei parser. | Esposizione di fotogrammi non compressi, aggiramento del DRM o esecuzione di codice con accesso ai motori DMA. |
| **Image Signal Processor (ISP)** | Il firmware sicuro di elaborazione della fotocamera è associato al cluster dei motori multimediali, mentre i driver macOS per la fotocamera sono eseguiti sul processore applicativo. Tra gli elementi da esaminare ci sono le HAL della fotocamera, i descrittori dei fotogrammi grezzi, le code di configurazione dell’ISP, le interfacce I/O Kit e gli aggiornamenti del firmware. | Acquisizione silenziosa di immagini grezze, aggiramento degli indicatori di privacy, immagini contraffatte o compromissione del driver o del firmware. |
| **Unità a matrice AMX** | Queste unità, simili a coprocessori, sono accessibili tramite istruzioni specifiche dell’architettura, utilizzabili da codice generato per lo spazio utente o per il kernel. Verificare la virtualizzazione dello stato AMX da parte del kernel, i cambi di contesto, `thread_set_state` e la generazione di codice in spazio utente. | Esposizione di registri a matrice tra processi, identificazione dei carichi di lavoro o escalation tramite corruzione nella gestione dello stato del kernel. |

Questi coprocessori fanno parte della catena di fiducia della piattaforma. Apple documenta processi di avvio sicuro distinti per il chip T2 e il Secure Enclave, l’autorizzazione degli aggiornamenti firmati da Apple e la protezione dell’integrità del firmware dei coprocessori. I componenti studiati tramite reverse engineering possono anche usare protocolli autenticati nelle mailbox o nei driver. Verificare ogni meccanismo challenge-response sull’hardware e sul firmware specifici, perché le implementazioni possono variare. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC - Comunicazione tra processi

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>Kernel Extensions di macOS

macOS è **estremamente restrittivo nel caricamento delle Kernel Extensions** (.kext), a causa degli elevati privilegi con cui verrà eseguito il codice. In pratica, per impostazione predefinita è virtualmente impossibile (a meno di trovare un bypass).

Nella pagina seguente puoi anche vedere come recuperare la `.kext` caricata da macOS all'interno del suo **kernelcache**:

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>System Extensions di macOS

macOS offre le estensioni di sistema e DriverKit per eseguire in spazio utente, anziché nel kernel, molti componenti di sicurezza, di rete e driver. Apple raccomanda questi meccanismi quando coprono le funzionalità richieste. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span><span class="translation-source-anchor" id="rapid-security-response-rsr"></span>Cryptexes e RSR (Rapid Security Response)

Un **cryptex** (estensione sigillata crittograficamente) è un’immagine disco sigillata che permette ad Apple di distribuire e montare alcuni componenti del sistema operativo separatamente dal volume di sistema sigillato. Le Rapid Security Responses usavano questo meccanismo per distribuire correzioni importanti tra gli aggiornamenti software completi sulle versioni supportate. La struttura del cryptex, la sua integrazione con l’avvio e la disponibilità delle risposte dipendono dalla versione. Verificarle sul sistema in esame prima di usare una struttura storica come riferimento. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

Tra i dettagli implementativi documentati per i sistemi operativi Apple che supportano le RSR ci sono i seguenti:

- I framework, le librerie condivise e le applicazioni compatibili con le Rapid Security Responses sono stati spostati in immagini disco ottimizzate e sigillate crittograficamente sul volume Preboot.
- Una RSR può applicare una patch all’immagine disco del cryptex senza sigillare nuovamente l’intero volume di sistema.
- Il contenuto del cryptex viene inizializzato dopo il kernel. I sigilli del file system, le misure e le trust cache sono rappresentati in un ticket Image4 distinto.
- Durante l’esecuzione, il contenuto convalidato del cryptex viene montato o integrato nello spazio dei nomi del sistema operativo, così che le applicazioni trovino le versioni fornite dal cryptex. Le descrizioni tecniche dell’avvio documentano anche la convalida del manifest e dell’hash radice prima che siano disponibili tutti i servizi di sistema.
- Durante l’installazione di una RSR, il dispositivo richiede al servizio di firma di Apple un manifest Image4 di Cryptex1 legato al dispositivo. Il ticket di avvio esistente del processore applicativo viene conservato.
- Su macOS, alcuni componenti aggiornati, come quelli di Safari, possono attivarsi alla riapertura dell’applicazione senza riavviare completamente il sistema.
- Apple può ritirare una risposta problematica. Su un sistema supportato, l’utente può anche rimuovere una RSR e applicarla di nuovo in seguito.
- Le descrizioni tecniche delle prime RSR chiamano **antipatch** il componente di ripristino, che riporta il contenuto del cryptex alla forma presente nella versione base del sistema operativo.
- I download delle RSR sono in genere più piccoli degli aggiornamenti completi del sistema operativo. Storicamente prevedevano requisiti di installazione meno restrittivi, ad esempio per il livello di carica minimo della batteria, ma questi requisiti possono cambiare.


## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Sicurezza delle piattaforme Apple - Panoramica della sicurezza hardware](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - Estensioni di sistema](https://developer.apple.com/documentation/systemextensions)
- [4] [Supporto Apple - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Documentazione della piattaforma Apple silicon](https://asahilinux.org/docs/)
- [8] [Asahi Linux - Strumenti `m1n1` per la sperimentazione con Apple silicon](https://github.com/AsahiLinux/m1n1)
- [9] [Sicurezza delle piattaforme Apple - Rapid Security Responses nei sistemi operativi Apple](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Sicurezza delle piattaforme Apple - Aggiornamenti software sicuri](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Sicurezza delle piattaforme Apple - Integrità del sistema operativo](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
