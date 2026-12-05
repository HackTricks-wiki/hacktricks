# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Informazioni di base**

La **Protezione dell’integrità del sistema (SIP)** in macOS è un meccanismo progettato per impedire anche agli utenti con i privilegi più elevati di apportare modifiche non autorizzate alle cartelle di sistema fondamentali. Questa funzionalità svolge un ruolo cruciale nel mantenere l’integrità del sistema, limitando azioni come l’aggiunta, la modifica o l’eliminazione di file nelle aree protette. Le principali cartelle protette da SIP includono:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Le regole che disciplinano il comportamento di SIP sono definite nel file di configurazione situato in **`/System/Library/Sandbox/rootless.conf`**. In questo file, i percorsi preceduti da un asterisco (\*) sono indicati come eccezioni alle restrizioni SIP, altrimenti molto severe.

Considera l’esempio qui sotto:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Questo frammento implica che, sebbene SIP protegga generalmente la directory **`/usr`** , esistono sottodirectory specifiche (`/usr/libexec/cups`, `/usr/local` e `/usr/share/man`) in cui sono consentite modifiche, come indicato dall'asterisco (\*) che precede i relativi percorsi.

Per verificare se una directory o un file è protetto da SIP, puoi usare il comando **`ls -lOd`** per controllare la presenza del flag **`restricted`** o **`sunlnk`** . Ad esempio:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

In questo caso, il flag **`sunlnk`** indica che la directory `/usr/libexec/cups` stessa **non può essere eliminata**, sebbene al suo interno sia possibile creare, modificare o eliminare file.

D'altra parte:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Qui, il flag **`restricted`** indica che la directory `/usr/libexec` è protetta da SIP. In una directory protetta da SIP, non è possibile creare, modificare o eliminare file.

Inoltre, se un file contiene l'**`com.apple.rootless`** **attributo** esteso, anche quel file sarà **protetto da SIP**.

> [!TIP]
> Si noti che l'hook **Sandbox** **`hook_vnode_check_setextattr`** impedisce qualsiasi tentativo di modificare l'attributo esteso **`com.apple.rootless`.**

**SIP limita anche altre azioni di root** come:

- Caricamento di estensioni del kernel non attendibili
- Ottenere le porte dei task per i processi firmati da Apple
- Modifica delle variabili NVRAM
- Consentire il debug del kernel

Le opzioni sono memorizzate in una variabile NVRAM come flag di bit (`csr-active-config` su Intel, mentre `lp-sip0` viene letto dal Device Tree usato all'avvio su ARM). Puoi trovare i flag nel codice sorgente di XNU in `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Stato SIP

Puoi verificare se SIP è abilitato sul tuo sistema con il seguente comando:

```bash
csrutil status
```

Se devi disabilitare SIP, devi riavviare il computer in modalità di recupero (premendo Comando+R durante l'avvio), quindi eseguire il seguente comando:

```bash
csrutil disable
```

Se desideri mantenere SIP abilitato ma rimuovere le protezioni di debug, puoi farlo con:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Altre restrizioni

- **Impedisce il caricamento di estensioni del kernel non firmate** (kext), assicurando che solo le estensioni verificate interagiscano con il kernel di sistema.
- **Impedisce il debug** dei processi di sistema di macOS, proteggendo i componenti fondamentali del sistema da accessi e modifiche non autorizzati.
- **Impedisce a strumenti** come dtrace di ispezionare i processi di sistema, proteggendo ulteriormente l'integrità del funzionamento del sistema.

[**Scopri di più su SIP in questo intervento**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Entitlement correlati a SIP**

- `com.apple.rootless.xpc.bootstrap`: controlla launchd
- `com.apple.rootless.install[.heritable]`: accesso al file system
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: gestisce UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`: funzionalità di configurazione XPC
- `com.apple.rootless.xpc.effective-root`: accesso root tramite XPC di launchd
- `com.apple.rootless.restricted-block-devices`: accesso ai dispositivi a blocchi raw
- `com.apple.rootless.internal.installer-equivalent`: accesso illimitato al file system
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: accesso completo a NVRAM
- `com.apple.rootless.storage.label`: modifica i file soggetti a restrizioni dall'attributo esteso com.apple.rootless con l'etichetta corrispondente
- `com.apple.rootless.volume.VM.label`: mantiene lo swap della VM sul volume

## <span class="translation-source-anchor" id="sip-bypasses"></span>Elusione di SIP

Eludere SIP consente a un utente malintenzionato di:

- **Accedere ai dati degli utenti**: leggere dati sensibili degli utenti, come posta, messaggi e cronologia di Safari, da tutti gli account utente.
- **Elusione di TCC**: manipolare direttamente il database TCC (Trasparenza, consenso e controllo) per concedere accesso non autorizzato alla webcam, al microfono e ad altre risorse.
- **Stabilire la persistenza**: collocare malware in posizioni protette da SIP, rendendolo resistente alla rimozione, anche con privilegi di root. Ciò include anche la possibilità di manomettere lo strumento di rimozione del malware (MRT).
- **Estensione delle estensioni del kernel**: nonostante le ulteriori protezioni, disabilitare SIP semplifica il caricamento di estensioni del kernel non firmate.

### <span class="translation-source-anchor" id="installer-packages"></span>Pacchetti di installazione

**I pacchetti di installazione firmati con il certificato Apple** possono aggirare le protezioni di SIP. Ciò significa che anche i pacchetti firmati da sviluppatori standard verranno bloccati se tentano di modificare directory protette da SIP.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>File SIP inesistente

Una possibile scappatoia è che, se un file è indicato in **`rootless.conf` ma al momento non esiste**, è possibile crearlo. Un malware potrebbe sfruttare questa possibilità per **garantire la persistenza** nel sistema. Ad esempio, un programma dannoso potrebbe creare un file .plist in `/System/Library/LaunchDaemons` se è indicato in `rootless.conf` ma non è presente.

### com.apple.rootless.install.heritable

> [!CAUTION]
> L'autorizzazione **`com.apple.rootless.install.heritable`** consente di aggirare SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

È stato scoperto che era possibile **sostituire il pacchetto di installazione dopo che il sistema ne aveva verificato la firma del codice** e che, di conseguenza, il sistema installava il pacchetto dannoso al posto dell'originale. Poiché queste azioni venivano eseguite da **`system_installd`**, era possibile aggirare SIP.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Se un pacchetto veniva installato da un'immagine montata o da un'unità esterna, il programma di **installazione** **eseguiva** il binario da **quel file system** (anziché da una posizione protetta da SIP), facendo sì che **`system_installd`** eseguisse un binario arbitrario.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**I ricercatori di questo post del blog**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) hanno scoperto una vulnerabilità nel meccanismo System Integrity Protection (SIP) di macOS, denominata vulnerabilità «Shrootless». Questa vulnerabilità riguarda il daemon **`system_installd`** , che dispone di un'autorizzazione, **`com.apple.rootless.install.heritable`**, che consente a qualsiasi processo figlio di aggirare le restrizioni di SIP sul file system.<sup>[[4]](#references)</sup>

Il daemon **`system_installd`** installa i pacchetti firmati da **Apple**.

I ricercatori hanno scoperto che, durante l'installazione di un pacchetto firmato da Apple (file .pkg), **`system_installd`** **esegue** tutti gli script di **post-installazione** inclusi nel pacchetto. Questi script vengono eseguiti dalla shell predefinita, **`zsh`**, che **esegue** automaticamente i comandi contenuti nel file **`/etc/zshenv`** , se presente, anche in modalità non interattiva. Gli aggressori potrebbero sfruttare questo comportamento: creando un file `/etc/zshenv` dannoso e aspettando che **`system_installd` invochi `zsh`**, potrebbero eseguire operazioni arbitrarie sul dispositivo.<sup>[[4]](#references)</sup>

Inoltre, è stato scoperto che **`/etc/zshenv` poteva essere usato come tecnica di attacco generica**, non solo per aggirare SIP. Ogni profilo utente ha un file `~/.zshenv`, che si comporta allo stesso modo di `/etc/zshenv`, ma non richiede i permessi di root. Questo file può essere usato come meccanismo di persistenza, attivandosi ogni volta che si avvia `zsh`, oppure come meccanismo di escalation dei privilegi. Se un utente amministratore ottiene i privilegi di root con `sudo -s` o `sudo <command>`, viene attivato il file `~/.zshenv`, ottenendo di fatto i privilegi di root.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

In [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) si è scoperto che lo stesso processo **`system_installd`** poteva ancora essere sfruttato perché inseriva lo **script post-installazione in una cartella con nome casuale protetta da SIP all'interno di `/tmp`**. Il fatto è che **`/tmp` stesso non è protetto da SIP**, quindi era possibile **montarvi** un'**immagine virtuale**; poi l'**installer** vi inseriva lo **script post-installazione**, **smontava** l'immagine virtuale, **ricreava** tutte le **cartelle** e **aggiungeva** lo script di **post-installazione** con il **payload** da eseguire.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[Utility fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

È stata individuata una vulnerabilità per cui **`fsck_cs`** veniva indotto a danneggiare un file cruciale, a causa della sua capacità di seguire i **collegamenti simbolici**. Nello specifico, gli aggressori hanno creato un collegamento da _`/dev/diskX`_ al file `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. L'esecuzione di **`fsck_cs`** su _`/dev/diskX`_ ha causato il danneggiamento di `Info.plist`. L'integrità di questo file è fondamentale per SIP (System Integrity Protection) del sistema operativo, che controlla il caricamento delle estensioni del kernel. Una volta danneggiato, risulta compromessa la capacità di SIP di gestire le esclusioni del kernel.<sup>[[6]](#references)</sup>

I comandi per sfruttare questa vulnerabilità sono:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Lo sfruttamento di questa vulnerabilità ha gravi conseguenze. Il file `Info.plist`, normalmente responsabile della gestione delle autorizzazioni per le estensioni del kernel, diventa inefficace. Ciò impedisce di bloccare determinate estensioni, come `AppleHWAccess.kext`. Di conseguenza, con il meccanismo di controllo di SIP fuori uso, questa estensione può essere caricata, concedendo un accesso non autorizzato in lettura e scrittura alla RAM del sistema.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Montaggio su cartelle protette da SIP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Era possibile montare un nuovo file system sopra **cartelle protette da SIP per aggirare la protezione**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Elusione dell'aggiornamento (2016)](https://objective-see.org/blog/blog_0x14.html)

Il sistema è configurato per avviarsi da un'immagine disco dell'installer integrata in `Install macOS Sierra.app` e aggiornare il sistema operativo tramite l'utility `bless`. Il comando utilizzato è il seguente:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

La sicurezza di questa procedura può essere compromessa se un aggressore modifica l'immagine di aggiornamento (`InstallESD.dmg`) prima dell'avvio. La strategia consiste nel sostituire un caricatore dinamico (dyld) con una versione dannosa (`libBaseIA.dylib`). Questa sostituzione comporta l'esecuzione del codice dell'aggressore all'avvio dell'installer.<sup>[[7]](#references)</sup>

Il codice dell’attaccante ottiene il controllo durante il processo di aggiornamento, sfruttando la fiducia del sistema nel programma di installazione. L’attacco procede alterando l’immagine `InstallESD.dmg` tramite method swizzling, prendendo di mira in particolare il metodo `extractBootBits`. Ciò consente di iniettare codice dannoso prima che venga utilizzata l’immagine disco.<sup>[[7]](#references)</sup>

Inoltre, all’interno di `InstallESD.dmg` è presente un’immagine `BaseSystem.dmg`, che funge da file system radice per il codice di aggiornamento. L’iniezione di una libreria dinamica al suo interno consente al codice dannoso di operare in un processo in grado di modificare i file a livello di sistema, aumentando notevolmente il rischio di compromissione del sistema.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

In questo intervento di [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) viene mostrato come **`systemmigrationd`** (che può aggirare SIP) esegua uno script **bash** e uno script **perl** , che possono essere sfruttati tramite le variabili d’ambiente **`BASH_ENV`** e **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Come [**descritto in questo post del blog**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), uno script `postinstall` dei pacchetti `InstallAssistant.pkg` consentiva di eseguire:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

ed era possibile creare un collegamento simbolico in `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` che avrebbe consentito a un utente di **rimuovere le restrizioni da qualsiasi file, aggirando la protezione SIP**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> L’entitlement **`com.apple.rootless.install`** consente di aggirare SIP

È noto che l’entitlement `com.apple.rootless.install` consente di aggirare la System Integrity Protection (SIP) su macOS. È stato menzionato in particolare in relazione a [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

In questo caso specifico, il servizio XPC di sistema situato in `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` dispone di questo entitlement. Ciò consente al processo associato di eludere i vincoli imposti da SIP. Inoltre, questo servizio espone in particolare un metodo che permette di spostare file senza applicare alcuna misura di sicurezza.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Istantanee sigillate del sistema

Le istantanee sigillate del sistema sono una funzionalità introdotta da Apple in **macOS Big Sur (macOS 11)** come parte del meccanismo **System Integrity Protection (SIP)** , per fornire un ulteriore livello di sicurezza e stabilità del sistema. Si tratta essenzialmente di versioni di sola lettura del volume di sistema.

Ecco una panoramica più dettagliata:

1. **Sistema immutabile**: le istantanee sigillate del sistema rendono il volume di sistema di macOS «immutabile», ovvero non modificabile. Ciò impedisce modifiche non autorizzate o accidentali al sistema che potrebbero compromettere la sicurezza o la stabilità del sistema.
2. **Aggiornamenti del software di sistema**: quando installi aggiornamenti o upgrade di macOS, macOS crea una nuova istantanea del sistema. Il volume di avvio di macOS usa quindi **APFS (Apple File System)** per passare a questa nuova istantanea. L’intero processo di applicazione degli aggiornamenti diventa più sicuro e affidabile, poiché il sistema può sempre ripristinare l’istantanea precedente se qualcosa va storto durante l’aggiornamento.
3. **Separazione dei dati**: Insieme al concetto di separazione dei volumi dei dati e del sistema introdotto in macOS Catalina, la funzionalità Snapshot del sistema sigillato garantisce che tutti i dati e le impostazioni siano archiviati in un volume «**Dati**» separato. Questa separazione rende i dati indipendenti dal sistema, semplificando il processo di aggiornamento del sistema e migliorandone la sicurezza.

Ricorda che macOS gestisce automaticamente questi snapshot e che non occupano spazio aggiuntivo sul disco, grazie alle funzionalità di condivisione dello spazio di APFS. È inoltre importante notare che questi snapshot sono diversi dagli **snapshot di Time Machine**, che sono copie di backup dell'intero sistema accessibili all'utente.

### <span class="translation-source-anchor" id="check-snapshots"></span>Controllare gli snapshot

Il comando **`diskutil apfs list`** elenca i **dettagli dei volumi APFS** e la relativa struttura:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

Nell'output precedente è possibile vedere che le **posizioni accessibili all'utente** sono montate in `/System/Volumes/Data`.

Inoltre, lo **snapshot del volume di sistema di macOS** è montato in `/` ed è **sigillato** (firmato crittograficamente dal sistema operativo). Pertanto, se SIP viene aggirato e lo modifica, **il sistema operativo non si avvierà più**.

È inoltre possibile **verificare che il sigillo sia attivo** eseguendo:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Inoltre, il disco dello snapshot è montato anche in modalità **sola lettura**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [SyScan360 - Stefan Esser - OS X El Capitan affonda la S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Blog di Objective-See](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: «Unauthd» (tre) bug logici ftw! - Blog di Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft scopre Shrootless, una nuova vulnerabilità di macOS che potrebbe aggirare la protezione dell'integrità del sistema](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Analisi tecnica: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [La sicurezza rootless di Apple è stata infranta da codice che sta in un tweet - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Aggirare la protezione dell'integrità del sistema di Apple - Blog di Objective-See](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Un'emicrania in arrivo - Un aggiramento SIP unico su macOS - Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple corregge le vulnerabilità negli script di installazione - Blog di Kandji](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: il POC per aggirare SIP si può persino twittare](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
