# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>macOS Gatekeeper / Quarantena / XProtect

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper** è una funzionalità di sicurezza sviluppata per i sistemi operativi Mac, progettata per garantire che gli utenti **eseguano solo software attendibile** sui propri sistemi. Funziona **verificando il software** che un utente scarica e tenta di aprire da **fonti esterne all’App Store**, ad esempio un’app, un plug-in o un pacchetto d’installazione.

Il meccanismo chiave di Gatekeeper consiste nel processo di **verifica** . Controlla se il software scaricato è **firmato da uno sviluppatore riconosciuto**, garantendone l’autenticità. Inoltre, verifica che il software sia **stato autenticato da Apple**, confermando che non contenga contenuti dannosi noti e che non sia stato manomesso dopo l’autenticazione.

Inoltre, Gatekeeper rafforza il controllo e la sicurezza degli utenti **chiedendo loro di approvare l’apertura** del software scaricato al primo utilizzo. Questa protezione aiuta a evitare che gli utenti eseguano inavvertitamente codice eseguibile potenzialmente dannoso, scambiandolo per un innocuo file di dati.

### <span class="translation-source-anchor" id="application-signatures"></span>Firme delle applicazioni

Le firme delle applicazioni, dette anche firme del codice, sono una componente fondamentale dell’infrastruttura di sicurezza di Apple. Vengono utilizzate per **verificare l’identità dell’autore del software** (lo sviluppatore) e per garantire che il codice non sia stato manomesso dall’ultima volta che è stato firmato.

Ecco come funziona:

1. **Firmare l’applicazione:** quando uno sviluppatore è pronto a distribuire la propria applicazione, la **firma usando una chiave privata**. Questa chiave privata è associata a un **certificato che Apple rilascia allo sviluppatore** quando si iscrive all’Apple Developer Program. Il processo di firma consiste nel creare un hash crittografico di tutte le parti dell’app e nel crittografare questo hash con la chiave privata dello sviluppatore.
2. **Distribuire l’applicazione:** l’applicazione firmata viene quindi distribuita agli utenti insieme al certificato dello sviluppatore, che contiene la corrispondente chiave pubblica.
3. **Verificare l’applicazione:** quando un utente scarica e tenta di eseguire l’applicazione, il sistema operativo del Mac usa la chiave pubblica contenuta nel certificato dello sviluppatore per decrittografare l’hash. Ricalcola quindi l’hash in base allo stato attuale dell’applicazione e lo confronta con l’hash decrittografato. Se corrispondono, significa che **l’applicazione non è stata modificata** da quando lo sviluppatore l’ha firmata e il sistema ne consente l’esecuzione.

Le firme delle applicazioni sono una parte essenziale della tecnologia Gatekeeper di Apple. Quando un utente tenta di **aprire un’applicazione scaricata da Internet**, Gatekeeper ne verifica la firma. Se è firmata con un certificato rilasciato da Apple a uno sviluppatore conosciuto e il codice non è stato manomesso, Gatekeeper consente l’esecuzione dell’applicazione. In caso contrario, blocca l’applicazione e avvisa l’utente.

A partire da macOS Catalina, **Gatekeeper verifica anche se l’applicazione è stata autenticata** da Apple, aggiungendo un ulteriore livello di sicurezza. Il processo di autenticazione verifica la presenza nell’applicazione di problemi di sicurezza noti e codice dannoso; se i controlli vengono superati, Apple aggiunge all’applicazione un ticket che Gatekeeper può verificare.

#### <span class="translation-source-anchor" id="check-signatures"></span>Verifica delle firme

Quando analizzi un **campione di malware** , dovresti sempre **verificare la firma** del binario, perché lo **sviluppatore** che lo ha firmato potrebbe essere già **collegato** al **malware.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Notarizzazione

Il processo di notarizzazione di Apple offre un'ulteriore protezione per difendere gli utenti da software potenzialmente dannoso. Prevede che lo **sviluppatore invii la propria applicazione per l'esame** da parte del **servizio di notarizzazione di Apple**, da non confondere con la revisione delle app. Questo servizio è un **sistema automatizzato** che esamina il software inviato per rilevare la presenza di **contenuti dannosi** e possibili problemi con la firma del codice.

Se il software **supera** questa verifica senza destare preoccupazioni, il servizio di notarizzazione genera un ticket di notarizzazione. Lo sviluppatore deve quindi **allegare questo ticket al proprio software**, un processo noto come «stapling». Inoltre, il ticket di notarizzazione viene pubblicato anche online, dove Gatekeeper, la tecnologia di sicurezza di Apple, può accedervi.

Al primo tentativo dell'utente di installare o eseguire il software, la presenza del ticket di notarizzazione, allegato all'eseguibile oppure disponibile online, **comunica a Gatekeeper che il software è stato notarizzato da Apple**. Di conseguenza, nella finestra di dialogo iniziale all'avvio Gatekeeper mostra un messaggio descrittivo che indica che Apple ha verificato la presenza di contenuti dannosi nel software. Questo processo rafforza quindi la fiducia degli utenti nella sicurezza del software che installano o eseguono sui propri sistemi.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl e syspolicyd

> [!CAUTION]
> Nota: a partire dalla versione Sequoia, **`spctl`** non consente più di modificare la configurazione di Gatekeeper.

**`spctl`** è lo strumento CLI per elencare e interagire con Gatekeeper (tramite messaggi XPC con il demone `syspolicyd`). Ad esempio, è possibile visualizzare lo **stato** di Gatekeeper con:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Nota: i controlli delle firme di Gatekeeper vengono eseguiti solo sui **file con l'attributo Quarantine**, non su tutti i file.

Gatekeeper verifica se, in base alle **preferenze e alla firma** , è possibile eseguire un file binario:

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** è il demone principale responsabile dell'applicazione delle regole di Gatekeeper. Gestisce un database che si trova in `/var/db/SystemPolicy`; il codice che supporta il [database è disponibile qui](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) e il [modello SQL è disponibile qui](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Nota: il database non è soggetto a SIP ed è scrivibile da root; il database `/var/db/.SystemPolicy-default` viene usato come backup originale nel caso in cui l'altro si danneggi.

Inoltre, i bundle **`/var/db/gke.bundle`** e **`/var/db/gkopaque.bundle`** contengono file con regole che vengono inserite nel database. Puoi controllare questo database come root con:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** espone anche un server XPC con diverse operazioni, come `assess`, `update`, `record` e `cancel`, accessibili anche tramite le API **`Security.framework` `SecAssessment*`** e **`spctl`** comunica effettivamente con **`syspolicyd`** tramite XPC.

Nota che la prima regola terminava con «**App Store**» e la seconda con «**Developer ID**», e che nell’immagine precedente era **abilitato a eseguire app dall’App Store e di sviluppatori identificati**.\
Se **modifichi** questa impostazione scegliendo App Store, le regole «**Developer ID autenticato» scompariranno**.

Esistono anche migliaia di regole di **tipo GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Si tratta di hash che provengono da:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Oppure puoi elencare le informazioni precedenti con:

```bash
sudo spctl --list
```

Le opzioni **`--master-disable`** e **`--global-disable`** di **`spctl`** disabiliteranno completamente **i controlli delle firme** :

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Quando è completamente abilitato, compare una nuova opzione:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

È possibile **verificare se GateKeeper consentirà l’esecuzione di un’app** con:

```bash
spctl --assess -v /Applications/App.app
```

Su macOS 14 e versioni successive, **`syspolicy_check`** è un utile controllo di livello superiore, da eseguire prima della distribuzione di un bundle applicativo. Fornisce indicazioni diagnostiche più utili sull’esecuzione attendibile rispetto a un semplice risultato di `spctl`; Apple raccomanda comunque di provare il flusso reale di download, estrazione e primo avvio, perché verifica anche la propagazione dell’attributo di quarantena.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

È possibile aggiungere nuove regole a GateKeeper per consentire l’esecuzione di determinate app con:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

Per quanto riguarda le **estensioni del kernel**, la cartella `/var/db/SystemPolicyConfiguration` contiene file con elenchi delle kext autorizzate al caricamento. Inoltre, `spctl` dispone dell’entitlement `com.apple.private.iokit.nvram-csr`, perché può aggiungere nuove estensioni del kernel pre-approvate, che devono essere salvate anche nella NVRAM in una chiave `kext-allowed-teams`.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Gestire Gatekeeper su macOS 15 (Sequoia) e versioni successive

- La scorciatoia di lunga data nel Finder **Ctrl+Apri / clic destro → Apri** non è più disponibile: dopo la prima finestra di blocco, gli utenti devono autorizzare esplicitamente un’app bloccata da **Impostazioni di Sistema → Privacy e Sicurezza → Apri comunque** .<sup>[[4]](#references)</sup>
- `spctl --master-disable/--global-disable` non è più accettato per modificare le policy senza intervento dell’utente. Le operazioni che modificano il database delle regole o lo stato di valutazione globale sono deprecate; usa quindi `spctl` per la valutazione e configura l’applicazione delle policy tramite l’interfaccia utente o MDM.

A partire da macOS 15 Sequoia, gli utenti finali non possono più modificare la policy di Gatekeeper tramite `spctl`. La gestione avviene tramite Impostazioni di Sistema oppure distribuendo un profilo di configurazione MDM con il payload `com.apple.systempolicy.control`. Esempio di frammento di profilo per consentire App Store e sviluppatori identificati (ma non «Ovunque»):

<details>
<summary>Profilo MDM per consentire App Store e sviluppatori identificati</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>File in quarantena

Quando **si scarica** un’applicazione o un file, alcune **applicazioni** macOS, come i browser web o i client di posta elettronica, **applicano un attributo esteso al file**, comunemente noto come «**flag di quarantena**», al file scaricato. Questo attributo funge da misura di sicurezza per **contrassegnare il file** come proveniente da una fonte non attendibile (Internet) e potenzialmente rischioso. Tuttavia, non tutte le applicazioni impostano questo attributo; ad esempio, i comuni client BitTorrent di solito aggirano questo processo.

**La presenza di un contrassegno di quarantena segnala la funzione di sicurezza Gatekeeper di macOS quando un utente tenta di eseguire il file**.

Nel caso in cui **il contrassegno di quarantena non sia presente** (come per i file scaricati tramite alcuni client BitTorrent), i **controlli di Gatekeeper potrebbero non essere eseguiti**. Pertanto, gli utenti dovrebbero prestare attenzione quando aprono file scaricati da fonti poco sicure o sconosciute.

> [!NOTE] > **Verificare** la **validità** delle firme del codice è un processo **dispendioso in termini di risorse** , che include la generazione di **hash** crittografici del codice e di tutte le risorse incluse nel pacchetto. Inoltre, la verifica della validità del certificato comporta un **controllo online** sui server Apple per verificare se è stato revocato dopo il rilascio. Per questi motivi, eseguire un controllo completo della firma del codice e della notarizzazione è **impraticabile ogni volta che viene avviata un'app**.
>
> Pertanto, questi controlli vengono **eseguiti solo quando si avviano app con l'attributo di quarantena.**

> [!WARNING]
> Questo attributo deve essere **impostato dall'applicazione che crea o scarica** il file.
>
> Tuttavia, i file creati dalle app sandbox avranno tutti questo attributo impostato. Le app non sandbox possono impostarlo autonomamente oppure specificare la chiave [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) in **Info.plist** , così che il sistema imposti l'attributo esteso `com.apple.quarantine` sui file creati,

Inoltre, tutti i file creati da un processo che chiama **`qtn_proc_apply_to_self`** vengono messi in quarantena. In alternativa, l'API **`qtn_file_apply_to_path`** aggiunge l'attributo di quarantena al percorso di un file specificato.

È possibile **verificarne lo stato e abilitarlo o disabilitarlo** (sono necessari i privilegi di root) con:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

È anche possibile **verificare se un file ha l'attributo esteso di quarantena** con:

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Verificare il **valore** degli **attributi** **estesi** e individuare l'app che ha scritto l'attributo di quarantena con:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

In realtà, un processo «potrebbe impostare i contrassegni di quarantena sui file che crea» (ho già provato ad applicare il contrassegno USER_APPROVED a un file creato, ma non viene applicato):

<details>

<summary>Codice sorgente per applicare i contrassegni di quarantena</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

E **rimuovere** quell'attributo con:

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

E trovare tutti i file in quarantena con:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Le informazioni sulla quarantena sono memorizzate anche in un database centrale gestito da LaunchServices in **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** , che consente all'interfaccia grafica di ottenere informazioni sull'origine dei file. Inoltre, le applicazioni interessate a nasconderne l'origine possono sovrascrivere queste informazioni. Inoltre, è possibile farlo dalle API di LaunchServices.

#### **libquarantine.dylib**

Questa libreria esporta diverse funzioni che consentono di modificare i campi degli attributi estesi.

Le API `qtn_file_*` gestiscono i criteri di quarantena dei file; le API `qtn_proc_*` si applicano ai processi (ai file creati dal processo). Le funzioni non esportate `__qtn_syscall_quarantine*` applicano i criteri chiamando `mac_syscall` con "Quarantine" come primo argomento, che invia le richieste a `Quarantine.kext`.

#### **Quarantine.kext**

L'estensione del kernel è disponibile solo tramite la **cache del kernel sul sistema**; tuttavia, _è possibile_ scaricare il **Kernel Debug Kit da** [**https://developer.apple.com/**](https://developer.apple.com/), che contiene una versione dell'estensione con i simboli.

Questo Kext, tramite MACF, intercetta diverse chiamate per intercettare tutti gli eventi del ciclo di vita dei file: creazione, apertura, rinomina, creazione di hard link... persino `setxattr`, per impedire di impostare l'attributo esteso `com.apple.quarantine`.

Usa anche un paio di MIB:

- `security.mac.qtn.sandbox_enforce`: applica la quarantena nell'ambito di Sandbox
- `security.mac.qtn.user_approved_exec`: i processi in quarantena possono eseguire solo file approvati

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Attributo esteso di provenienza (Ventura e versioni successive)

macOS 13 Ventura ha introdotto un meccanismo di provenienza separato, popolato la prima volta che viene consentita l'esecuzione di un'app in quarantena.<sup>[[2]](#references)</sup> Vengono creati due elementi:

- L'attributo esteso `com.apple.provenance` nella directory del bundle `.app` (un valore binario di dimensione fissa contenente una chiave primaria e dei flag).
- Una riga nella tabella `provenance_tracking` del database ExecPolicy in `/var/db/SystemPolicyConfiguration/ExecPolicy/`, che memorizza il cdhash e i metadati dell'app.

Uso pratico:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect è una funzionalità **anti-malware** integrata in macOS. XProtect **verifica ogni applicazione al primo avvio o dopo una modifica confrontandola con il proprio database** di malware noti e tipi di file non sicuri. Quando scarichi un file con determinate app, come Safari, Mail o Messaggi, XProtect lo analizza automaticamente. Se il file corrisponde a un malware noto presente nel database, XProtect **ne impedisce l'esecuzione** e ti avvisa della minaccia.

Apple **aggiorna regolarmente** il database di XProtect con nuove definizioni di malware e questi aggiornamenti vengono scaricati e installati automaticamente sul Mac. In questo modo XProtect è sempre aggiornato sulle minacce note più recenti.

Tuttavia, va notato che **XProtect non è una soluzione antivirus completa**. Verifica solo un elenco specifico di minacce note e non esegue scansioni all'accesso come la maggior parte dei software antivirus.

Puoi ottenere informazioni sull'ultimo aggiornamento di XProtect eseguendo:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect si trova in una posizione protetta da SIP: **/Library/Apple/System/Library/CoreServices/XProtect.bundle** . All'interno del bundle puoi trovare le informazioni utilizzate da XProtect:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: consente al codice con questi cdhash di usare i diritti legacy.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: elenco di plug-in ed estensioni di cui è vietato il caricamento, identificati tramite BundleID e TeamID, oppure con l'indicazione di una versione minima.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: regole Yara per rilevare malware.
- **`XProtect.bundle/Contents/Resources/gk.db`**: database SQLite3 con gli hash delle applicazioni bloccate e dei TeamID.

Si noti che esiste un'altra app in **`/Library/Apple/System/Library/CoreServices/XProtect.app`** correlata a XProtect, che non è coinvolta nel processo Gatekeeper.

> XProtect Remediator: nelle versioni moderne di macOS, Apple distribuisce scanner on-demand (XProtect Remediator) che vengono eseguiti periodicamente tramite launchd per rilevare e rimuovere famiglie di malware. È possibile osservare queste scansioni nei log unificati:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Non Gatekeeper

> [!CAUTION]
> Si noti che Gatekeeper **non viene eseguito ogni volta** che si avvia un'applicazione; solo _**AppleMobileFileIntegrity**_ (AMFI) **verifica le firme del codice eseguibile** quando si avvia un'app già eseguita e verificata da Gatekeeper.

Pertanto, in passato era possibile avviare un'app per memorizzarla nella cache di Gatekeeper, quindi **modificare file non eseguibili dell'applicazione** (come i file asar o NIB di Electron) e, in assenza di altre protezioni, l'applicazione veniva **eseguita** con le aggiunte **malevole** .

Tuttavia, ora ciò non è possibile perché macOS **impedisce di modificare i file** all'interno dei bundle delle applicazioni. Quindi, se si prova l'attacco [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md), si scopre che non è più possibile sfruttarlo: dopo aver avviato l'app per memorizzarla nella cache di Gatekeeper, non si potrà modificare il bundle. E se si cambia, per esempio, il nome della directory Contents in NotCon (come indicato nell'exploit) e poi si esegue il binario principale dell'app per memorizzarlo nella cache di Gatekeeper, si verificherà un errore e l'app non verrà eseguita.

Per un test di dylib hijack su un'app scaricata che dipende dal mantenimento dei percorsi relativi esterni, vedere [eseguibile collegato simbolicamente e App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Elusione di Gatekeeper

Qualsiasi metodo per aggirare Gatekeeper (indurre l'utente a scaricare qualcosa e a eseguirlo quando Gatekeeper dovrebbe impedirlo) è considerato una vulnerabilità di macOS. Di seguito alcuni CVE assegnati a tecniche che in passato consentivano di aggirare Gatekeeper:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

È stato osservato che, se per l'estrazione si usa **Archive Utility** , i file con **percorsi superiori a 886 caratteri** non ricevono l'attributo esteso com.apple.quarantine. Questa situazione consente involontariamente a tali file di **eludere i controlli di sicurezza** di Gatekeeper.<sup>[[5]](#references)</sup>

Per ulteriori informazioni, consultare il [**rapporto originale**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810).<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Quando si crea un'applicazione con **Automator**, le informazioni su ciò che deve essere eseguito si trovano in `application.app/Contents/document.wflow`, non nell'eseguibile. L'eseguibile è solo un binario Automator generico chiamato **Automator Application Stub**.

Pertanto, è possibile fare in modo che `application.app/Contents/MacOS/Automator\ Application\ Stub` **punti tramite un collegamento simbolico a un altro Automator Application Stub presente nel sistema** ed esegua ciò che si trova in `document.wflow` (lo script) **senza attivare Gatekeeper** , perché l'eseguibile effettivo non ha l'attributo esteso quarantine.<sup>[[6]](#references)</sup>

Esempio di percorso previsto: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Per ulteriori informazioni, consultare il [**rapporto originale**](https://ronmasas.com/posts/bypass-macos-gatekeeper).<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

In questo caso di elusione, è stato creato un file zip avviando la compressione da `application.app/Contents` anziché da `application.app`. Pertanto, l'**attributo quarantine** è stato applicato a tutti i **file in `application.app/Contents`** , ma **non a `application.app`**, che era ciò che Gatekeeper controllava, quindi Gatekeeper è stato aggirato perché, quando veniva avviato `application.app`, **non aveva l'attributo quarantine.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Per ulteriori informazioni, consulta il [**rapporto originale**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/).<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Anche se i componenti sono diversi, lo sfruttamento di questa vulnerabilità è molto simile a quello precedente. In questo caso genereremo un archivio Apple Archive da **`application.app/Contents`** , così **`application.app` non avrà l'attributo di quarantena** quando viene decompresso da **Utility Archivio**.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Per ulteriori informazioni, consulta il [**rapporto originale**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/).<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

L'ACL **`writeextattr`** può essere usato per impedire a chiunque di scrivere un attributo in un file:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

Per il meccanismo `com.apple.acl.text`/AppleDouble e la riproduzione completa del sidecar, consulta [Riproduzione dell'elusione della quarantena ACL di AppleDouble](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). La variante ZIP dell'applicazione Gatekeeper usa la sequenza seguente:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Per ulteriori informazioni, consulta il [**rapporto originale**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/).<sup>[[9]](#references)</sup>

Nota che anche AppleArchives avrebbe potuto essere sfruttato in questo modo:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

È stato scoperto che **Google Chrome non impostava l'attributo di quarantena** sui file scaricati a causa di alcuni problemi interni di macOS.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble memorizza gli attributi di un file in un file separato il cui nome inizia con `._`; questo facilita la copia degli attributi dei file **tra computer macOS**. Tuttavia, dopo la decompressione di un file AppleDouble, al file che inizia con `._` **non veniva assegnato l'attributo di quarantena**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Poter creare un file a cui non viene assegnato l'attributo di quarantena, era **possibile aggirare Gatekeeper.** Il trucco consisteva nel **creare un'applicazione file DMG** usando la convenzione di denominazione AppleDouble (facendolo iniziare con `._`) e nel creare un **file visibile come collegamento simbolico a questo file nascosto** senza l'attributo di quarantena.\
Quando il **file DMG viene eseguito**, poiché non ha un attributo di quarantena, **aggira Gatekeeper**.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple ha corretto un errore logico di LaunchServices in macOS Sonoma 14.0 migliorando i controlli. L'avviso pubblico afferma solo che un'app poteva aggirare Gatekeeper, quindi non dedurre un formato specifico del vettore o una catena di sfruttamento dalla sola voce CVE.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Un'elusione di Gatekeeper in macOS 14.4 (rilasciato a marzo 2024), dovuta alla gestione di ZIP malevoli da parte di `libarchive`, consentiva alle app di eludere la valutazione. Aggiorna alla versione 14.4 o successiva, in cui Apple ha risolto il problema.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

Un **flusso di lavoro Quick Action di Automator** incorporato in un'app scaricata poteva essere attivato senza la valutazione di Gatekeeper, perché i flussi di lavoro venivano trattati come dati ed eseguiti dall'helper di Automator al di fuori del normale percorso della richiesta di notarizzazione. Un file `.app` appositamente creato, contenente una Quick Action che esegue uno script shell (ad esempio, all'interno di `Contents/PlugIns/*.workflow/Contents/document.wflow`), poteva quindi essere eseguito immediatamente all'avvio. Apple ha aggiunto un’ulteriore finestra di consenso e corretto il percorso di valutazione in Ventura **13.7**, Sonoma **14.7** e Sequoia **15**.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Errori di propagazione della quarantena nei passaggi di estrazione e copia

Uno studio del 2024 ha rilevato lacune nella propagazione nelle versioni testate di iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z) e 7z Utility (DMG/ZIP/7Z); ha inoltre osservato la perdita dell’attributo durante le copie dall’host al guest con VMware Tools. In seguito, diversi fornitori hanno annunciato delle correzioni: considerate quindi questi nomi come spunti per **nuovi test specifici per versione**, non come un elenco permanente di software vulnerabili. Lo stesso problema relativo ai confini di attendibilità si applica ai flussi di lavoro Unix nativi: `curl`/`scp` non aggiungono la quarantena e gli strumenti da riga di comando `tar`/`unzip` non la ereditano automaticamente da un archivio contenitore.<sup>[[15]](#references)</sup>

Per i test offensivi, confrontate l’archivio contenitore e l’app finale dopo **ogni** passaggio tramite browser, client di posta, archivio, immagine disco, sincronizzazione cloud, cartella condivisa e copia da VM. Un rifiuto esplicito da parte di `spctl` non ripristina un attributo xattr mancante: senza la quarantena, il normale percorso di Gatekeeper al primo avvio potrebbe non richiedere mai tale valutazione.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (da questo [intervento](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Crea una directory contenente un’app.
- Aggiungi uchg all’app.
- Comprimi l’app in un file tar.gz.
- Invia il file tar.gz a una vittima.
- La vittima apre il file tar.gz ed esegue l’app.
- Gatekeeper non controlla l’app.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Impedire l’attributo xattr di quarantena

Se l’attributo xattr di quarantena non viene aggiunto a un bundle ".app", quando lo si esegue **Gatekeeper non verrà attivato**.

Vedi [Trucchi per il file system di macOS](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks) per le tecniche basate su file system, flag, ACL e AppleDouble che possono impedire o eliminare gli attributi estesi.





## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Sicurezza della piattaforma Apple: informazioni sui contenuti di sicurezza di macOS Sonoma 14.4 (include CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: come macOS ora tiene traccia della provenienza delle app](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: informazioni sui contenuti di sicurezza di macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: macOS 15 Sequoia rimuove l’elusione di Gatekeeper tramite clic con il tasto Ctrl su “Apri”](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs: la scoperta di CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990: come aggirare Gatekeeper di macOS](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs individua una vulnerabilità di Safari che consente di aggirare Gatekeeper](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs individua una vulnerabilità di macOS Archive Utility che consente di aggirare Gatekeeper (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Il tallone d’Achille di Gatekeeper: alla scoperta di una vulnerabilità di macOS](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: scoperta di un bypass di Gatekeeper (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Individuazione e segnalazione di un exploit per aggirare Gatekeeper con l’aiuto di Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: aggirare i meccanismi di sicurezza e privacy di macOS — da Gatekeeper a System Integrity Protection (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: informazioni sui contenuti di sicurezza di macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Forum per sviluppatori Apple: testare un prodotto autenticato da notaio](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: bypass di Gatekeeper — alla scoperta delle vulnerabilità di un meccanismo di sicurezza di macOS](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
