# <span class="translation-source-anchor" id="archive-extraction-path-traversal-zip-slip"></span>Attraversamento dei percorsi durante l’estrazione di archivi («Zip-Slip»)

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Molti formati di archivio (ZIP, RAR, TAR, 7-ZIP e così via) consentono a ogni elemento di avere un proprio **percorso interno**. Quando un’utilità di estrazione rispetta ciecamente quel percorso, un nome file appositamente creato che contiene `..` o un **percorso assoluto** (ad es. `C:\Windows\System32\`) verrà scritto al di fuori della directory scelta dall’utente.  
Questa classe di vulnerabilità è ampiamente nota come *Zip-Slip* o **attraversamento dei percorsi durante l’estrazione di archivi**.<sup>[[6]](#references)</sup>

Le conseguenze vanno dalla sovrascrittura di file arbitrari all’esecuzione diretta di **codice da remoto (RCE)** , depositando un payload in una posizione di **esecuzione automatica** , come la cartella *Startup* di Windows.

## <span class="translation-source-anchor" id="root-cause"></span>Causa principale

1. L’attaccante crea un archivio in cui una o più intestazioni di file contengono:
   * Sequenze di attraversamento dei percorsi relativi (`..\..\..\Users\\victim\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\payload.exe`)
   * Percorsi assoluti (`C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\payload.exe`)
   * Oppure **link simbolici** appositamente creati che puntano al di fuori della directory di destinazione (comuni negli archivi ZIP/TAR su *nix*). 
2. La vittima estrae l’archivio con uno strumento vulnerabile che si fida del percorso incorporato (o segue i link simbolici), invece di sanificarlo o di forzare l’estrazione all’interno della directory scelta.
3. Il file viene scritto nella posizione controllata dall’attaccante ed eseguito/caricato la volta successiva che il sistema o l’utente accede a quel percorso.

### <span class="translation-source-anchor" id="net-pathcombine--ziparchive-traversal"></span>Attraversamento dei percorsi con `Path.Combine` e `ZipArchive` in .NET

Un comune anti-pattern in .NET consiste nel combinare la destinazione prevista con **ZipArchiveEntry.FullName** controllato dall’utente `ZipArchiveEntry.FullName` ed eseguire l’estrazione senza normalizzare il percorso:<sup>[[4]](#references)[[8]](#references)</sup>

```csharp
using (var zip = ZipFile.OpenRead(zipPath))
{
    foreach (var entry in zip.Entries)
    {
        var dest = Path.Combine(@"C:\samples\queue\", entry.FullName); // drops base if FullName is absolute
        entry.ExtractToFile(dest);
    }
}
```

- Se `entry.FullName` inizia con `..\\`, consente di risalire la gerarchia; se è un **percorso assoluto** , la componente a sinistra viene scartata del tutto, consentendo la **scrittura di file arbitrari** con l’identità che esegue l’estrazione.
- Archivio proof of concept per scrivere in una directory `app` adiacente, sorvegliata da uno scanner pianificato:

```python
import zipfile
with zipfile.ZipFile("slip.zip", "w") as z:
    z.writestr("../app/0xdf.txt", "ABCD")
```

Il deposito di questo ZIP nella casella di posta monitorata crea il file `C:\samples\app\0xdf.txt`, dimostrando l’attraversamento al di fuori di `C:\samples\queue\` e consentendo ulteriori tecniche (ad es. il dirottamento di DLL).

### <span class="translation-source-anchor" id="user-controlled-extraction-root"></span>Radice di estrazione controllata dall’utente

Verifica anche la **directory passata all’estrattore**, non solo i nomi dei membri dell’archivio. Un’applicazione può ricavare tale directory da un titolo, dal nome di un progetto o da un altro campo della richiesta. Un valore come `../../../../app/module` può spostare la radice di estrazione al di fuori dell’area di caricamento prima ancora che l’estrattore elabori i membri. In tal caso, anche un archivio contenente solo il nome di file sicuro `api.py` può sovrascrivere il codice dell’applicazione.<sup>[[14]](#references)[[15]](#references)</sup>

```python
# Vulnerable pattern: the ZIP entries themselves need no ../ components.
extract_root = os.path.join(site_root, "public", "files", user_title)
archive.extractall(extract_root)
```

Questo è un confine di contenimento distinto dal classico Zip-Slip. Convalida sia la radice di estrazione risolta sia il percorso risolto di ogni membro. Il controllo della radice può basarsi sui componenti del percorso anziché su un prefisso di stringa:<sup>[[14]](#references)</sup>

```python
base = Path(site_root, "public", "files").resolve()
dest = (base / user_title).resolve()
if not dest.is_relative_to(base):
    raise ValueError("extraction root escapes its base")
```

Per eseguire un test sicuro, carica un archivio valido contenente un singolo file canary e inserisci sequenze di traversal in ogni campo che può selezionare la directory di estrazione. Monitora sia la directory prevista sia un percorso esterno usa e getta. Se la destinazione può raggiungere un modulo importato, sovrascriverlo può consentire l’esecuzione di codice quando i worker si ricaricano; un errore HTTP 500 o una connessione reimpostata durante il ricaricamento non dimostra che la scrittura non sia riuscita.<sup>[[14]](#references)[[15]](#references)</sup> Vedi anche la più ampia [metodologia di test del caricamento di file](../pentesting-web/file-upload/).

## <span class="translation-source-anchor" id="advanced-archive-breakout-primitives"></span>Tecniche avanzate di evasione dei limiti di un archivio

Considera l’estrazione come una sequenza di modifiche al filesystem, non come controlli indipendenti sui nomi dei file. Una voce sicura al momento dell’analisi può diventare pericolosa dopo che un membro precedente crea o sostituisce un collegamento; lo stesso problema si presenta quando un estrattore memorizza nella cache una directory come sicura e in seguito ne cambia il tipo.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="link-pivots-and-entry-collisions"></span>Pivot dei collegamenti e collisioni tra voci

* **Scrittura attraverso un collegamento simbolico**: crea `pivot -> /tmp`, quindi estrai un membro regolare come `pivot/PWNED.txt`. Se l’estrattore segue il primo membro mentre materializza il secondo, la scrittura fuoriesce dalla directory senza che nel secondo nome sia presente `..`.
* **Collisione directory-cache/TOCTOU**: inserisci la directory `d/sub/`, sostituisci `d/sub` con un collegamento simbolico a `/tmp`, quindi inserisci `d/sub/PWNED.txt`. Questo attacca gli estrattori che convalidano o memorizzano nella cache la directory una sola volta e non la ricontrollano prima della scrittura finale.
* **Lettura/sovrascrittura tramite hard link**: TAR e RAR possono rappresentare hard link. Un hard link a un file host esistente può esporne i contenuti se un componente successivo serve il nome estratto; una voce regolare in conflitto può invece sovrascrivere l’inode collegato. Ciò è limitato dalle regole relative allo stesso filesystem e ai permessi del sistema operativo per gli hard link.
* **Pivot preesistente o tra archivi**: riprova con una destinazione non vuota. Un archivio può inserire un collegamento e un’estrazione successiva può scrivere attraverso di esso, anche se ciascun archivio supera un controllo senza stato del nome nell’intestazione.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="filesystem-equivalence-collisions"></span>Collisioni dovute alle equivalenze del filesystem

Confronta i nomi secondo la semantica del filesystem che li riceverà. Tra i casi differenziali utili ci sono `LINK` rispetto a `link` nei filesystem senza distinzione tra maiuscole e minuscole, le grafie Unicode NFC rispetto a NFD, i nomi equivalenti per compatibilità come `ﬁle` rispetto a `file`, i membri duplicati che trasformano un percorso da directory a collegamento simbolico, e le barre inverse interpretate come separatori solo in Windows. Verifica anche i nomi contenenti ADS su NTFS. Questi casi possono indurre il validatore a vedere due percorsi mentre il filesystem ne risolve uno solo.<sup>[[5]](#references)[[11]](#references)</sup>

Un corpus compatto dovrebbe quindi verificare combinazioni ordinate di **directory → collegamento simbolico → elemento figlio**, **collegamento simbolico → file regolare in conflitto**, **hard link → file regolare in conflitto**, uso misto di `/` e `\`, nomi assoluti/con radice e wrapper compressi come `.tar.gz`. Esegui il test solo in una VM o un container usa e getta e monitora sia la destinazione sia il percorso esterno previsto per il file canary.<sup>[[11]](#references)</sup>

Le ambiguità strutturali specifiche di ZIP possono far sì che un pre-scan e l’estrattore effettivo rilevino nomi o alberi di voci diversi. Vedi [Confusione tra parser dell’intestazione locale e della directory centrale](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md#local-header-vs-central-directory-parser-confusion) invece di fidarti dell’output di una sola libreria ZIP.

## <span class="translation-source-anchor" id="real-world-example--winrar--712-cve-2025-8088"></span>Esempio reale – WinRAR ≤ 7.12 (CVE-2025-8088)

WinRAR per Windows e i suoi componenti RAR/UnRAR per Windows non convalidavano i nomi dei file durante l’estrazione. La vulnerabilità sfruttava i flussi di dati alternativi (ADS) di NTFS per aggirare il percorso di estrazione selezionato e scrivere file in posizioni non previste.<sup>[[5]](#references)</sup>
Un archivio RAR dannoso contenente una voce come:

```text
..\..\..\Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.lnk
```

finirebbe **fuori** dalla directory di output selezionata e nella cartella *Avvio* dell’utente. ESET ha osservato file LNK malevoli estratti lì ed eseguiti all’accesso dell’utente, garantendo persistenza e una via per ottenere RCE.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="crafting-a-poc-archive-linuxmac"></span>Creazione di un archivio PoC (Linux/Mac)

Poiché CVE-2025-8088 sfrutta un percorso di traversal nel nome di un ADS, usa un generatore appositamente realizzato per creare il RAR, quindi prova l’estrazione soltanto in un laboratorio isolato con una versione vulnerabile di WinRAR.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="observed-exploitation-in-the-wild"></span>Sfruttamento osservato in natura

ESET ha segnalato campagne di spear phishing di RomCom (Storm-0978/UNC2596) che allegavano archivi RAR che sfruttavano CVE-2025-8088 per distribuire backdoor personalizzate e agevolare operazioni ransomware.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="newer-cases-20242026"></span>Casi più recenti (2024–2026)

### <span class="translation-source-anchor" id="7-zip-zip-symlink-traversal--rce-cve-2025-11001--zdi-25-949"></span>Traversal di symlink ZIP di 7-Zip → RCE (CVE-2025-11001 / ZDI-25-949)
* **Bug**: durante l’estrazione, le voci ZIP che erano **collegamenti simbolici** venivano dereferenziate, consentendo agli aggressori di uscire dalla directory di destinazione e sovrascrivere percorsi arbitrari. L’interazione richiesta all’utente consiste solo nell’*aprire/estrarre* l’archivio.<sup>[[1]](#references)</sup>
* **Versioni interessate**: le versioni di 7-Zip precedenti alla **25.00**. Il difetto nella gestione dei collegamenti simbolici è stato corretto nella **25.00** (luglio 2025) e nelle versioni successive.<sup>[[1]](#references)[[10]](#references)</sup>
* **Percorso d’impatto**: sovrascrivere `Start Menu/Programs/Startup` o percorsi eseguiti dai servizi → il codice viene eseguito al successivo accesso o riavvio del servizio.
* **Fixture rapida per la gestione dei symlink (Linux)**:
  ```bash
  mkdir -p /tmp/archive-slip-test /tmp/archive-slip-outside
  ln -s /tmp/archive-slip-outside /tmp/archive-slip-test/evil
  cd /tmp/archive-slip-test
  zip -y exploit.zip evil   # -y preserves symlinks
  7z x exploit.zip -o/tmp/archive-slip-target
  ```
  Questo archivio contiene una voce symlink che punta al di fuori della directory di estrazione; usa una destinazione sacrificabile e verifica che l’estrattore non segua il collegamento. Per verificare anche la scrittura attraverso il collegamento, serve inoltre una voce di file regolare al suo interno.

### <span class="translation-source-anchor" id="go-mholtarchiver-unarchive-symlink-collision-cve-2025-3445"></span>Go mholt/archiver `Unarchive()` collisione di symlink (CVE-2025-3445)
* **Bug**: `archiver.Unarchive()` può estrarre un symlink ZIP e poi dereferenziarlo quando un successivo elemento regolare ha lo stesso nome, trasformando una scrittura apparentemente interna alla radice in una scrittura al di fuori di essa.<sup>[[2]](#references)</sup>
* **Versioni interessate**: `github.com/mholt/archiver` ≤ 3.5.1 (il progetto è ora deprecato).<sup>[[2]](#references)</sup>
* **Correzione**: passa a `mholt/archives` ≥ 0.1.0 oppure rifiuta i collegamenti e risolvi nuovamente ogni destinazione subito prima di aprirla.<sup>[[2]](#references)</sup>
* **Generatore minimo di collisioni** (poi chiama `archiver.Unarchive("exploit.zip", "/tmp/safe")`):<sup>[[2]](#references)</sup>
  ```python
  import zipfile

  with zipfile.ZipFile("exploit.zip", "w") as z:
      link = zipfile.ZipInfo("./x")
      link.create_system = 3
      link.external_attr = 0o120777 << 16
      z.writestr(link, "../../../tmp/PWNED")
      z.writestr("./x", b"owned\n")
  ```

### <span class="translation-source-anchor" id="cpython-filtered-tar-extraction-bypass-cve-2026-11940"></span>Elusione dei filtri per l’estrazione TAR di CPython (CVE-2026-11940)

Anche `tarfile.extractall(filter="data")` e `filter="tar"` sono stati vulnerabili a elusioni basate sull’ordine dei collegamenti. In questo caso, un hardlink faceva riferimento a un symlink archiviato in un percorso più profondo; l’estrazione di ripiego convalidava il symlink relativo in quella posizione profonda, ma lo ricreava nella posizione meno profonda dell’hardlink, dove lo stesso target relativo portava all’esterno. È un test generale utile: fai in modo che la convalida e la materializzazione non concordino sulla directory di base o sul tipo finale dell’elemento.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="node-tar-hardlink-target-escape-through-a-symlink-chain-ghsa-83g3-92jg-28cx"></span>Node `tar`: evasione del target di un hardlink attraverso una catena di symlink (GHSA-83g3-92jg-28cx)

Il metodo `tar.extract()` del pacchetto Node.js `tar` accettava un hardlink il cui target sembrava contenuto secondo il percorso lessicale, ma che, attraverso due symlink precedenti, si risolveva al di fuori della radice di estrazione. L’attacco funziona con le opzioni di estrazione predefinite: i controlli sulle directory genitrici della destinazione coprivano il nome dell’hardlink interno alla radice, mentre il target dell’hardlink veniva passato al filesystem senza risolvere l’intera catena per verificarne il contenimento. È interessato `tar` ≤ 7.5.7; la versione 7.5.8 corregge il problema.<sup>[[13]](#references)</sup>

Il test fixture importante è la **relazione ordinata** tra i membri, non questi nomi letterali:<sup>[[13]](#references)</sup>

```text
a/b/c/up     -> ../..                          (symlink)
a/b/escape   -> c/up/../..                     (symlink)
exfil        => a/b/escape/<path-from-parent>  (hardlink)
```

Se l’estrazione riesce, `exfil` rimane visibilmente nell’albero di output, ma condivide un inode con il file esterno selezionato; leggerlo espone quel file e scriverci modifica l’originale. Questo bypass mostra perché non è sufficiente controllare solo il percorso finale, rimuovere i prefissi assoluti o bloccare `..` nell’intestazione dell’hard link: convalidare i target dei link dopo aver applicato tutto lo stato del filesystem estratto in precedenza.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="detection-tips"></span>Suggerimenti per il rilevamento

* **Ispezione statica** – Elencare sia i nomi dei membri sia i target dei link. Segnalare `../`, `..\\`, percorsi assoluti o radicati, link simbolici, hard link, file speciali, nomi duplicati, cambi di tipo e collisioni tra nomi equivalenti per maiuscole/minuscole o Unicode. Durante la revisione, mantenere l’ordine delle voci, perché lo sfruttamento potrebbe dipendere da membri precedenti.<sup>[[11]](#references)</sup>

  ```bash
  bsdtar -tvf suspect.tar       # ordered TAR members, types and link targets
  7z l -slt suspect.7z          # technical metadata, one field per line
  zipinfo -v suspect.zip        # ZIP central-directory metadata and offsets
  ```

* **Canonicalizzazione** – Assicurarsi che la directory genitore risolta e il basename finale rimangano all’interno della destinazione risolta (confrontare i componenti del percorso, non un semplice prefisso di stringa). Ripetere il controllo dopo ogni membro precedente; un test una tantum `realpath(join(dest, name))` è vulnerabile alla sostituzione dei link e potrebbe non riuscire per una destinazione finale non ancora creata.<sup>[[3]](#references)[[11]](#references)</sup>
* **Estrazione in sandbox** – Decomprimere in una directory nuova e sacrificabile usando un estrattore con controlli su percorsi e link simbolici (ad esempio, i controlli di sicurezza predefiniti di bsdtar o 7-Zip ≥ 25.00), quindi verificare che l’albero risultante non contenga link verso l’esterno. L’isolamento deve impedire che una fuga già innescata raggiunga i percorsi dell’host.<sup>[[1]](#references)[[9]](#references)</sup>
* **Attenzione alle letture successive** – Un link simbolico o hard link che permane può diventare un vettore per leggere file arbitrari quando in seguito un visualizzatore di anteprime, una CDN, un browser di file o una pipeline di pacchettizzazione apre o serve il nome estratto, anche se l’estrazione stessa non ha creato file all’esterno.<sup>[[11]](#references)</sup>
* **Monitoraggio degli endpoint** – Generare un avviso in caso di nuovi eseguibili scritti in posizioni `Startup`/`Run`/`cron` poco dopo l’apertura di un archivio con WinRAR/7-Zip/ecc.

## <span class="translation-source-anchor" id="mitigation--hardening"></span>Mitigazione e rafforzamento della sicurezza

1. **Aggiornare l’estrattore** – WinRAR 7.13+, 7-Zip 25.00+ e Node `tar` 7.5.8+ includono correzioni per i problemi citati relativi a percorsi, link simbolici e target dei link.<sup>[[1]](#references)[[5]](#references)[[13]](#references)</sup>
2. Quando possibile, estrarre gli archivi usando “**Non estrarre i percorsi**” / “**Ignora i percorsi**”. Per input non attendibili, rifiutare link simbolici, hard link, dispositivi e FIFO, a meno che l’applicazione non ne abbia esplicitamente bisogno.<sup>[[9]](#references)[[11]](#references)</sup>
3. Estrarre in una **nuova directory vuota**. Non unire membri non attendibili a un albero contenente percorsi sostituibili da un aggressore e non riutilizzare una directory predisposta da un archivio precedente.<sup>[[11]](#references)</sup>
4. Su Unix, ridurre i privilegi e isolare la destinazione in un **chroot/namespace di mount**; su Windows, usare **AppContainer** o una sandbox. Una scansione successiva all’estrazione non è sufficiente, perché la scrittura che fuoriesce dalla destinazione avviene prima della scansione.<sup>[[11]](#references)</sup>
5. Nel codice personalizzato, applicare le regole del sistema operativo di destinazione per separatori, maiuscole/minuscole e Unicode, e convalidare sia il membro sia il target del link. Risolvere e aprire la destinazione senza seguire i link; non separare un controllo di contenimento da una successiva operazione di creazione/sostituzione. Il validatore deve usare la stessa identica base e la stessa semantica di emulazione dei link del percorso di scrittura.<sup>[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="additional-affected--historical-cases"></span>Altri casi interessati / storici

* 2018 – Avviso su larga scala *Zip-Slip* di Snyk, che interessava molte librerie Java/Go/JS.<sup>[[6]](#references)</sup>
* 2025 – Traversal durante l’estrazione TAR negli slug di HashiCorp `go-slug` (CVE-2025-0377), corretto nella versione v0.16.3.<sup>[[7]](#references)</sup>
* Qualsiasi logica di estrazione personalizzata che convalida le stringhe dell’intestazione, ma non le destinazioni dei collegamenti e il percorso finale nel file system usato per ogni scrittura.<sup>[[11]](#references)[[12]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Trend Micro ZDI-25-949 – attraversamento di ZIP tramite link simbolici in 7-Zip (CVE-2025-11001)](https://www.zerodayinitiative.com/advisories/ZDI-25-949/)
- [2] [Ricerca JFrog – Zip Slip in mholt/archiver (CVE-2025-3445)](https://research.jfrog.com/vulnerabilities/archiver-zip-slip/)
- [3] [Meziantou – Prevenire Zip Slip in .NET](https://www.meziantou.net/prevent-zip-slip-in-dotnet.htm)
- [4] [0xdf – catena HTB Bruno: ZipSlip → dirottamento DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [5] [Ricerca ESET – Aggiornate subito gli strumenti WinRAR: RomCom e altri sfruttano una vulnerabilità zero-day (CVE-2025-8088)](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [6] [Snyk – Divulgazione pubblica di una vulnerabilità critica di sovrascrittura arbitraria di file: Zip Slip](https://snyk.io/blog/zip-slip-vulnerability/)
- [7] [HashiCorp – HCSEC-2025-01: go-slug vulnerabile all’attacco Zip Slip (CVE-2025-0377)](https://discuss.hashicorp.com/t/hcsec-2025-01-hashicorp-go-slug-vulnerable-to-zip-slip-attack/72719)
- [8] [Microsoft Learn – Metodo Path.Combine](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine?view=net-7.0)
- [9] [libarchive – opzioni di estrazione sicura di bsdtar](https://github.com/libarchive/libarchive/blob/master/tar/bsdtar.c)
- [10] [NHS England Digital – Segnalato un exploit proof-of-concept per CVE-2025-11001 in 7-Zip](https://digital.nhs.uk/cyber-alerts/2025/cc-4719)
- [11] [Joshua Rogers – Divertirsi con zip-slip, tar-slip, link simbolici, hard link, collisioni e altro](https://joshua.hu/tarslip-zipslip-symlink-hardlink-generator)
- [12] [Python Security Announce – Bypass del filtro di estrazione di tarfile per CVE-2026-11940](https://mail.python.org/archives/list/security-announce@python.org/thread/LD6QIISNQFQYOIEPJNEUIPV7S3V76FZH/)
- [13] [Avviso di sicurezza GitHub – fuga dalla destinazione di un hard link tramite una catena di link simbolici in node-tar](https://github.com/isaacs/node-tar/security/advisories/GHSA-83g3-92jg-28cx)
- [14] [PoC CVE di Rhino Security Labs – directory radice di estrazione SCORM controllata dall’utente](https://raw.githubusercontent.com/RhinoSecurityLabs/CVEs/master/CVE-2026-39405/README.md)
- [15] [Rhino Security Labs – Diverse vulnerabilità in Frappe LMS che consentono l’esecuzione di codice da remoto](https://rhinosecuritylabs.com/research/multiple-vulnerabilities-in-frappe-lms-leading-to-remote-code-execution/)
{{#include ../banners/hacktricks-training.md}}
