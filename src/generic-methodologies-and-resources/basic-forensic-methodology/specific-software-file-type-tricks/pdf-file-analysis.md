# <span class="translation-source-anchor" id="pdf-file-analysis"></span>Analisi dei file PDF

{{#include ../../../banners/hacktricks-training.md}}

**Per ulteriori dettagli, consulta:** [**https://trailofbits.github.io/ctf/forensics/**](https://trailofbits.github.io/ctf/forensics/).<sup>[[1]](#references)</sup>

Il formato PDF è noto per la sua complessità e per il potenziale di occultare dati, il che lo rende un punto focale nelle sfide di digital forensics dei CTF. Combina elementi di testo semplice con oggetti binari, che potrebbero essere compressi o crittografati, e può includere script in linguaggi come JavaScript o Flash. Per comprendere la struttura dei PDF, è possibile consultare il [materiale introduttivo](https://blog.didierstevens.com/2008/04/09/quickpost-about-the-physical-and-logical-structure-of-pdf-files/) di Didier Stevens oppure usare strumenti come un editor di testo o un editor specifico per PDF, come Origami.

Per esaminare o manipolare i PDF in modo approfondito, sono disponibili strumenti come [qpdf](https://github.com/qpdf/qpdf) e [Origami](https://github.com/mobmewireless/origami-pdf). I dati nascosti nei PDF possono essere occultati in:

- Livelli invisibili
- Formato di metadati XMP di Adobe
- Generazioni incrementali
- Testo dello stesso colore dello sfondo
- Testo dietro le immagini o immagini sovrapposte
- Commenti non visualizzati

Per analizzare PDF personalizzati, è possibile usare librerie Python come [PeepDF](https://github.com/jesparza/peepdf) per creare script di analisi su misura. Inoltre, il potenziale dei PDF per l'archiviazione di dati nascosti è talmente vasto che risorse come la guida dell'NSA sui rischi dei PDF e le relative contromisure, sebbene non sia più disponibile nella sua posizione originale, offrono ancora spunti preziosi. Una [copia della guida](http://www.itsecure.hu/library/file/Biztons%C3%A1gi%20%C3%BAtmutat%C3%B3k/Alkalmaz%C3%A1sok/Hidden%20Data%20and%20Metadata%20in%20Adobe%20PDF%20Files.pdf) e una raccolta di [trucchi sul formato PDF](https://github.com/corkami/docs/blob/master/PDF/PDF.md) di Ange Albertini possono offrire ulteriori approfondimenti sull'argomento.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="common-malicious-constructs"></span>Costrutti malevoli comuni

Gli aggressori spesso abusano di oggetti e azioni PDF specifici che vengono eseguiti automaticamente all'apertura del documento o quando vi si interagisce. Parole chiave da cercare:

* **/OpenAction, /AA** – azioni automatiche eseguite all'apertura o in occasione di eventi specifici.
* **/JS, /JavaScript** – JavaScript incorporato (spesso offuscato o suddiviso tra più oggetti).
* **/Launch, /SubmitForm, /URI, /GoToE** – avvio di processi esterni o URL.
* **/RichMedia, /Flash, /3D** – oggetti multimediali che possono nascondere payload.
* **/EmbeddedFile /Filespec** – allegati di file (EXE, DLL, OLE, ecc.).
* **/ObjStm, /XFA, /AcroForm** – flussi di oggetti o moduli spesso usati impropriamente per nascondere shellcode.
* **Aggiornamenti incrementali** – più marcatori %%EOF o un offset **/Prev** molto elevato possono indicare dati aggiunti dopo la firma per eludere l’antivirus.

Quando uno qualsiasi dei token precedenti compare insieme a stringhe sospette (powershell, cmd.exe, calc.exe, base64 ecc.), il PDF merita un’analisi più approfondita.

---

## <span class="translation-source-anchor" id="static-analysis-cheat-sheet"></span>Promemoria per l’analisi statica

Gli esempi seguenti usano le interfacce a riga di comando documentate di `pdf-parser.py`, qpdf e pdfcpu.<sup>[[7]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
# Fast triage – keyword statistics
pdfid.py suspicious.pdf

# Deep dive – pass supported streams through their declared filters
pdf-parser.py -f suspicious.pdf
pdf-parser.py -a suspicious.pdf                # automatic report

# Search for JavaScript and pretty-print it
pdf-parser.py -search "/JS" -raw suspicious.pdf | js-beautify -

# Dump embedded files
peepdf "open suspicious.pdf" "objects embeddedfile" "extract 15 16 17" -o dumps/

# Remove passwords / encryptions before processing with other tools
qpdf --password='secret' --decrypt suspicious.pdf clean.pdf

# Lint the file with a Go verifier (checks structure violations)
pdfcpu validate -mode strict clean.pdf
```

La pixelizzazione di un’immagine all’interno di un PDF non rimuove i pixel sottostanti. Se un documento leggibile sembra nascondere in questo modo una credenziale, estrai l’immagine incorporata per un’ispezione offline autorizzata; il risultato dipende dall’immagine e da un riferimento adeguato, e il recupero visivo non è garantito. Una password recuperata deve comunque essere verificata separatamente con l’account i cui privilegi sono rilevanti. Non includere l’estrazione di PDF o il recupero di immagini in una scansione di routine per l’enumerazione degli host.

Altri progetti utili (attivamente mantenuti nel 2023-2025):
* **pdfcpu** – libreria/interfaccia a riga di comando Go in grado di convalidare, decrittare, estrarre, ottimizzare e manipolare PDF.<sup>[[9]](#references)</sup>
* **pdf-inspector** – visualizzatore basato su browser che rappresenta graficamente il grafo degli oggetti e i flussi.
* **PyMuPDF** – binding Python programmabili per esaminare PDF e renderizzare le pagine come immagini raster. Considera il parser e il renderer superfici d’attacco costituite da file non attendibili ed eseguili in un ambiente di analisi adeguatamente isolato.<sup>[[8]](#references)</sup>

---

## <span class="translation-source-anchor" id="recent-attack-techniques-2023-2025"></span>Tecniche d’attacco recenti (2023-2025)

* **Polyglot MalDoc in PDF (2023)** – JPCERT/CC ha segnalato una tecnica che aggiunge a un PDF un file MHT creato con Word e contenente macro VBA, mantenendo la firma magica PDF e consentendo al contempo l’apertura in Word. Gli strumenti di analisi dedicati ai PDF, le sandbox o gli antivirus potrebbero non rilevare la macro, perché il comportamento dannoso si verifica quando il file viene aperto con Word; cerca il marcatore `<w:WordDocument>` insieme ad altri indicatori MHT.<sup>[[2]](#references)</sup>
* **Attacchi Shadow ai PDF firmati** – gli aggressori possono inserire contenuti nascosti in un PDF prima che venga firmato, quindi aggiungere un aggiornamento incrementale che modifica i riferimenti al catalogo o agli oggetti, in modo che i visualizzatori mostrino il contenuto nascosto mentre la firma originale rimane valida. La tecnica può eludere i visualizzatori che classificano come innocui aggiornamenti di questo tipo.<sup>[[6]](#references)</sup>
* **Use-after-free – CVE-2024-30284 (Acrobat/Reader)** – Adobe classifica questa vulnerabilità critica come un use-after-free che può portare all’esecuzione di codice arbitrario; APSB24-29 è stato pubblicato il 14 maggio 2024.<sup>[[3]](#references)</sup>

---

## <span class="translation-source-anchor" id="yara-quick-rule-template"></span>Modello rapido di regola YARA

```yara
rule Suspicious_PDF_AutoExec {
    meta:
        description = "Generic detection of PDFs with auto-exec actions and JS"
        author      = "HackTricks"
        last_update = "2025-07-20"
    strings:
        $pdf_magic = { 25 50 44 46 }          // %PDF
        $aa        = "/AA" ascii nocase
        $openact   = "/OpenAction" ascii nocase
        $js        = "/JS" ascii nocase
    condition:
        $pdf_magic at 0 and ( all of ($aa, $openact) or ($openact and $js) )
}
```

---

## <span class="translation-source-anchor" id="defensive-tips"></span>Consigli di difesa

1. **Applica rapidamente le patch** – mantieni Acrobat/Reader sul canale Continuous più recente; la maggior parte delle catene RCE osservate in circolazione sfrutta vulnerabilità n-day corrette mesi prima.
2. **Rimuovi i contenuti attivi al gateway** – usa un sanitizzatore progettato appositamente e controllato da criteri, oppure un prodotto CDR che rimuova esplicitamente JavaScript, file incorporati, azioni di avvio, moduli e contenuti multimediali. `qpdf --qdf` rende più semplice esaminare gli oggetti PDF, mentre pdfcpu offre funzioni di convalida e manipolazione; nessuno dei due comandi, da solo, dimostra che i contenuti attivi siano stati rimossi.<sup>[[9]](#references)[[10]](#references)</sup>
3. **Disarmo e ricostruzione dei contenuti (CDR)** – converti i PDF in immagini (o PDF/A) su un host sandbox per preservare la fedeltà visiva eliminando gli oggetti attivi.
4. **Bloccare le funzionalità usate raramente** – le impostazioni aziendali «Sicurezza avanzata» di Reader consentono di disabilitare JavaScript, i contenuti multimediali e il rendering 3D.
5. **Formazione degli utenti** – il social engineering (esche sotto forma di fatture e curriculum) resta il vettore iniziale; insegnate ai dipendenti a inoltrare gli allegati sospetti al team di risposta agli incidenti.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Guida pratica al CTF di informatica forense](https://trailofbits.github.io/ctf/forensics/)
- [2] [MalDoc in PDF – elusione del rilevamento incorporando un file Word dannoso in un PDF](https://blogs.jpcert.or.jp/en/2023/08/maldocinpdf.html)
- [3] [Bollettino di sicurezza Adobe – Aggiornamento di sicurezza disponibile per Adobe Acrobat e Reader (APSB24-29)](https://helpx.adobe.com/security/products/acrobat/apsb24-29.html)
- [4] [itsecure.hu - copia della guida](http://www.itsecure.hu/library/file/Biztons%C3%A1gi%20%C3%BAtmutat%C3%B3k/Alkalmaz%C3%A1sok/Hidden%20Data%20and%20Metadata%20in%20Adobe%20PDF%20Files.pdf)
- [5] [corkami/docs - trucchi sul formato PDF](https://github.com/corkami/docs/blob/master/PDF/PDF.md)
- [6] [Attacchi Shadow: nascondere e sostituire contenuti nei PDF firmati](https://www.pdf-insecurity.org/download/Shadow_Attacks__Hiding_and_Replacing_Content_in_Signed_PDFs.pdf)
- [7] [DidierStevensSuite: pdf-parser.py](https://github.com/DidierStevens/DidierStevensSuite/blob/master/pdf-parser.py)
- [8] [Tutorial su PyMuPDF](https://pymupdf.readthedocs.io/en/latest/tutorial.html)
- [9] [pdfcpu](https://github.com/pdfcpu/pdfcpu)
- [10] [Opzioni della riga di comando di qpdf](https://qpdf.readthedocs.io/en/stable/cli.html)

{{#include ../../../banners/hacktricks-training.md}}
