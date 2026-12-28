# <span class="translation-source-anchor" id="office-file-analysis"></span>Analisi dei file Office

{{#include ../../../banners/hacktricks-training.md}}

Per ulteriori informazioni, consulta [https://trailofbits.github.io/ctf/forensics/](https://trailofbits.github.io/ctf/forensics/). Ecco un riepilogo:<sup>[[2]](#references)</sup>

I documenti Microsoft Office si presentano comunemente in formati legacy come RTF e DOC, XLS e PPT basati su OLE/CFBF, oppure nei più recenti formati **Office Open XML (OOXML)** , come DOCX, XLSX e PPTX. I documenti Office possono contenere contenuti attivi, come le macro, che li rendono vettori comuni per phishing e malware. I file OOXML sono archivi ZIP: è possibile esaminarne la gerarchia di file e i contenuti XML decomprimendoli.<sup>[[1]](#references)[[2]](#references)</sup>

Per esplorare le strutture dei file OOXML, vengono forniti il comando per decomprimere un documento e la struttura risultante. Sono state documentate tecniche per nascondere dati in questi file, a dimostrazione della continua innovazione nel nascondere dati nelle sfide CTF.<sup>[[2]](#references)</sup>

Per l'analisi, **oletools** e **OfficeDissector** offrono set completi di strumenti per esaminare sia i documenti OLE sia quelli OOXML. Questi strumenti aiutano a identificare e analizzare le macro incorporate, che spesso fungono da vettori per la distribuzione di malware, scaricando ed eseguendo in genere ulteriori payload dannosi. L'analisi delle macro VBA può essere eseguita senza Microsoft Office utilizzando LibreOffice, che consente il debug con punti di interruzione e variabili di controllo.<sup>[[2]](#references)</sup>

L'installazione e l'utilizzo di **oletools** sono semplici; sono forniti i comandi per l'installazione tramite pip e l'estrazione delle macro dai documenti. In Word, le macro automatiche includono `AutoExec` e `AutoOpen`, mentre `Document_Open` è una procedura di apertura.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
sudo pip3 install -U oletools
olevba -c /path/to/document #Extract macros
```

## <span class="translation-source-anchor" id="vba-macro-analysis-junk-code-and-userforms"></span>Analisi delle macro VBA: codice spazzatura e UserForm

## <span class="translation-source-anchor" id="junk-code"></span>Codice spazzatura

Le macro possono contenere **codice irraggiungibile o irrilevante** concepito per rallentare l'analisi. Individua le condizioni costanti e ricostruisci il comportamento raggiungibile prima di perdere tempo ad analizzare un ramo. L'esempio seguente usa una condizione `If` che non può mai essere vera per nascondere codice spazzatura.

![Una macro Word contenente un ramo condizionale irraggiungibile con codice spazzatura](<../../../images/image (369).png>)

## <span class="translation-source-anchor" id="macro-forms"></span>Maschere delle macro

Le UserForm VBA possono memorizzare dati in controlli come le caselle di testo. Poiché maschere, frame e pagine possono esporre ciascuno una raccolta `Controls`, gli analisti dovrebbero enumerare l'intera gerarchia dei controlli invece di affidarsi solo a ciò che mostra la maschera. L'esempio seguente memorizza dati nascosti in caselle di testo sovrapposte.<sup>[[6]](#references)</sup>

Durante l'analisi dinamica, la funzione `GetObject` di VBA può recuperare un oggetto Automation da un file o collegarsi a un server Automation già in esecuzione. Le macro possono usare l'accesso a tale oggetto per raggiungere dati non evidenti nel documento visibile; esamina sia l'oggetto restituito sia la gerarchia dei controlli della UserForm.<sup>[[7]](#references)</sup>

![Una UserForm di una macro con dati nascosti in caselle di testo sovrapposte](<../../../images/image (344).png>)

Per i documenti Office protetti da password, consulta il [flusso di lavoro di recupero offline basato sulla grammatica](../../../generic-hacking/brute-force.md#grammar-driven-combinator-attacks-encrypted-office-example).

---

Per i file RFA di Revit che usano OLE/CFBF, consulta [ricalcolo ECC, gzip controllato e sfruttamento del deserializzatore](../../../binary-exploitation/revit-rfa-ole-compound-file-exploitation.md); questo flusso di lavoro per lo sfruttamento del parser è distinto dall'analisi preliminare dei documenti Office.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione sui file composti OLE (CFBF)](https://learn.microsoft.com/en-us/windows/win32/stg/istorage-compound-file-implementation)
- [2] [Guida pratica al CTF di informatica forense](https://trailofbits.github.io/ctf/forensics/)
- [3] [Documentazione di olevba (GitHub)](https://github.com/decalage2/oletools/wiki/olevba)
- [4] [Macro automatiche (Microsoft Learn)](https://learn.microsoft.com/en-us/office/vba/word/concepts/customizing-word/auto-macros)
- [5] [Evento Document.Open (Word) (Microsoft Learn)](https://learn.microsoft.com/en-us/office/vba/api/word/document.open)
- [6] [Microsoft Learn - Raccolte, controlli e oggetti (Microsoft Forms)](https://learn.microsoft.com/en-us/office/vba/language/reference/user-interface-help/objects-microsoft-forms)
- [7] [Microsoft Learn - funzione `GetObject`](https://learn.microsoft.com/en-us/office/vba/language/reference/user-interface-help/getobject-function)

{{#include ../../../banners/hacktricks-training.md}}
