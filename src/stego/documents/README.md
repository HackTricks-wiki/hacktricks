# <span class="translation-source-anchor" id="document-steganography"></span>Steganografia nei documenti

{{#include ../../banners/hacktricks-training.md}}

Molti formati di documenti sono contenitori strutturati, anziché singoli flussi di dati:<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>

- PDF (file incorporati, flussi)
- Office OOXML (`.docx/.xlsx/.pptx` sono archivi ZIP)
- Documenti RTF legacy e OLE/Compound File Binary. RTF memorizza parole di controllo e gruppi in un formato orientato al testo, mentre i file compositi OLE espongono una gerarchia di oggetti di archiviazione e flussi simile a un file system; entrambi richiedono un'analisi specifica del formato per individuare dati nascosti o incorporati.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

## PDF

### <span class="translation-source-anchor" id="technique"></span>Tecnica

I file PDF possono contenere oggetti, flussi, JavaScript e file incorporati. Durante l'analisi, tra le attività comuni figurano:

- Estrarre gli allegati incorporati.
- Espandere i flussi di oggetti per facilitare l'ispezione degli oggetti.
- Individuare JavaScript, immagini incorporate e flussi insoliti.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="quick-checks"></span>Controlli rapidi

```bash
pdfinfo file.pdf
pdfdetach -list file.pdf
pdfdetach -saveall file.pdf
qpdf --qdf --object-streams=disable file.pdf out.pdf
```

La combinazione `--qdf --object-streams=disable` produce una rappresentazione più leggibile e rimuove i flussi di oggetti, facilitando l'ispezione manuale.<sup>[[2]](#references)</sup> Cerca quindi in `out.pdf` oggetti e stringhe sospetti.

## <span class="translation-source-anchor" id="office-ooxml"></span>OOXML di Office

### <span class="translation-source-anchor" id="technique-1"></span>Tecnica

I file Office Open XML (`.docx`, `.xlsx` e `.pptx`) usano le convenzioni Open Packaging: un pacchetto basato su ZIP composto da parti e file XML di relazioni.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup> Considera il pacchetto come un grafo di relazioni e analizza i file multimediali, le relazioni esterne e le parti personalizzate insolite.

In pratica:

- Il documento è una struttura ad albero di directory con XML e risorse.
- I file di relazioni `_rels/` possono rimandare a risorse esterne o a parti nascoste.
- I dati incorporati si trovano spesso in `word/media/`, nelle parti XML personalizzate o in relazioni insolite.

### <span class="translation-source-anchor" id="quick-checks-1"></span>Controlli rapidi

```bash
7z l file.docx
7z x file.docx -oout
```

Poi controlla:

- `word/document.xml`
- `word/_rels/` per individuare relazioni esterne
- contenuti multimediali incorporati in `word/media/`

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Manuale di Poppler pdfdetach](https://manpages.debian.org/trixie/poppler-utils/pdfdetach.1.en.html)
- [2] [Documentazione di qpdf - modalità QDF e flussi di oggetti](https://qpdf.readthedocs.io/en/stable/cli.html#qdf-mode)
- [3] [Microsoft Learn - Nozioni fondamentali sulle Open Packaging Conventions](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/opc/open-packaging-conventions-overview)
- [4] [ECMA-376 - Formati di file Office Open XML](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [5] [Specifiche aperte Microsoft - Introduzione al formato di file binario composto](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/50708a61-81d9-49c8-ab9c-43c98a795242)
- [6] [Specifiche aperte Microsoft - Riferimento alle specifiche RTF](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxrtfcp/85c0b884-a960-4d1a-874e-53eeee527ca6)

{{#include ../../banners/hacktricks-training.md}}
