# <span class="translation-source-anchor" id="stego"></span>Steganografia

{{#include ../banners/hacktricks-training.md}}

Questa sezione si concentra sul **trovare ed estrarre dati nascosti** da immagini, audio, video, documenti, archivi e testo. La steganografia nasconde l’esistenza di una comunicazione incorporando dati all’interno di altri dati.<sup>[[1]](#references)</sup>

Se cerchi attacchi crittografici, vai alla sezione **Criptografia** .

## <span class="translation-source-anchor" id="entry-point"></span>Punto di partenza

Affronta la steganografia come un problema di analisi forense: identifica il contenitore effettivo, esamina le posizioni con maggiori probabilità di contenere indizi (metadati, dati aggiunti, file incorporati) e solo allora applica tecniche di estrazione a livello di contenuto.

### <span class="translation-source-anchor" id="workflow--triage"></span>Flusso di lavoro e triage

Un flusso di lavoro strutturato che dà priorità all’identificazione del contenitore, all’ispezione di metadati e stringhe, al carving e all’analisi specifica per formato.

{{#ref}}
workflow/README.md
{{#endref}}

### <span class="translation-source-anchor" id="images"></span>Immagini

La maggior parte della steganografia nei CTF si trova qui: LSB/piani di bit (PNG/BMP), stranezze di chunk e formati di file, strumenti per JPEG e trucchi con GIF a più fotogrammi.

{{#ref}}
images/README.md
{{#endref}}

### Audio

Messaggi negli spettrogrammi, incorporamento LSB nei campioni e toni dei tastierini telefonici (DTMF) sono schemi ricorrenti.

{{#ref}}
audio/README.md
{{#endref}}

### <span class="translation-source-anchor" id="text"></span>Testo

Se il testo viene visualizzato normalmente ma si comporta in modo imprevisto, considera gli omoglifi Unicode, i caratteri a larghezza zero o la codifica basata sugli spazi bianchi.

{{#ref}}
text/README.md
{{#endref}}

### <span class="translation-source-anchor" id="documents"></span>Documenti

I PDF e i file Office sono innanzitutto contenitori; gli attacchi riguardano di solito file o flussi incorporati, grafi di oggetti o relazioni ed estrazione di archivi ZIP.

{{#ref}}
documents/README.md
{{#endref}}

### <span class="translation-source-anchor" id="malware-and-delivery-style-steganography"></span>Malware e steganografia per la distribuzione

La distribuzione di payload può avvenire tramite file dall’aspetto valido, come immagini GIF o PNG, che contengono payload testuali delimitati da marcatori anziché nascondere dati nei pixel.

{{#ref}}
malware-and-network/README.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Glossario NIST CSRC - Steganografia](https://csrc.nist.gov/glossary/term/steganography)

{{#include ../banners/hacktricks-training.md}}
