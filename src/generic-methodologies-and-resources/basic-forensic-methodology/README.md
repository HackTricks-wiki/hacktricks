# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Metodologia forense di base

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Creazione e montaggio di un'immagine


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Analisi del malware

Questo **non è necessariamente il primo passaggio da eseguire una volta ottenuta l'immagine**. Tuttavia, puoi utilizzare queste tecniche di analisi dei malware anche in modo indipendente, se hai a disposizione un file, un'immagine di un file system, un'immagine della memoria, un pcap... quindi è bene **tenere a mente queste procedure**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Esaminare un'immagine

se ti viene fornita un'**immagine forense** di un dispositivo, puoi iniziare ad **analizzare le partizioni e il file system** utilizzati e a **recuperare** potenziali **file interessanti** (anche quelli eliminati). Scopri come fare in:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

A seconda dei sistemi operativi utilizzati e persino della piattaforma, è opportuno cercare artefatti interessanti diversi:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Per informazioni sui percorsi di acquisizione per un dispositivo Android bloccato e sull'acquisizione di immagini della memoria, consulta [l'analisi forense di Android](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Analisi approfondita di specifici tipi di file e software

Se hai un **file** molto **sospetto**, potrebbero tornarti utili diversi **trucchi** , **a seconda del tipo di file e del software** che lo ha creato.\
Leggi la pagina seguente per scoprire alcuni trucchi interessanti:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Per un'immagine, un file audio, un documento o un altro file recuperato che potrebbe nascondere dati, usa il [flusso di lavoro di triage della steganografia](../../stego/workflow/README.md#quick-triage-checklist) prima di procedere con l'estrazione specifica del formato.

Vorrei segnalare in particolare la pagina:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Esame di un dump della memoria


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Esame di un pcap


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Tecniche antiforensi**

Tieni presente il possibile uso di tecniche antiforensi:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="threat-hunting"></span>Ricerca proattiva delle minacce


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

{{#include ../../banners/hacktricks-training.md}}
