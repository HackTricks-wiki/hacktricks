# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Analisi dei dump di memoria

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Scegli in base alle prove o all’attività

Scegli un percorso di analisi per le prove già disponibili oppure segui i link di acquisizione specifici per piattaforma. I prerequisiti e le limitazioni della raccolta sono indicati in ciascun flusso di lavoro.

| Evidenza o attività | Inizia qui |
| --- | --- |
| Immagine della memoria di sistema acquisita | [Panoramica di Volatility](#volatility) e [simboli e profili del sistema operativo](volatility-cheatsheet.md#os-profiles) |
| Piccolo dump di arresto anomalo | [Esame dei report di arresto anomalo in formato minidump](#mini-dump-crash-report) |
| Acquisire la memoria da un sistema Linux in esecuzione | [Acquisizione con LiME, header del kernel corrispondenti e formati di output](../linux-forensics.md#memory-dump) |
| Acquisire la memoria fisica di Android | [Acquisizione con LiME e prerequisiti del dispositivo e del kernel](../android-forensics.md#memory) |
| Acquisire la memoria fisica da un Mac Intel legacy supportato | [Flusso di lavoro di osxpmem e limitazioni delle versioni moderne di macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Acquisire il core di un processo macOS | [Dump dei processi con LLDB e prerequisiti per il collegamento](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Acquisire o esaminare uno snapshot dell'heap/VM di macOS | [Acquisizione di `.memgraph`, ispezione offline e triage differenziale](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility è un framework open source per l'analisi dei dump di memoria**. Questo strumento Python analizza i dump provenienti da fonti esterne o da macchine virtuali VMware, identificando dati come processi e password in base al profilo del sistema operativo del dump. È estensibile tramite plugin, il che lo rende molto versatile per le indagini forensi.<sup>[[1]](#references)[[2]](#references)</sup>

[**Trova qui un foglio riassuntivo**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Rapporto di arresto anomalo con minidump

Se il dump è piccolo (solo qualche KB, magari pochi MB), potrebbe trattarsi di un rapporto di arresto anomalo con minidump anziché di un dump completo della memoria.<sup>[[3]](#references)</sup>

![Volatility - Rapporto di arresto anomalo con minidump: un piccolo file di dump identificato come rapporto di arresto anomalo Mini DuMP](<../../../images/image (532).png>)

Se hai installato Visual Studio, puoi aprire questo file per visualizzare informazioni di base, come il nome del processo, l'architettura, i dettagli dell'eccezione e i moduli caricati:<sup>[[4]](#references)</sup>

![Volatility - Rapporto di arresto anomalo con minidump: se hai installato Visual Studio, puoi aprire questo file e associare alcune informazioni di base, come il nome del processo, l'architettura, le informazioni sull'eccezione e...](<../../../images/image (263).png>)

Puoi anche esaminare l'eccezione e visualizzare il disassemblato del modulo.<sup>[[4]](#references)</sup>

![Pannello Actions di Visual Studio per i minidump, con opzioni per eseguire il debug in modalità nativa e impostare i percorsi dei simboli](<../../../images/image (142).png>)

![Disassemblato in Visual Studio delle istruzioni relative all'eccezione del minidump](<../../../images/image (610).png>)

In ogni caso, Visual Studio non è lo strumento migliore per analizzare a fondo il dump.

Dovresti **aprirlo** con **IDA** o **Radare** per esaminarlo **in profondità**.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Prove PCAP correlate

Inizia a **cercare** **malware** nel pcap. Usa gli **strumenti** menzionati in [**Analisi dei malware**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Framework Volatility](https://github.com/volatilityfoundation/volatility)
- [2] [Utilizzo di Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [File minidump](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Usare i file dump nel debugger di Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
