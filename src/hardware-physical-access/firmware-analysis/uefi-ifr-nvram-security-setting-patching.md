# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>Patch delle impostazioni di sicurezza UEFI IFR e NVRAM

{{#include ../../banners/hacktricks-training.md}}

Una password di configurazione protegge l’interfaccia utente del firmware, ma non autentica necessariamente i byte di configurazione memorizzati nella flash SPI. Con accesso fisico in scrittura, un valutatore può ricondurre un’impostazione UEFI nascosta o bloccata dalla sua **rappresentazione interna dei moduli HII (Human Interface Infrastructure, HII IFR)** alla variabile NVRAM corrispondente, modificare offline quel valore e riscrivere il firmware. Su un sistema Dell interessato, questa operazione ha modificato lo stato IOMMU pre-avvio, mentre l’interfaccia grafica di configurazione continuava a indicare che la protezione DMA era abilitata.<sup>[[3]](#references)</sup>

> [!CAUTION]
> Le scritture nel firmware possono rendere il dispositivo inutilizzabile in modo permanente. Operare su un dispositivo di test autorizzato e ripristinabile; conservare l’immagine originale e ottenere almeno tre letture indipendenti con hash crittografici corrispondenti prima di modificare qualsiasi cosa.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>Acquisire l’immagine del firmware

Leggere solo la regione BIOS quando il descrittore flash Intel consente l’accesso dall’host, oppure usare un programmatore esterno con tensione corretta e una clip per circuiti integrati. Per ripristinare una macchina che non si avvia più è normalmente necessario un programmatore esterno.<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

Non dare per scontato che una capsula di aggiornamento del fornitore corrisponda al contenuto del chip: potrebbe non includere la NVRAM, contenere dati incapsulati o essere cifrata. [UEFITool](https://github.com/LongSoft/UEFITool) può analizzare un’immagine UEFI grezza suddividendola in volumi firmware, file e sezioni.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>Associare una domanda IFR alla NVRAM

[IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS) converte i pacchetti di moduli HII in testo e mostra impostazioni che l’interfaccia grafica del fornitore nasconde, rinomina o sopprime. Il suo output può identificare la domanda, l’archivio delle variabili, l’offset di byte, la larghezza di memorizzazione, i valori validi e la visibilità condizionale.<sup>[[8]](#references)</sup>

1. Aprire il dump in UEFITool, cercare il file firmware denominato `Setup`, espanderlo fino alla sezione dell’immagine PE32 e usare **Estrai corpo**.
2. Eseguire IFRExtractor-RS sul corpo EFI/PE32 estratto, quindi cercare nel testo generato controlli come `DMA`, `IOMMU`, `VT-d`, `Secure Boot` o l’etichetta mostrata all’utente dal fornitore.
3. Annotare `VarStoreId`, `VarOffset`, `Size`, le opzioni valide e l’ID della domanda. Non dedurre il significato dei valori basandosi solo su `Flags`.
4. Individuare la dichiarazione `VarStore`/`VarStoreEfi` corrispondente e associare l’ID numerico dell’archivio al **nome e al GUID** della variabile.
5. Cercare quel GUID in UEFITool fino a raggiungere l’oggetto NVRAM corrispondente. Aprire **Vista esadecimale del corpo** e raggiungere `VarOffset` rispetto al corpo della variabile, non all’intera immagine flash.<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

Per esempio, in un’immagine Dell la domanda pertinente era descritta come `Control Iommu Pre-boot Behavior`, con `VarStoreId: 0x1`, `VarOffset: 0x975` e un campo a 8 bit. L’archivio `0x1` era associato alla variabile `Setup` e al GUID `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9`; i dump differenziali hanno stabilito che, in quel firmware, `01` indicava abilitato e `00` disabilitato.<sup>[[3]](#references)</sup>

> [!WARNING]
> GUID, offset, layout delle strutture, istanze duplicate delle variabili e codifiche dei valori possono variare tra modelli e versioni del firmware. Non riutilizzare mai l’offset dell’esempio come valore universale per i sistemi Dell.

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>Convalidare con dump differenziali

Quando l’interfaccia di configurazione è disponibile su un’unità di test equivalente, creare un dump con l’opzione abilitata e un altro con l’opzione disabilitata. Confrontare il corpo della variabile individuato tramite IFR e verificare che cambi solo il campo previsto. In questo modo si determina la codifica effettiva e si distingue una variabile attiva da copie obsolete, predefinite o di ripristino. Applicare la modifica a una copia dell’immagine originale verificata, riaprirla in UEFITool e confermare che la modifica sia al di fuori degli intervalli di codice autenticati o misurati prima di riscrivere il firmware.<sup>[[3]](#references)[[4]](#references)</sup>

Una modifica mirata può avere meno effetti collaterali rispetto alla cancellazione di una password del firmware, che può ripristinare lo stato di fabbrica, richiedere di reinserire dati specifici del dispositivo o modificare le misurazioni PCR del TPM. Tuttavia, una modifica offline mirata può anche creare una pericolosa **divergenza tra stato visualizzato e stato effettivo**: l’interfaccia utente e gli strumenti di gestione possono mostrare il valore precedente, mentre il firmware iniziale utilizza il byte modificato. La modifica illustrata non ha richiesto il ripristino di BitLocker ed è sopravvissuta a un aggiornamento del BIOS del produttore, perché l’aggiornamento ha mantenuto lo stato NVRAM alterato.<sup>[[3]](#references)</sup>

Il [Dell UEFI Patcher](https://github.com/craigsblackie/Dell_UEFI_Patcher) dell’autore illustra una patcher specifica per modello che individua gli intervalli dell’Initial Boot Block di Intel Boot Guard e rifiuta le normali scritture al loro interno. Usane la modalità di analisi prima di `--apply`, esamina ogni corrispondenza candidata e considera i valori predefiniti come esempi, non come offset applicabili ovunque.<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>Automatizzare la mappatura con NVRAMap

[NVRAMap](https://github.com/PN-Tester/NVRAMap) automatizza l’estrazione IFR, associa il `VarStoreId` di una domanda al GUID/nome NVRAM, mostra i valori correnti delle opzioni e può modificare il campo selezionato. Può lavorare a partire da un dump completo del firmware o da blob EFI e NVRAM estratti separatamente.<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

L’automazione non elimina la necessità di dump corrispondenti, hardware di ripristino, controlli di integrità delle regioni o convalide post-flash.

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>Abbinare un downgrade pre-avvio dell’IOMMU all’accesso DMA da Windows

Se il valore modificato consente il DMA PCIe prima di ExitBootServices, [DMAReaper](https://github.com/PN-Tester/DMAReaper) può risalire dalla EFI System Table alle tabelle radice ACPI, individuare la tabella `DMAR` e sovrascriverla prima che Windows la analizzi. Senza dati DMAR utilizzabili, Windows potrebbe non riuscire a inizializzare la protezione DMA del kernel basata su IOMMU. DMAReaper **non** disabilita VBS/HVCI da solo.<sup>[[1]](#references)</sup>

Nella catena illustrata, il dispositivo bersaglio è stato quindi avviato in modalità provvisoria per rimuovere la barriera VBS restante, poi [PCILeech](https://github.com/ufrisk/pcileech) ha applicato una patch alla memoria fisica usando una firma di Sticky Keys:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

Dopo una patch riuscita e compatibile con la build, l’attivazione di Sticky Keys nella schermata di accesso di Windows avviava un prompt dei comandi come `NT AUTHORITY\SYSTEM`. Le firme e gli intervalli di memoria raggiungibili dipendono dal dispositivo, dalla build e dall’hardware; una corrispondenza segnalata non dimostra che ogni versione di Windows sia vulnerabile.<sup>[[2]](#references)[[3]](#references)</sup>

Non considerare il menu del firmware una convalida. Controlla **Informazioni di sistema (`msinfo32.exe`) → Protezione DMA kernel**, verifica VBS separatamente, controlla se il sistema operativo ha ricevuto una tabella DMAR valida e testa l’effettiva raggiungibilità DMA. Windows segnala la Protezione DMA kernel solo quando la piattaforma e il firmware supportano la configurazione IOMMU richiesta.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [DMAReaper - Disabilitare la protezione DMA kernel tramite sovrascrittura DMAR pre-avvio](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech - Software per attacchi tramite accesso diretto alla memoria](https://github.com/ufrisk/pcileech)
- [3] [MDSec - Disabilitazione delle funzionalità di sicurezza in un BIOS bloccato](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Dell UEFI Patcher - Applicazione di patch NVRAM consapevole dell’IBB](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap - Mappare le impostazioni EFI sui valori NVRAM](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn - Protezione DMA kernel](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool - Visualizzatore e parser di immagini firmware UEFI](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS - Estrai IFR UEFI in testo leggibile](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [manuale di flashrom - programmatori e operazioni di lettura/scrittura](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
