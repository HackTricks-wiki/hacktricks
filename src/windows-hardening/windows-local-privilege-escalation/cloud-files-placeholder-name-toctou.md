# <span class="translation-source-anchor" id="windows-mdl-mapped-user-buffer-double-fetch"></span>Doppia lettura di un buffer utente mappato tramite MDL in Windows

{{#include ../../banners/hacktricks-training.md}}

Un driver del kernel di Windows esegue una doppia lettura quando convalida dati contenuti in pagine supportate dal chiamante e in seguito passa un puntatore a quelle stesse pagine a un'API sensibile alla sicurezza. Bloccare e mappare le pagine non rende immutabile il loro contenuto. CVE-2025-55680 in `cldflt.sys` illustra questo schema: il driver ha convalidato il nome relativo di un segnaposto di Cloud Files, poi ha creato l'oggetto continuando a fare riferimento al buffer modificabile del chiamante.<sup>[[1]](#references)[[3]](#references)</sup>

`CfCreatePlaceholders()` crea file o directory all'interno di una radice di sincronizzazione Cloud Files registrata. Nel percorso vulnerabile, modificare il nome dopo la convalida poteva reindirizzare la creazione con privilegi al di fuori di tale radice.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="why-locking-the-pages-did-not-lock-the-data"></span>Perché bloccare le pagine non ha bloccato i dati

Il percorso vulnerabile `HsmpOpCreatePlaceholders()` allocava un MDL per il payload del chiamante, invocava `ProbeForRead()` e `MmProbeAndLockPages()`, quindi mappava quelle pagine nello spazio degli indirizzi virtuali del kernel. Un MDL descrive e blocca le pagine fisiche affinché rimangano residenti. **Non** crea però un'istantanea dei byte. La modalità utente può quindi modificare la stessa memoria fisica mentre il driver la legge attraverso la mappatura di sistema.<sup>[[1]](#references)[[3]](#references)</sup>

Il percorso rilevante della richiesta e del suo utilizzo era:<sup>[[1]](#references)</sup>

1. `cldapi.dll` inviava il codice di controllo Cloud Files `0x903BC` con il tag `IO_REPARSE_TAG_CLOUD` (`0x9000001A`) e l'operazione di creazione di segnaposto `0xC0000001`.
2. Ogni record del payload conteneva coppie di offset/lunghezza a 16 bit per il nome relativo e l'identità del file. La maggior parte dei campi a dimensione fissa veniva copiata in un record sullo stack, ma il nome a lunghezza variabile rimaneva nelle pagine utente mappate.
3. Il driver esaminava il nome UTF-16 e rifiutava una barra rovesciata o i due punti.
4. Quindi creava una `UNICODE_STRING` il cui `Buffer` puntava ancora al payload mappato e la assegnava a `OBJECT_ATTRIBUTES.ObjectName`.
5. `FltCreateFileEx2()` leggeva nuovamente quel puntatore. Un thread concorrente poteva quindi fare in modo che la convalida rilevasse una stringa e la creazione del file un'altra.

Si tratta di una **doppia lettura** , anche se entrambe le letture usano un indirizzo virtuale del kernel: il confine di sicurezza dipende dalla memoria sottostante, non dalla mappatura virtuale dereferenziata dal driver.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="cloud-files-race-layout"></span>Schema della race condition di Cloud Files

La strategia di exploit resa nota utilizzava richieste ripetute, thread mutatori e una junction per trasformare la doppia lettura in un reindirizzamento del percorso:<sup>[[1]](#references)</sup>

1. Registrare una directory controllata dall'aggressore con `CfRegisterSyncRoot()` e creare al suo interno `JUSTASTRING` come junction verso una destinazione protetta.
2. Preparare un record di segnaposto condiviso con il nome valido a componente singolo `JUSTASTRINGDnewfile.dll`.
3. Fare in modo che i thread mutatori alternino l'unità di codice UTF-16 `D` tra `D` e `\`. La seconda rappresentazione è `JUSTASTRING\newfile.dll`.
4. In parallelo, far sì che i thread worker inviino ripetutamente richieste di creazione di segnaposto che fanno riferimento allo stesso payload, mentre un monitor controlla la destinazione protetta.
5. Un'iterazione vincente convalida la rappresentazione priva di separatore, poi segue la junction quando la successiva operazione di creazione rileva la rappresentazione contenente `\`.

La primitiva consente soltanto di creare file o directory protetti. Per trasformarlo in esecuzione di codice, è comunque necessario controllare il contenuto del file creato e disporre di un consumer privilegiato, ad esempio un target adatto per il DLL side-loading. L’analisi originale ha utilizzato questa classe finale di catena, ma non ha pubblicato il loader, il payload o un exploit autonomo completo.<sup>[[1]](#references)</sup>

Per tecniche complementari che ampliano deliberatamente le race condition nella ricerca dei percorsi di Windows, vedere [Sfruttamento delle race condition del kernel tramite i percorsi lenti dell’Object Manager](kernel-race-condition-object-manager-slowdown.md).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Exodus Intelligence - Escalation dei privilegi tramite TOCTOU nel minifiltro Cloud Files di Microsoft Windows](https://blog.exodusintel.com/2025/10/20/microsoft-windows-cloud-files-minifilter-toctou-privilege-escalation/)
- [2] [Microsoft Learn - Funzione CfCreatePlaceholders](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfcreateplaceholders)
- [3] [Microsoft Learn - Funzione MmProbeAndLockPages](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockpages)

{{#include ../../banners/hacktricks-training.md}}
