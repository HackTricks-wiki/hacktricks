# <span class="translation-source-anchor" id="macos-serial-number"></span>Numero di serie macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Non dare per scontato che ogni Mac abbia un numero di serie decodificabile di 12 caratteri. Il vecchio formato di Apple codificava informazioni di produzione e configurazione, ma nel 2021 Apple ha iniziato a introdurre numeri di serie casuali con i nuovi prodotti. Il formato casuale non rivela dettagli di produzione o configurazione.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="legacy-12-character-format"></span>Formato legacy a 12 caratteri

Per molti dispositivi prodotti dal 2010 fino al passaggio al formato casuale, il formato a 12 caratteri può ancora fornire utili indizi per l'inventario:<sup>[[3]](#references)</sup>

- I caratteri 1–3 identificano il luogo di produzione.
- I caratteri 4–5 codificano il semestre e la settimana di produzione.
- I caratteri 6–8 distinguono le unità prodotte nello stesso luogo e nello stesso periodo.
- I caratteri 9–12 identificano il modello o il codice di configurazione.

Ad esempio, `C02L13ECF8J2` segue questa struttura legacy. Le mappature degli stabilimenti mantenute dalla community includono prefissi come `FC`, `F`, `XA`, `XB`, `QP` e `G8` per gli stabilimenti negli Stati Uniti; `RN` per il Messico; `CK` per Cork; `VM` per uno stabilimento Foxconn nella Repubblica Ceca; `SG` o `E` per Singapore; `MB` per la Malesia; `PT` o `CY` per la Corea; e `EE`, `QT` o `UV` per Taiwan. Numerosi prefissi, tra cui `FK`, `F1`, `F2`, `W8`, `DL`, `DM`, `DN`, `YM`, `7J`, `1C`, `4H`, `WQ`, `F7`, `C0`, `C3` e `C7`, sono stati associati a stabilimenti cinesi; `RM` è stato associato a dispositivi ricondizionati.<sup>[[3]](#references)</sup>

I codici data del quarto carattere vanno da `C` (prima metà del 2010) a `Z` (seconda metà del 2019), dopodiché la sequenza viene riutilizzata. Per il quinto carattere, le cifre da `1` a `9` rappresentano le settimane da 1 a 9, mentre le lettere da `C` a `Y`, escluse le vocali e la `S`, rappresentano le settimane da 10 a 27; aggiungi 26 se il quarto carattere indica la seconda metà dell'anno.<sup>[[3]](#references)</sup>

Queste mappature sono utili per una valutazione preliminare dei dispositivi legacy, ma non costituiscono una prova autorevole di origine, età o autenticità. Verifica il risultato tramite i dati di inventario di Apple.

Per un'identificazione affidabile, recupera il numero di serie dal dispositivo e usa lo strumento di verifica della copertura o delle specifiche tecniche di Apple invece di cercare di dedurre il modello dalla posizione dei caratteri.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="retrieve-the-serial-number"></span>Recuperare il numero di serie

L'interfaccia grafica lo mostra in **menu Apple > Informazioni su questo Mac**.<sup>[[2]](#references)</sup> Da una shell, uno dei seguenti comandi legge il numero di serie della piattaforma:

```bash
system_profiler SPHardwareDataType | awk -F ': ' '/Serial Number/ {print $2}'
ioreg -rd1 -c IOPlatformExpertDevice | awk -F '"' '/IOPlatformSerialNumber/ {print $4}'
```

Considera il numero di serie un identificativo, non un'autenticazione: verifica il dispositivo tramite il flusso di lavoro pertinente di inventario Apple o MDM prima di prendere decisioni relative all'iscrizione o alla proprietà.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [MacRumors - Apple avvia la transizione ai numeri di serie casuali](https://www.macrumors.com/2021/05/05/purple-iphone-12-randomized-serial-number/)
- [2] [Supporto Apple - Trovare il nome del modello e il numero di serie del Mac](https://support.apple.com/en-us/102767)
- [3] [Beetstech - Decodifica il significato di un numero di serie Apple](https://beetstech.com/blog/decode-meaning-behind-apple-serial-number)

{{#include ../../../banners/hacktricks-training.md}}
