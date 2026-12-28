# FZ - NFC

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Introduzione <a href="#id-9wrzi" id="id-9wrzi"></a>

Per informazioni su RFID e NFC, consulta la pagina seguente:


{{#ref}}
../pentesting-rfid.md
{{#endref}}

## <span class="translation-source-anchor" id="supported-nfc-cards"></span>Carte NFC supportate <a href="#id-9wrzi" id="id-9wrzi"></a>

> [!CAUTION]
> Oltre alle carte NFC, Flipper Zero supporta **altri tipi di carte ad alta frequenza** , come alcune carte **Mifare** Classic e Ultralight e **NTAG**.

L’elenco delle funzionalità riportato di seguito descrive il firmware documentato nell’articolo originale e non va considerato una matrice completa e aggiornata del supporto. Nel tempo il firmware di Flipper ha aggiunto protocolli e modificato il comportamento NFC; consulta la documentazione ufficiale aggiornata per il firmware installato.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Carte bancarie (EMV)** — legge solo UID, SAK e ATQA, senza salvarli.
- **Carte sconosciute** — legge UID, SAK e ATQA ed emula un UID.

Per **le carte NFC di tipo B, F e V**, il firmware documentato poteva leggere un UID senza salvarlo.

### <span class="translation-source-anchor" id="nfc-cards-type-a"></span>Carte NFC di tipo A <a href="#uvusf" id="uvusf"></a>

#### <span class="translation-source-anchor" id="bank-card-emv"></span>Carta bancaria (EMV) <a href="#kzmrp" id="kzmrp"></a>

Il firmware documentato poteva leggere UID, SAK, ATQA e i dati applicativi disponibili di una carta bancaria **senza salvarli**.

Per queste carte bancarie, il firmware mostrava i dati senza salvare né emulare la carta.

<figure><img src="https://cdn.flipperzero.one/Monosnap_Miro_2022-08-17_12-26-31.png?auto=format&ixlib=react-9.1.1&h=916&w=2662" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="unknown-cards"></span>Carte sconosciute <a href="#id-37eo8" id="id-37eo8"></a>

Quando Flipper Zero **non riesce a determinare il tipo di carta NFC**, è possibile **leggere e salvare** solo **UID, SAK e ATQA**.

Per una carta NFC sconosciuta, questa modalità può emulare solo il relativo UID.

<figure><img src="https://cdn.flipperzero.one/Monosnap_Miro_2022-08-17_12-27-53.png?auto=format&ixlib=react-9.1.1&h=932&w=2634" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="nfc-cards-types-b-f-and-v"></span>Carte NFC di tipo B, F e V <a href="#wyg51" id="wyg51"></a>

Nel firmware documentato nell’articolo originale, per le carte NFC di tipo B, F e V era possibile leggere e visualizzare solo l’identificativo, senza salvarlo.<sup>[[1]](#references)</sup>

<figure><img src="https://archbee.imgix.net/3StCFqarJkJQZV-7N79yY/zBU55Fyj50TFO4U7S-OXH_screenshot-2022-08-12-at-182540.png?auto=format&ixlib=react-9.1.1&h=1080&w=2704" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="actions"></span>Azioni

Per un’introduzione all’NFC, [**leggi questa pagina**](../pentesting-rfid.md#high-frequency-rfid-tags-1356-mhz-1).

### <span class="translation-source-anchor" id="read"></span>Lettura

Flipper Zero può leggere le carte NFC, ma non implementa tutti i protocolli di livello superiore basati su ISO 14443. Di conseguenza, potrebbe recuperare l’UID, il SAK e l’ATQA a basso livello, lasciando sconosciuto il protocollo applicativo. Per i sistemi di accesso primitivi che autorizzano solo tramite UID, lo strumento può leggere, inserire manualmente ed emulare tale identificatore; i sistemi con autenticazione crittografica richiedono più di un UID copiato.<sup>[[1]](#references)</sup>

#### Lettura dell’UID VS lettura dei dati al suo interno <a href="#reading-the-uid-vs-reading-the-data-inside" id="reading-the-uid-vs-reading-the-data-inside"></a>

<figure><img src="../../../images/image (217).png" alt=""><figcaption></figcaption></figure>

Con Flipper, la lettura dei tag a 13,56 MHz può essere suddivisa in due parti:<sup>[[1]](#references)</sup>

- **Lettura a basso livello** — legge solo UID, SAK e ATQA. Flipper cerca di indovinare il protocollo di alto livello in base ai dati letti dalla scheda. Non si può avere la certezza assoluta, perché si tratta solo di un’ipotesi basata su determinati fattori.
- **Lettura ad alto livello** — legge i dati dalla memoria della scheda usando un protocollo specifico di alto livello. Ciò significa leggere i dati su una Mifare Ultralight, leggere i settori di una Mifare Classic oppure leggere gli attributi della scheda da PayPass/Apple Pay.

### <span class="translation-source-anchor" id="read-specific"></span>Lettura specifica

Se Flipper Zero non è in grado di identificare il tipo di scheda dai dati a basso livello, in `Extra Actions` puoi selezionare `Read Specific Card Type` e **indicare manualmente** **il tipo di scheda che desideri leggere**.

#### Carte bancarie EMV (PayPass, payWave, Apple Pay, Google Pay) <a href="#emv-bank-cards-paypass-paywave-apple-pay-google-pay" id="emv-bank-cards-paypass-paywave-apple-pay-google-pay"></a>

Le versioni precedenti del firmware Flipper e le carte EMV compatibili potevano esporre più del solo UID, potenzialmente includendo PAN, data di scadenza, nome del titolare o registro delle transazioni, se tali dati erano disponibili sulla carta. La disponibilità varia in base alla carta, all’applicazione e al firmware. Il CVV della banda magnetica stampato sulla carta non è accessibile in questo modo e la lettura di questi dati non clona la funzionalità crittografica necessaria per effettuare un pagamento contactless.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Approfondimento sui protocolli RFID con Flipper Zero](https://blog.flipperzero.one/rfid/)
- [2] [Documentazione di Flipper Zero - NFC](https://docs.flipper.net/zero/nfc)

{{#include ../../../banners/hacktricks-training.md}}
