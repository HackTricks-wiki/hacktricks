# <span class="translation-source-anchor" id="whatsapp-prekey-bundle-depletion-and-refill-side-channel"></span>Esaurimento e rifornimento dei pacchetti di prechiavi di WhatsApp come canale laterale

{{#include ../banners/hacktricks-training.md}}

WhatsApp memorizza per ogni dispositivo una chiave d’identità, una prechiave firmata e una riserva di prechiavi monouso. Il recupero del pacchetto di un dispositivo consuma una prechiave monouso conservata sul server, anche se il richiedente non invia alcun messaggio. Ciò offre a un aggressore con un account WhatsApp e il numero di telefono dell’obiettivo una sonda **lato server** , distinta dalla [tempistica delle ricevute di consegna lato client](side-channel-attacks-on-messaging-protocols.md). L’assenza di una prechiave monouso indebolisce anche la segretezza in avanti dei messaggi *iniziali* di una nuova sessione; da sola non espone il testo in chiaro.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="inspect-a-targets-device-bundles"></span>Esaminare i pacchetti dei dispositivi di un obiettivo

L’[artefatto Prekey Pogo](https://github.com/sbaresearch/prekey-pogo) si associa come sessione complementare di WhatsApp e consente interrogazioni **manuali** di dispositivi e prechiavi. Associare l’artefatto a un account di prova, quindi usare i comandi interattivi `target`, `devices`, `prekey` (dispositivo principale) e `combine` (tutti i dispositivi). L’artefatto distribuito omette deliberatamente le funzioni automatizzate di esaurimento e intasamento del server.<sup>[[1]](#references)[[3]](#references)</sup>

```bash
git clone https://github.com/sbaresearch/prekey-pogo
cd prekey-pogo
./setup.sh
go run .
```

Per ogni risposta, annotare lo JID del dispositivo, la marca temporale del pacchetto `t`, l’ID della prechiave firmata `skey.id` e se è presente la `key.id` monouso. L’ID dispositivo `0` corrisponde al telefono; gli ID diversi da zero sono dispositivi complementari. Nelle implementazioni testate nell’articolo, l’ID iniziale della prechiave firmata distingue anche alcuni client: Android parte da `0`, iOS e macOS usano un valore casuale, mentre WhatsApp Web e Windows Desktop partono da `1`. Considerarlo un’impronta dell’implementazione, non una regola immutabile del protocollo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="turn-refills-into-an-online-status-oracle"></span>Usare i rifornimenti come oracolo dello stato online

Per prima cosa, calibrare la procedura su un dispositivo sotto il proprio controllo: richiederne ripetutamente il pacchetto finché il server non restituisce più una `key` monouso, annotando l’ultima marca temporale e gli ID delle chiavi. Per un dispositivo obiettivo, ripetere l’esaurimento e interrogare di nuovo dopo un intervallo controllato: una nuova chiave monouso e una marca temporale del pacchetto più recente indicano che il dispositivo ha caricato un nuovo lotto. Nei test di WhatsApp riportati, il server richiedeva un rifornimento quando restavano meno di 11 chiavi e i client caricavano 812 nuove chiavi. Applicare la procedura a ogni JID del dispositivo per distinguere un telefono dai dispositivi complementari. Un rifornimento ritardato **suggerisce soltanto** che un dispositivo sia offline: la pianificazione delle attività in background, la perdita della connessione e la latenza di rifornimento specifica del client possono produrre la stessa osservazione. A differenza di un RTT delle ricevute, questa sonda non richiede la consegna di un testo cifrato né una conferma dal dispositivo della vittima.<sup>[[1]](#references)[[2]](#references)</sup>

Ogni interrogazione consuma una chiave monouso, quindi un oracolo continuativo richiede un client personalizzato in grado di recuperare ripetutamente le prechiavi; l’artefatto pubblico dimostra solo interrogazioni manuali. Mantenere vuota la riserva può far sì che altri utenti stabiliscano nuove sessioni senza una prechiave monouso. Ciò riduce la segretezza in avanti dei messaggi iniziali fino a un nuovo passaggio del ratchet, ma sfruttare il testo cifrato registrato richiede inoltre l’accesso al testo cifrato E2EE e la successiva compromissione delle chiavi private pertinenti, sia a lungo sia a medio termine. Le sessioni già stabilite non vengono declassate automaticamente.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Prekey Pogo: analisi dei problemi di sicurezza e privacy nel meccanismo di handshake di WhatsApp](https://www.usenix.org/system/files/woot25-gegenhuber.pdf)
- [2] [Il protocollo di accordo sulle chiavi X3DH](https://signal.org/docs/specifications/x3dh/)
- [3] [Artefatti Prekey Pogo](https://github.com/sbaresearch/prekey-pogo)
{{#include ../banners/hacktricks-training.md}}
