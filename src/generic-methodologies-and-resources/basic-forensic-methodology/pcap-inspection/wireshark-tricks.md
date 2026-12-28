# <span class="translation-source-anchor" id="wireshark-tricks"></span>Trucchi di Wireshark

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="improve-your-wireshark-skills"></span>Migliora le tue competenze con Wireshark

### <span class="translation-source-anchor" id="tutorials"></span>Esercitazioni

I seguenti tutorial sono fantastici per imparare alcuni utili trucchi di base:

- [https://unit42.paloaltonetworks.com/unit42-customizing-wireshark-changing-column-display/](https://unit42.paloaltonetworks.com/unit42-customizing-wireshark-changing-column-display/)
- [https://unit42.paloaltonetworks.com/using-wireshark-display-filter-expressions/](https://unit42.paloaltonetworks.com/using-wireshark-display-filter-expressions/)
- [https://unit42.paloaltonetworks.com/using-wireshark-identifying-hosts-and-users/](https://unit42.paloaltonetworks.com/using-wireshark-identifying-hosts-and-users/)
- [https://unit42.paloaltonetworks.com/using-wireshark-exporting-objects-from-a-pcap/](https://unit42.paloaltonetworks.com/using-wireshark-exporting-objects-from-a-pcap/)

### <span class="translation-source-anchor" id="analysed-information"></span>Informazioni analizzate

**Informazioni per esperti**

Facendo clic su _**Analizza** --> **Informazioni per esperti**_ avrai una **panoramica** di ciò che accade nei pacchetti **analizzati**:

![Tutorial - Informazioni analizzate: facendo clic su Analizza -- Informazioni per esperti avrai una panoramica di ciò che accade nei pacchetti analizzati](<../../../images/image (256).png>)

**Indirizzi risolti**

In _**Statistiche --> Indirizzi risolti**_ puoi trovare diverse **informazioni** che sono state «**risolte**» da Wireshark, come la conversione da porta/trasporto a protocollo, da MAC a produttore, ecc. È utile sapere cosa è coinvolto nella comunicazione.

![Tutorial - Informazioni analizzate: in Statistiche -- Indirizzi risolti puoi trovare diverse informazioni «risolte» da Wireshark, come la conversione da porta/trasporto a protocollo, da MAC a...](<../../../images/image (893).png>)

**Gerarchia dei protocolli**

In _**Statistiche --> Gerarchia dei protocolli**_ puoi trovare i **protocolli** **coinvolti** nella comunicazione e i relativi dati.

![Tutorial - Informazioni analizzate: in Statistiche -- Gerarchia dei protocolli puoi trovare i protocolli coinvolti nella comunicazione e i relativi dati](<../../../images/image (586).png>)

**Conversazioni**

In _**Statistiche --> Conversazioni**_ puoi trovare un **riepilogo delle conversazioni** nella comunicazione e i relativi dati.

![Tutorial - Informazioni analizzate: in Statistiche -- Conversazioni puoi trovare un riepilogo delle conversazioni nella comunicazione e i relativi dati](<../../../images/image (453).png>)

**Endpoint**

In _**Statistiche --> Endpoint**_ puoi trovare un **riepilogo degli endpoint** nella comunicazione e i dati relativi a ciascuno di essi.

![Tutorial - Informazioni analizzate: in Statistiche -- Endpoint puoi trovare un riepilogo degli endpoint nella comunicazione e i dati relativi a ciascuno di essi](<../../../images/image (896).png>)

**Informazioni DNS**

In _**Statistiche --> DNS**_ puoi trovare statistiche sulle richieste DNS acquisite.

![Tutorial - Informazioni analizzate: in Statistiche -- DNS puoi trovare statistiche sulle richieste DNS acquisite](<../../../images/image (1063).png>)

**Grafico I/O**

In _**Statistiche --> Grafico I/O**_ puoi trovare un **grafico della comunicazione.**

![Esercitazioni - Informazioni analizzate: in Statistiche -- Grafico I/O puoi trovare un grafico della comunicazione](<../../../images/image (992).png>)

### <span class="translation-source-anchor" id="filters"></span>Filtri

Qui puoi trovare filtri Wireshark in base al protocollo: [https://www.wireshark.org/docs/dfref/](https://www.wireshark.org/docs/dfref/)\
Nelle versioni attuali di Wireshark usa `tls.*` al posto dei vecchi nomi di filtro `ssl.*`.<sup>[[1]](#references)</sup>\
Altri filtri interessanti:

- `(http.request or tls.handshake.type == 1) and !(udp.port eq 1900)`
  - Traffico HTTP e HTTPS iniziale
- `(http.request or tls.handshake.type == 1 or tcp.flags eq 0x0002) and !(udp.port eq 1900)`
  - Traffico HTTP e HTTPS iniziale + SYN TCP
- `(http.request or tls.handshake.type == 1 or tcp.flags eq 0x0002 or dns) and !(udp.port eq 1900)`
  - Traffico HTTP e HTTPS iniziale + SYN TCP + richieste DNS
- `tls.handshake.extensions_server_name contains "example.com"`
  - Individua il valore SNI inviato nel ClientHello anche quando non puoi decrittare il payload
- `tls.handshake.extensions_alpn_str == "h2" or tls.handshake.extensions_alpn_str == "h3"`
  - Separa rapidamente le sessioni HTTPS classiche, HTTP/2 e compatibili con HTTP/3
- `quic or http3`
  - Trova il traffico UDP/443 moderno che non verrebbe rilevato se esaminassi solo le conversazioni TCP

### <span class="translation-source-anchor" id="search"></span>Ricerca

Per **cercare** **contenuti** all'interno dei **pacchetti** delle sessioni, premi _CTRL+f_. Puoi aggiungere nuove colonne alla barra informativa principale (N., Ora, Sorgente, ecc.) facendo clic con il tasto destro e selezionando Modifica colonne.

### <span class="translation-source-anchor" id="following-multiplexed-streams"></span>Seguire i flussi multiplexati

Wireshark consente di seguire direttamente i flussi `TLS`, `HTTP/2` e `QUIC`. Le finestre di dialogo HTTP/2 e QUIC mostrano selettori per connessioni e sottostream, utili per isolare i flussi multiplexati che condividono la stessa connessione di livello inferiore.<sup>[[4]](#references)</sup>

Quando sono disponibili le chiavi di sessione, individua prima l'ID di stream della richiesta, quindi segui quel sottostream anziché l'intera conversazione TCP o UDP. L'esempio `0,1` seleziona l'ID stream HTTP/2 1 sullo stream TCP 0; per QUIC usa `follow,quic,utf-8,<connection-number>,<stream-id>`. Seguire solo una tupla a cinque elementi può mescolare richieste indipendenti o non rilevare una connessione QUIC dopo una migrazione.<sup>[[6]](#references)[[7]](#references)[[9]](#references)</sup>

```bash
tshark -r capture.pcapng -o tls.keylog_file:keys.log \
  -Y 'http2.headers.authority || http3.headers.authority' -T fields \
  -e tcp.stream -e http2.streamid -e quic.connection.number \
  -e quic.stream.stream_id -e http2.headers.authority \
  -e http3.headers.authority
tshark -r capture.pcapng -o tls.keylog_file:keys.log \
  -q -z 'follow,http2,utf-8,0,1'
```

### <span class="translation-source-anchor" id="free-pcap-labs"></span>Laboratori pcap gratuiti

**Esercitati con le sfide gratuite di:** [**https://www.malware-traffic-analysis.net/**](https://www.malware-traffic-analysis.net)

## <span class="translation-source-anchor" id="identifying-domains"></span>Identificare i domini

Puoi aggiungere una colonna che mostra l'intestazione HTTP Host:

![Laboratori pcap gratuiti - Identificare i domini: puoi aggiungere una colonna che mostra l'intestazione HTTP Host](<../../../images/image (639).png>)

E una colonna che aggiunge il nome del server da una connessione HTTPS in fase di avvio (**tls.handshake.type == 1**):

![Laboratori pcap gratuiti - Identificare i domini: e una colonna che aggiunge il nome del server da una connessione HTTPS in fase di avvio ( tls.handshake.type == 1 )](<../../../images/image (408) (1).png>)

Se la cattura è per lo più crittografata, aggiungere questi campi come colonne velocizzerà notevolmente l’analisi iniziale:

- `tls.handshake.extensions_server_name`
- `tls.handshake.extensions_alpn_str`
- `tls.handshake.ja3`
- `tls.handshake.ja4` (Wireshark 4.2+)

Questo consente di raggruppare le sessioni per nome host, ALPN (`http/1.1`, `h2`, `h3` ecc.) e impronta digitale del client, anche quando il payload rimane crittografato. Per le catture HTTP/2 e HTTP/3 decifrate, è utile aggiungere anche `http2.header.value` o `http3.headers.header.value` come colonne e raggruppare per percorsi, autorità e altri metadati interessanti.<sup>[[2]](#references)[[5]](#references)[[6]](#references)[[7]](#references)</sup>

```bash
tshark -r capture.pcapng -Y "tls.handshake.type == 1" -T fields \
  -e frame.number -e ip.src -e ip.dst \
  -e tls.handshake.extensions_server_name \
  -e tls.handshake.extensions_alpn_str \
  -e tls.handshake.ja3 -e tls.handshake.ja4
```

### <span class="translation-source-anchor" id="ech-do-not-mistake-the-outer-sni-for-the-origin"></span>ECH: non confondere l’SNI esterno con l’origine

Encrypted ClientHello (ECH) può inserire un nome di copertura pubblico nell’SNI esterno visibile, mentre crittografa il nome interno. Di conseguenza, un inventario dei domini basato solo sull’SNI può attribuire il traffico ECH all’origine sbagliata. La sola estensione ECH non dimostra che ECH abbia funzionato: i client possono inviare un’estensione ECH GREASE. In Wireshark 4.2+, individua le offerte ECH esterne con il filtro seguente e considera l’SNI riportato come un possibile nome di copertura, non come il sito richiesto.<sup>[[5]](#references)[[8]](#references)</sup>

```bash
tshark -r capture.pcapng \
  -Y 'tls.handshake.type == 1 && tls.ech.client_hello_type == 0' \
  -T fields -e frame.number -e ip.dst \
  -e tls.handshake.extensions_server_name -e tls.ech.config_id
```

Se disponi delle chiavi di sessione corrispondenti del client, esamina l’autorità/Host HTTP decifrato invece di dedurre l’origine dall’SNI esterno. Senza le chiavi, verifica altre prove dell’origine presenti nella cattura, come il DNS in chiaro, ma non equiparare l’SNI esterno al nome nascosto.<sup>[[1]](#references)[[6]](#references)[[7]](#references)[[8]](#references)</sup>

```bash
tshark -r capture.pcapng -o tls.keylog_file:keys.log \
  -Y 'http.host || http2.headers.authority || http3.headers.authority' \
  -T fields -e ip.dst -e http.host \
  -e http2.headers.authority -e http3.headers.authority
```

## <span class="translation-source-anchor" id="identifying-local-hostnames"></span>Identificare i nomi host locali

### <span class="translation-source-anchor" id="from-dhcp"></span>Da DHCP

Nelle versioni attuali di Wireshark, invece di `bootp` devi cercare `DHCP`

![Identificare i nomi host locali - Da DHCP: nelle versioni attuali di Wireshark, invece di bootp devi cercare DHCP](<../../../images/image (1013).png>)

### <span class="translation-source-anchor" id="from-nbns"></span>Da NBNS

![Da DHCP - Da NBNS: nelle versioni attuali di Wireshark, invece di bootp devi cercare DHCP](<../../../images/image (1003).png>)

## <span class="translation-source-anchor" id="decrypting-tls"></span>Decifrare TLS

La decifratura del livello di collegamento Wi-Fi è distinta da quella della sessione TLS; per i prerequisiti relativi a chiavi e handshake, consulta [Analisi di PCAP Wi-Fi](wifi-pcap-analysis.md).

### <span class="translation-source-anchor" id="decrypting-https-traffic-with-server-private-key"></span>Decifrare il traffico HTTPS con la chiave privata del server

_Modifica > Preferenze > Protocolli > TLS >_

![Decifrare TLS - Decifrare il traffico HTTPS con la chiave privata del server: decifrare il traffico HTTPS con la chiave privata del server](<../../../images/image (1103).png>)

Premi _Modifica_ e aggiungi tutti i dati del server e della chiave privata (_IP, porta, protocollo, file della chiave e password_)

Questo metodo funziona solo in un numero limitato di casi. Per il traffico attuale TLS 1.3 / ECDHE, in genere è più pratico usare il metodo del log delle chiavi di sessione riportato di seguito.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="decrypting-https-traffic-with-symmetric-session-keys"></span>Decrittazione del traffico HTTPS con chiavi di sessione simmetriche

Sia Firefox che Chrome possono registrare le chiavi di sessione TLS, che possono essere usate con Wireshark per decrittare il traffico TLS. Ciò consente un'analisi approfondita delle comunicazioni sicure. Ulteriori dettagli su come eseguire questa decrittazione sono disponibili in una guida su [Red Flag Security](https://redflagsecurity.net/2019/03/10/decrypting-tls-wireshark/).<sup>[[3]](#references)</sup> Questo è anche il metodo normale per decrittare le acquisizioni moderne di TLS 1.3 e QUIC/HTTP/3.<sup>[[2]](#references)</sup>

Per rilevarlo, cerca nell'ambiente la variabile `SSLKEYLOGFILE`

Un file contenente chiavi condivise avrà questo aspetto:

![Decrittazione del traffico HTTPS con chiave privata del server - Decrittazione del traffico HTTPS con chiavi di sessione simmetriche: un file contenente chiavi condivise avrà questo aspetto](<../../../images/image (820).png>)

Se l'acquisizione è in formato `pcapng`, controlla se contiene già segreti di decrittazione incorporati prima di esaminare il file system dell'host:<sup>[[1]](#references)</sup>

```bash
editcap --extract-secrets capture.pcapng tls-secrets.txt
```

Per importarlo in Wireshark, vai a \_Modifica > Preferenze > Protocolli > TLS > e importalo nel campo «Nome file del registro (Pre)-Master-Secret»:

![Decrittazione del traffico HTTPS con la chiave privata del server - Decrittazione del traffico HTTPS con chiavi di sessione simmetriche: editcap --extract-secrets capture.pcapng tls-secrets.txt](<../../../images/image (989).png>)

## <span class="translation-source-anchor" id="adb-communication"></span>Comunicazione ADB

Estrarre un APK da una comunicazione ADB in cui è stato inviato:

```python
from scapy.all import *

pcap = rdpcap("final2.pcapng")

def rm_data(data):
    splitted = data.split(b"DATA")
    if len(splitted) == 1:
        return data
    else:
        return splitted[0]+splitted[1][4:]

all_bytes = b""
for pkt in pcap:
    if Raw in pkt:
        a = pkt[Raw]
        if b"WRTE" == bytes(a)[:4]:
            all_bytes += rm_data(bytes(a)[24:])
        else:
            all_bytes += rm_data(bytes(a))
print(all_bytes)

f = open('all_bytes.data', 'w+b')
f.write(all_bytes)
f.close()
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Wiki TLS di Wireshark](https://wiki.wireshark.org/TLS)
- [2] [Decrittazione e analisi del traffico HTTP/3 in Wireshark](https://blog.elmo.sg/posts/parsing-decrypted-quic-traffic-in-wireshark/)
- [3] [Decrittare il traffico TLS del browser con Wireshark: il modo semplice!](https://redflagsecurity.net/2019/03/10/decrypting-tls-wireshark/)
- [4] [Seguire i flussi di protocollo](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html)
- [5] [Riferimento dei filtri di visualizzazione: Transport Layer Security](https://www.wireshark.org/docs/dfref/t/tls.html)
- [6] [Riferimento dei filtri di visualizzazione: HyperText Transfer Protocol 2](https://www.wireshark.org/docs/dfref/h/http2.html)
- [7] [Riferimento dei filtri di visualizzazione: Hypertext Transfer Protocol versione 3](https://www.wireshark.org/docs/dfref/h/http3.html)
- [8] [RFC 9849: Client Hello cifrato TLS](https://www.rfc-editor.org/rfc/rfc9849.html)
- [9] [Manuale di TShark](https://www.wireshark.org/docs/man-pages/tshark.html)

{{#include ../../../banners/hacktricks-training.md}}
