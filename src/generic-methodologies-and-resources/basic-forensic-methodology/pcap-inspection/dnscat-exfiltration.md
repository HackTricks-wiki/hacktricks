# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Analisi di pcap DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Se hai un PCAP con dati **esfiltrati tramite DNSCat** (senza usare la crittografia), potresti riuscire a recuperare i contenuti esfiltrati.

Per l'attività separata di configurazione di un tunnel di comando e controllo DNSCat2, consulta [Tunneling DNS con DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). La decodifica riportata di seguito si applica al traffico acquisito non crittografato.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Decodificare le query client non crittografate

Il [resoconto di BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) ha recuperato un PNG decodificando le etichette delle query, ignorando i metadati del protocollo e rimuovendo le ritrasmissioni. Il confronto tra payload adiacenti era una scorciatoia specifica per quella cattura, non una riassemblazione generica del flusso.<sup>[[2]](#references)</sup>

Per un pacchetto **`MSG` non crittografato (`message_type = 0x01`)**, i primi 9 byte decodificati sono `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) e `ack` (2); tutti i campi multibyte sono in ordine di byte di rete. Solo i byte successivi a questo header sono dati del flusso. Non applicare questo layout a `SYN`, `FIN` o ai corpi crittografati.<sup>[[1]](#references)[[4]](#references)</sup>

Prima isola il traffico di un client usando il [flusso di lavoro di filtraggio di Wireshark](wireshark-tricks.md#filters), quindi imposta il percorso della cattura e il dominio del tunnel qui sotto. L'esempio in Python 3 produce un **inventario dei chunk** separato da tabulazioni, conserva i payload binari in formato esadecimale e seleziona le query con `DNS.qr == 0`, anziché dedurne la direzione dall'assenza di record di risposta.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: esaminare chunk MSG non crittografati senza scartare le ritrasmissioni</summary>

```python
from scapy.all import DNS, DNSQR, PcapReader
import struct

suffix = b".jz-n-bs.local"  # Lowercase domain, leading dot, no trailing dot
print("frame\tsession\tseq\tack\tpayload_hex")
with PcapReader("ch21.pcap") as packets:
    for frame, p in enumerate(packets, 1):
        if DNS not in p or p[DNS].qr != 0 or DNSQR not in p:
            continue
        name = p[DNSQR].qname.rstrip(b".").lower()
        if not name.endswith(suffix):
            continue
        encoded = name[:-len(suffix)].replace(b".", b"")
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
        except (UnicodeError, ValueError):
            continue
        if len(data) < 9 or data[2] != 0x01:
            continue
        packet_id, kind, session, seq, ack = struct.unpack(">HBHHH", data[:9])
        print(f"{frame}\t{session:04x}\t{seq}\t{ack}\t{data[9:].hex()}")
```

</details>

Questo esempio presuppone messaggi DNS completi e il formato di query `<encoded-data>.<domain>`. Le query in modalità diretta possono invece usare `dnscat.<encoded-data>`. L'estrazione delle sole query non recupera i dati dal server al client contenuti nelle risposte DNS, il cui framing dipende dal tipo di record.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Riassemblare prima di estrarre i file

Payload identici possono essere validi a offset diversi nel flusso; pertanto, la deduplicazione basata solo sul contenuto può corrompere un file recuperato.<sup>[[6]](#references)</sup> Usa invece i campi di sessione e sequenza del protocollo:<sup>[[1]](#references)[[8]](#references)</sup>

- Mantieni separati ogni endpoint/dominio, durata della sessione e direzione. Usa lo scambio `SYN` per identificare i numeri di sequenza iniziali e le opzioni della sessione.
- Posiziona i byte del payload ai rispettivi offset di sequenza. Incrementa la sequenza attesa della lunghezza del payload, modulo 65536. Gestisci il wraparound invece di ordinare numericamente tutti i valori a 16 bit e contrassegna gli intervalli mancanti anziché unire i dati attraverso le lacune.
- Confronta gli intervalli di byte sovrapposti per identificare le ritrasmissioni. Conserva i contenuti uguali agli offset diversi. Il valore casuale di `packet_id` serve a evitare la memorizzazione nella cache DNS, non a ordinare o deduplicare il flusso.
- Usa `ack` della direzione opposta per verificare quali byte sono stati riconosciuti. Distingui le lacune nella cattura dai byte di cui è stata confermata la consegna.

Quando il `SYN` del client contiene `OPT_COMMAND` (`0x20`), i dati del flusso riassemblato contengono pacchetti di comando: una lunghezza di 4 byte in big-endian (escluso il campo della lunghezza), un `packed_id` di 2 byte, un `command_id` di 2 byte e poi i campi specifici del comando. Un comando può estendersi su più pacchetti `MSG`. Una risposta `COMMAND_DOWNLOAD` (`0x0003`) trasporta i byte del file dopo questo header del comando; quindi analizza la lunghezza del comando dopo aver riassemblato il flusso, invece di rimuovere un altro header fisso da ogni pacchetto DNS.<sup>[[7]](#references)</sup>

Per i flussi della console non elaborati o altri artefatti incorporati, applica [l'estrazione di file](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) solo dopo aver ricostruito il flusso. Il campione di BSidesSF conteneva una firma PNG dopo ulteriori metadati applicativi, non subito dopo ogni header DNSCat.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Decoder orientato al testo

Il repository [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) fornisce uno strumento ausiliario in Python 3 che estrae testo leggibile dai nomi delle query DNS per un dominio specificato. Salta i blocchi che non riescono a essere decodificati come UTF-8, filtra i caratteri non stampabili e deduplica in base al contenuto testuale, quindi **non è un decoder di flussi senza perdita per file binari né tiene conto delle sequenze**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione del protocollo dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Analisi forense di un pcap DNSCat2 – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [parser e serializzatore di pacchetti dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [riferimento al livello DNS di Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – guida pratica a DNSCap](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [protocollo dei comandi dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [gestione delle sessioni e ritorno a zero della sequenza in dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
