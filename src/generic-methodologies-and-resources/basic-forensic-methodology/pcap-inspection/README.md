# <span class="translation-source-anchor" id="pcap-inspection"></span>Esame di un pcap

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** e **PCAPNG** sono formati di acquisizione distinti; **PCAPNG è un successore flessibile ed estensibile di PCAP**, ma il supporto varia da uno strumento all'altro. Se uno strumento non è in grado di leggere PCAPNG, converti il file in PCAP con Wireshark o un altro strumento compatibile.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Strumenti online per i file pcap

- Se l'intestazione del tuo pcap è **danneggiata** dovresti provare a **ripararla** usando: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Estrai **informazioni** e cerca **malware** all'interno di un file pcap in [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Cerca **attività dannose** usando [**www.virustotal.com**](https://www.virustotal.com) e [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Analisi completa dei pcap dal browser con** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Análisis completo de pcap/PCAPNG desde el navegador con análisis local** en [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Estrai informazioni

I seguenti strumenti sono utili per estrarre statistiche, file e così via.

### Wireshark

> [!TIP]
> **Se intendi analizzare un PCAP, devi assolutamente sapere come usare Wireshark**

Puoi trovare alcuni trucchi per Wireshark in:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Analisi dei pcap dal browser.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Framework Xplico

[**Xplico**](https://github.com/xplico/xplico) è uno strumento di analisi forense di rete per sistemi Unix-like che decodifica i file PCAP e può estrarre email tramite POP/IMAP/SMTP, contenuti HTTP, chiamate VoIP SIP, dati FTP e dati TFTP.<sup>[[6]](#references)</sup>

**Installazione**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Esecuzione**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Accedi a _**127.0.0.1:9876**_ con le credenziali _**xplico:xplico**_

Quindi crea un **nuovo caso**, crea una **nuova sessione** all'interno del caso e **carica** il file pcap.

### NetworkMiner

Come Xplico, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) analizza il traffico PCAP per estrarre elementi quali file, immagini, email e password e raccoglie informazioni sugli host; la sua edizione gratuita è destinata principalmente a Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Puoi scaricare [**NetWitness Investigator da qui**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Funziona su Windows)**.\
Il produttore descrive il software gratuito come uno strumento interattivo per analizzare le sessioni di rete e classificare le attività dannose; attualmente l'accesso è disponibile tramite un modulo di contatto.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

I moduli documentati di BruteShark possono estrarre credenziali da HTTP, FTP, Telnet, IMAP e SMTP, esportare hash di autenticazione Kerberos, NTLM, CRAM-MD5 e HTTP-Digest per Hashcat, mappare nodi e utenti della rete, estrarre query DNS, ricostruire sessioni TCP/UDP ed estrarre file.<sup>[[9]](#references)</sup>

### Capinfos

Per impostazione predefinita, `capinfos` di Wireshark stampa un resoconto dettagliato di un file di acquisizione.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` cerca nei payload dei pacchetti tramite espressioni regolari e accetta filtri BPF; `-I` legge un file di acquisizione compatibile con pcap.<sup>[[11]](#references)</sup> L'esempio combina queste funzionalità per cercare una richiesta HTTP nel traffico selezionato.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Estrazione di file

L'uso di tecniche comuni di estrazione può essere utile per estrarre file e informazioni dal pcap:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Acquisizione delle credenziali

Puoi usare [PCredz](https://github.com/lgandx/PCredz) per estrarre credenziali da un file PCAP salvato o da un'interfaccia attiva.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Verifica di exploit e malware

### Suricata

**Installazione e configurazione**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Verifica del pcap**

L'opzione `-r` di Suricata riproduce un PCAP in modalità offline; in questo esempio, `-k none` disabilita i controlli del checksum, `-v` aumenta il livello di dettaglio dei log e `-l` seleziona la directory dei log.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Per la configurazione dell’interfaccia live, la configurazione IPS inline e la sintassi delle firme, consulta [Installazione di Suricata e regole](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Il flusso di lavoro PCAP offline descritto sopra rimane disponibile qui.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) elabora flussi HTTP da file PCAP, decomprime opzionalmente i flussi gzip, analizza i file estratti con YARA, scrive `report.txt` e può salvare i file corrispondenti in una directory.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Analisi del malware

Verifica se riesci a trovare tracce di malware noto:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Per i log strutturati invece che per un PCAP, usa [l’analisi delle connessioni con Zeek e RITA](../network-log-analysis.md#connection-durations-counts-and-beacons) e [l’analisi dei log DNS](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Altri trucchi per l’analisi dei pcap

Per una cattura contenente **esfiltrazione DNSCat non cifrata**, consulta [Decodifica delle query DNSCat e recupero del flusso](dnscat-exfiltration.md). La configurazione del tunnel DNSCat è un’attività separata.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Guida utente di Wireshark: aprire i file di cattura](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - servizio online di riparazione pcap / pcapng](https://f00l.de/hacking/pcapfix.php)
- [3] [Panoramica dell’API v3 di VirusTotal](https://docs.virustotal.com/reference/overview)
- [4] [Analisi ibrida](https://www.hybrid-analysis.com/)
- [5] [Analizzatore PCAP A-Packets](https://apackets.com/)
- [6] [Xplico - Informazioni](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [Versione freeware di NetWitness Investigator](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [Repository di BruteShark](https://github.com/odedshimon/BruteShark)
- [10] [Manuale di Wireshark `capinfos`](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Documentazione di ngrep](https://ngrep.sourceforge.net/usage.html)
- [12] [Repository di PCredz](https://github.com/lgandx/PCredz)
- [13] [Opzioni della riga di comando di Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [Repository di YaraPcap](https://github.com/kevthehermit/YaraPcap)
- [15] [Documentazione di Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Annuncio dell’API di caricamento di PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
