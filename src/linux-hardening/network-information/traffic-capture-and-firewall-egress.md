# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Analisi del traffico, firewall e traffico in uscita

{{#include ../../banners/hacktricks-training.md}}

Dopo aver individuato [i listener locali e i socket Unix](local-network-and-socket-triage.md), verifica quali interfacce trasportano il relativo traffico e quali regole del firewall o del proxy influiscono sulla raggiungibilità. Un servizio disponibile solo tramite loopback può trasportare intestazioni HTTP sensibili anche se non è raggiungibile da un altro host.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Verifica i permessi di cattura e scegli un'interfaccia

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

`dumpcap` può disporre delle funzionalità di cattura dei pacchetti anche se l'utente corrente non ha accesso a sudo. Verifica le funzionalità effettive dell'eseguibile e i permessi dei gruppi. Cattura solo l'interfaccia, la durata e il filtro strettamente necessari: una cattura può contenere credenziali o dati personali.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` ricostruisce i flussi TCP in testo non cifrato; `tshark` può filtrare una cattura ed estrarne i campi. Per il traffico TLS, la decifratura richiede le chiavi dell'endpoint oppure un client supportato configurato con `SSLKEYLOGFILE` prima della connessione. La [pagina di analisi della rete locale](local-network-and-socket-triage.md#tls-key-logging) illustra questa procedura. Non considerare una cattura cifrata come testo non cifrato leggibile.

Gli artefatti di incidenti archiviati possono modificare questa valutazione. Un [core dump di Linux è un'immagine della memoria di un processo](https://man7.org/linux/man-pages/man5/core.5.html), che può conservare una chiave di sessione; se un dump leggibile e una cattura di pacchetti provengono dallo stesso processo e dalla stessa sessione, un analista potrebbe riuscire a decifrare quel traffico. Per prima cosa, inventaria i percorsi e i permessi degli artefatti; poi verifica separatamente l'identità del processo, l'ora della cattura, il protocollo e il formato della chiave. Il traffico decifrato o un archivio recuperato costituiscono una pista di divulgazione, non una prova dell'accesso all'account di un altro utente: eventuali frammenti di una chiave SSH devono comunque essere ricostruiti, associati alla chiave pubblica corrispondente e accettati dai criteri SSH di quell'account. Evita di includere il contenuto dei core dump o i payload delle catture nell'output di enumerazioni estese.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Individua i livelli del firewall

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` e `iptables` possono essere esposti tramite wrapper della distribuzione, come UFW o firewalld. Leggi le regole attive e la configurazione persistente del wrapper; una regola visibile in una rappresentazione potrebbe essere stata generata da un altro strumento. Prima di attribuire il blocco di un servizio a una determinata regola, controlla l'interfaccia, la direzione, l'origine, la destinazione, il protocollo, la porta e lo stato della connessione. Per un esempio mirato, consulta [l'analisi delle regole nftables](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes).

Per un riferimento alle regole, consulta [catene, filtraggio e persistenza di iptables](iptables-and-suricata.md#iptables). Per l’installazione di IDS/IPS, la configurazione inline e le firme, consulta [configurazione e regole di Suricata](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Verifica il traffico in uscita e il comportamento del proxy

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Distingui un errore DNS da un errore TCP, TLS o del proxy. Verifica la destinazione e il protocollo specifici pertinenti alla valutazione: la raggiungibilità ICMP non implica che TCP o UDP siano consentiti. Se è configurato un proxy, confronta la richiesta che dovrebbe passare tramite proxy con la stessa destinazione applicando le regole `no_proxy` pertinenti. Anche un inoltro di porta locale può rendere disponibile altrove un servizio loopback; se la situazione osservata non corrisponde a quella indicata dal firewall, controlla i listener attivi e i tunnel SSH.
{{#include ../../banners/hacktricks-training.md}}
