# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Ricognizione della rete locale e dei socket

{{#include ../../banners/hacktricks-training.md}}

Dopo aver ottenuto una shell su un host Linux, i bersagli di rete più utili spesso non sono esposti all’esterno. Servizi accessibili solo tramite loopback, reti veth, socket Unix, listener temporanei, acquisizioni di pacchetti e regole del firewall locale possono esporre credenziali o superfici di attacco accessibili solo localmente.

Questa pagina si concentra su tecniche pratiche di post-exploitation locale, non sui test di penetrazione generali delle reti remote. Consulta [Informazioni di rete](./) per i flussi di lavoro correlati.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Enumerazione di loopback e servizi locali

Inizia identificando i servizi in ascolto, i relativi indirizzi di bind e, quando i permessi lo consentono, il processo proprietario.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Schemi importanti:

- `127.0.0.1:<port>` o `[::1]:<port>`: per impostazione predefinita, raggiungibili solo dall’host.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: raggiungibile su tutte le interfacce IPv4, salvo filtri.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` o `192.168.0.0/16` su `veth*`, `docker*`, `br-*`, `cni*`: probabilmente reti di container o di laboratorio locale.<sup>[[23]](#references)[[24]](#references)</sup>
- Socket Unix in `/run`, `/var/run`, `/tmp` o nelle directory delle applicazioni: superfici IPC locali.<sup>[[5]](#references)</sup>

Per il problema storico di parsing dei socket di [snapd, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), esamina il demone in esecuzione, il relativo socket API locale e la revisione del pacchetto o dello snap installato, confrontandoli con la correzione prevista per quella distribuzione. Il bug riguardava la convalida da parte di snapd dell’indirizzo del socket di un peer, non `snap-confine`; un file `snap-confine` con set-user-ID o il solo numero di versione upstream non bastano a dimostrare l’esposizione. Ubuntu ha distribuito le correzioni con versioni dei pacchetti specifiche per ciascuna release e snapd potrebbe essersi aggiornato tramite uno snap indipendentemente dal pacchetto della distribuzione. Prima di valutare il confine dell’API privilegiata, verifica la build effettivamente in esecuzione e la raggiungibilità del socket locale. L’enumerazione passiva non dovrebbe inviare richieste socket appositamente predisposte né installare uno snap.

Un listener loopback avviato tramite [`socat` con `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) può inoltrare l’input del client locale a un programma separato. Prima di considerare un servizio personalizzato di proprietà di root una pista per l’escalation dei privilegi, correla il comando del listener, il percorso dell’eseguibile, l’identità effettiva del processo figlio, la raggiungibilità locale e l’autenticazione. Per dimostrare una falla di sicurezza della memoria o un percorso non sicuro dall’input al comando servono prove relative al binario e alla build specifici; il numero della porta, il processo `socat` o la proprietà di root, da soli, non bastano. L’enumerazione passiva dovrebbe limitarsi ai metadati di processi, socket e file, senza inviare input al servizio.

Un master Salt locale può essere in ascolto sulle porte TCP 4505 e 4506, anche su loopback o su una porta dell’host pubblicata da un container. Le [note di rilascio di Salt 3000.2](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) descrivono una falla che consentiva l’accesso ai metodi senza autenticazione, CVE-2020-11651, corretta nelle versioni upstream 2019.2.4 e 3000.2. Prima di considerarlo una pista per l’escalation, correla il listener con il processo `salt-master` effettivo, l’interfaccia raggiungibile, il pacchetto installato e le patch del fornitore, nonché l’identità effettiva del container o dell’host; la porta o una versione upstream, da sole, non sono una prova. Se il master è in esecuzione all’interno di un container, l’impatto su root dell’host è una questione distinta: verifica che nel container sia montato un socket API del runtime dell’host utilizzabile e accessibile. Per stabilire l’esposizione, l’enumerazione passiva non dovrebbe interrogare il server di richieste Salt né creare un container. Consulta la [documentazione delle porte di Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) e il [triage dell'API runtime](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Mappa le porte locali con sonde leggere.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Usa `nmap` localmente, se disponibile.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Servizi attivati tramite socket e accesso di rete ereditato

Un listener gestito da systemd può avviare un servizio attualmente inattivo alla prima connessione. Non scartare un endpoint solo perché il relativo demone non compare in `ps`.<sup>[[29]](#references)</sup>

Mappa gli indirizzi dei socket alle unità che attivano. `--all` include le unità socket inattive, quindi confronta l'elenco con `ActiveState` e i listener attivi. Il comando del gestore utente riguarda il gestore dell'utente corrente, non i socket di tutti gli utenti.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Sostituisci `app.socket` con un'unità individuata e segui la destinazione `ACTIVATES`/`Triggers`. Con `Accept=yes`, esamina il modello `app@.service` corrispondente e qualsiasi istanza attiva invece di dare per scontato `app.service`.<sup>[[29]](#references)</sup> Leggi entrambi i file di unità e i drop-in con `cat`, poi confronta le proprietà caricate con `show`: i file modificati senza ricaricare il gestore potrebbero differire dalla configurazione caricata.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Cerca controlli applicati al confine sbagliato:

- **`PrivateNetwork=yes` sul servizio:** i socket di attivazione provengono normalmente dallo spazio dei nomi di rete dell'host e restano utilizzabili dal servizio isolato. Esegui il test dallo spazio dei nomi del socket, non dal loopback privato del servizio; verifica se l'unità socket stessa seleziona un altro spazio dei nomi.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` sul servizio:** non vieta l'uso di un socket TCP ereditato. Limita la creazione dei socket, non l'uso dei descrittori di attivazione tramite socket.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` solo sul servizio:** il relativo elenco di accesso IP non filtra i descrittori ricevuti tramite l'attivazione dei socket. Esamina gli elenchi di autorizzazione e di negazione dell'unità socket stessa e delle slice padre prima di concludere che l'endpoint è bloccato. Questi filtri IP non si applicano ai socket Unix.<sup>[[32]](#references)</sup>

Dopo aver individuato un listener HTTP, verifica la raggiungibilità come account di accesso iniziale, senza modificare unità o regole del firewall. La richiesta può attivare il servizio.<sup>[[29]](#references)</sup> Disabilita l'uso dei proxy per questo test diretto e imposta un limite di durata.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Una risposta dimostra la raggiungibilità, non l'autorizzazione a eseguire operazioni API privilegiate. Prosegui con [Interazione con socket Unix](#unix-socket-interaction-and-command-injection) o [iniezione di comandi tramite socket](socket-command-injection.md), a seconda dei casi. Le [unità di servizio/socket scrivibili](../interesting-files-permissions/write-to-root.md#service--socket-files) costituiscono un percorso di escalation separato.

Ubuntu 24.04 LTS è un esempio concreto di configurazione dei listener generata: il generatore di socket SSH ricava le impostazioni di porta e indirizzo dalla configurazione del demone SSH. Esamina i drop-in dei socket e i listener caricati, anziché basarti solo sul file di configurazione del demone.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Reti veth e subnet dei container nascoste

Gli ambienti containerizzati o di laboratorio spesso espongono i servizi solo su una rete bridge o su una subnet veth. Elenca le interfacce e le route prima di presumere che un servizio sia irraggiungibile.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Individua le probabili subnet locali.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Esamina con cautela una subnet individuata.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Questa tecnica è utile quando un pannello web, un endpoint di debug o un servizio ausiliario è nascosto alle scansioni esterne, ma raggiungibile dall'host compromesso o dalla rete del container.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Token dei servizi notebook tra utenti diversi

Un servizio notebook in loopback può autenticarsi con un token di avvio stampato nell'output del processo. Se quell'output viene reindirizzato in un log leggibile da un altro account locale, il token può superare il confine tra utenti e consentire l'esecuzione di codice con l'account del server notebook. Prima di considerare un percorso di log come possibile vettore di escalation, verifica insieme il proprietario del processo in ascolto, la destinazione e i permessi del log, la configurazione attuale del token e i controlli di accesso al notebook. Durante l'enumerazione passiva, elenca i metadati dei log; non stampare i token né connetterti al servizio solo per classificare l'host.

Un servizio Jupyter Lab può esporre il token anche in un `ExecStart` di systemd leggibile o nella riga di comando del processo in esecuzione (`ps auxww`), anziché solo nei log di avvio. Nell'esempio segnalato, `User=analyst` e `--ServerApp.token` identificavano sia la credenziale sia l'account associato a un listener su `127.0.0.1:8888`. Con accesso all'host, il token e `ssh -L 8888:127.0.0.1:8888 user@host` hanno consentito l'accesso al Terminal di Jupyter Lab con l'account dell'utente del servizio. Verifica insieme l'utente effettivo dell'unità, gli argomenti del processo, il listener e la validità del token; il binding su loopback, da solo, non costituisce un confine di autorizzazione.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Pivot locale con socat o SSH

Se un servizio è associato al loopback, esponilo tramite un canale consentito invece di modificare il servizio stesso.

Inoltra tramite SSH un servizio HTTP accessibile solo localmente.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Collega una porta locale con `socat` se hai già accesso alla shell.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Inoltra un socket Unix a TCP per i test locali.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Questo, di per sé, non sfrutta alcuna vulnerabilità. Rende raggiungibile dai tuoi strumenti una superficie accessibile solo localmente, così puoi interagirci come con un normale servizio.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Raccolta di banner e protocolli semplici

Non tutti i servizi usano HTTP. Molti servizi locali rivelano informazioni sufficienti tramite un banner o un protocollo a riga singola.

Probe di base.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Verifica HTTP senza browser.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Per TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

L’obiettivo è identificare il protocollo, il meccanismo di autenticazione, la versione e se il servizio si fida dei client locali.

Per un listener aiohttp, esamina la configurazione delle route statiche oltre alla versione. CVE-2024-23334 riguarda aiohttp nelle versioni precedenti alla 3.9.2 quando una route statica abilita `follow_symlinks=True`: le richieste a quella route possono leggere file al di fuori della directory statica. Se il servizio viene eseguito come root, potrebbe esporre i file leggibili da root, purché la route sia raggiungibile. Un banner di versione o un binding su loopback, da soli, non dimostrano che la configurazione sia vulnerabile o che sia possibile accedere ai file.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Acquisizione del traffico loopback

Il traffico locale può esporre intestazioni, token bearer, credenziali Basic Auth o segreti specifici dell’applicazione.<sup>[[17]](#references)[[25]](#references)</sup> Acquisisci traffico solo in ambienti autorizzati.

Acquisisci il traffico HTTP su loopback.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Acquisisci il traffico di uno specifico servizio locale.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Decodifica Basic Auth da un’intestazione acquisita o registrata.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Stringhe utili da cercare nelle acquisizioni di testo:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Registrazione delle chiavi TLS

Se in un ambiente di test puoi controllare l’ambiente del processo client, `SSLKEYLOGFILE` può consentire di decrittare le sessioni TLS in Wireshark o in strumenti compatibili.<sup>[[19]](#references)[[20]](#references)</sup> È utile per comprendere il traffico HTTPS locale senza attaccare TLS.

Avvia un client con la registrazione delle chiavi abilitata.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Acquisisci il traffico contemporaneamente.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Poi carica `/tmp/tls.pcap` e `/tmp/sslkeys.log` in Wireshark. Funziona solo se la libreria client supporta la registrazione delle chiavi in stile NSS e puoi impostare l’ambiente prima di stabilire la connessione.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Interazione con socket Unix e command injection

I socket Unix sono endpoint IPC locali.<sup>[[5]](#references)</sup> Possono esporre API HTTP, protocolli personalizzati o gestori di comandi non sicuri.<sup>[[12]](#references)[[14]](#references)</sup>

Un socket di proprietà di root con permessi di scrittura per il gruppo è un confine di autorizzazione, non una vulnerabilità di per sé. Confronta il gruppo e i permessi con l’account corrente, identifica il processo in ascolto ed esamina cosa accetta dai client prima di valutare il rischio. In particolare, un servizio privilegiato che esegue PHP inviato può oltrepassare un secondo confine se si fida anche di un percorso `php.ini` scelto dal chiamante o consente a quest’ultimo di modificare `disable_functions` o `open_basedir`; esamina la configurazione effettiva e il processo di convalida del servizio. La [guida alla configurazione di PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) illustra queste direttive. I soli metadati del socket non dimostrano l’esecuzione di codice.

Individuare i socket.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Interagire con HTTP tramite un socket Unix.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Interagire con un socket raw.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Se l’input del socket controllato dall’utente viene passato a una shell o a un helper privilegiato, può trasformarsi in un’iniezione di comandi.<sup>[[26]](#references)</sup> Per un esempio specifico, consulta [Iniezione di comandi tramite socket](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Revisione di nftables e modifiche autorizzate alle regole

Le regole del firewall locale possono spiegare perché un servizio è visibile localmente ma bloccato dall’esterno, o perché una porta alta risulta irraggiungibile da una determinata interfaccia.<sup>[[22]](#references)</sup>

Esaminare le regole.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Cercare regole di scarto che interessano una porta di destinazione.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

In un laboratorio autorizzato, rimuovere una specifica regola di blocco usando il relativo handle.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

È preferibile eliminare l’handle esatto anziché svuotare intere tabelle. La tecnica consiste nell’individuare il filtro preciso che causa il comportamento e modificare solo quella regola.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Flusso di lavoro rapido

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Dai la priorità ai servizi accessibili solo localmente, eseguiti con un utente più privilegiato, che espongono funzioni di amministrazione/debug o si fidano dei client loopback o della rete dei container.



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [ss(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: architettura di indirizzamento IP versione 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Reindirizzamenti (manuale di riferimento di Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [invocazione di timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Tecniche di scansione delle porte (guida di riferimento di Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Individuazione degli host (guida di riferimento di Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Specificazione delle porte e ordine di scansione (Guida di riferimento di Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — pagina del manuale di Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — pagina del manuale di OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — Documentazione di OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: lo schema di autenticazione HTTP «Basic»](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [invocazione di base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — Documentazione di OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wiki di Wireshark](https://wiki.wireshark.org/tls)
- [21] [Guida utente di Wireshark](https://www.wireshark.org/docs/wsug_html/)
- [22] [manuale di nftables](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Allocazione degli indirizzi per le reti private (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Il framework di autorizzazione OAuth 2.0: utilizzo dei token Bearer (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: neutralizzazione impropria degli elementi speciali usati in un comando del sistema operativo](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Avviso dei manutentori di aiohttp: attraversamento dei percorsi statici con follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — token Jupyter esposto tramite systemd e argomenti dei processi](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — Configurazione delle unità socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — Esamina le unità, i socket e le proprietà caricate](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — Namespace di rete e restrizioni delle famiglie di indirizzi](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — Elenchi di accesso IP per socket e servizi](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd ora usa l’attivazione basata su socket](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: impostazione RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
