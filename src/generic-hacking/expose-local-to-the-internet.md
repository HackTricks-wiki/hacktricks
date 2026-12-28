# <span class="translation-source-anchor" id="expose-local-to-the-internet"></span>Esporre il locale a Internet

{{#include ../banners/hacktricks-training.md}}

**L’obiettivo di questa pagina è proporre alternative che consentano ALMENO di esporre su Internet porte TCP locali grezze e siti web locali (HTTP) SENZA dover installare nulla sull’altro server (solo in locale, se necessario).**

Per l’inoltro tra host anziché la pubblicazione di un servizio tramite un relay pubblico, consulta [Tunneling e port forwarding](tunneling-and-port-forwarding.md).

## **Serveo**

La documentazione di Serveo descrive l’inoltro SSH per endpoint HTTP e l’inoltro TCP privato/pubblico. La porta `0` richiede una porta TCP pubblica casuale anche per le sessioni anonime, ma tali sessioni hanno limiti di durata e connessione ridotti; per richiedere una porta TCP pubblica specifica è necessario un account a pagamento.<sup>[[1]](#references)</sup>

```bash
# Get a random port from serveo.net to expose local port 4444
ssh -R 0:localhost:4444 serveo.net

# Expose a web listening in localhost:3000 in a random https URL
ssh -R 80:localhost:3000 serveo.net
```

## SocketXP

La guida introduttiva di SocketXP documenta `socketxp connect tcp://localhost:22` e `socketxp connect http://localhost:8080` per i tunnel TCP e HTTP; prima, l’agente deve essere autenticato con un token del portale.<sup>[[2]](#references)</sup>

```bash
# Expose tcp port 22
socketxp connect tcp://localhost:22

# Expose http port 8080
socketxp connect http://localhost:8080
```

## Ngrok

La CLI di ngrok documenta i tunnel HTTP e TCP. Gli endpoint TCP richiedono un indirizzo TCP riservato nell’account; il piano gratuito richiede anche un metodo di pagamento valido, che, come specificato nelle FAQ, non comporta addebiti.<sup>[[3]](#references)[[4]](#references)</sup>

```bash
# Expose a local web service on port 8000
ngrok http 8000

# Expose a local TCP service on port 9000
ngrok tcp 9000
```

## Telebit

La guida della CLI legacy di Telebit.js documenta `telebit http <port>` per l’inoltro HTTPS e `telebit tcp <local> [remote]` per il TCP grezzo; la disponibilità dipende dalla distribuzione e dal relay.<sup>[[5]](#references)</sup>

```bash
# Expose web in 3000
/Users/username/Applications/telebit/bin/telebit http 3000

# Expose port in 9000
/Users/username/Applications/telebit/bin/telebit tcp 9000
```

## LocalXpose

Il sito attuale di LocalXpose documenta `loclx tunnel http --to 3000`, elenca il supporto per HTTP/TLS/TCP/UDP e specifica che il piano gratuito è destinato all’uso personale e commerciale leggero, mentre il tunneling TCP è una funzionalità dei piani a pagamento.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
# Expose a local web service on port 8989
loclx tunnel http --to 8989

# Expose a local TCP service on port 4545 (paid plan)
loclx tunnel tcp --to 4545
```

## <span class="translation-source-anchor" id="expose"></span>Esporre

La documentazione di Expose descrive `expose share` per gli URL locali HTTP/HTTPS e il comando `expose share-port`, disponibile solo con PRO, per le porte TCP.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Expose a local HTTP service on port 3000
./expose share http://localhost:3000

# Expose a local TCP service on port 4444 (PRO)
./expose share-port 4444
```

## Localtunnel

Il repository ufficiale di localtunnel descrive come esporre localhost per i test e documenta il comando NPX riportato di seguito.<sup>[[10]](#references)</sup>

```bash
# Expose web in port 8000
npx localtunnel --port 8000
```

## <span class="translation-source-anchor" id="cloudflare-tunnel-cloudflared"></span>tunnel di Cloudflare (cloudflared)

La documentazione attuale di Cloudflare presenta i tunnel «Quick» senza autenticazione per lo sviluppo locale; inoltre, la panoramica del prodotto elenca HTTP, HTTPS, TCP, SSH e RDP tra i protocolli pubblicabili supportati.<sup>[[11]](#references)[[12]](#references)</sup> A differenza di HTTP(S), le route TCP, SSH e RDP pubblicate non sono accessibili direttamente con un client standard: Cloudflare richiede `cloudflared` sul client che si connette, quindi queste route non soddisfano il requisito di questa pagina di non installare un client per il TCP grezzo.<sup>[[24]](#references)</sup>

Per un tunnel denominato gestito localmente, Cloudflare documenta il flusso di lavoro `tunnel login`, `create`, `route dns` e `--config ... run ...`.<sup>[[13]](#references)[[14]](#references)[[17]](#references)</sup>

```bash
# Quick Tunnel exposing localhost:8080 (random trycloudflare subdomain)
cloudflared tunnel --url http://localhost:8080

# Named tunnel bound to a DNS record
cloudflared tunnel login                       # authenticate with Cloudflare
cloudflared tunnel create my-tunnel
cloudflared tunnel route dns my-tunnel app.example.com
cloudflared tunnel --config tunnel.yml run my-tunnel
```

I tunnel denominati possono definire più regole di ingresso in YAML; le policy di Cloudflare Access possono controllare l’accesso alle applicazioni pubblicate e Cloudflare documenta le modalità di distribuzione tramite servizi e Docker per eseguire i connettori. I Quick Tunnel sono tunnel di test temporanei e anonimi, con un limite di 200 richieste simultanee e senza supporto per Server-Sent Events (SSE).<sup>[[11]](#references)[[15]](#references)[[16]](#references)[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tailscale-funnel--serve"></span>Tailscale: accesso pubblico / pubblicazione

La CLI attuale di Tailscale usa Serve per la condivisione riservata alla tailnet e Funnel per la condivisione pubblica. I comandi supportano destinazioni proxy inverso HTTP/HTTPS e l'inoltro TCP; la modalità TCP grezza di Funnel è limitata alle porte 443, 8443 e 10000.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Share localhost:3000 within the tailnet
sudo tailscale serve 3000

# Publish it publicly on port 443 with Funnel
sudo tailscale funnel --https=443 localhost:3000

# Forward raw TCP (expose local SSH)
sudo tailscale funnel --tcp=10000 tcp://localhost:22
```

Usa `--bg` per mantenere la configurazione senza lasciare un processo in primo piano e usa `tailscale funnel status` per verificare quali servizi sono raggiungibili da Internet pubblico. Per le destinazioni HTTPS di Funnel, Tailscale documenta la terminazione TLS sul nodo locale prima di inoltrare la richiesta al servizio locale.<sup>[[18]](#references)[[19]](#references)</sup>

## <span class="translation-source-anchor" id="fast-reverse-proxy-frp"></span>Proxy inverso rapido (frp)

`frp` è un'opzione self-hosted in cui controlli il server di rendez-vous (`frps`) e il client (`frpc`); la documentazione illustra l'inoltro di servizi locali dietro NAT o firewall tramite porte/domini remoti deterministici.<sup>[[20]](#references)</sup>

<details>
<summary>Configurazione di esempio di frps/frpc</summary>

```bash
# Server: start frps with its server configuration
./frps -c frps.toml

# Client: save this as frpc.toml, then start it
cat > frpc.toml <<'EOF'
serverAddr = "c2.example.com"
serverPort = 7000

[[proxies]]
name = "ssh"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000

[[proxies]]
name = "panel"
type = "http"
localPort = 8080
customDomains = ["panel.example.com"]
EOF
./frpc -c frpc.toml
```

</details>

La documentazione attuale del progetto include il trasporto QUIC, l'autenticazione con token/OIDC, limiti di banda, controlli di integrità e mappature di intervalli con template Go: consulta la versione corrispondente alla tua distribuzione prima di usare una qualsiasi di queste opzioni.<sup>[[20]](#references)</sup>

## <span class="translation-source-anchor" id="pinggy-ssh-based"></span>Pinggy (basato su SSH)

Pinggy documenta l'inoltro inverso SSH tramite la porta 443, quindi può funzionare nelle reti in cui le connessioni SSH in uscita sulla porta 22 sono bloccate. Il piano gratuito scade dopo 60 minuti e, dopo la riconnessione, usa un nuovo URL; il piano Pro aggiunge tunnel persistenti e domini personalizzati.<sup>[[21]](#references)[[22]](#references)</sup>

```bash
# Random subdomain exposing localhost:3000 via SSH reverse tunnel
ssh -p 443 -R0:localhost:3000 qr@free.pinggy.io
```

Con il piano Pro puoi richiedere domini personalizzati e tunnel persistenti.<sup>[[22]](#references)</sup> Puoi riciclare automaticamente i tunnel temporanei racchiudendo il comando in un ciclo.

## <span class="translation-source-anchor" id="threat-intel--opsec-notes"></span>Note su threat intelligence e OPSEC

Gli avversari hanno abusato dei tunnel effimeri, inclusi gli endpoint `trycloudflare.com` di Cloudflare che non richiedono autenticazione, per distribuire trojan di accesso remoto tramite infrastrutture temporanee. Proofpoint ha segnalato attività osservate per la prima volta nel febbraio 2024 che coinvolgevano Xworm, AsyncRAT, VenomRAT, GuLoader e Remcos, e ha osservato che i tunnel temporanei complicano le difese basate su elenchi di blocco statici.<sup>[[23]](#references)</sup> Valuta di ruotare proattivamente tunnel e domini, e monitora le tipiche richieste DNS esterne dirette al tunneler che stai usando, così da individuare per tempo le attività di rilevamento del blue team o i tentativi di blocco dell'infrastruttura.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione di Serveo](https://serveo.net/docs/)
- [2] [Documentazione di SocketXP - Guida introduttiva](https://docs.socketxp.com/guide/getting-started/getting-started/)
- [3] [Interfaccia a riga di comando di ngrok Agent](https://ngrok.com/docs/agent/cli)
- [4] [Domande frequenti su ngrok](https://ngrok.com/docs/faq)
- [5] [Guida legacy alla CLI di Telebit.js](https://git.rootprojects.org/root/telebit.js/src/commit/4aaa87fd6ca5a8b149ce4a5f9d7b22ee5052f5d7/lib/en-us.toml)
- [6] [LocalXpose](https://localxpose.io/)
- [7] [Documentazione di LocalXpose](https://localxpose.gitbook.io/docs)
- [8] [Expose - Condivisione di siti](https://expose.dev/docs/client/sharing)
- [9] [Expose - Condivisione delle porte TCP](https://github.com/exposedev/expose/blob/master/docs/client/sharing-tcp-ports.md)
- [10] [repository localtunnel/localtunnel](https://github.com/localtunnel/localtunnel)
- [11] [Documentazione Cloudflare - Configurare Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [12] [Panoramica di Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [13] [Documentazione Cloudflare - Comandi utili per i tunnel](https://developers.cloudflare.com/tunnel/advanced/local-management/tunnel-useful-commands/)
- [14] [Documentazione Cloudflare - Routing](https://developers.cloudflare.com/tunnel/routing/)
- [15] [Documentazione Cloudflare - File di configurazione](https://developers.cloudflare.com/tunnel/advanced/local-management/configuration-file/)
- [16] [Policy di Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/)
- [17] [Documentazione Cloudflare - Parametri di esecuzione](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [18] [Comando Serve di Tailscale](https://tailscale.com/docs/reference/tailscale-cli/serve)
- [19] [Comando Funnel di Tailscale](https://tailscale.com/docs/reference/tailscale-cli/funnel)
- [20] [fatedier/frp - repository Fast Reverse Proxy](https://github.com/fatedier/frp)
- [21] [Documentazione Pinggy - Utilizzo](https://pinggy.io/docs/usages/)
- [22] [Pinggy - Tunnel localhost semplici](https://pinggy.io/)
- [23] [Proofpoint - Un attore di minacce abusa di Cloudflare Tunnels per distribuire RAT](https://www.proofpoint.com/uk/blog/threat-insight/threat-actor-abuses-cloudflare-tunnels-deliver-rats)
- [24] [Documentazione Cloudflare - Routing dei tunnel e protocolli supportati](https://developers.cloudflare.com/tunnel/concepts/routing/)

{{#include ../banners/hacktricks-training.md}}
