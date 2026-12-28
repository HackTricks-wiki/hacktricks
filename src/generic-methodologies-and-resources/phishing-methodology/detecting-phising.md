# <span class="translation-source-anchor" id="detecting-phishing"></span>Rilevare il phishing

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Introduzione

Per rilevare un tentativo di phishing è importante **comprendere le tecniche di phishing utilizzate oggi**. Nella pagina principale di questo articolo trovi queste informazioni; quindi, se non sai quali tecniche vengono utilizzate oggi, ti consiglio di visitare la pagina principale e leggere almeno quella sezione.

Questo articolo si basa sull’idea che gli **attaccanti cercheranno in qualche modo di imitare o utilizzare il nome di dominio della vittima**. Se il tuo dominio si chiama `example.com` e subisci un attacco di phishing tramite un nome di dominio completamente diverso, per qualche motivo, come `youwonthelottery.com`, queste tecniche non lo rileveranno.

## <span class="translation-source-anchor" id="domain-name-variations"></span>Varianti dei nomi di dominio

È abbastanza **facile** **individuare** i tentativi di **phishing** che utilizzano nell’email un nome di **dominio simile** .\
È sufficiente **generare un elenco dei nomi di phishing più probabili** che un attaccante potrebbe usare e **controllare** se sono **registrati** , oppure verificare semplicemente se c’è qualche **IP** che li utilizza.

### <span class="translation-source-anchor" id="finding-suspicious-domains"></span>Individuare i domini sospetti

A questo scopo, puoi usare uno qualsiasi dei seguenti strumenti. Entrambi risolvono i domini candidati per verificare se sono in uso.<sup>[[3]](#references)[[4]](#references)</sup>

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

Suggerimento: se generi un elenco di domini candidati, inseriscilo anche nei log del tuo resolver DNS per rilevare **le query NXDOMAIN provenienti dall’interno della tua organizzazione** (utenti che tentano di raggiungere un dominio con un errore di battitura prima che l’attaccante lo registri). Se le policy lo consentono, metti questi domini in sinkhole o bloccalili in anticipo.

### <span class="translation-source-anchor" id="bitflipping"></span>Bit flipping

**Per una breve spiegazione, consulta la pagina principale; per la ricerca originale sul bitsquatting di Windows.com, vedi [l’analisi di Remy Hax](https://remyhax.xyz/posts/bitsquatting-windows/) e [il report di BleepingComputer](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)**.<sup>[[1]](#references)[[2]](#references)</sup>

Ad esempio, una modifica di 1 bit nel dominio microsoft.com può trasformarlo in _windnws.com._\
**Gli attaccanti possono registrare il maggior numero possibile di domini ottenuti invertendo i bit e correlati alla vittima, per reindirizzare gli utenti legittimi alla propria infrastruttura**.<sup>[[1]](#references)[[2]](#references)</sup>

**È necessario monitorare anche tutti i possibili nomi di dominio ottenuti invertendo i bit.**

Se devi considerare anche i domini omoglifi o IDN simili (ad es. con caratteri latini e cirillici mescolati), controlla:

{{#ref}}
homograph-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="basic-checks"></span>Controlli di base

Una volta ottenuto un elenco di potenziali nomi di dominio sospetti, dovresti **controllarli** (principalmente sulle porte HTTP e HTTPS) per **verificare se utilizzano un modulo di accesso simile** a quello del dominio della vittima.\
Puoi anche controllare la porta 3333 per verificare se è aperta e se esegue un’istanza di `gophish`.\
È inoltre utile sapere **da quanto tempo esiste ciascun dominio sospetto individuato**: più è recente, maggiore è il rischio.\
Puoi anche acquisire **screenshot** delle pagine web sospette HTTP e/o HTTPS per verificare se sono effettivamente sospette e, in tal caso, **accedervi per esaminarle più a fondo**.

### <span class="translation-source-anchor" id="advanced-checks"></span>Controlli avanzati

Se vuoi fare un passo in più, ti consiglio di **monitorare quei domini sospetti e cercarne altri** di tanto in tanto (ogni giorno? bastano pochi secondi o minuti). Dovresti anche **controllare** le **porte** aperte degli IP correlati e **cercare istanze di `gophish` o strumenti simili** (sì, anche gli aggressori commettono errori) e **monitorare le pagine web HTTP e HTTPS dei domini e sottodomini sospetti** per vedere se hanno copiato moduli di accesso dalle pagine web della vittima.\
Per **automatizzare questa attività** , consiglierei di avere un elenco dei moduli di accesso dei domini della vittima, eseguire la scansione delle pagine web sospette e confrontare ciascun modulo di accesso trovato nei domini sospetti con ciascun modulo di accesso del dominio della vittima usando uno strumento come `ssdeep`.\
Se hai individuato i moduli di accesso dei domini sospetti, puoi provare a **inviare credenziali fasulle** e **verificare se vieni reindirizzato al dominio della vittima**.

---

### <span class="translation-source-anchor" id="hunting-by-favicon-and-web-fingerprints-shodancensys"></span>Ricerca tramite favicon e impronte digitali web (Shodan/Censys)

Molti kit di phishing riutilizzano le favicon del marchio che impersonano. Shodan calcola l'hash dei dati della favicon codificati in base64 con MurmurHash3, mentre Censys espone i propri campi hash delle favicon.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup> Puoi generare un hash compatibile con Shodan e usarlo per effettuare ricerche correlate:

Esempio Python (mmh3):

```python
import base64, requests, mmh3
url = "https://www.paypal.com/favicon.ico"  # change to your brand icon
b64 = base64.encodebytes(requests.get(url, timeout=10).content)
print(mmh3.hash(b64))  # e.g., 309020573
```

- Interroga Shodan: `http.favicon.hash:309020573`
- Con gli strumenti: prova strumenti della community come favfreak per calcolare hash e generare query Shodan.<sup>[[16]](#references)</sup>

Note
- Le favicon vengono riutilizzate; considera le corrispondenze come piste da seguire e verifica contenuti e certificati prima di agire.
- Combina euristiche basate sull'età del dominio e sulle parole chiave per ottenere maggiore precisione.

### <span class="translation-source-anchor" id="url-telemetry-hunting-urlscanio"></span>Ricerca tramite telemetria degli URL (urlscan.io)

`urlscan.io` archivia screenshot storici, DOM, richieste e metadati TLS degli URL inviati. Puoi cercare abusi del marchio e cloni:<sup>[[8]](#references)</sup>

Esempi di query (interfaccia o API):
- Trova domini simili, escludendo i tuoi domini legittimi: `page.domain:(/.*yourbrand.*/ AND NOT yourbrand.com AND NOT www.yourbrand.com)`
- Trova i siti che caricano direttamente le tue risorse: `domain:yourbrand.com AND NOT page.domain:yourbrand.com`
- Limita ai risultati recenti: aggiungi `AND date:>now-7d`

Esempio API:

```bash
# Search recent scans mentioning your brand
curl -s 'https://urlscan.io/api/v1/search/?q=page.domain:(/.*yourbrand.*/%20AND%20NOT%20yourbrand.com)%20AND%20date:>now-7d' \
  -H 'API-Key: <YOUR_URLSCAN_KEY>' | jq '.results[].page.url'
```

Dal JSON, esamina:
- `page.tlsIssuer`, `page.tlsValidFrom`, `page.tlsAgeDays` per individuare certificati molto recenti per domini simili
- valori di `task.source` come `certstream-suspicious` per collegare i risultati al monitoraggio CT

### <span class="translation-source-anchor" id="domain-age-via-rdap-scriptable"></span>Età del dominio tramite RDAP (con script)

RDAP restituisce eventi di registrazione leggibili dalle macchine. È utile per segnalare i **domini registrati di recente (NRD)**.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
# .com/.net RDAP (Verisign)
curl -s https://rdap.verisign.com/com/v1/domain/suspicious-example.com | \
  jq -r '.events[] | select(.eventAction=="registration") | .eventDate'

# Generic helper using rdap.net redirector
curl -s https://www.rdap.net/domain/suspicious-example.com | jq
```

Arricchisci la tua pipeline contrassegnando i domini con fasce di anzianità dalla registrazione (ad es. <7 giorni, <30 giorni) e stabilisci le priorità di triage di conseguenza.

### <span class="translation-source-anchor" id="tlsjax-fingerprints-to-spot-aitm-infrastructure"></span>Impronte TLS/JAx per individuare infrastrutture AiTM

Il phishing delle credenziali può utilizzare proxy inversi **Adversary-in-the-Middle (AiTM)** (ad es. Evilginx) per rubare i token di sessione.<sup>[[11]](#references)</sup> Puoi aggiungere rilevamenti lato rete:

- Registra le impronte TLS/HTTP (JA3/JA4/JA4S/JA4H) sul traffico in uscita. È stato osservato che alcune build di Evilginx presentano valori JA4 client/server stabili. Genera avvisi solo per le impronte note come dannose, considerandole un indicatore debole, e verifica sempre con informazioni sui contenuti e sui domini.<sup>[[12]](#references)</sup>
- Registra proattivamente i metadati dei certificati TLS (emittente, numero di SAN, uso di wildcard, validità) per gli host simili individuati tramite CT o urlscan e correla i dati con l'età DNS e la geolocalizzazione.

> Nota: considera le impronte un arricchimento, non un criterio di blocco esclusivo; i framework evolvono e possono randomizzarle o offuscarle.

### <span class="translation-source-anchor" id="domain-names-using-keywords"></span>Nomi di dominio che usano parole chiave

La pagina principale menziona anche una tecnica di variazione del nome di dominio che consiste nell'inserire il **nome di dominio della vittima all'interno di un dominio più grande** (ad es. paypal-financial.com per paypal.com).

#### <span class="translation-source-anchor" id="certificate-transparency"></span>Trasparenza dei certificati

I log di Certificate Transparency (CT) espongono le identità dei certificati, quindi cercare parole chiave di marchi nei nomi Subject o SAN può rivelare domini simili (ad esempio, un certificato per `paypal-financial.com` espone la parola chiave `paypal`). Se utile, filtra i risultati per data di emissione e CA e convalida i candidati, perché le corrispondenze alle parole chiave possono essere falsi positivi.<sup>[[13]](#references)</sup>

L'articolo originale di Patrik Hudak sulla [ricerca di domini di phishing](https://0xpatrik.com/phishing-domains/) illustra questo flusso di lavoro in Censys, inclusi i filtri per la data del certificato e per l'emittente, come Let's Encrypt.<sup>[[13]](#references)</sup>

![Risultati della ricerca di certificati in Censys usati per identificare domini simili](<../../images/image (1115).png>)

Puoi anche usare il servizio gratuito [**crt.sh**](https://crt.sh) per cercare una parola chiave e filtrare i risultati per data e CA.<sup>[[13]](#references)</sup>

![Ricerca di parole chiave in crt.sh per individuare identità di certificati sospette](<../../images/image (519).png>)

Il campo Matching Identities può aiutare a confrontare le identità del dominio reale con quelle dei domini sospetti, ma considera le corrispondenze come piste da approfondire, non come prove.<sup>[[13]](#references)</sup>

[*CertStream*](https://medium.com/cali-dog-security/introducing-certstream-3fc13bb98067) trasmette gli aggiornamenti CT in tempo quasi reale, e [*phishing_catcher*](https://github.com/x0rz/phishing_catcher) acquisisce quel flusso per valutare i nomi di certificati sospetti.<sup>[[14]](#references)[[15]](#references)</sup>

Consiglio pratico: durante il triage dei risultati CT, dai priorità agli NRD, ai registrar non attendibili o sconosciuti, ai WHOIS con proxy per la privacy e ai certificati con orari `NotBefore` molto recenti. Mantieni una lista consentita dei domini e dei marchi di tua proprietà per ridurre il rumore.

#### <span class="translation-source-anchor" id="new-domains"></span>**Nuovi domini**

Una seconda opzione consiste nel raccogliere i domini appena registrati per TLD (ad esempio tramite [Whoxy](https://www.whoxy.com/newly-registered-domains/)) e filtrare le parole chiave dei marchi. Questo metodo non rileva il phishing ospitato su sottodomini quando la parola chiave è assente dal dominio registrato.<sup>[[13]](#references)</sup>

Un'ulteriore euristica: considera con particolare sospetto alcuni **TLD con estensioni di file** (ad es. `.zip`, `.mov`) durante la generazione degli avvisi. Nei messaggi-esca vengono spesso confusi con nomi di file; combina il segnale del TLD con le parole chiave dei marchi e l'età degli NRD per ottenere maggiore precisione.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Remy Hax – Bitsquatting di Windows.com](https://remyhax.xyz/posts/bitsquatting-windows/)
- [2] [Dirottamento del traffico verso windows.com di Microsoft tramite bit flipping](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [3] [dnstwist](https://github.com/elceef/dnstwist)
- [4] [urlcrazy](https://github.com/urbanadventurer/urlcrazy)
- [5] [Approfondimento: http.favicon](https://blog.shodan.io/deep-dive-http-favicon/)
- [6] [Documentazione mmh3](https://mmh3.readthedocs.io/en/stable/quickstart.html)
- [7] [Dataset delle proprietà web della piattaforma](https://docs.censys.com/docs/platform-web-property-dataset)
- [8] [urlscan.io – Riferimento dell’API di ricerca](https://urlscan.io/docs/search/)
- [9] [Guida al Registration Data Access Protocol](https://www.verisign.com/news-insights/registration-data-access-protocol/help/)
- [10] [RFC 9083: risposte JSON per il Registration Data Access Protocol](https://www.rfc-editor.org/rfc/rfc9083.html)
- [11] [Tattiche per i token: come prevenire, rilevare e contrastare il furto di token cloud](https://www.microsoft.com/en-us/security/blog/2022/11/16/token-tactics-how-to-prevent-detect-and-respond-to-cloud-token-theft/)
- [12] [Blog APNIC – Fingerprinting di rete JA4+](https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/)
- [13] [Patrik Hudak – Individuare il phishing: strumenti e tecniche](https://0xpatrik.com/phishing-domains/)
- [14] [Ryan Sears – Presentazione di CertStream](https://medium.com/cali-dog-security/introducing-certstream-3fc13bb98067)
- [15] [x0rz – Rilevatore di phishing](https://github.com/x0rz/phishing_catcher)
- [16] [Devansh Batham – FavFreak](https://github.com/devanshbatham/FavFreak)

{{#include ../../banners/hacktricks-training.md}}
