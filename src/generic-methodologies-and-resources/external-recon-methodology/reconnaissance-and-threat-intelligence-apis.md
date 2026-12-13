# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>API di ricognizione e threat intelligence

{{#include ../../banners/hacktricks-training.md}}

Questi servizi supportano flussi di lavoro di ricognizione, reputazione, violazioni dei dati o arricchimento. Le API, le quote, i prezzi e gli usi consentiti cambiano frequentemente; prima di inviare identificativi dei clienti o dati sensibili, consulta la documentazione aggiornata del fornitore e verifica l’autorizzazione dell’incarico. Per la sequenza di individuazione degli asset, consulta [Metodologia di ricognizione esterna](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Progetto Honey Pot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Verifica se un indirizzo IP è stato associato ad attività sospette o dannose. L’accesso potrebbe richiedere un account o una chiave API.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Verifica se un indirizzo IP, un nome utente o un indirizzo e-mail è stato associato alla registrazione automatizzata di account o ad altre attività di bot segnalate.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Trova e verifica indirizzi e-mail professionali e schemi di contatto associati ai domini. Consulta il piano attuale per conoscere i limiti delle richieste e gli usi consentiti.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Cerca indicatori di threat intelligence e attività associati a indirizzi IP e domini.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Arricchisci un indirizzo e-mail, un dominio o un’azienda con i dati aziendali e di profilo disponibili. Copertura, accesso e vincoli di privacy dipendono dal prodotto e dal piano attuali.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Individua le tecnologie rilevate sui siti web e ottieni dati storici o sulle relazioni, se consentito dal piano scelto.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Verifica se un indirizzo IP è associato ad attività sospette o dannose. Controlla i piani e i limiti API attuali.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Consulta la classificazione e le informazioni di threat intelligence di FortiGuard per domini, URL o indirizzi IP. La disponibilità varia in base al servizio.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Verifica se un indirizzo IP è inserito in un elenco per attività di spam segnalate.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Ottieni la reputazione di un dominio in base alla community del servizio e ad altri segnali.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Ottieni geolocalizzazione, ASN, organizzazione e metadati correlati per un indirizzo IP. Verifica le quote del piano attuale.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Questa piattaforma fornisce informazioni su DNS e infrastruttura, come risoluzioni storiche, domini associati a IP o server dei nomi e record correlati. Il DNS storico può rivelare un precedente indirizzo di origine, ma non consente di aggirare in modo affidabile una CDN e deve essere convalidato.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Arricchisci un indirizzo email, un dominio o il nome di un'azienda con gli attributi identificativi e aziendali disponibili. Tratta i dati personali nel rispetto dei requisiti di autorizzazione e privacy.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (transizione legacy) <sup>[[14]](#references)</sup>

Le funzionalità PassiveTotal di RiskIQ sono confluite in Microsoft Defender Threat Intelligence. L'accesso al prodotto, le API e le funzionalità mantenute sono cambiati: consulta quindi la documentazione attuale di Microsoft anziché fare affidamento sulle precedenti caratteristiche di PassiveTotal.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Cerca domini, indirizzi IP, indirizzi email e dati storici o divulgati indicizzati, nel rispetto dei controlli di accesso del servizio.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[Scambio X-Force IBM](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Cerca indirizzi IP e altri indicatori per ottenere informazioni di threat intelligence e sulla reputazione.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Cerca indirizzi IP o intervalli per individuare osservazioni di scansioni Internet e attività comuni dei servizi. Verifica i termini attuali per le versioni di prova e l'accesso alla community.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Ottieni informazioni sulle scansioni Internet e sui servizi per un indirizzo IP, un host o una query di ricerca. L'accesso alle API dipende dal piano dell'account.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Cerca nei dataset di host, certificati, domini e servizi Internet; il modello dei dati e la copertura differiscono da quelli di Shodan.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Ricerca nei bucket di GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Cerca per parola chiave nell'indice del provider, che raccoglie oggetti e bucket di archiviazione cloud osservati pubblicamente.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Cerca nei dati indicizzati delle violazioni indirizzi email, nomi utente, domini e record correlati. Usalo solo con autorizzazione ed evita l'esposizione non necessaria dei dati delle violazioni.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Cerca nei contenuti indicizzati dei paste le occorrenze di un indirizzo email o di un altro termine. Verifica che il servizio sia ancora disponibile prima di integrarlo.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Recupera segnali di reputazione e rischio per un indirizzo email.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (storico) <sup>[[24]](#references)</sup>

In passato pubblicizzava ricerche nei dati di email e password trapelati. Considera il servizio un trattamento da parte di terzi ad alto rischio e verifica disponibilità, legalità e autorizzazione prima di utilizzarlo.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (non più disponibile) <sup>[[25]](#references)</sup>

Offriva dati di scansione di Internet, esposizione e intelligence sulle minacce per indirizzi IP e risorse correlate. Il sito ora reindirizza a un avviso di transizione di Coalition e l’API rifiuta le richieste: consideralo non disponibile.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Sono stato violato](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Verifica se un indirizzo email o un dominio verificato compare nelle violazioni di dati note. Il servizio separato Pwned Passwords controlla gli hash delle password tramite prefisso; **non** rivela le password in chiaro.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[¿Me han pedido un rescate?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Verifica se un indirizzo email, un numero di telefono, un nome utente o un dominio compare nei dati delle fughe di ransomware, nei log degli infostealer o nelle violazioni dei dati. L’API richiede il token personale incluso in un piano a pagamento, da inviare come `Authorization: Bearer <token>`.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Cerca i post su ransomware e violazioni dei dati raccolti dai siti di leak, con la fonte e la data di rilevamento di ciascun post. L’accesso all’API è incluso nel piano Professional; il token va in `Authorization: Bearer <token>` o nell’intestazione `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Recupera la geolocalizzazione IP e i dati relativi a data center, ASN, proxy/VPN e altri campi di arricchimento. I limiti dipendono dal piano attuale.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Geolocalizzazione IP e arricchimento orientato all’OSINT con dati selezionati. Verifica i termini attuali per l’uso commerciale.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Cerca un dominio (registrar, date di registrazione e scadenza, server dei nomi, IP di hosting e paese) o un indirizzo IP (gli altri domini ospitati su di esso) e verifica se un dominio o un IP è presente nei suoi elenchi gratuiti di elementi compromessi: domini di phishing e malware con sinkhole, e indirizzi che hanno attaccato i suoi sensori honeypot nelle ultime 48 ore. Le ricerche sul web e l’API di verifica degli elementi compromessi non richiedono un account; l’accesso API alle ricerche richiede un piano a pagamento.


[DNSDumpster](https://dnsdumpster.com/) fornisce risultati di ricognizione DNS.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) fornisce informazioni su siti, hosting e infrastruttura Internet.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) offre un’interfaccia online per individuare sottodomini.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Progetto Honey Pot](https://www.projecthoneypot.org/)
- [2] [API BotScout](https://botscout.com/api.htm)
- [3] [API Hunter](https://hunter.io/api-documentation)
- [4] [API AlienVault OTX](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Rete di fiducia](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Microsoft Defender Intelligence sulle minacce](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [Scambio X-Force di IBM](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Ricerca Cornell — Protocolli per verificare le credenziali compromesse (include GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [API Have I Been Pwned](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [Ricerca di sottodomini NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [Documentazione API di NetAPI](https://netapi.com/help/api/)
- [33] [API «Sono stato vittima di un ransomware?»](https://haveibeenransom.com/howapi)
- [34] [Documentazione dell'API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
