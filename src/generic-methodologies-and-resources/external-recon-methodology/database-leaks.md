# <span class="translation-source-anchor" id="database-leaks"></span>Fughe di database

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Motori di ricerca delle violazioni dei dati

Per l'accesso alle API e le avvertenze specifiche dei servizi relative alla ricerca di dati su violazioni o reputazione, consulta il [catalogo delle API di ricognizione e threat intelligence](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) - Cerca IP e CIDR e consulta l'attività degli scanner per tag, CVE e metadati.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Cerca dati esposti per nome utente, indirizzo email, indirizzo IP e altri criteri; sono disponibili anche il monitoraggio e un'API.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Verifica se un indirizzo email compare in violazioni dei dati note o archivi di paste; sono disponibili anche notifiche e un'API.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Cerca segnalazioni di truffatori per foto del profilo, email, nome utente, numero di telefono, indirizzo crypto o sito web.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - Cerca criteri come indirizzi email, domini, URL, IP e CIDR nelle fonti indicizzate.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Verifica se un'email aziendale o un dominio è associato a credenziali esposte, identità infettate da infostealer e cookie di sessione rubati.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Cerca nei database trapelati usando domini, nomi, email, ID, numeri di telefono, IP, URL o hash.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - Verifica se la tua email o il tuo nome utente è stato compromesso.
- [LeakCheck](https://leakcheck.io/) - Cerca dati esposti relativi a email, nomi utente, numeri di telefono, hash o domini e monitora le nuove voci.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Trova gli indirizzi email di un'azienda.
- [Library of Leaks](https://search.libraryofleaks.org/) - Cerca documenti pubblici, aziende e persone, inclusi set di dati di fughe di informazioni.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Cerca credenziali trapelate per email, dominio o stringa di testo e monitora le nuove esposizioni.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Cerca nei log degli infostealer provenienti da dispositivi infetti e monitora i nuovi dati.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Cerca nelle violazioni dei dati e monitora l'esposizione delle credenziali.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Motore di ricerca di violazioni di database gestito dalla community.
- [Leaked.domains](https://leaked.domains/) - Cerca credenziali trapelate e record correlati per dominio, email, nome utente, password, IP e altri criteri.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Monitora l'attività del dark web, le fughe di credenziali, i dati degli infostealer e le menzioni del marchio.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Piattaforma per la ricerca e il monitoraggio dei dump di Pastebin.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - Verifica se un indirizzo email, un numero di telefono, un nome utente o un dominio compare in dati di fughe ransomware, log di stealer o violazioni dei dati; è disponibile anche un'API.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - Cerca post su ransomware e violazioni dei dati raccolti da siti di leak, con la fonte e la data di rilevamento di ogni post; è disponibile anche un'API.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Strumenti per enumerare le fughe di dati

- [Leaker](https://github.com/vflame6/leaker) - CLI per la ricerca passiva di fughe di dati, che interroga più fonti online tramite email, nome utente, dominio, parola chiave o numero di telefono.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Utilizzo di GreyNoise Visualizer](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Sono stato violato](https://haveibeenpwned.com/)
- [4] [Database globale dei truffatori - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Verifica la tua esposizione - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Motore di ricerca per violazioni dei dati - LeakCheck](https://leakcheck.io/)
- [9] [Biblioteca delle fughe di dati](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Motore di ricerca per violazioni dei dati](https://leak-lookup.com/)
- [13] [Leaked.Domains - Ricerca universale](https://leaked.domains/)
- [14] [WhiteIntel - Piattaforma di intelligence e monitoraggio del dark web](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Mi hanno chiesto un riscatto? API](https://haveibeenransom.com/howapi)
- [17] [Documentazione dell'API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
