# <span class="translation-source-anchor" id="information-in-printers"></span>Informazioni sulle stampanti

{{#include ../../banners/hacktricks-training.md}}

Una stampante con credenziali LDAP salvate può esporle se viene modificata l'impostazione del server e la stampante autentica quindi verso un endpoint malevolo.<sup>[[2]](#references)</sup> L'esito dipende dal metodo di bind: un bind semplice non protetto rivela la password, mentre un bind SASL challenge-response non la rivela in chiaro.<sup>[[8]](#references)</sup> Vedi [Autenticazione LDAP e sicurezza del trasporto](../../network-services-pentesting/pentesting-ldap.md#cleartext-credentials-and-tls-downgrade-risks).

Inoltre, diverse stampanti contengono **registri con nomi utente** o possono persino **scaricare tutti i nomi utente** dal controller di dominio.

Tutte queste **informazioni sensibili** e la comune **mancanza di sicurezza** rendono le stampanti molto interessanti per gli aggressori.

Alcuni blog introduttivi sull'argomento:

- [https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)<sup>[[4]](#references)</sup>
- [https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)<sup>[[5]](#references)</sup>

---

## <span class="translation-source-anchor" id="printer-configuration"></span>Configurazione della stampante

- **Posizione**: l'elenco dei server LDAP si trova solitamente nell'interfaccia web (ad es. *Rete ➜ Impostazioni LDAP ➜ Configurazione LDAP*).
- **Comportamento**: molti server web integrati consentono di modificare i server LDAP **senza reinserire le credenziali** (funzionalità di usabilità → rischio per la sicurezza).
- **Sfruttamento**: reindirizza l'indirizzo del server LDAP a un host controllato dall'aggressore e usa il pulsante *Verifica connessione* / *Sincronizza rubrica* per forzare la stampante a eseguire il bind verso di te.

---

## <span class="translation-source-anchor" id="capturing-credentials"></span>Acquisizione delle credenziali

### <span class="translation-source-anchor" id="method-1--netcat-listener"></span>Metodo 1 – Listener Netcat

```bash
sudo nc -k -v -l -p 389     # Plain LDAP only
```

Una semplice BindRequest può esporre il DN di bind e la password nel flusso BER, anche se in seguito il server rifiuta l'accesso. Una ricerca anonima o una negoziazione SASL, da sole, non espongono la password memorizzata.<sup>[[8]](#references)</sup>

Un listener `nc` semplice sulle porte 636/3269 rileva un handshake TLS, non un bind LDAP. LDAPS richiede un endpoint compatibile con TLS. La sola convalida del certificato non impedisce il pass-back se la stampante accetta un nome host modificato e il nuovo endpoint dispone di un certificato valido per quel nome host; il client deve anche limitare i server autorizzati a ricevere le credenziali memorizzate.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="method-2--full-rogue-ldap-server-recommended"></span>Metodo 2 – Server LDAP malevolo completo (consigliato)

Una stampante potrebbe richiedere una risposta LDAP valida prima di tentare un bind.<sup>[[10]](#references)</sup> Un server LDAP completo può gestire questo scambio preliminare, ma non può indurre un client vincolato a un meccanismo SASL robusto o al server TLS previsto a rivelare la password.<sup>[[8]](#references)[[10]](#references)</sup>

```bash
# Debian/Ubuntu example
sudo apt install slapd ldap-utils
sudo dpkg-reconfigure slapd   # use a base DN compatible with the printer lookup

# run slapd in foreground / debug 2
slapd -d 2 -h "ldap:///"      # only LDAP, no LDAPS
```

Considera una ricerca come prova di una connessione, non come prova della divulgazione della password. La password viene esposta solo se il client invia un bind contenente la password in chiaro; verifica il meccanismo di bind effettivo e lo stato TLS.<sup>[[8]](#references)</sup>

> 💡  Responder include servizi di autenticazione LDAP e SMB malevoli. Un bind LDAP semplice può esporre la password configurata, mentre l'autenticazione NTLM produce dati challenge-response; non descrivere entrambi i risultati come una password in chiaro.

### <span class="translation-source-anchor" id="sasl-mechanism-selection"></span>Selezione del meccanismo SASL

Alcuni client LDAP delle stampanti scelgono tra i meccanismi pubblicizzati da un server LDAP.<sup>[[8]](#references)[[10]](#references)</sup> Le ricerche hanno mostrato che un client disposto ad accettare un meccanismo SASL in chiaro pubblicizzato potrebbe inviare una password laddove la normale negoziazione NTLM produrrebbe solo dati challenge-response.<sup>[[9]](#references)[[10]](#references)</sup> Questo è un **errore nei criteri del client**, non una caratteristica di tutti i bind SASL: un client che richiede un meccanismo più robusto o vincola la connessione al server TLS previsto dovrebbe invece rifiutare la connessione.<sup>[[8]](#references)</sup> OpenLDAP disabilita per impostazione predefinita i meccanismi SASL che supportano il testo in chiaro, quindi un demone standard non dimostra che questo comportamento sia presente in una stampante.<sup>[[11]](#references)</sup>

---

## <span class="translation-source-anchor" id="recent-pass-back-vulnerabilities-2024-2025"></span>Recenti vulnerabilità di pass-back (2024-2025)

Il pass-back *non è* un problema teorico: nel 2024/2025 i vendor hanno continuato a pubblicare avvisi che descrivono esattamente questa classe di attacchi.

### <span class="translation-source-anchor" id="xerox-versalink--cve-2024-12510--cve-2024-12511"></span>Xerox VersaLink – CVE-2024-12510 e CVE-2024-12511

Il firmware ≤ 57.69.91 delle multifunzione Xerox VersaLink C70xx consentiva a un amministratore autenticato (o a chiunque, se erano ancora valide le credenziali predefinite) di:

* **CVE-2024-12510 – pass-back LDAP**: modificare l’indirizzo del server LDAP e avviare una ricerca, facendo sì che il dispositivo inviasse le credenziali Windows configurate a un host controllato dall’aggressore.
* **CVE-2024-12511 – pass-back SMB/FTP**: problema identico tramite le destinazioni *scansione in cartella* , con esposizione delle credenziali NetNTLMv2 o FTP in chiaro.<sup>[[2]](#references)</sup>

È sufficiente un semplice listener, ad esempio:

```bash
sudo nc -k -v -l -p 389     # capture LDAP bind
```

oppure un server SMB malevolo (`impacket-smbserver`) per raccogliere le credenziali.  

### <span class="translation-source-anchor" id="canon-imagerunner--imageclass--advisory-20-may-2025"></span>Canon imageRUNNER / imageCLASS – avviso del 20 maggio 2025

Canon ha confermato una vulnerabilità di **pass-back SMTP/LDAP** in decine di linee di prodotti Laser e multifunzione. Un aggressore con accesso amministrativo può modificare la configurazione del server e recuperare le credenziali memorizzate per LDAP **o** SMTP (molte organizzazioni usano un account con privilegi per consentire la scansione e l’invio tramite e-mail).<sup>[[3]](#references)</sup>

Le indicazioni del vendor raccomandano esplicitamente di:

1. Aggiornare al firmware corretto appena disponibile.
2. Usare password amministrative robuste e univoche.
3. Evitare account AD con privilegi per l’integrazione delle stampanti.

---

### <span class="translation-source-anchor" id="brother-devices-and-oem-variants--serial-derived-admin-access-to-service-credentials"></span>Dispositivi Brother e varianti OEM – accesso amministrativo derivato dal numero di serie e credenziali dei servizi

Una divulgazione coordinata del 2025 ha dimostrato una catena particolarmente utile sui dispositivi Brother interessati; parte del set di vulnerabilità riguarda anche i modelli OEM, quindi verifica il modello esatto consultando l’avviso del relativo vendor. Un aggressore non autenticato può ottenere il numero di serie del dispositivo tramite HTTP/HTTPS/IPP sul firmware vulnerabile; i numeri di serie possono essere disponibili anche tramite protocolli di gestione come SNMP o PJL. Se la password di fabbrica non è mai stata modificata, il numero di serie consente di determinare la password amministrativa. Dopo essersi autenticato, l’aggressore può sfruttare la vulnerabilità distinta di pass-back CVE-2024-51984 per ottenere in chiaro le password configurate per servizi esterni, come LDAP o FTP, trasformando l’accesso alla gestione della stampante in credenziali di rete riutilizzabili. Il firmware corregge l’esposizione delle password dei servizi, ma per i dispositivi già prodotti l’operatore deve comunque sostituire la password amministrativa iniziale derivata dal numero di serie.<sup>[[6]](#references)</sup>

La versione attuale di Metasploit include un modulo ausiliario che rileva il numero di serie tramite HTTP, SNMP o PJL, genera la possibile password iniziale e, facoltativamente, la verifica rispetto alla console Web. `DiscoverSerialVia=AUTO` prova i metodi di rilevamento supportati; specifica `TargetSerial` se l’inventario degli asset contiene già il numero di serie.<sup>[[7]](#references)</sup>

```text
msfconsole -q
use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978
set RHOSTS <printer-ip>
set DiscoverSerialVia AUTO
run
```

Usa il risultato solo per convalidare asset autorizzati. Il funzionamento della password dipende dal modello esatto e, soprattutto, dal fatto che la password amministrativa di fabbrica sia già stata modificata o meno.<sup>[[6]](#references)[[7]](#references)</sup>

---

## <span class="translation-source-anchor" id="automated-enumeration--exploitation-tools"></span>Strumenti di enumerazione e sfruttamento automatizzati

| Strumento | Scopo | Esempio |
|------|---------|---------|
| **PRET** (kit di strumenti per lo sfruttamento delle stampanti) | Abuso di PostScript/PJL/PCL, accesso al file system, verifica delle credenziali predefinite, *individuazione SNMP*; vedi [valutazione PJL](../../network-services-pentesting/9100-pjl.md) | `python pret.py 192.168.1.50 pjl` |
| **Praeda** | Raccolta della configurazione (inclusi rubriche e credenziali LDAP) tramite HTTP/HTTPS | `perl praeda.pl -t 192.168.1.50` |
| **Responder / ntlmrelayx** | Avviare servizi di autenticazione fraudolenti e acquisire/inoltrare NetNTLM dai callback SMB | `sudo responder -I eth0 -v` |
| **Modulo ausiliario Brother di Metasploit** | Individuare un numero di serie, ricavare la password amministratore di fabbrica candidata e verificare l'accesso alla console Web | `use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978` |

---

## <span class="translation-source-anchor" id="hardening--detection"></span>Rafforzamento e rilevamento

1. **Aggiornare tempestivamente le patch e il firmware** delle MFP (consultare gli avvisi PSIRT del produttore).
2. **Sostituire le password amministratore di fabbrica** – il solo firmware non rimuove le password iniziali derivate dal numero di serie dai dispositivi Brother/OEM interessati prodotti in precedenza.<sup>[[6]](#references)</sup>
3. **Account di servizio con privilegi minimi** – non usare mai Domain Admin per LDAP/SMB/SMTP; limitare gli ambiti OU a *sola lettura* .
4. **Limitare l'accesso di gestione** – collocare le interfacce Web/IPP/SNMP della stampante in una VLAN di gestione o dietro una ACL/VPN.
5. **Limitare il traffico in uscita della stampante** – consentire a ciascun dispositivo di contattare solo le destinazioni previste per DC/LDAP, posta, DNS/NTP, stampa e file di scansione. Il pass-back richiede una connessione di callback a un endpoint scelto dall'autore dell'attacco.
6. **Disabilitare i protocolli non utilizzati** – FTP, Telnet, raw-9100, cifrari SSL meno recenti.
7. **Abilitare la registrazione di audit** – alcuni dispositivi possono inviare tramite syslog gli errori LDAP/SMTP; correlare i bind imprevisti.
8. **Monitorare le destinazioni di autenticazione** – generare un avviso quando una stampante avvia una connessione LDAP, SMB, SMTP o FTP verso un host non incluso nella relativa allowlist, soprattutto subito dopo un accesso di gestione o una modifica della configurazione.
9. **SNMPv3 o disabilitare SNMP** – la community `public` spesso divulga informazioni sul dispositivo e sul numero di serie.

---



---



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [È solo una stampante… Qual è la cosa peggiore che potrebbe succedere?](https://grimhacker.com/2018/03/09/just-a-printer/)
- [2] [Stampante multifunzione Xerox Versalink C7025: vulnerabilità di attacco pass-back (risolte)](https://www.rapid7.com/blog/post/2025/02/14/xerox-versalink-c7025-multifunction-printer-pass-back-attack-vulnerabilities-fixed/)
- [3] [CP2025-004 Mitigazione/riparazione delle vulnerabilità per stampanti di produzione, stampanti multifunzione per uffici e piccoli uffici e stampanti laser](https://psirt.canon/advisory-information/cp2025-004/)
- [4] [Ottenere credenziali di dominio tramite una stampante con Netcat](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)
- [5] [Sfruttare le stampanti multifunzione durante un test di penetrazione](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [6] [Più dispositivi Brother: più vulnerabilità (RISOLTO)](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)
- [7] [Metasploit: modulo per aggirare l'autenticazione predefinita dell'amministratore Brother](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978.rb)
- [8] [RFC 4513 – Metodi di autenticazione e meccanismi di sicurezza LDAP](https://datatracker.ietf.org/doc/html/rfc4513)
- [9] [Server Docker per LDAP passback](https://github.com/cybertrinchera/ldap-passback-docker)
- [10] [Attacco LDAP passback – ACCEIS](https://www.acceis.fr/ldap-pass-back-attack/)
- [11] [slapd-config(5) – Proprietà di sicurezza SASL](https://man7.org/linux/man-pages/man5/slapd-config.5.html)
{{#include ../../banners/hacktricks-training.md}}
