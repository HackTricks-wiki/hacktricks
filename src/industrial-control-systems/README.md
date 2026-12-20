# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Hacking dei sistemi di controllo industriale

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>Informazioni su questa sezione

Questa sezione presenta i componenti, le architetture e i protocolli dei sistemi di controllo industriale (ICS), nonché i metodi di valutazione della sicurezza. Gli ICS rientrano nel più ampio ambito della tecnologia operativa (OT): sistemi e dispositivi programmabili che monitorano o modificano processi fisici. Tra gli esempi più comuni figurano i sistemi di supervisione, controllo e acquisizione dati (SCADA), i sistemi di controllo distribuito (DCS) e i controllori logici programmabili (PLC).<sup>[[1]](#references)</sup>

Gli interventi di sicurezza in questi ambienti devono tenere conto di requisiti diversi da quelli dell'IT tradizionale, tra cui la sicurezza dei processi, l'affidabilità, la disponibilità, il funzionamento deterministico e il ciclo di vita delle apparecchiature. Un controllo di sicurezza tecnicamente valido può comunque risultare inadatto se interferisce con il processo fisico; perciò, i test e le attività correttive dovrebbero essere coordinati con il responsabile del sistema e il personale operativo.<sup>[[1]](#references)</sup>

Una compromissione o un'interruzione accidentale possono fermare la produzione, danneggiare le apparecchiature, provocare il rilascio di materiali pericolosi, nuocere all'ambiente o causare lesioni e perdite di vite umane. Il potenziale impatto fisico rende indispensabile comprendere il processo controllato e i relativi limiti operativi di sicurezza prima di avviare test attivi.<sup>[[1]](#references)</sup>

Molte installazioni OT mantengono sistemi operativi, applicazioni e protocolli legacy, poiché le apparecchiature hanno una lunga durata di servizio e ogni modifica richiede test operativi e di sicurezza. Alcuni protocolli sono stati progettati senza autenticazione o crittografia moderne e l'applicazione delle patch può essere limitata dal supporto del fornitore o dalle finestre di manutenzione; quando gli aggiornamenti diretti non sono praticabili, si può compensare con segmentazione, controllo degli accessi e monitoraggio.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Priorità della valutazione

Iniziare comprendendo il processo controllato, i confini del sistema, la topologia di rete, gli asset, i flussi di dati, le relazioni di fiducia e le connessioni esterne. Dispositivi simili possono svolgere funzioni diverse da un sito all'altro; non si deve quindi presumere che l'architettura o il modello d'impatto di un'installazione siano applicabili a un'altra.<sup>[[1]](#references)</sup>

Quando possibile, privilegiare l'individuazione passiva e la documentazione tecnica esistente. Qualsiasi scansione attiva o tentativo di sfruttamento dovrebbe attenersi a un piano di test approvato, che definisca i vincoli di sicurezza, le finestre di manutenzione, le procedure di ripristino e le condizioni di arresto. I risultati dovrebbero essere valutati sia per l'impatto sulla cybersicurezza, sia per i possibili effetti sul processo fisico.<sup>[[1]](#references)</sup>

Le stesse conoscenze architetturali supportano attività difensive quali l'inventario degli asset, la segmentazione della rete, il monitoraggio, la risposta agli incidenti e la gestione delle vulnerabilità basata sul rischio.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Abuso dei controllori di refrigerazione supervisori

Un gestore del sistema di refrigerazione coordina i controllori dei compressori e dei banchi frigoriferi, ma non raffredda direttamente i banchi. L'accesso alla sua interfaccia di gestione può quindi consentire di controllare numerosi dispositivi subordinati tramite la normale distribuzione della configurazione. Questo è diverso dal modificare un singolo termostato o azionare direttamente un compressore.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Accesso con codice di manutenzione derivato dalla data

Nei gestori di sistema Danfoss interessati, un accesso XML alternativo accetta un codice derivato dalla data del controllore anziché la password di un account.<sup>[[2]](#references)[[3]](#references)</sup> Su SM800 e SC255, Synacktiv ha tracciato gli attributi `eds_only` e `quantum_only` attraverso `xml_load_file` e `check_authorize` fino a `check_code_of_day`. Il suo avviso mostra inoltre che `read_date_time` su `xml.cgi` rivela la data del controller senza autenticazione.<sup>[[2]](#references)</sup> Claroty ha individuato un percorso `getauth` corrispondente sull’AK-SM 800A, ma ha oscurato i relativi attributi di attivazione; non si deve presumere che i nomi degli attributi dei modelli più vecchi funzionino su quella piattaforma.<sup>[[3]](#references)</sup>

Synacktiv documenta così la richiesta della data senza autenticazione:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Il codice non usa un segreto specifico del dispositivo: ricavare l’algoritmo dal [firmware](../hardware-physical-access/firmware-analysis/) può consentire di ottenere credenziali valide per la data per i dispositivi che condividono la stessa implementazione vulnerabile. <sup>[[2]](#references)[[3]](#references)</sup> Verificare prima il modello e il firmware. Una risposta con la data, da sola, non dimostra che sia disponibile un accesso alternativo né che sia stata ottenuta una sessione.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Configurazione in blocco e abuso dei riscaldatori di sbrinamento

Dopo aver ottenuto l’accesso amministrativo, individuare i controller dei banchi frigo mappati nel gestore di sistema e verificare se la sua funzione di distribuzione della configurazione può aggiornarli tutti insieme. Una modifica del setpoint del banco frigo normalmente riscalda il mobile solo fino alla temperatura ambiente. Per riscaldarlo oltre la temperatura ambiente, il controllo pertinente è il riscaldatore elettrico di sbrinamento dell’evaporatore del controller del banco frigo: lo sbrinamento interrompe il raffreddamento e attiva il riscaldatore finché un sensore o un timer non termina il ciclo. Modificare il metodo di sbrinamento, la programmazione, la temperatura di fine ciclo e il limite di tempo può invece mantenere attivo il riscaldatore. Il gestore può distribuire queste modifiche a molti banchi frigo e sopprimere gli allarmi correlati, trasformando la compromissione di un singolo sistema di supervisione in una modifica dei processi a livello di tutto il negozio.<sup>[[4]](#references)</sup>

Si tratta di un pericolo per il processo fisico, non di una prova di concetto sicura da eseguire su un sistema in produzione. Se presenti, i limitatori termici possono ridurre il funzionamento del riscaldatore, ma il funzionamento continuo può comunque surriscaldare un collegamento elettrico già deteriorato. Convalidare la configurazione e l’impatto solo in un laboratorio autorizzato o attenendosi al piano di sicurezza dei processi dell’operatore.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Punti di accesso ai protocolli

I capitoli sui test specifici per protocollo si trovano in Servizi di rete; scegliere il protocollo osservato sul bersaglio invece di considerare questa panoramica della valutazione OT come sostitutiva dei controlli sui relativi servizi:

- [La scoperta DDS/RTPS e la falsificazione dei servizi](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) riguarda i confini di fiducia di partecipanti, argomenti e gateway di servizio nella robotica e in altri sistemi in tempo reale.
- [Modbus (varianti TCP e seriali)](../network-services-pentesting/pentesting-modbus.md) tratta i codici funzione e l’accesso ai registri.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) tratta il servizio MMS e il traffico GOOSE/SV correlato.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) tratta l’enumerazione dei servizi e i punti di controllo.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) tratta i codici funzione e la semantica dei comandi di controllo.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) tratta l’identità dei dispositivi e l’enumerazione CIP.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) tratta DCP, RT e CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) tratta il servizio di scambio dati industriale.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) copre le reti di controllo dell'automazione degli edifici.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [NIST SP 800-82 Rev. 3 - Guida alla sicurezza della tecnologia operativa (OT)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv - Bypass dell'autenticazione nei System-Manager SM800 e SC255 di Danfoss](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 - Bloccare il controller, scongelare il cibo](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - Non serve uno Stato nazionale per scaldare un frigorifero](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
