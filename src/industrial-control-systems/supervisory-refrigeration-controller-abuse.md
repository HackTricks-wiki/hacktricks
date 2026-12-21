# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Abuso del controllore di refrigerazione supervisory

{{#include ../banners/hacktricks-training.md}}

Per i prerequisiti di sicurezza dei processi OT prima di una valutazione attiva, consulta [Sicurezza delle valutazioni OT/ICS](README.md#assessment-priorities).

Un gestore del sistema di refrigerazione coordina i controllori dei compressori e dei banchi frigoriferi, ma non raffredda direttamente i banchi. L'accesso alla sua interfaccia di gestione può quindi consentire di controllare numerosi dispositivi subordinati tramite la normale distribuzione della configurazione. È una cosa diversa dal modificare un singolo termostato o comandare direttamente un compressore.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Accesso con codice di manutenzione derivato dalla data

Sui system manager Danfoss interessati, un accesso XML alternativo accetta un codice ricavato dalla data del controllore invece della password di un account.<sup>[[1]](#references)[[2]](#references)</sup> Sui modelli SM800 e SC255, Synacktiv ha tracciato gli attributi `eds_only` e `quantum_only` passando per `xml_load_file` e `check_authorize` fino a `check_code_of_day`. Il suo avviso mostra inoltre che `read_date_time` su `xml.cgi` rivela la data del controllore senza autenticazione.<sup>[[1]](#references)</sup> Claroty ha individuato un percorso `getauth` corrispondente sull'AK-SM 800A, ma ha oscurato i relativi attributi di attivazione; non si deve presumere che i nomi degli attributi dei modelli precedenti funzionino su quella piattaforma.<sup>[[2]](#references)</sup>

Synacktiv documenta così la richiesta della data non autenticata:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Il codice non contiene segreti specifici del dispositivo: ricavare l'algoritmo dal [firmware](../hardware-physical-access/firmware-analysis/) può consentire di ottenere una credenziale valida per la data corrente sui dispositivi con la stessa implementazione vulnerabile.<sup>[[1]](#references)[[2]](#references)</sup> Verificare prima il modello e il firmware. Una risposta con la data, da sola, non dimostra che sia disponibile un accesso alternativo né che sia stata ottenuta una sessione.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Configurazione in blocco e abuso dei riscaldatori di sbrinamento

Dopo aver ottenuto l’accesso amministrativo, individuare i controller dei banchi frigo mappati nel gestore di sistema e verificare se la sua funzione di distribuzione della configurazione può aggiornarli tutti insieme. Una modifica del setpoint del banco frigo normalmente riscalda il mobile solo fino alla temperatura ambiente. Per riscaldarlo oltre la temperatura ambiente, il controllo pertinente è il riscaldatore elettrico di sbrinamento dell’evaporatore del controller del banco frigo: lo sbrinamento interrompe il raffreddamento e attiva il riscaldatore finché un sensore o un timer non termina il ciclo. Modificare il metodo di sbrinamento, la programmazione, la temperatura di fine ciclo e il limite di tempo può invece mantenere attivo il riscaldatore. Il manager può distribuire queste modifiche a numerosi banchi frigoriferi e sopprimere gli allarmi correlati, trasformando una compromissione del sistema supervisory in una modifica dei processi a livello dell'intero negozio.<sup>[[3]](#references)</sup>

Si tratta di un pericolo per il processo fisico, non di una prova di concetto sicura da eseguire su un sistema in produzione. Se presenti, i limitatori termici possono ridurre il funzionamento del riscaldatore, ma il funzionamento continuo può comunque surriscaldare un collegamento elettrico già deteriorato. Convalidare la configurazione e l'impatto solo in un laboratorio autorizzato o attenendosi al piano di sicurezza dei processi dell'operatore.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Synacktiv - Bypass dell'autenticazione nei System-Manager Danfoss SM800 e SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Blocca il controller, scongela il cibo](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - Non serve uno Stato per scaldare un frigorifero](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
