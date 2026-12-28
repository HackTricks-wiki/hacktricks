# <span class="translation-source-anchor" id="privacy-operating-systems"></span>Sistemi operativi orientati alla privacy

{{#include ../banners/hacktricks-training.md}}

I sistemi operativi orientati alla privacy riducono gli errori di instradamento e di persistenza, ma nessuno può compensare comportamenti identificativi o hardware compromesso.

## <span class="translation-source-anchor" id="choose-the-isolation-model"></span>Scegliere il modello di isolamento

| Sistema | Ideale per | Persistenza | Applicazione delle regole di rete | Principale compromesso |
|---|---|---|---|---|
| **Tor Browser su un sistema operativo aggiornato** | Navigazione web anonima occasionale | Lo stato del browser è normalmente limitato alla sessione | Solo il traffico del browser | Le altre app e il sistema host restano al di fuori di Tor |
| **Tails** | Sessioni portatili, senza memoria persistente e a scopo singolo | Archiviazione persistente crittografata facoltativa | Il traffico Internet è instradato forzatamente tramite Tor | Attrito dovuto ai riavvii e al flusso di lavoro; fiducia nel firmware e nell’hardware |
| **Whonix** | Applicazioni persistenti che richiedono l’instradamento forzato tramite Tor | Macchine virtuali persistenti | Separazione tra gateway e workstation | Restano possibili l’identificazione dell’host/hypervisor e la commistione delle identità |
| **Qubes-Whonix** | Forte separazione dei compartimenti per utenti esperti | Per qube | Qube di rete dedicati e Whonix | Requisiti hardware e complessità operativa |

## Tails

Tails si avvia in modo indipendente da un supporto rimovibile, instrada il traffico Internet attraverso Tor ed è progettato per lasciare sul dispositivo il minor numero possibile di dati. I suoi avvisi sottolineano che non può proteggere da BIOS/firmware/hardware compromessi, da informazioni identificative, dai metadati dei file o da un osservatore potente che correla entrambe le estremità.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="single-purpose-tails-workflow"></span>Flusso di lavoro Tails a scopo singolo

1. Scarica Tails dal sito ufficiale usando un computer affidabile e aggiornato, quindi segui la procedura ufficiale di verifica e installazione.
2. Usa un'unità USB supportata solo per avviare Tails; non usarla anche come unità generica per trasferire file.
3. Avvia il sistema su hardware sotto il tuo controllo fisico. Un sistema operativo live non può neutralizzare un keylogger hardware o un firmware malevolo.
4. Lascia disattivato l'archivio persistente, a meno che il flusso di lavoro non ne abbia davvero bisogno. Se lo attivi, rendi persistenti solo le categorie necessarie e usa una passphrase robusta.
5. Connettiti a una rete legale. Se non puoi evitare un captive portal, usa il Browser non sicuro di Tails solo per accedervi, non rivelare informazioni identificative non necessarie, chiudilo immediatamente e connettiti a Tor prima di svolgere qualsiasi attività sensibile.<sup>[[2]](#references)</sup>
6. Configura un bridge Tor se è importante evitare che l'uso di Tor sia visibile o bloccato.
7. Svolgi **una sola identità/finalità contestuale per sessione**. Tails consiglia di riavviare tra attività che non dovrebbero essere collegate.<sup>[[1]](#references)</sup>
8. Esamina e ripulisci i file prima di pubblicarli. Non aprire documenti attivi scaricati in un'applicazione che potrebbe aggirare il contesto previsto.
9. Al termine, spegni completamente il sistema e custodisci l'unità USB in modo sicuro.

## Whonix

Whonix separa un **Gateway** che instrada il traffico tramite Tor da una **Workstation** , le cui applicazioni non possono conoscere direttamente l'indirizzo IP esterno. Questo riduce sensibilmente gli errori relativi a proxy/DNS, ma host, hypervisor, comportamento e documenti possono comunque rivelare l'identità. Whonix avverte esplicitamente di non usare una sola workstation per più identità e di non combinare attività anonime e non anonime.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="compartment-workflow"></span>Flusso di lavoro a compartimenti

1. Verifica l'immagine di Whonix e la piattaforma di virtualizzazione usando fonti ufficiali.
2. Aggiorna l'host, l'hypervisor, il Gateway e la Workstation prima dell'uso.
3. Clona una nuova Workstation per ogni identità o incarico; non clonare mai una VM dopo aver introdotto dati associati all’identità.
4. Non trasferire nella Workstation account personali, cartelle condivise dell’host, sincronizzazione degli appunti, dispositivi USB o dati relativi a data e posizione.
5. Usa le istantanee per il ripristino, non come sostituto dei backup o della separazione delle identità.
6. Verifica che la Workstation non possa raggiungere Internet quando il Gateway è arrestato.
7. Per i file particolarmente rischiosi, usa una VM/qube usa e getta ed esporta solo un risultato sanificato.

## <span class="translation-source-anchor" id="qubes-os-and-qubes-whonix"></span>Qubes OS e Qubes-Whonix

Qubes implementa la sicurezza tramite la compartimentazione con qube basati su Xen. Il suo design impedisce che una compromissione in un dominio raggiunga automaticamente gli altri, ma le applicazioni all’interno dello **stesso** qube non sono isolate tra loro.<sup>[[4]](#references)</sup> I qube usa e getta forniscono uno stato pulito per siti, file e dispositivi non attendibili.<sup>[[5]](#references)</sup>

Una configurazione pratica:

```text
vault-offline        keys, recovery codes; no network
personal             real-identity daily accounts
client-red-2026      engagement administration only
client-red-net       approved VPN/bastion routing
anon-research        Qubes-Whonix Workstation
anon-research-net    Whonix Gateway
disp-untrusted       links and document rendering
```

Rules:

- Assegna a ogni qube un solo livello di attendibilità e una sola funzione identitaria.
- Conserva i segreti in un qube cassaforte offline e usa operazioni esplicite per copiare file tra qube.
- Apri file e link non richiesti in qube usa e getta.
- Instrada solo i qube previsti tramite Whonix o un qube VPN dedicato.
- Assegna alle finestre etichette ben distinguibili e arresta i qube non pertinenti durante le attività sensibili.
- Non dare per scontato che due qube impediscano la correlazione se condividono account, contenuti, orari o pagamenti.

## <span class="translation-source-anchor" id="verification-and-maintenance"></span>Verifica e manutenzione

- Verifica le firme e i checksum dei programmi di installazione seguendo le istruzioni ufficiali.
- Aggiorna prima i modelli, poi riavvia i qube/VM che ne dipendono.
- Verifica il comportamento di blocco della rete, DNS, IPv6, orologio, appunti, directory condivise e assegnazione USB.
- Esamina la memoria persistente e le istantanee delle VM per individuare vecchi dati associati all’identità.
- Conserva backup offline crittografati di seed/chiavi e verifica il ripristino in un ambiente isolato.
- Ricrea un compartimento dopo una sospetta compromissione; cambiare l’IP di uscita non è sufficiente.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Tails — Avvertenze: Tails è sicuro, ma non è magico](https://tails.net/doc/about/warnings/index.en.html)
- [2] [Tails — Accedere a una rete tramite un captive portal](https://tails.net/doc/anonymous_internet/unsafe_browser/index.en.html)
- [3] [Whonix — Limiti di Whonix e Tor](https://www.whonix.org/wiki/Warning)
- [4] [Qubes OS — Obiettivi di progettazione della sicurezza](https://doc.qubes-os.org/en/latest/developer/system/security-design-goals.html)
- [5] [Qubes OS — Come usare i disposable](https://doc.qubes-os.org/en/latest/user/how-to-guides/how-to-use-disposables.html)
{{#include ../banners/hacktricks-training.md}}
