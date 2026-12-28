# <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL: DACL/SACL/ACE

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-control-list-acl"></span>**Elenco di controllo degli accessi (ACL)**

Un elenco di controllo degli accessi (ACL) è costituito da un insieme ordinato di voci di controllo degli accessi (ACE) che definiscono le protezioni di un oggetto e delle sue proprietà. In sostanza, un ACL definisce quali azioni possono o non possono essere eseguite su un determinato oggetto da quali entità di sicurezza (utenti o gruppi).

Esistono due tipi di ACL:

- **Elenco di controllo degli accessi discrezionale (DACL):** Specifica quali utenti e gruppi hanno o non hanno accesso a un oggetto.
- **Elenco di controllo degli accessi di sistema (SACL):** Regola il controllo dei tentativi di accesso a un oggetto.

Quando si accede a un file, il sistema confronta il descrittore di sicurezza dell'oggetto con il token di accesso dell'utente per determinare se concedere l'accesso e in quale misura, in base alle ACE.<sup>[[1]](#references)</sup>

Se una directory padre concede il controllo completo ma un file figlio nega la lettura, esamina separatamente la DACL effettiva, il proprietario e l'ereditarietà del **file figlio** . Per modificare la DACL del file è necessario disporre di `WRITE_DAC` sul file o del diritto di proprietario applicabile; [Microsoft definisce `WRITE_DAC`](https://learn.microsoft.com/en-us/windows/win32/secauthz/standard-access-rights) e [documenta l'accesso implicito del proprietario](https://learn.microsoft.com/en-us/windows/win32/secauthz/owner-of-a-new-object). Le sole autorizzazioni della directory padre non garantiscono che il file figlio sia leggibile né che se ne possa modificare la DACL.

### <span class="translation-source-anchor" id="key-components"></span>**Componenti principali**

- **DACL:** Contiene ACE che concedono o negano agli utenti e ai gruppi le autorizzazioni di accesso a un oggetto. È essenzialmente l'ACL principale che determina i diritti di accesso.
- **SACL:** Viene usato per controllare l'accesso agli oggetti; le ACE definiscono i tipi di accesso da registrare nel registro eventi di sicurezza. Può essere prezioso per rilevare tentativi di accesso non autorizzati o risolvere problemi di accesso.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="system-interaction-with-acls"></span>**Interazione del sistema con gli ACL**

A ogni sessione utente è associato un token di accesso che contiene le informazioni di sicurezza pertinenti alla sessione, incluse le identità di utenti e gruppi e i privilegi. Il token include anche un SID di accesso che identifica in modo univoco la sessione.

L'autorità di sicurezza locale (LSASS) elabora le richieste di accesso agli oggetti esaminando la DACL alla ricerca di ACE corrispondenti all'entità di sicurezza che tenta di accedere. L'accesso viene concesso immediatamente se non vengono trovate ACE pertinenti. Altrimenti, LSASS confronta le ACE con il SID dell'entità di sicurezza nel token di accesso per determinare se l'accesso è consentito.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="summarized-process"></span>**Riepilogo del processo**

- **ACL:** Definiscono le autorizzazioni di accesso tramite le DACL e le regole di controllo tramite le SACL.
- **Token di accesso:** Contiene le informazioni su utenti, gruppi e privilegi di una sessione.
- **Decisione di accesso:** Viene presa confrontando le ACE della DACL con il token di accesso; le SACL vengono usate per il controllo.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="aces"></span>ACE

Esistono **tre tipi principali di voci di controllo di accesso (ACE)**:<sup>[[1]](#references)</sup>

- **ACE di accesso negato**: questa ACE nega esplicitamente l'accesso a un oggetto a utenti o gruppi specifici (in una DACL).
- **ACE di accesso consentito**: questa ACE concede esplicitamente l'accesso a un oggetto a utenti o gruppi specifici (in una DACL).
- **ACE di controllo di sistema**: inserita in un elenco di controllo di accesso di sistema (SACL), questa ACE genera registri di controllo quando utenti o gruppi tentano di accedere a un oggetto. Documenta se l'accesso è stato consentito o negato e la natura dell'accesso.

Ogni ACE ha **quattro componenti fondamentali**:<sup>[[1]](#references)</sup>

1. L'**identificatore di sicurezza (SID)** dell'utente o del gruppo (oppure il nome dell'entità nella rappresentazione grafica).
2. Un **flag** che identifica il tipo di ACE (accesso negato, consentito o controllo di sistema).
3. **Flag di ereditarietà** che determinano se gli oggetti figlio possono ereditare l'ACE dal proprio elemento padre.
4. Una [**maschera di accesso**](https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7a53f60e-e730-4dfe-bbe9-b21b62eb790b?redirectedfrom=MSDN), un valore a 32 bit che specifica i diritti concessi sull'oggetto.

La determinazione dell'accesso avviene esaminando in sequenza ogni ACE finché:<sup>[[1]](#references)</sup>

- Un'**ACE di accesso negato** nega esplicitamente i diritti richiesti a un'entità di sicurezza identificata nel token di accesso.
- Una o più **ACE di accesso consentito** concedono esplicitamente tutti i diritti richiesti a un'entità di sicurezza presente nel token di accesso.
- Dopo aver controllato tutte le ACE, se un diritto richiesto **non è stato consentito esplicitamente**, l'accesso viene **negato** implicitamente.

### <span class="translation-source-anchor" id="order-of-aces"></span>Ordine delle ACE

L'ordine in cui le **ACE** (regole che specificano chi può o non può accedere a qualcosa) vengono inserite in un elenco chiamato **DACL** è molto importante. Questo perché, una volta concesso o negato l'accesso in base a queste regole, il sistema interrompe l'esame delle regole successive.<sup>[[1]](#references)</sup>

Esiste un modo ottimale per organizzare queste ACE, chiamato **"ordine canonico"** . Questo metodo aiuta a garantire un funzionamento corretto ed equo. Ecco come si applica a sistemi come **Windows 2000** e **Windows Server 2003**:

- Per prima cosa, colloca tutte le regole create **specificamente per questo elemento** prima di quelle provenienti da un'altra posizione, come una cartella padre.
- Tra queste regole specifiche, colloca quelle che dicono **"no" (nega)** prima di quelle che dicono **"sì" (consenti)**.
- Per le regole provenienti da un'altra posizione, inizia da quelle della **fonte più vicina**, come l'elemento padre, e procedi a ritroso. Anche in questo caso, colloca **"no"** prima di **"sì".**

Questa configurazione offre due vantaggi importanti:

- Garantisce che un **"no"** specifico venga rispettato, indipendentemente dalle altre regole **"sì"** presenti.
- Consente al proprietario di un elemento di avere **l'ultima parola** su chi può accedervi, prima che entrino in gioco le regole delle cartelle padre o di altri livelli superiori.

In questo modo, il proprietario di un file o di una cartella può definire con precisione chi vi può accedere, assicurandosi che le persone giuste possano entrare e quelle sbagliate no.

![Diagramma dell'ordine delle voci di controllo di accesso NTFS](https://www.ntfs.com/images/screenshots/ACEs.gif)

Quindi, questo **«ordine canonico»** serve a garantire che le regole di accesso siano chiare ed efficaci, dando la precedenza alle regole specifiche e organizzando tutto in modo intelligente.

### <span class="translation-source-anchor" id="gui-example"></span>Esempio di interfaccia grafica

[**Esempio da qui**](https://secureidentity.se/acl-dacl-sacl-and-the-ace/)<sup>[[2]](#references)</sup>

Questa è la classica scheda di sicurezza di una cartella, che mostra l'ACL, la DACL e le ACE:

![http://secureidentity.se/wp-content/uploads/2014/04/classicsectab.jpg](../../images/classicsectab.jpg)

Facendo clic sul pulsante **Avanzate** si ottengono altre opzioni, come l'ereditarietà:

![http://secureidentity.se/wp-content/uploads/2014/04/aceinheritance.jpg](../../images/aceinheritance.jpg)

E se si aggiunge o modifica un'entità di sicurezza:

![http://secureidentity.se/wp-content/uploads/2014/04/editseprincipalpointers1.jpg](../../images/editseprincipalpointers1.jpg)

Infine, troviamo la SACL nella scheda Controllo:

![http://secureidentity.se/wp-content/uploads/2014/04/audit-tab.jpg](../../images/audit-tab.jpg)

### <span class="translation-source-anchor" id="explaining-access-control-in-a-simplified-manner"></span>Spiegazione semplificata del controllo degli accessi

Quando gestiamo l'accesso alle risorse, come una cartella, usiamo elenchi e regole noti come elenchi di controllo degli accessi (ACL) e voci di controllo degli accessi (ACE). Questi definiscono chi può o non può accedere a determinati dati.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="denying-access-to-a-specific-group"></span>Negare l'accesso a un gruppo specifico

Immagina di avere una cartella denominata Cost e di voler consentire a tutti di accedervi, tranne che al team marketing. Impostando correttamente le regole, possiamo assicurarci che al team marketing venga negato esplicitamente l'accesso prima di consentirlo a tutti gli altri. Per farlo, si inserisce la regola che nega l'accesso al team marketing prima di quella che consente l'accesso a tutti.

#### <span class="translation-source-anchor" id="allowing-access-to-a-specific-member-of-a-denied-group"></span>Consentire l'accesso a un membro specifico di un gruppo a cui è negato

Supponiamo che Bob, il direttore marketing, abbia bisogno di accedere alla cartella Cost, anche se in generale il team marketing non dovrebbe potervi accedere. Possiamo aggiungere una regola specifica (ACE) per Bob che gli consenta l'accesso e inserirla prima della regola che nega l'accesso al team marketing. In questo modo, Bob ottiene l'accesso nonostante la restrizione generale applicata al suo team.

#### <span class="translation-source-anchor" id="understanding-access-control-entries"></span>Comprendere le voci di controllo degli accessi

Le ACE sono le singole regole di un'ACL. Identificano utenti o gruppi, specificano quali accessi sono consentiti o negati e determinano come queste regole si applicano agli elementi secondari (ereditarietà). Esistono due tipi principali di ACE:

- **ACE generiche**: si applicano in modo ampio, interessando tutti i tipi di oggetti oppure distinguendo solo tra contenitori (come le cartelle) e oggetti non contenitori (come i file). Per esempio, una regola che consente agli utenti di visualizzare il contenuto di una cartella, ma non di accedere ai file al suo interno.
- **ACE specifiche per oggetto**: offrono un controllo più preciso, consentendo di impostare regole per tipi specifici di oggetti o persino per singole proprietà di un oggetto. Per esempio, in una directory di utenti, una regola potrebbe consentire a un utente di aggiornare il proprio numero di telefono, ma non i propri orari di accesso.

Ogni ACE contiene informazioni importanti, come il soggetto a cui si applica la regola (identificato tramite un identificatore di sicurezza, o SID), gli accessi consentiti o negati (specificati tramite una maschera di accesso) e il modo in cui la regola viene ereditata da altri oggetti.

#### <span class="translation-source-anchor" id="key-differences-between-ace-types"></span>Differenze principali tra i tipi di ACE

- Le **ACE generiche** sono adatte a scenari semplici di controllo degli accessi, in cui la stessa regola si applica a tutti gli aspetti di un oggetto o a tutti gli oggetti contenuti in un contenitore.
- Gli **ACE specifici dell'oggetto** vengono usati negli scenari più complessi, soprattutto in ambienti come Active Directory, dove potrebbe essere necessario controllare in modo diverso l'accesso a proprietà specifiche di un oggetto.

In sintesi, ACL e ACE consentono di definire controlli di accesso precisi, assicurando che solo le persone o i gruppi autorizzati possano accedere a informazioni o risorse sensibili e permettendo di personalizzare i diritti di accesso fino al livello delle singole proprietà o dei tipi di oggetto.

### <span class="translation-source-anchor" id="access-control-entry-layout"></span>Struttura di una voce di controllo di accesso

| Campo ACE   | Descrizione                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Tipo        | Flag che indica il tipo di ACE. Windows 2000 e Windows Server 2003 supportano sei tipi di ACE: tre tipi di ACE generici, associati a tutti gli oggetti proteggibili; tre tipi di ACE specifici dell'oggetto, applicabili agli oggetti di Active Directory.                                                                                                                                                                                                                                                            |
| Flag       | Insieme di flag di bit che controllano l'ereditarietà e il controllo.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Dimensione        | Numero di byte di memoria allocati per l'ACE.                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Maschera di accesso | Valore a 32 bit i cui bit corrispondono ai diritti di accesso per l'oggetto. I bit possono essere attivati o disattivati, ma il significato dell'impostazione dipende dal tipo di ACE. Ad esempio, se viene attivato il bit corrispondente al diritto di leggere le autorizzazioni e il tipo di ACE è Deny, l'ACE nega il diritto di leggere le autorizzazioni dell'oggetto. Se lo stesso bit è attivato ma il tipo di ACE è Allow, l'ACE concede il diritto di leggere le autorizzazioni dell'oggetto. Ulteriori dettagli sulla maschera di accesso sono riportati nella tabella seguente. |
| SID         | Identifica un utente o un gruppo il cui accesso è controllato o monitorato da questa ACE.                                                                                                                                                                                                                                                                                                                                                                                                                                 |

### <span class="translation-source-anchor" id="access-mask-layout"></span>Struttura della maschera di accesso

| Bit (intervallo) | Significato                            | Description/Example                       |
| ----------- | ---------------------------------- | ----------------------------------------- |
| 0 - 15      | Diritti di accesso specifici dell'oggetto      | Lettura dei dati, esecuzione, aggiunta di dati           |
| 16 - 22     | Diritti di accesso standard             | Eliminazione, scrittura ACL, scrittura proprietario            |
| 23          | Può accedere all'ACL di sicurezza            |                                           |
| 24 - 27     | Riservato                           |                                           |
| 28          | TUTTI generico (lettura, scrittura, esecuzione) | Tutto quanto segue                          |
| 29          | Esecuzione generica                    | Tutto ciò che è necessario per eseguire un programma |
| 30          | Scrittura generica                      | Tutto ciò che è necessario per scrivere su un file   |
| 31          | Lettura generica                       | Tutto ciò che è necessario per leggere un file       |

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Come il sistema utilizza le ACL - NTFS.com](https://www.ntfs.com/ntfs-permissions-acl-use.htm)
- [2] [ACL, DACL, SACL e ACE - secureidentity.se](https://secureidentity.se/acl-dacl-sacl-and-the-ace/)

{{#include ../../banners/hacktricks-training.md}}
