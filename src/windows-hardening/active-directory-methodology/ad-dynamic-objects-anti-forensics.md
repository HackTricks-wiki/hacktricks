# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>Oggetti dinamici AD (dynamicObject): anti-forensics

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Meccanismi e basi del rilevamento

- Qualsiasi oggetto creato con la classe ausiliaria **`dynamicObject`** acquisisce **`entryTTL`** (conto alla rovescia in secondi) e **`msDS-Entry-Time-To-Die`** (scadenza assoluta). Quando `entryTTL` raggiunge 0 **e l'oggetto non ha discendenti**, il Garbage Collector lo elimina senza tombstone né Recycle Bin, cancellando creatore e timestamp e impedendone il recupero.<sup>[[4]](#references)</sup>
- **`entryTTL` è un attributo operativo/calcolato**: richiedilo esplicitamente nelle query LDAP. Il TTL può essere rinnovato aggiornando `entryTTL` prima della scadenza oppure tramite l'OID di aggiornamento TTL LDAP **`1.3.6.1.4.1.1466.101.119.1`**.
- Il TTL minimo e quello predefinito sono AVA a livello di foresta in **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` e `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft documenta **86400s** come TTL predefinito e **900s** come TTL minimo valido predefinito; l'intervallo dello schema di `entryTTL` è **1–31557600s** (da un secondo a un anno).<sup>[[3]](#references)</sup> Gli oggetti dinamici **non sono supportati nelle partizioni Configuration/Schema**.
- **Non è possibile convertire un oggetto statico in dinamico** e dopo la scadenza non c'è alcuna fase tombstone. I team IR non possono fare affidamento sui controlli sugli oggetti eliminati o sul Recycle Bin: devono acquisire l'oggetto attivo e i relativi metadati prima che il GC lo rimuova.
- Il rinnovo è **sensibile alle repliche**: se il TTL viene rinnovato troppo a ridosso della scadenza, un'altra replica scrivibile o il GC può comunque eliminare localmente l'oggetto prima che il rinnovo venga replicato. Pertanto, i TTL molto brevi funzionano al meglio quando l'autore dell'attacco sa quale DC gestirà l'abuso, mentre i difensori dovrebbero interrogare **tutti i contesti di denominazione e tutte le repliche** durante il triage.
- Nei DC con uptime breve (<24h), l'eliminazione può tardare alcuni minuti, lasciando una finestra di risposta limitata per interrogare ed eseguire il backup degli attributi. Rileva il fenomeno **generando avvisi per i nuovi oggetti che presentano `entryTTL`/`msDS-Entry-Time-To-Die`** e correlando i risultati con SID orfani e collegamenti interrotti.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Grafico delle scadenze e casi limite della pulizia dei riferimenti

- Ogni discendente di un oggetto dinamico deve essere a sua volta dinamico. Un oggetto padre dinamico scaduto viene raccolto dal garbage collector solo quando diventa una foglia; se un discendente ha un valore di `msDS-Entry-Time-To-Die` successivo, il DC posticipa la scadenza del padre oltre la scadenza massima dei discendenti. Di conseguenza, un sottoalbero dinamico scrivibile può **mantenere in vita/prolungare un padre che sembra sul punto di scomparire**: enumerane l'intero sottoalbero e non usare il valore osservato di `entryTTL` del padre come termine ultimo per la pulizia.<sup>[[4]](#references)</sup>
- La pulizia alla scadenza è **consapevole dei collegamenti definiti dallo schema**. Le repliche rimuovono i valori degli attributi collegati che fanno riferimento all'oggetto dinamico eliminato, ma conservano quelli non collegati. Ci si aspetta che vengano ripuliti i normali collegamenti di appartenenza diretti e inversi, mentre riferimenti basati su interi, SID o stringhe, come `primaryGroupID`, i SID incorporati in `nTSecurityDescriptor` o il testo di `gPLink`, possono sopravvivere come residui forensi.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Enumerazione rapida / triage in tempo reale

- Interroga **tutti i `namingContexts` da RootDSE**, non solo il NC del dominio. L'abuso di oggetti dinamici può verificarsi in **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) o nelle partizioni applicative.
- Finché l'oggetto è ancora attivo, acquisisci immediatamente i **metadati di replica** e tutti gli attributi collegati e le ACL. Dopo la scadenza potresti ritrovarti solo con **valori `gPLink` interrotti, SID orfani o risposte DNS memorizzate nella cache**.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Elusione di MAQ con computer che si autoeliminano

- Il valore predefinito **`ms-DS-MachineAccountQuota` = 10** consente a qualsiasi utente autenticato di creare computer. Aggiungi `dynamicObject` durante la creazione, così il computer si autoelimina e **libera uno slot della quota** , cancellando al contempo le prove.
- Modifica di Powermad all'interno di `New-MachineAccount` (elenco objectClass):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- Se il TTL richiesto è **inferiore a `DynamicObjectMinTTL`**, il server potrebbe correggerlo o rifiutarlo, a seconda del percorso di creazione; in molti domini il limite minimo effettivo è **900s** e il valore di ripiego/predefinito resta **86400s**. ADUC potrebbe nascondere `entryTTL`, ma le query LDP/LDAP lo mostrano.
- Finché l’oggetto esiste, i difensori possono ancora risalire al creatore senza privilegi da **`msDS-CreatorSID`** sull’oggetto computer. Quando l’oggetto computer dinamico scade, questa attribuzione scompare insieme all’oggetto.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Appartenenza al gruppo primario furtiva

- Crea un **gruppo di sicurezza dinamico**, quindi imposta **`primaryGroupID`** di un utente sul RID di quel gruppo per ottenere un’appartenenza effettiva che **non compare in `memberOf`** , ma viene rispettata in Kerberos e nei token di accesso.<sup>[[1]](#references)</sup>
- La scadenza del TTL **elimina il gruppo nonostante la protezione dall’eliminazione dei gruppi primari**, lasciando all’utente un `primaryGroupID` corrotto che punta a un RID inesistente e nessun oggetto tombstone che consenta di indagare su come sia stato concesso il privilegio.
- La visualizzazione dipende dallo strumento: **`Get-ADGroupMember` / `net group`** risolvono in genere le appartenenze derivate dal gruppo primario, mentre **`memberOf`** e **`Get-ADGroup -Properties member`** non lo fanno. Per approfondire le tecniche basate su `primaryGroupID`, consulta [questa pagina dedicata a DCShadow e all’abuso di PGID](dcshadow.md).
- Per i target **non protetti da AdminSDHolder** , gli attaccanti possono abbinare il trucco del gruppo dinamico a una **regola DACL di negazione della lettura di `primaryGroupID`** (o dell’attributo `member` del gruppo), per nascondere il collegamento a molti flussi di lavoro LDAP/PowerShell anche prima della scadenza del gruppo.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>Inquinamento degli SID orfani in AdminSDHolder

- Aggiungi ACE per un **utente/gruppo dinamico di breve durata** a **`CN=AdminSDHolder,CN=System,...`**. Alla scadenza del TTL, il SID diventa **irrisolvibile (“SID sconosciuto”)** nell’ACL del modello e **SDProp (circa 60 min)** propaga quel SID orfano a tutti gli oggetti protetti di Tier 0.
- Le analisi forensi perdono la possibilità di attribuire l’azione perché il principal non esiste più (nessun DN di oggetto eliminato). Monitora la comparsa di **nuovi principal dinamici e di SID orfani improvvisi in AdminSDHolder/ACL con privilegi**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Esecuzione dinamica di GPO con prove che si autodistruggono

- Crea un oggetto **`groupPolicyContainer` dinamico** con un valore **`gPCFileSysPath`** malevolo (ad es. una condivisione SMB, come in GPODDITY) e **collegalo tramite `gPLink`** a un’OU target.
- I client elaborano i criteri e scaricano i contenuti dalla condivisione SMB dell’attaccante. Alla scadenza del TTL, l’oggetto GPO (e `gPCFileSysPath`) scompare; rimane solo un GUID **`gPLink` non valido** , che rimuove le prove LDAP del payload eseguito.
- Questa modalità di pulizia è operativamente più semplice rispetto a quella classica in stile **GPODDITY** : invece di ripristinare personalmente il valore originale di `gPCFileSysPath`, AD rimuove automaticamente la GPC malevola allo scadere del timer.<sup>[[1]](#references)</sup> Consulta [l’abuso della persistenza ACL](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) per i dettagli su protocollo e strumenti, anziché duplicarli qui.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Reindirizzamento DNS integrato in AD effimero

- I record DNS di AD sono oggetti **`dnsNode`** in **DomainDnsZones/ForestDnsZones**. Creandoli come **oggetti dinamici** è possibile reindirizzare temporaneamente gli host (per acquisire credenziali o effettuare un attacco MITM). I client memorizzano nella cache la risposta A/AAAA malevola; in seguito il record si elimina da sé, lasciando pulita la zona (potrebbe essere necessario ricaricare la zona in Gestione DNS per aggiornare la visualizzazione).
- Rilevamento: genera un avviso per **qualsiasi record DNS che contenga `dynamicObject`/`entryTTL`** tramite log di replica/eventi; i record transitori compaiono raramente nei normali log DNS.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Lacuna nella sincronizzazione delta di Entra ID ibrido (nota)

- Entra Connect si affida ai **tombstone** per rilevare le eliminazioni durante la sincronizzazione delta. Un **utente dinamico locale** può sincronizzarsi con Entra ID, scadere ed essere eliminato senza tombstone: la sincronizzazione delta non rimuoverà l’account cloud, lasciando un **utente Entra attivo orfano** finché non viene forzata una **sincronizzazione iniziale/completa** o una pulizia manuale nel cloud.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Oggetti dinamici in Active Directory: la minaccia furtiva](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Avventure nel comportamento del gruppo primario, nella reportistica e nello sfruttamento](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Configurazione dei limiti TTL](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: requisiti di DynamicObject](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
