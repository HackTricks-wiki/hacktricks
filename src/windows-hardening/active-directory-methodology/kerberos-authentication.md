# <span class="translation-source-anchor" id="kerberos-authentication"></span>Autenticazione Kerberos

{{#include ../../banners/hacktricks-training.md}}

Per una spiegazione a livello di protocollo degli scambi riepilogati di seguito, consulta l’articolo di Tarlogic su Kerberos.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>In breve, per gli attaccanti
- Kerberos è il protocollo di autenticazione predefinito di AD; la maggior parte delle catene di movimento laterale lo coinvolge.
- Ragiona in termini di **tre fasi operative**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → password/hash/certificato per ottenere un **TGT**. Qui entrano in gioco **AS-REP roasting**, **over-pass-the-hash / pass-the-key** e **PKINIT** .
  - **TGS-REQ / TGS-REP** → usa un TGT per ottenere **ticket di servizio**. Qui diventano rilevanti **Kerberoasting**, **abuso di S4U**, **abuso della delega** e la maggior parte delle **tecniche di contraffazione dei ticket** .
  - **AP-REQ / AP-REP** → presenta il ticket al servizio. È qui che avvengono il **pass-the-ticket** e il movimento laterale specifico del servizio.
- Per guide pratiche (AS-REP/Kerberoasting, contraffazione di ticket, abuso della delega ecc.), consulta:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Usa questa pagina come indice **generale / «cosa è cambiato di recente»** , quindi passa alle pagine dedicate a [Kerberoast](kerberoast.md), [delega vincolata basata sulle risorse](resource-based-constrained-delegation.md), [certificati AD / abuso di PKINIT](ad-certificates.md) oppure [abuso di BadSuccessor / dMSA](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Note sugli attacchi recenti (2024-2026)
- **Il rafforzamento di RC4 ha modificato i valori predefiniti, non Kerberos** – il rafforzamento dei DC moderni si concentra sui **tipi di crittografia predefiniti presunti** per gli account che **non** impostano esplicitamente `msDS-SupportedEncryptionTypes`. Dopo il rollout del 2026, quegli account usano sempre più spesso solo **AES** sui controller di dominio aggiornati, quindi le supposizioni Kerberoast basate ciecamente su `/rc4` falliscono più spesso. Tuttavia, **gli account di servizio con RC4 abilitato esplicitamente restano ottimi bersagli per il cracking offline**.<sup>[[1]](#references)</sup>
- **L’applicazione della convalida PAC è importante per i ticket contraffatti** – il rafforzamento delle firme PAC del 2024 implica che gli **abusi di tipo golden/diamond/sapphire/extraSID** richiedano dati PAC più realistici e il contesto di firma corretto. I domini non aggiornati o lasciati in modalità di compatibilità/verifica restano bersagli più vulnerabili.<sup>[[2]](#references)</sup>
- **Kerberos basato su certificati è cambiato due volte**:
  - Il **collegamento forte ai certificati** (tempistiche di KB5014754) rende meno affidabili le associazioni approssimative tra certificati e account negli ambienti con applicazione completa.
  - **CVE-2025-26647** ha aggiunto un ulteriore livello di rafforzamento alle associazioni `altSecurityIdentities` che usano l’identificatore della chiave pubblica del soggetto di un certificato. Il livello delle patch, lo stato di applicazione o verifica e la configurazione esplicita delle associazioni sono quindi importanti quando si valutano il pass-the-certificate e percorsi correlati basati sui certificati.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> Per PKINIT, il KDC convalida anche la catena del certificato e verifica che l’autorità emittente sia considerata attendibile tramite l’archivio NTAuth.<sup>[[8]](#references)</sup>
- **L’abuso della delega tra domini/foreste è ancora molto diffuso** – Windows supporta i moderni flussi cross-realm **S4U2Self/S4U2Proxy** , quindi gli attributi di delega modificabili in un altro dominio sono ancora preziosi. Di solito, l’ostacolo è la fedeltà degli strumenti e la gestione dei dettagli di trust e criteri, non il supporto del protocollo.
- **La RBCD ricorsiva tra più domini è importante sul piano operativo** – nelle foreste con almeno 3 domini, **S4U2Self/S4U2Proxy** può ricorrere attraverso i referral di trust e l’abuso **senza SPN** può richiedere un passaggio finale **`S4U2Self+U2U`** e la gestione dei ticket che dipende da RC4. Vedi [Delega vincolata basata sulle risorse](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **Windows Server 2025 ha introdotto gli account del servizio gestito delegati (dMSA)** e la relativa logica di migrazione. Se in un dominio del 2025 trovi diritti delegati su OU o oggetti account di servizio, consulta la [pagina dedicata a BadSuccessor](acl-persistence-abuse/BadSuccessor.md) invece di considerarli “un’altra gMSA”.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Verifiche rapide per gli operatori nei domini moderni

Prima di scegliere una tecnica di attacco Kerberos, rispondi rapidamente a quattro domande:

1. **Quali account supportano ancora RC4?**
2. **Quali utenti non richiedono la pre-autenticazione?**
3. **Quali oggetti espongono possibilità di abuso della delega?**
4. **Quali parti del dominio sono abbastanza recenti da applicare le più recenti misure di hardening?**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

Interpretazione pratica:
- Se gli **account SPN interessanti supportano esplicitamente RC4**, Kerberoasting resta semplice e veloce.
- Se la maggior parte degli account di servizio **non ha una configurazione esplicita dei tipi di crittografia**, sui controller di dominio aggiornati al 2026 aspettati un comportamento **solo AES** e preparati a un cracking offline più lento o a seguire un’altra strada.
- Se sono presenti **RBCD / KCD / delega non vincolata** , spesso S4U è più efficace della forza bruta.
- Se è in uso l’**autenticazione tramite certificato** , ricorda che un tentativo PKINIT non riuscito **non** significa sempre che il certificato sia inutile; in molti ambienti lo stesso certificato funziona ancora per l’abuso di **Schannel/LDAPS** (vedi [Certificati AD / abuso di PKINIT](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Errori Kerberos comuni che cambiano il piano di attacco
- **`KDC_ERR_ETYPE_NOTSUPP`** → L’account di destinazione o il controller di dominio non userà il tipo di crittografia richiesto. Smetti di riprovare solo con RC4; fornisci **chiavi AES** oppure richiedi materiale per il roast **AES** .
- **`KRB_AP_ERR_MODIFIED`** → Probabilmente hai la **chiave di servizio sbagliata**, lo **SPN sbagliato** oppure un ticket contraffatto che non corrisponde all’account di servizio che lo sta effettivamente decifrando.
- **`KRB_AP_ERR_SKEW`** → L’orario del sistema non è corretto. Sincronizzalo con il controller di dominio prima di eseguire altre verifiche.
- **`KDC_ERR_BADOPTION`** durante i flussi S4U / di delega → spesso indica **utenti sensibili/non delegabili**, un modello di delega errato oppure un tentativo di usare la **KCD classica** quando solo la **RBCD** accetterebbe un ticket S4U2Self non inoltrabile.

## <span class="translation-source-anchor" id="references"></span>Riferimenti
- [1] [Microsoft Learn - Rilevare e correggere l’uso di RC4 in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Supporto Microsoft - Indicazioni più recenti sull’hardening di Windows e date chiave](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): come funziona Kerberos? – Teoria](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - Sfruttare RBCD in ambienti tra domini e foreste: parte 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Supporto Microsoft - KB5014754: modifiche all'autenticazione basata su certificati](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647: vulnerabilità nella mappatura dei certificati Kerberos](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - Panoramica sugli account del servizio gestiti delegati](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - Requisiti dei certificati per smart card e convalida KDC](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
