# <span class="translation-source-anchor" id="ad-cs-domain-persistence"></span>Persistenza nel dominio AD CS

{{#include ../../../banners/hacktricks-training.md}}

**Questa è una sintesi delle tecniche di persistenza nel dominio descritte in [https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf](https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf)**. Consulta la pagina per ulteriori dettagli.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="forging-certificates-with-stolen-ca-certificates-golden-certificate---dpersist1"></span>Falsificazione di certificati con certificati CA sottratti (Golden Certificate) - DPERSIST1

Come si fa a capire se un certificato è un certificato CA?

È possibile stabilire che un certificato è un certificato CA se sono soddisfatte diverse condizioni:<sup>[[5]](#references)</sup>

- Il certificato è archiviato sul server CA e la relativa chiave privata è protetta dal DPAPI del computer oppure da hardware come un TPM/HSM, se supportato dal sistema operativo.
- I campi Issuer e Subject del certificato corrispondono entrambi al nome distinto della CA.
- L'estensione "CA Version" è presente esclusivamente nei certificati CA.
- Nel certificato non sono presenti campi Extended Key Usage (EKU).

Per estrarre la chiave privata di questo certificato, il metodo supportato tramite l'interfaccia grafica integrata consiste nell'usare lo strumento `certsrv.msc` sul server CA. Tuttavia, questo certificato non è diverso dagli altri archiviati nel sistema; pertanto, per estrarlo si possono applicare metodi come la [tecnica THEFT2](certificate-theft.md#user-certificate-theft-via-dpapi-theft2).

Il certificato e la chiave privata possono essere ottenuti anche con Certipy usando il comando seguente:<sup>[[2]](#references)</sup>

```bash
certipy ca 'corp.local/administrator@ca.corp.local' -hashes :123123.. -backup
```

Dopo aver ottenuto il certificato CA e la relativa chiave privata in formato `.pfx`, è possibile utilizzare strumenti come [ForgeCert](https://github.com/GhostPack/ForgeCert) per generare certificati validi:

```bash
# Generating a new certificate with ForgeCert
ForgeCert.exe --CaCertPath ca.pfx --CaCertPassword Password123! --Subject "CN=User" --SubjectAltName localadmin@theshire.local --NewCertPath localadmin.pfx --NewCertPassword Password123!

# Generating a new certificate with certipy
certipy forge -ca-pfx CORP-DC-CA.pfx -upn administrator@corp.local -subject 'CN=Administrator,CN=Users,DC=CORP,DC=LOCAL'

# Authenticating using the new certificate with Rubeus
Rubeus.exe asktgt /user:localdomain /certificate:C:\ForgeCert\localadmin.pfx /password:Password123!

# Authenticating using the new certificate with certipy
certipy auth -pfx administrator_forged.pfx -dc-ip 172.16.126.128
```

> [!WARNING]
> L'utente per cui si falsifica il certificato deve essere attivo e in grado di autenticarsi in Active Directory affinché la procedura vada a buon fine. Falsificare un certificato per account speciali come krbtgt è inefficace.

Questo certificato falsificato sarà **valido** fino alla data di scadenza specificata e **finché il certificato della CA radice è valido** (di solito da 5 a **oltre 10 anni**). È valido anche per i **computer**; pertanto, combinandolo con **S4U2Self**, un utente malintenzionato può **mantenere la persistenza su qualsiasi computer del dominio** finché il certificato CA è valido.\
Inoltre, i **certificati generati** con questo metodo **non possono essere revocati** , poiché la CA non ne è a conoscenza.

### <span class="translation-source-anchor" id="operating-under-strong-certificate-mapping-enforcement-2025"></span>Operare con l'applicazione di criteri rigorosi per la mappatura dei certificati (dal 2025 in poi)

Dall'11 febbraio 2025 (dopo la distribuzione di KB5014754), per impostazione predefinita i controller di dominio applicano **l'applicazione completa** per le mappature dei certificati. In pratica, ciò significa che i certificati falsificati devono:

- contenere un'associazione forte all'account di destinazione (ad esempio, l'estensione di sicurezza SID), oppure
- essere associati a una mappatura forte ed esplicita sull'attributo `altSecurityIdentities` dell'oggetto di destinazione.<sup>[[1]](#references)</sup>

Un approccio affidabile per la persistenza consiste nel creare un certificato falsificato concatenato alla CA aziendale sottratta e quindi aggiungere una mappatura forte ed esplicita al principal vittima:

```powershell
# Example: map a forged cert to a target account using Issuer+Serial (strong mapping)
$Issuer  = 'DC=corp,DC=local,CN=CORP-DC-CA'           # reverse DN format expected by AD
$SerialR = '1200000000AC11000000002B'                  # serial in reversed byte order
$Map     = "X509:<I>$Issuer<SR>$SerialR"             # strong mapping format
Set-ADUser -Identity 'victim' -Add @{altSecurityIdentities=$Map}
```

Note
- Se riesci a creare certificati falsificati che includono l'estensione di sicurezza SID, verranno mappati implicitamente anche con l'applicazione completa. In caso contrario, preferisci le mappature forti ed esplicite. Per ulteriori informazioni sulle mappature esplicite, consulta [persistenza degli account](account-persistence.md).
- La revoca non aiuta i difensori in questo caso: i certificati contraffatti non sono noti al database della CA e quindi non possono essere revocati.

#### <span class="translation-source-anchor" id="full-enforcement-compatible-forging-sid-aware"></span>Contraffazione compatibile con Full Enforcement (consapevole del SID)

Gli strumenti aggiornati consentono di incorporare direttamente il SID, mantenendo utilizzabili i certificati golden anche quando i controller di dominio rifiutano le associazioni deboli:<sup>[[3]](#references)</sup>

```bash
# Certify 2.0 integrates ForgeCert and can embed SID
Certify.exe forge --ca-pfx CORP-DC-CA.pfx --ca-pass Password123! \
  --upn administrator@corp.local --sid S-1-5-21-1111111111-2222222222-3333333333-500 \
  --outfile administrator_sid.pfx

# Certipy also supports SID in forged certs
certipy forge -ca-pfx CORP-DC-CA.pfx -upn administrator@corp.local \
  -sid S-1-5-21-1111111111-2222222222-3333333333-500 -out administrator_sid.pfx
```

Incorporando il SID, non è necessario intervenire su `altSecurityIdentities`, che potrebbe essere monitorato, e si soddisfano comunque i controlli di associazione forte.

## <span class="translation-source-anchor" id="trusting-rogue-ca-certificates---dpersist2"></span>Considerare attendibili i certificati di una CA non autorizzata - DPERSIST2

L'oggetto `NTAuthCertificates` è definito per contenere uno o più **certificati CA** nel proprio attributo `cacertificate`, utilizzato da Active Directory (AD). Il processo di verifica del **controller di dominio** prevede il controllo dell'oggetto `NTAuthCertificates` per individuare una voce corrispondente alla **CA specificata** nel campo Issuer del **certificato** usato per l'autenticazione. Se viene trovata una corrispondenza, l'autenticazione procede.<sup>[[5]](#references)</sup>

Un aggressore può aggiungere un certificato CA autofirmato all'oggetto `NTAuthCertificates`, se ha il controllo di questo oggetto AD. Normalmente, solo i membri del gruppo **Enterprise Admin** , nonché i **Domain Admins** o gli **Administrators** del **dominio radice della foresta**, dispongono dell'autorizzazione per modificare questo oggetto. Possono modificare l'oggetto `NTAuthCertificates` usando `certutil.exe` con il comando `certutil.exe -dspublish -f C:\Temp\CERT.crt NTAuthCA`, oppure utilizzando [**PKI Health Tool**](https://docs.microsoft.com/en-us/troubleshoot/windows-server/windows-security/import-third-party-ca-to-enterprise-ntauth-store#method-1---import-a-certificate-by-using-the-pki-health-tool).

Altri comandi utili per questa tecnica:

```bash
# Add/remove and inspect the Enterprise NTAuth store
certutil -enterprise -f -AddStore NTAuth C:\Temp\CERT.crt
certutil -enterprise -viewstore NTAuth
certutil -enterprise -delstore NTAuth <Thumbprint>

# (Optional) publish into AD CA containers to improve chain building across the forest
certutil -dspublish -f C:\Temp\CERT.crt RootCA          # CN=Certification Authorities
certutil -dspublish -f C:\Temp\CERT.crt CA               # CN=AIA
```

Questa funzionalità è particolarmente rilevante se usata insieme a un metodo descritto in precedenza, che prevede l'uso di ForgeCert per generare certificati dinamicamente.

> Considerazioni sulle associazioni dopo il 2025: inserire una CA non autorizzata in NTAuth stabilisce solo l'attendibilità della CA emittente. Per usare certificati foglia per l'accesso quando i controller di dominio sono in **Full Enforcement**, il certificato foglia deve contenere l'estensione di sicurezza SID oppure deve essere presente un'associazione esplicita forte sull'oggetto di destinazione (ad esempio, Issuer+Serial in `altSecurityIdentities`). Vedi {{#ref}}account-persistence.md{{#endref}}.

## <span class="translation-source-anchor" id="malicious-misconfiguration---dpersist3"></span>Configurazione errata malevola - DPERSIST3

Le opportunità di ottenere **persistenza** tramite **modifiche ai descrittori di sicurezza dei componenti AD CS** sono numerose. Le modifiche descritte nella sezione "[Escalation del dominio](domain-escalation.md)" possono essere applicate in modo malevolo da un aggressore con privilegi elevati. Ciò include l'aggiunta di "diritti di controllo" (ad es. WriteOwner/WriteDACL/ecc.) a componenti sensibili quali:<sup>[[5]](#references)</sup>

- L'oggetto **computer AD del server CA**
- Il **server RPC/DCOM del server CA**
- Qualsiasi **oggetto o contenitore AD discendente** in **`CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`** (ad esempio, il contenitore Certificate Templates, il contenitore Certification Authorities, l'oggetto NTAuthCertificates, ecc.)
- **Gruppi AD a cui l'organizzazione ha delegato esplicitamente i diritti di controllo della CA o dei modelli** . Il gruppo predefinito Cert Publishers è autorizzato a pubblicare certificati negli oggetti utente in AD; la sola appartenenza al gruppo non conferisce diritti di controllo o di registrazione della CA o dei modelli. Verificare separatamente le autorizzazioni pertinenti per la CA e per i modelli. Vedere la [descrizione di Cert Publishers di Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers) e le [autorizzazioni dei modelli di certificato](https://learn.microsoft.com/en-us/intune/configmgr/protect/plan-design/planning-for-certificate-template-permissions).

Un esempio di implementazione malevola è un aggressore con **autorizzazioni elevate** nel dominio che aggiunge l'autorizzazione **`WriteOwner`** al modello di certificato predefinito **`User`** , diventando così il titolare di tale diritto. Per sfruttare questa situazione, l'aggressore cambierebbe innanzitutto la proprietà del modello **`User`** , assegnandola a sé. Quindi, nel modello imposterebbe **`mspki-certificate-name-flag`** su **1** per abilitare **`ENROLLEE_SUPPLIES_SUBJECT`**, consentendo a un utente di specificare un nome alternativo del soggetto nella richiesta. In seguito, l'aggressore potrebbe **richiedere un certificato** usando il **modello**, scegliendo come nome alternativo quello di un **amministratore di dominio** e utilizzando il certificato ottenuto per autenticarsi come DA.

Impostazioni pratiche che gli aggressori possono configurare per mantenere la persistenza nel dominio a lungo termine (per tutti i dettagli e le modalità di rilevamento, vedere {{#ref}}domain-escalation.md{{#endref}}):

- Flag dei criteri della CA che consentono di ottenere il SAN dai richiedenti (ad esempio, abilitando `EDITF_ATTRIBUTESUBJECTALTNAME2`). Questo mantiene sfruttabili i percorsi simili a ESC1.
- DACL o impostazioni del modello che consentono il rilascio di certificati utilizzabili per l'autenticazione (ad esempio, aggiungendo l'EKU Client Authentication e abilitando `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`).
- Controllo dell'oggetto `NTAuthCertificates` o dei contenitori della CA per reintrodurre continuamente emittenti non autorizzati se i difensori tentano di rimuoverli.

> [!TIP]
> Negli ambienti protetti dopo KB5014754, associare queste configurazioni errate a mapping espliciti e sicuri (`altSecurityIdentities`) garantisce che i certificati emessi o contraffatti restino utilizzabili anche quando i controller di dominio applicano il mapping forte.

### <span class="translation-source-anchor" id="certificate-renewal-abuse-esc14-for-persistence"></span>Abuso del rinnovo dei certificati (ESC14) per la persistenza

Se comprometti un certificato utilizzabile per l'autenticazione (o un certificato Enrollment Agent), puoi **rinnovarlo all'infinito** , purché il modello di emissione resti pubblicato e la CA continui a considerare attendibile la catena dell'emittente. Il rinnovo mantiene le associazioni all'identità originale ma prolunga la validità, rendendo difficile estromettere l'attaccante, a meno che il modello non venga corretto o la CA non venga ripubblicata.<sup>[[4]](#references)</sup>

```bash
# Renew a stolen user cert to extend validity
certipy req -ca CORP-DC-CA -template User -pfx stolen_user.pfx -renew -out user_renewed_2026.pfx

# Renew an on-behalf-of cert issued via an Enrollment Agent
certipy req -ca CORP-DC-CA -on-behalf-of 'CORP/victim' -pfx agent.pfx -renew -out victim_renewed.pfx
```

Se i controller di dominio sono in modalità **Full Enforcement**, aggiungi `-sid <victim SID>` (oppure usa un modello che includa ancora l'estensione di sicurezza SID) affinché il certificato foglia rinnovato continui a essere associato in modo forte senza modificare `altSecurityIdentities`. Gli aggressori con diritti di amministratore della CA possono anche modificare `policy\RenewalValidityPeriodUnits` per allungare la durata dei certificati rinnovati prima di rilasciarne uno a sé stessi.<sup>[[2]](#references)[[4]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Microsoft KB5014754 – Modifiche all'autenticazione basata su certificati nei controller di dominio Windows (tempistiche di applicazione e mapping forti)](https://support.microsoft.com/en-au/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16)
- [2] [Certipy – Riferimento dei comandi e uso di forge/auth](https://github.com/ly4k/Certipy/wiki/08-%E2%80%90-Command-Reference)
- [3] [SpecterOps – Certify 2.0 (forge integrato con supporto SID)](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [Panoramica sull'abuso del rinnovo ESC14](https://www.adcs-security.com/attacks/esc14)
- [5] [SpecterOps – Certified Pre-Owned: abuso dei servizi di certificati di Active Directory](https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf)

{{#include ../../../banners/hacktricks-training.md}}
