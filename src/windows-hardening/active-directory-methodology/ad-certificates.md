# <span class="translation-source-anchor" id="ad-certificates"></span>AD Sertifikaları

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Giriş

### <span class="translation-source-anchor" id="components-of-a-certificate"></span>Sertifikanın Bileşenleri

- Sertifikanın **Subject** alanı sahibini belirtir.
- Bir **Public Key** , sertifikayı gerçek sahibiyle ilişkilendirmek için özel olarak tutulan bir anahtarla eşleştirilir.
- **Geçerlilik Süresi**, **NotBefore** ve **NotAfter** tarihleriyle tanımlanır ve sertifikanın geçerli olduğu zaman aralığını belirtir.
- Sertifika Yetkilisi (CA) tarafından sağlanan benzersiz bir **Seri Numarası**, her sertifikayı tanımlar.
- **Issuer** , sertifikayı veren CA'yı ifade eder.
- **SubjectAlternativeName** , konu için ek adlar tanımlayarak kimlik belirleme esnekliğini artırır.
- **Basic Constraints** , sertifikanın bir CA'ya mı yoksa son kullanıcıya mı ait olduğunu belirtir ve kullanım kısıtlamalarını tanımlar.
- **Genişletilmiş Anahtar Kullanımları (EKU'lar)** , kod imzalama veya e-posta şifreleme gibi sertifikanın belirli amaçlarını Nesne Tanımlayıcıları (OID'ler) aracılığıyla belirtir.
- **İmza Algoritması** , sertifikayı imzalamak için kullanılan yöntemi belirtir.
- Verenin özel anahtarıyla oluşturulan **İmza**, sertifikanın gerçekliğini garanti eder.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="special-considerations"></span>Özel Hususlar

- **Subject Alternative Name (SAN) alanları** , sertifikanın birden fazla kimlik için kullanılabilmesini sağlar; bu, birden fazla etki alanına sahip sunucular için kritik önemdedir. Saldırganların SAN belirtimini manipüle ederek kimliğe bürünme riskleri yaratmasını önlemek için güvenli düzenleme süreçleri hayati önem taşır.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="certificate-authorities-cas-in-active-directory-ad"></span>Active Directory'deki (AD) Sertifika Yetkilileri (CA'lar)

AD CS, AD ormanındaki CA sertifikalarını, her biri farklı bir işlev gören belirlenmiş kapsayıcılar aracılığıyla tanır:<sup>[[4]](#references)</sup>

- **Sertifika Yetkilileri** kapsayıcısı, güvenilen kök CA sertifikalarını tutar.
- **Kayıt Hizmetleri** kapsayıcısı, Kurumsal CA'ları ve sertifika şablonlarını belirtir.
- **NTAuthCertificates** nesnesi, AD kimlik doğrulaması için yetkilendirilmiş CA sertifikalarını içerir.
- **AIA (Yetkili Bilgi Erişimi)** kapsayıcısı, ara CA sertifikaları ve çapraz CA sertifikalarıyla sertifika zincirinin doğrulanmasını kolaylaştırır.

### <span class="translation-source-anchor" id="certificate-acquisition-client-certificate-request-flow"></span>Sertifikanın Alınması: İstemci Sertifika İsteği Akışı

1. İstek süreci, istemcilerin bir Kurumsal CA bulmasıyla başlar.
2. Bir açık-özel anahtar çifti oluşturulduktan sonra, açık anahtarı ve diğer bilgileri içeren bir CSR oluşturulur.
3. CA, CSR'yi kullanılabilir sertifika şablonlarına göre değerlendirir ve şablonun izinlerine dayanarak sertifikayı düzenler.
4. Onaylandıktan sonra CA, sertifikayı özel anahtarıyla imzalar ve istemciye geri gönderir.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="certificate-templates"></span>Sertifika Şablonları

AD içinde tanımlanan bu şablonlar; izin verilen EKU'lar, kayıt veya değiştirme hakları dâhil olmak üzere sertifika düzenleme ayarlarını ve izinlerini belirtir. Bunlar, sertifika hizmetlerine erişimi yönetmek açısından kritik öneme sahiptir.<sup>[[4]](#references)</sup>

**Şablon şema sürümü önemlidir.** Eski **v1** şablonlarında (örneğin yerleşik **WebServer** şablonunda) çeşitli modern uygulama denetimleri bulunmaz. **ESC15/EKUwu** araştırması, **v1 şablonlarında** istekte bulunan kişinin CSR'ye, şablonda yapılandırılmış EKU'lardan **öncelikli tutulan** **Uygulama İlkeleri/EKU'lar** ekleyebildiğini ve yalnızca kayıt haklarıyla istemci kimlik doğrulama, kayıt aracısı veya kod imzalama sertifikaları alabildiğini gösterdi. **v2/v3 şablonlarını** tercih edin, varsayılan v1 şablonlarını kaldırın veya yenileriyle değiştirin ve EKU'ları amaçlanan kullanımla sıkı biçimde sınırlandırın.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="certificate-enrollment"></span>Sertifika Kaydı

Sertifikaların kayıt süreci, bir yöneticinin **sertifika şablonu oluşturmasıyla** başlar; ardından Kurumsal Sertifika Yetkilisi (CA) bu şablonu **yayımlar** . Böylece şablon istemci kaydına açılır. Bunun için şablonun adı, Active Directory nesnesinin `certificatetemplates` alanına eklenir.<sup>[[4]](#references)</sup>

İstemcinin sertifika isteyebilmesi için **kayıt hakları** verilmelidir. Bu haklar, sertifika şablonunun ve Kurumsal CA'nın kendisinin güvenlik tanımlayıcılarında tanımlanır. İsteğin başarılı olması için her iki konumda da izin verilmelidir.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="template-enrollment-rights"></span>Şablon Kayıt Hakları

Bu haklar, aşağıdakiler gibi izinleri belirten Erişim Denetimi Girdileri (ACE'ler) aracılığıyla tanımlanır:<sup>[[4]](#references)</sup>

- **Certificate-Enrollment** ve **Certificate-AutoEnrollment** haklarının her biri belirli GUID'lerle ilişkilidir.
- **ExtendedRights**, tüm genişletilmiş izinleri sağlar.
- **FullControl/GenericAll**, şablon üzerinde tam denetim sağlar.

### <span class="translation-source-anchor" id="enterprise-ca-enrollment-rights"></span>Kurumsal CA Kayıt Hakları

CA'nın hakları, Sertifika Yetkilisi yönetim konsolu üzerinden erişilebilen güvenlik tanımlayıcısında belirtilir. Bazı ayarlar, düşük ayrıcalıklı kullanıcıların uzaktan erişimine bile izin verir; bu da güvenlik açısından sorun oluşturabilir.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="additional-issuance-controls"></span>Ek Sertifika Düzenleme Denetimleri

Aşağıdakiler gibi belirli denetimler uygulanabilir:<sup>[[4]](#references)</sup>

- **Yönetici Onayı**: İstekleri, bir sertifika yöneticisi onaylayana kadar beklemede tutar.
- **Kayıt Aracıları ve Yetkili İmzalar**: CSR için gereken imza sayısını ve gerekli Uygulama İlkesi OID'lerini belirtir.

### <span class="translation-source-anchor" id="methods-to-request-certificates"></span>Sertifika İsteme Yöntemleri

Sertifikalar şu yollarla talep edilebilir:<sup>[[4]](#references)</sup>

1. **Windows İstemci Sertifikası Kayıt Protokolü** (MS-WCCE), DCOM arabirimleri kullanılarak.
2. **ICertPassage Uzak Protokolü** (MS-ICPR), adlandırılmış kanallar veya TCP/IP üzerinden.
3. **Sertifika kaydı web arabirimi**; Sertifika Yetkilisi Web Kaydı rolü yüklenmiş olmalıdır.
4. **Sertifika Kayıt Hizmeti** (CES), Sertifika Kayıt İlkesi (CEP) hizmetiyle birlikte.
5. Ağ aygıtları için **Ağ Aygıtı Kayıt Hizmeti** (NDES), Basit Sertifika Kayıt Protokolü'nü (SCEP) kullanır.

Windows kullanıcıları sertifikaları GUI üzerinden (`certmgr.msc` veya `certlm.msc`) ya da komut satırı araçlarıyla (`certreq.exe` veya PowerShell'in `Get-Certificate` komutuyla) da talep edebilir.

```bash
# Example of requesting a certificate using PowerShell
Get-Certificate -Template "User" -CertStoreLocation "cert:\\CurrentUser\\My"
```

## <span class="translation-source-anchor" id="certificate-authentication"></span>Sertifika Kimlik Doğrulaması

Active Directory (AD), başta **Kerberos** ve **Güvenli Kanal (Schannel)** protokollerini kullanarak sertifika kimlik doğrulamasını destekler.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="kerberos-authentication-process"></span>Kerberos Kimlik Doğrulama Süreci

Kerberos kimlik doğrulama sürecinde, bir kullanıcının Bilet Verme Bileti (TGT) talebi, kullanıcının sertifikasının **özel anahtarı** kullanılarak imzalanır. Bu talep, etki alanı denetleyicisi tarafından sertifikanın **geçerliliği**, **yolu** ve **iptal durumu** dâhil olmak üzere çeşitli doğrulamalardan geçirilir. Doğrulamalar ayrıca sertifikanın güvenilir bir kaynaktan geldiğinin kontrol edilmesini ve verenin **NTAUTH sertifika deposunda** bulunduğunun doğrulanmasını da içerir. Doğrulamalar başarılı olursa TGT verilir. AD'de bulunan **`NTAuthCertificates`** nesnesi şu konumdadır:

```bash
CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=<domain>,DC=<com>
```

sertifika kimlik doğrulaması için güven oluşturmanın merkezinde yer alır.<sup>[[4]](#references)</sup>

**KB5014754** dağıtımından bu yana, modern Kerberos sertifika kimlik doğrulaması yalnızca EKU'larla değil, çoğunlukla **eşleme gücüyle** ilgilidir.<sup>[[2]](#references)</sup> Güvenliği sıkılaştırılmış ormanlarda:

- Yalnızca **UPN/DNS SAN** içeren bir sertifika artık oturum açmak için yeterli olmayabilir.
- KDC, genellikle **SID güvenlik uzantısını** (`1.3.6.1.4.1.311.25.2`) veya `altSecurityIdentities` içinde güçlü bir açık eşlemeyi içeren **güçlü bir bağlamayı** tercih eder.
- Sertifikada güçlü bir eşleme yoksa, DC'ler uyumluluk modunda **Kdcsvc Olay Kimliği 39/41** olaylarını günlüğe kaydeder ve zorunlu kılma modunda kimlik doğrulamayı reddeder.
- Birden çok saldırı yolunun bulunduğu senaryolarda **ESC9/ESC16** önemlidir; çünkü verilen sertifikalardaki SID uzantısını kaldırırlar. Operatörler daha sonra açık eşlemelere veya saldırı yolunun desteklediği SAN URL SID biçimlerine başvurur.

### <span class="translation-source-anchor" id="secure-channel-schannel-authentication"></span>Güvenli Kanal (Schannel) Kimlik Doğrulaması

Schannel güvenli TLS/SSL bağlantıları sağlar. El sıkışma sırasında istemci, başarıyla doğrulanması hâlinde erişim yetkisi veren bir sertifika sunar. <sup>[[5]](#references)</sup> Erişimi yetkilendirir. Bir sertifikanın AD hesabıyla eşlenmesi, diğer yöntemlerin yanı sıra Kerberos'un **S4U2Self** işlevini veya sertifikanın **Alternatif Konu Adı (SAN)** alanını içerebilir.<sup>[[4]](#references)</sup>

**PKINIT** kullanılamadığında Schannel aynı zamanda uygulamada başvurulan yedek yöntemdir. Örneğin, bir etki alanı denetleyicisinde uygun bir **Akıllı Kartla Oturum Açma** sertifikası yoksa `certipy auth`/PKINIT araçları TGT almayı başaramayabilir; ancak aynı sertifika kimlik doğrulama ve LDAP işlemleri için **LDAPS** veya **LDAP StartTLS** üzerinden yine de kullanılabilir.

### <span class="translation-source-anchor" id="ad-certificate-services-enumeration"></span>AD Sertifika Hizmetlerini Sayımlama

AD'nin sertifika hizmetleri LDAP sorguları aracılığıyla sayımlanabilir ve **Kurumsal Sertifika Yetkilileri (CA'lar)** ile yapılandırmaları hakkında bilgi edinilebilir. Bu hizmete, özel ayrıcalıkları olmayan ve etki alanında kimliği doğrulanmış tüm kullanıcılar erişebilir.<sup>[[4]](#references)</sup> **[Certify](https://github.com/GhostPack/Certify)** ve **[Certipy](https://github.com/ly4k/Certipy)** gibi araçlar AD CS ortamlarında sayımlama ve güvenlik açığı değerlendirmesi için kullanılır.<sup>[[6]](#references)</sup>

Bu araçları kullanmaya yönelik komutlar şunlardır:

```bash
# Enumerate trusted root CA certificates, Enterprise CAs, and web endpoints
Certify.exe cas

# Identify vulnerable templates and dump relevant permissions
Certify.exe find /vulnerable
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /showAdmins

# Certipy 5.x enumeration focused on enabled/vulnerable templates
certipy find -enabled -vulnerable -hide-admins -u john@corp.local -p Passw0rd -dc-ip 10.10.10.10

# Save JSON/CSV output for offline review or BloodHound correlation
certipy find -json -output corp_adcs -u john@corp.local -p Passw0rd -dc-ip 10.10.10.10

# Request a certificate over the Web Enrollment endpoint or DCOM/RPC
certipy req -web -ca corp-CA -target ca.corp.local -template WebServer -upn john@corp.local -dns www.corp.local
certipy req -ca corp-CA -target ca.corp.local -template User -upn administrator@corp.local -sid S-1-5-21-...-500

# Use the issued certificate either for PKINIT or directly for LDAP Schannel auth
certipy auth -pfx administrator.pfx -dc-ip 10.10.10.10
certipy auth -pfx administrator.pfx -dc-ip 10.10.10.10 -ldap-shell

# Enumerate Enterprise CAs and certificate templates with certutil
certutil.exe -TCAInfo
certutil -v -dstemplate
```

### <span class="translation-source-anchor" id="certify-enumeration-flags-and-pkinit-with-rubeus"></span>Certify sayımlama bayrakları ve Rubeus ile PKINIT

Aşağıdaki Certify komut varyantları, kendilerine özgü filtreleri ve çıktı seçeneklerini korur.<sup>[[6]](#references)</sup>

```bash
# Enumerate trusted root CA certificates, Enterprise CAs and HTTP enrollment endpoints
# Useful flags: /domain, /path, /hideAdmins, /showAllPermissions, /skipWebServiceChecks
Certify.exe cas [/ca:SERVER\ca-name | /domain:domain.local | /path:CN=Configuration,DC=domain,DC=local] [/hideAdmins] [/showAllPermissions] [/skipWebServiceChecks]

# Identify vulnerable certificate templates and filter for common abuse cases
Certify.exe find
Certify.exe find /vulnerable [/currentuser]
Certify.exe find /enrolleeSuppliesSubject   # ESC1 candidates (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
Certify.exe find /clientauth                # templates with client-auth EKU
Certify.exe find /showAllPermissions        # include template ACLs in output
Certify.exe find /json /outfile:C:\Temp\adcs.json

# Enumerate PKI object ACLs (Enterprise PKI container, templates, OIDs) – useful for ESC4/ESC7 discovery
Certify.exe pkiobjects [/domain:domain.local] [/showAdmins]

# Use Certipy for enumeration and identifying vulnerable templates
certipy find -vulnerable -u john@corp.local -p Passw0rd -dc-ip 172.16.126.128

# Enumerate Enterprise CAs and certificate templates with certutil
certutil.exe -TCAInfo
certutil -v -dstemplate
```

Rubeus ayrıca PKINIT kimlik doğrulaması için parolayla korunan bir PFX sertifikası kullanabilir ve TGT isteyebilir. İsteğe bağlı `/getcredentials` seçeneği, U2U hizmet bileti ister ve hesabın NT karmasını kurtarmaya çalışır:<sup>[[7]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:<USER> /certificate:C:\temp\leaked.pfx /password:<PFX_PASSWORD> /getcredentials /ptt
```

ESC'ye özgü şablon ve CA kötüye kullanımı için [AD CS ile Etki Alanında Yetki Yükseltme](ad-certificates/domain-escalation.md) bölümüne bakın.

---

## <span class="translation-source-anchor" id="recent-vulnerabilities--security-updates-2022-2025"></span>Güncel Güvenlik Açıkları ve Güvenlik Güncellemeleri (2022-2025)

| Yıl | Kimlik / Ad | Etki | Önemli Noktalar |
|------|-----------|--------|----------------|
| 2022 | **CVE-2022-26923** – “Sertifikayla kandırma” / ESC6 | PKINIT sırasında makine hesabı sertifikalarını taklit ederek *yetki yükseltme* . | Yama, **10 Mayıs 2022** güvenlik güncellemelerine dahildir. Denetim ve güçlü eşleme denetimleri **KB5014754** ile kullanıma sunuldu; ortamlar artık *Tam Zorlama* modunda olmalıdır.  |
| 2023 | **CVE-2023-35350 / 35351** | AD CS Web Enrollment (certsrv) ve CES rollerinde *uzaktan kod yürütme* . | Kamuya açık PoC'ler sınırlıdır, ancak güvenlik açığı bulunan IIS bileşenleri çoğu zaman şirket içinde erişime açıktır. Yama, **Temmuz 2023** Yama Salısı itibarıyla yayımlandı.  |
| 2024 | **CVE-2024-49019** – “EKUwu” / ESC15 | **v1 şablonlarında**, kayıt hakkı olan bir istekte bulunan, CSR içine şablon EKU'larına tercih edilen **Uygulama İlkeleri/EKU'ları** ekleyebilir; böylece istemci kimlik doğrulama, kayıt aracısı veya kod imzalama sertifikaları oluşturabilir. | **12 Kasım 2024** itibarıyla yamalanmıştır. v1 şablonlarını (ör. varsayılan WebServer) değiştirin veya yenileriyle değiştirin, EKU'ları amaca göre kısıtlayın ve kayıt haklarını sınırlandırın. |

### <span class="translation-source-anchor" id="microsoft-hardening-timeline-kb5014754"></span>Microsoft güçlendirme zaman çizelgesi (KB5014754)

Microsoft, Kerberos sertifika kimlik doğrulamasını zayıf örtük eşlemelerden uzaklaştırmak için üç aşamalı bir dağıtım süreci (Uyumluluk → Denetim → Zorlama) başlattı. **11 Şubat 2025** itibarıyla, `StrongCertificateBindingEnforcement` kayıt defteri değeri ayarlanmamışsa etki alanı denetleyicileri otomatik olarak **Tam Zorlama** moduna geçer. Microsoft daha sonra zaman çizelgesini güncelleyerek **9 Eylül 2025** güvenlik güncelleştirmesine kadar uyumluluk moduna geri dönüş olanağını korudu.<sup>[[2]](#references)</sup> Yöneticiler şunları yapmalıdır:

1. Tüm DC'lere ve AD CS sunucularına yama uygulayın (Mayıs 2022 veya sonrası).
2. *Denetim* aşamasında zayıf eşlemeler için Olay Kimliği 39/41'i izleyin.
3. İstemci kimlik doğrulama sertifikalarını yeni **SID uzantısıyla** yeniden verin veya zorlama zayıf eşlemeleri engellemeden önce güçlü el ile eşlemeler yapılandırın.

### <span class="translation-source-anchor" id="operator-notes-for-hardened-forests"></span>Güçlendirilmiş ormanlar için operatör notları

- 2025 ve sonrasındaki ortamlarda **yalnızca ESC1/ESC6 yeterli değildir** . Başka bir sorumlu için sertifika istiyorsanız genellikle SID uzantısı veya açık bir eşleme gibi güçlü bir eşleme öğesine de ihtiyacınız olur.
- **ESC15 (EKUwu)** , **Uygulama İlkeleri** ekleyerek **WebServer** gibi zararsız **v1** şablonlarını kimlik doğrulama veya kayıt aracısı özellikli sertifikalara dönüştürdüğü için çoğunlukla yamalanmamış ortamlarda işe yarar. Kerberos PKINIT, EKU'ları değerlendirmeye devam eder; ancak **LDAP Schannel** Uygulama İlkelerini de dikkate alır. Bu nedenle LDAP tabanlı kötüye kullanım hâlâ önemlidir.<sup>[[1]](#references)</sup>
- **ESC16** , CA genelinde geçerli bir ayardır: CA, SID güvenlik uzantısını genel olarak devre dışı bırakırsa saldırı zinciri desteklenen başka bir biçimle SID eklemediği sürece verilen her sertifika daha zayıf eşleme davranışına yönelir.
- **ESC7 izinleri birbirinden farklıdır:** CA'deki `ManageCA` izni, `EDITF_ATTRIBUTESUBJECTALTNAME2` (ESC6) gibi ayarların değiştirilmesine izin verebilirken `ManageCertificates` izin isteğinin onaylanmasını yönetir. Sertifika yöneticisi hakları üzerinde açık bir Reddetme kuralı, İzin Ver kuralı da olsa onay yolunu engelleyebilir; ayarları ve şablonları bir araya getirmeden önce CA ACL'sinin etkin durumunu değerlendirin. Bkz. [Microsoft'un CA ACL değerlendirmesi](https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-edit-vulnerable-ca-setting).

---

## <span class="translation-source-anchor" id="detection--hardening-enhancements"></span>Algılama ve güçlendirme iyileştirmeleri

* **Defender for Identity AD CS sensörü (2023-2024)** , artık ESC1-ESC8/ESC11 için güvenlik durumu değerlendirmelerini gösteriyor ve *“Etki alanı denetleyicisi olmayan bir varlık için etki alanı denetleyicisi sertifikası verilmesi”* (ESC8) ve *“İsteğe bağlı Uygulama İlkeleriyle sertifika kaydını önleme”* (ESC15) gibi gerçek zamanlı uyarılar oluşturuyor. Bu algılamalardan yararlanmak için sensörlerin tüm AD CS sunucularına dağıtıldığından emin olun.<sup>[[3]](#references)</sup>
* Tüm şablonlarda **“İstekte sağla”** seçeneğini devre dışı bırakın veya kapsamını sıkı biçimde sınırlayın; SAN/EKU değerlerini açıkça tanımlamayı tercih edin.
* Kesinlikle gerekli olmadıkça şablonlardan **Her Amaç** veya **EKU Yok** seçeneklerini kaldırın (ESC2 senaryolarını ele alır).
* Hassas şablonlar (ör. WebServer / CodeSigning) için **yönetici onayı** veya özel Kayıt Aracısı iş akışları zorunlu kılın.
* Web kaydını (`certsrv`) ve CES/NDES uç noktalarını güvenilir ağlarla veya istemci sertifikası kimlik doğrulaması arkasında sınırlandırın.
* ESC11'i (RPC aktarma) azaltmak için RPC kaydında şifrelemeyi zorunlu kılın (`certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST`). Bayrak **varsayılan olarak açıktır**; ancak eski istemciler nedeniyle çoğu zaman devre dışı bırakılır ve aktarma riski yeniden ortaya çıkar.
* **IIS tabanlı kayıt uç noktalarını** (CES/Certsrv) güvenli hâle getirin: mümkünse NTLM’yi devre dışı bırakın veya ESC8 aktarımlarını engellemek için HTTPS + Genişletilmiş Koruma gerektirin.

ESC11’i CA’nın çalıştığı ana bilgisayarda değerlendirin; bu bilgisayar etki alanı denetleyicisi değil, etki alanına üye bir sunucu olabilir. Etkin CA’nın `InterfaceFlags` değerini `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration` konumundan okuyun; okunamayan veya bulunmayan bir değer, RPC şifrelemesinin devre dışı olduğunun kanıtı değil, sonucun bilinmediği anlamına gelir. `IF_ENFORCEENCRYPTICERTREQUEST` bitinin temiz olması, yapılandırmaya ilişkin bir ipucudur; yine de erişilebilir bir kayıt RPC uç noktası, kimlik bilgileri elde etmeye zorlanabilecek bir kullanıcı ve kullanılabilir bir sertifika şablonu gerekir. ESC8 için tek başına HTTP NTLM sorgulaması yeterli değildir: çalışan bir kayıt uç noktasının bulunduğunu doğrulayın.

---

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [EKUwu: Sıradan bir AD CS ESC’si değil](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [2] [KB5014754: Windows etki alanı denetleyicilerinde sertifika tabanlı kimlik doğrulama değişiklikleri](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16)
- [3] [Sertifikaların güvenlik duruşu değerlendirmeleri - Microsoft Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/certificates)
- [4] [Önceden Sertifikalı: Active Directory Sertifika Hizmetlerini Kötüye Kullanma](https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf)
- [5] [SSL/TLS İstemci Kimlik Doğrulaması Nedir ve Nasıl Çalışır?](https://comodosslstore.com/blog/what-is-ssl-tls-client-authentication-how-does-it-work.html)
- [6] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [7] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)

{{#include ../../banners/hacktricks-training.md}}
