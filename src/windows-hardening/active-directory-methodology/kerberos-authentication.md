# <span class="translation-source-anchor" id="kerberos-authentication"></span>Kerberos Kimlik Doğrulaması

{{#include ../../banners/hacktricks-training.md}}

Aşağıda özetlenen alışverişlerin protokol düzeyindeki adım adım açıklaması için Tarlogic'in Kerberos makalesine bakın.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>Saldırganlar için kısaca
- Kerberos, varsayılan AD kimlik doğrulama protokolüdür; yanal hareket zincirlerinin çoğu bu protokole dokunur.
- **Operatörler için üç aşama** olarak düşünün:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → **TGT** almak için parola/hash/sertifika kullanılır. **AS-REP roasting**, **over-pass-the-hash / pass-the-key** ve **PKINIT** bu aşamada devreye girer.
  - **TGS-REQ / TGS-REP** → **hizmet biletleri** almak için TGT kullanılır. **Kerberoasting**, **S4U kötüye kullanımı**, **delegasyonun kötüye kullanımı** ve **bilet sahteciliği taktiklerinin** çoğu bu aşamada önem kazanır.
  - **AP-REQ / AP-REP** → Bilet hizmete sunulur. **Pass-the-ticket** ve hizmete özgü yanal hareket bu aşamada gerçekleşir.
- Uygulamalı başvuru kılavuzları (AS-REP/Kerberoasting, bilet sahteciliği, delegasyonun kötüye kullanımı vb.) için şuraya bakın:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Bu sayfayı **genel bakış / “son zamanlarda neler değişti”** dizini olarak kullanın; ardından ilgili özel sayfalara geçin: [Kerberoast](kerberoast.md), [Kaynak Tabanlı Kısıtlı Delegasyon](resource-based-constrained-delegation.md), [AD Sertifikaları / PKINIT kötüye kullanımı](ad-certificates.md) veya [BadSuccessor / dMSA kötüye kullanımı](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Yeni saldırı notları (2024-2026)
- **RC4 sağlamlaştırması varsayılanları değiştirdi, Kerberos'un kendisini değil** – modern etki alanı denetleyicisi sağlamlaştırması, `msDS-SupportedEncryptionTypes` değerini açıkça **belirtmeyen** hesaplar için **varsayılan kabul edilen şifreleme türlerine** odaklanıyor. 2026'daki dağıtımın ardından, yamalı DC'lerde bu hesapların varsayılanı giderek daha çok **yalnızca AES** oluyor; dolayısıyla `/rc4` Kerberoast varsayımları daha sık başarısız oluyor. Ancak **RC4'ün açıkça etkinleştirildiği hizmet hesapları çevrimdışı parola kırma için hâlâ mükemmel hedeflerdir**.<sup>[[1]](#references)</sup>
- **Sahte biletler için PAC doğrulamasının zorunlu kılınması önemlidir** – 2024'teki PAC imzası sağlamlaştırması, **golden/diamond/sapphire/extraSID tarzı kötüye kullanımların** daha gerçekçi PAC verileri ve doğru imzalama bağlamı gerektirdiği anlamına gelir. Yama uygulanmamış veya uyumluluk/denetim tarzı dağıtımlarda bırakılmış etki alanları daha zayıf hedefler olmaya devam eder.<sup>[[2]](#references)</sup>
- **Sertifika tabanlı Kerberos iki kez değişti**:
  - **Güçlü sertifika bağlama** (KB5014754 zaman çizelgesi), tam olarak zorunlu kılınmış ortamlarda özensiz sertifika-hesap eşlemelerini daha az güvenilir hâle getirir.
  - **CVE-2025-26647** , sertifikanın Subject Key Identifier değerini kullanan `altSecurityIdentities` eşlemeleri çevresine ek bir sağlamlaştırma katmanı ekledi. Bu nedenle pass-the-certificate ve ilgili sertifika tabanlı yollar değerlendirilirken yama düzeyi, zorunlu kılma veya denetim durumu ve açık eşleme yapılandırması önem taşır.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> PKINIT için KDC ayrıca sertifika yolunu doğrular ve verenin NTAuth deposu üzerinden güvenilir olup olmadığını denetler.<sup>[[8]](#references)</sup>
- **Etki alanları/ormanlar arası yetki devri kötüye kullanımı hâlâ çok yaygın** – Windows, modern krallıklar arası **S4U2Self/S4U2Proxy** akışlarını desteklediğinden, başka bir etki alanındaki yazılabilir yetki devri öznitelikleri hâlâ değerlidir. Engelleyici unsur genellikle protokol desteği değil, araçların doğruluğu ve güven ilişkisi/politika ayrıntılarıdır.
- **Özyinelemeli çok etki alanlı RBCD operasyonel açıdan önemlidir** – 3 veya daha fazla etki alanı içeren ormanlarda **S4U2Self/S4U2Proxy** , güven yönlendirmeleri üzerinden özyinelemeli çalışabilir ve **SPN'siz** kötüye kullanım için son bir **`S4U2Self+U2U`** adımının yanı sıra RC4'e bağlı bilet işleme gerekebilir. Bkz. [Kaynak Tabanlı Kısıtlı Yetki Devri](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **Windows Server 2025, devredilmiş Yönetilen Hizmet Hesaplarını (dMSA'lar)** ve bunların geçiş mantığını kullanıma sundu. 2025 etki alanında OU'lar veya hizmet hesabı nesneleri üzerinde devredilmiş haklar görürseniz, bunu “başka bir gMSA” gibi değerlendirmek yerine özel [BadSuccessor sayfasına](acl-persistence-abuse/BadSuccessor.md) bakın.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Modern etki alanlarında operatörler için hızlı kontroller

Bir Kerberos saldırı yolu seçmeden önce şu dört soruyu hızla yanıtlayın:

1. **Hangi hesaplar hâlâ RC4 kullanabiliyor?**
2. **Hangi kullanıcılar ön kimlik doğrulaması gerektirmiyor?**
3. **Hangi nesneler yetki devrinin kötüye kullanılmasına olanak tanıyor?**
4. **Etki alanının hangi bölümleri, yakın zamanda yapılan sıkılaştırmaları uygulayacak kadar yeni?**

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

Uygulamaya dönük yorum:
- **İlgi çekici SPN hesapları açıkça RC4 destekliyorsa**, Kerberoasting düşük maliyetli ve hızlı olmaya devam eder.
- Çoğu hizmet hesabında **açık etype yapılandırması yoksa**, güncellenmiş 2026 DC'lerinde **yalnızca AES** davranışı bekleyin ve daha yavaş çevrimdışı parola kırma ya da farklı bir yol için plan yapın.
- **RBCD / KCD / kısıtlanmamış yetki devri** varsa, S4U çoğu zaman kaba kuvvetten daha etkilidir.
- **Sertifika kimlik doğrulaması** devredeyse, başarısız bir PKINIT yolunun sertifikanın işe yaramaz olduğu **anlamına her zaman gelmediğini** unutmayın; birçok ortamda aynı sertifika **Schannel/LDAPS** kötüye kullanımında hâlâ çalışır (bkz. [AD Sertifikaları / PKINIT kötüye kullanımı](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Saldırı planını değiştiren yaygın Kerberos hataları
- **`KDC_ERR_ETYPE_NOTSUPP`** → Hedef hesap/DC, istediğiniz şifreleme türünü kullanmayacaktır. Yalnızca RC4 ile yeniden denemeyi bırakın; **AES anahtarları** sağlayın veya bunun yerine **AES** roast materyali isteyin.
- **`KRB_AP_ERR_MODIFIED`** → Muhtemelen **yanlış hizmet anahtarına**, **yanlış SPN'ye** sahipsiniz ya da hizmet hesabının gerçekten çözdüğü bilete uymayan sahte bir bilet kullanıyorsunuz.
- **`KRB_AP_ERR_SKEW`** → Saatiniz yanlış. Başka bir şeyi hata ayıklamadan önce DC ile eşitleyin.
- **`KDC_ERR_BADOPTION`** S4U / yetki devri akışları sırasında → sıklıkla **hassas/yetki devri yapılamayan kullanıcılar**, yanlış yetki devri modeli veya yalnızca **RBCD** 'nin yönlendirilemeyen bir S4U2Self biletini kabul edeceği yerde **klasik KCD** uygulamaya çalıştığınız anlamına gelir.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar
- [1] [Microsoft Learn - Kerberos'ta RC4 kullanımını algılama ve giderme](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Microsoft Desteği - En güncel Windows sıkılaştırma yönergeleri ve önemli tarihler](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Kerberos nasıl çalışır? – Kuram](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - Etki Alanları Arası ve Ormanlar Arası Ortamlarda RBCD'yi Kötüye Kullanma: 2. Bölüm](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Microsoft Desteği - KB5014754 sertifika tabanlı kimlik doğrulama değişiklikleri](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647 Kerberos sertifika eşleme güvenlik açığı](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - Temsilci Yönetilen Hizmet Hesaplarına genel bakış](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - Akıllı kart sertifikası gereksinimleri ve KDC doğrulaması](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
