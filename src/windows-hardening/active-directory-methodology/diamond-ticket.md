# <span class="translation-source-anchor" id="diamond-ticket"></span>Elmas Bilet

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="diamond-ticket-1"></span>Elmas Bilet

**Tıpkı altın bilet gibi**, elmas bilet, **herhangi bir kullanıcı olarak herhangi bir hizmete erişmek** için kullanılabilen bir TGT'dir. Altın bilet tamamen çevrimdışı olarak, etki alanının krbtgt özetiyle şifrelenerek oluşturulur ve ardından kullanılmak üzere bir oturum açma oturumuna aktarılır. Etki alanı denetleyicileri (DC'ler) yasal olarak düzenledikleri TGT'leri izlemediğinden, kendi krbtgt özetiyle şifrelenmiş TGT'leri memnuniyetle kabul ederler.<sup>[[1]](#references)</sup>

Altın bilet kullanımını tespit etmek için yaygın olarak kullanılan iki teknik vardır:

- Karşılık gelen bir AS-REQ'si olmayan TGS-REQ'leri arayın.
- Mimikatz'ın varsayılan 10 yıllık geçerlilik süresi gibi mantıksız değerlere sahip TGT'leri arayın.

**Elmas bilet** , bir DC tarafından düzenlenmiş **yasal bir TGT'nin alanları değiştirilerek** oluşturulur. Bu işlem, bir **TGT** **istenerek** , etki alanının krbtgt özetiyle **şifresi çözülerek** , biletin istenen alanları **değiştirilerek** ve ardından **yeniden şifrelenerek** gerçekleştirilir. Bu, altın biletin **yukarıda belirtilen iki dezavantajını giderir** , çünkü:<sup>[[1]](#references)</sup>

- TGS-REQ'lerden önce AS-REQ'ler gelir.
- TGT bir DC tarafından düzenlenmiştir; bu da etki alanının Kerberos ilkesindeki tüm doğru ayrıntıları içerdiği anlamına gelir. Bunlar altın bilette doğru şekilde taklit edilebilse de işlem daha karmaşıktır ve hataya açıktır.

### <span class="translation-source-anchor" id="requirements--workflow"></span>Gereksinimler ve iş akışı

- **Kriptografik materyal**: TGT'nin şifresini çözmek ve yeniden imzalamak için krbtgt AES256 anahtarı (tercih edilir) veya NTLM özeti.
- **Yasal TGT blob'u**: `/tgtdeleg`, `asktgt`, `s4u` kullanılarak veya bellekten biletler dışa aktarılarak elde edilir.
- **Bağlam verileri**: hedef kullanıcının RID'si, grup RID'leri/SID'leri ve (isteğe bağlı olarak) LDAP'den türetilmiş PAC öznitelikleri.
- **Hizmet anahtarları** (yalnızca hizmet biletlerini yeniden oluşturmayı planlıyorsanız): kimliğine bürünülecek hizmet SPN'sinin AES anahtarı.

1. AS-REQ aracılığıyla denetiminizdeki herhangi bir kullanıcı için TGT alın (Rubeus `/tgtdeleg` kullanışlıdır; kimlik bilgileri olmadan istemciyi Kerberos GSS-API alışverişini gerçekleştirmeye zorlar).
2. Döndürülen TGT'nin şifresini krbtgt anahtarıyla çözün ve PAC özniteliklerini (kullanıcı, gruplar, oturum açma bilgileri, SID'ler, cihaz talepleri vb.) düzeltin.
3. Bileti aynı krbtgt anahtarıyla yeniden şifreleyip imzalayın ve geçerli oturum açma oturumuna ekleyin (`kerberos::ptt`, `Rubeus.exe ptt`...).
4. İsteğe bağlı olarak, ağ üzerinde gizliliği korumak için geçerli bir TGT blob'u ve hedef hizmet anahtarını sağlayarak işlemi bir hizmet bileti üzerinde tekrarlayın.

### <span class="translation-source-anchor" id="updated-rubeus-tradecraft-2024"></span>Güncellenmiş Rubeus teknikleri (2024 ve sonrası)

Huntress'in yakın tarihli çalışması, daha önce yalnızca altın/gümüş biletlerde bulunan `diamond` eylemine `/ldap` ve `/opsec` iyileştirmelerini taşıyarak Rubeus'u modernleştirdi. `/ldap` artık LDAP'yi sorgulayarak **ve** hesap/grup özniteliklerini ve Kerberos/parola ilkesini (ör. `GptTmpl.inf`) çıkarmak için SYSVOL'u bağlayarak gerçek PAC bağlamını alıyor, `/opsec` ise iki aşamalı ön kimlik doğrulama alışverişini gerçekleştirip yalnızca AES kullanımını ve gerçekçi KDCOptions değerlerini zorunlu kılarak AS-REQ/AS-REP akışının Windows ile eşleşmesini sağlıyor. Eksik PAC alanları veya ilkeyle uyuşmayan yaşam süreleri gibi bariz göstergeleri büyük ölçüde azaltır.<sup>[[3]](#references)</sup>

```powershell
# Query RID/context data (PowerView/SharpView/AD modules all work)
Get-DomainUser -Identity <username> -Properties objectsid | Select-Object samaccountname,objectsid

# Craft a high-fidelity diamond TGT and inject it
./Rubeus.exe diamond /tgtdeleg \
  /ticketuser:svc_sql /ticketuserid:1109 \
  /groups:512,519 \
  /krbkey:<KRBTGT_AES256_KEY> \
  /ldap /ldapuser:MARVEL\loki /ldappassword:Mischief$ \
  /opsec /nowrap
```

- `/ldap` (isteğe bağlı olarak `/ldapuser` ve `/ldappassword` ile) hedef kullanıcının PAC ilke verilerini yansıtmak için AD ve SYSVOL'u sorgular.
- `/opsec`, gürültülü bayrakları sıfırlayıp AES256 kullanarak Windows benzeri bir AS-REQ yeniden denemesini zorlar.
- `/tgtdeleg`, çözümlenebilir bir TGT döndürürken kurbanın açık metin parolasına veya NTLM/AES anahtarına dokunmanızı önler.

### <span class="translation-source-anchor" id="service-ticket-recutting"></span>Hizmet biletini yeniden oluşturma

Aynı Rubeus yenilemesi, diamond tekniğini TGS blob'larına uygulama olanağını da ekledi. `diamond` komutuna **base64 kodlu bir TGT** (`asktgt`, `/tgtdeleg` veya önceden sahte olarak oluşturulmuş bir TGT'den), **hizmet SPN'sini** ve **hizmet AES anahtarını** vererek, KDC'ye dokunmadan gerçekçi hizmet biletleri oluşturabilir, böylece daha gizli bir silver ticket elde edebilirsiniz.<sup>[[3]](#references)</sup>

```powershell
./Rubeus.exe diamond \
  /ticket:<BASE64_TGT_OR_KRB-CRED> \
  /service:cifs/dc01.lab.local \
  /servicekey:<AES256_SERVICE_KEY> \
  /ticketuser:svc_sql /ticketuserid:1109 \
  /ldap /opsec /nowrap
```

Bu iş akışı, bir hizmet hesabı anahtarını zaten kontrol ettiğinizde (ör. `lsadump::lsa /inject` veya `secretsdump.py` ile elde edilmişse) ve yeni AS/TGS trafiği oluşturmadan AD ilkesi, zaman çizelgeleri ve PAC verileriyle kusursuz biçimde eşleşen tek seferlik bir TGS üretmek istediğinizde idealdir.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="sapphire-style-pac-swaps-2025"></span>Sapphire tarzı PAC değişimleri (2025)

Bazen **sapphire ticket** olarak adlandırılan daha yeni bir varyant, Diamond'ın "gerçek TGT" temelini **S4U2self+U2U** ile birleştirerek ayrıcalıklı bir PAC'i ele geçirir ve kendi TGT'nize yerleştirir. Ek SID'ler uydurmak yerine, `sname` düşük ayrıcalıklı istekte bulunanı hedefleyen yüksek ayrıcalıklı bir kullanıcı için U2U S4U2self bileti istersiniz; KRB_TGS_REQ, istekte bulunanın TGT'sini `additional-tickets` alanında taşır ve `ENC-TKT-IN-SKEY` ayarını yapar; böylece hizmet bileti, bu kullanıcının anahtarıyla çözülebilir. Ardından ayrıcalıklı PAC'i çıkarıp krbtgt anahtarıyla yeniden imzalamadan önce geçerli TGT'nize eklersiniz.<sup>[[2]](#references)[[5]](#references)</sup>

Impacket'in `ticketer.py` aracı artık `-impersonate` + `-request` ile sapphire desteği sunuyor (canlı KDC alışverişi):<sup>[[2]](#references)[[5]](#references)</sup>

```bash
python3 ticketer.py -request -impersonate 'DAuser' \
  -domain 'lab.local' -user 'lowpriv' -password 'Passw0rd!' \
  -aesKey '<krbtgt_aes256>' -domain-sid 'S-1-5-21-111-222-333'
# inject resulting .ccache
export KRB5CCNAME=lowpriv.ccache
python3 psexec.py lab.local/DAuser@dc.lab.local -k -no-pass
```

- `-impersonate` bir kullanıcı adını veya SID'yi kabul eder; `-request`, biletlerin şifresini çözmek/düzeltmek için canlı kullanıcı kimlik bilgilerinin yanı sıra krbtgt anahtar malzemesi (AES/NTLM) gerektirir.

Bu varyantı kullanırken dikkat edilmesi gereken temel OPSEC göstergeleri:<sup>[[5]](#references)</sup>

- TGS-REQ, `ENC-TKT-IN-SKEY` ve `additional-tickets` (kurbanın TGT'si) içerir; bu, olağan trafikte nadir görülür.
- `sname` çoğu zaman istekte bulunan kullanıcıya eşittir (kendi adına hizmet erişimi) ve 4769 Olay Kimliği'nde çağıran ile hedef aynı SPN/kullanıcı olarak görünür.
- Aynı istemci bilgisayarın göründüğü, ancak CNAMES değerlerinin farklı olduğu (düşük ayrıcalıklı istekte bulunan ile ayrıcalıklı PAC sahibi) eşleşen 4768/4769 kayıtları bekleyin.

### <span class="translation-source-anchor" id="opsec--detection-notes"></span>OPSEC ve tespit notları

- Geleneksel avcı sezgisel kuralları (AS olmadan TGS, on yıllık yaşam süreleri) golden ticket'lar için hâlâ geçerlidir; ancak diamond ticket'lar çoğunlukla **PAC içeriği veya grup eşlemesi imkânsız göründüğünde** ortaya çıkar. Otomatik karşılaştırmaların sahteciliği hemen işaretlememesi için her PAC alanını (oturum açma saatleri, kullanıcı profili yolları, cihaz kimlikleri) doldurun.<sup>[[3]](#references)</sup>
- **Gruplara/RID'lere gereğinden fazla yüklenmeyin**. Yalnızca `512` (Domain Admins) ve `519` (Enterprise Admins) gerekiyorsa, orada durun ve hedef hesabın AD'nin başka yerlerinde makul biçimde bu gruplara ait olduğundan emin olun. Aşırı sayıda `ExtraSids` kullanılması durumu ele verir.
- Sapphire tarzı değişimler U2U izleri bırakır: `ENC-TKT-IN-SKEY` + `additional-tickets` ve 4769'da bir kullanıcıyı (çoğunlukla istekte bulunanı) gösteren bir `sname`; ardından sahte biletten kaynaklanan bir 4624 oturum açma kaydı gelir. Yalnızca no-AS-REQ boşluklarını aramak yerine bu alanları ilişkilendirin.<sup>[[5]](#references)</sup>
- Microsoft, CVE-2026-20833 nedeniyle **RC4 hizmet bileti düzenlemesini** aşamalı olarak sonlandırmaya başladı; KDC'de yalnızca AES etiplerini zorunlu kılmak hem etki alanını güçlendirir hem de diamond/sapphire araçlarıyla uyumludur (/opsec zaten AES'i zorunlu kılar). Sahte PAC'lere RC4 eklemek giderek daha fazla dikkat çekecektir.<sup>[[6]](#references)</sup>
- Splunk'un Security Content projesi, diamond biletlerine yönelik attack-range telemetrisinin yanı sıra *Windows Domain Admin Impersonation Indicator* gibi; olağandışı Event ID 4768/4769/4624 dizilerini ve PAC grup değişikliklerini ilişkilendiren algılamalar da dağıtır. Bu veri kümesini yeniden oynatmak (veya yukarıdaki komutlarla kendinizinkini oluşturmak), kaçınmanız gereken somut uyarı mantığını sunarken T1558.001 için SOC kapsamını doğrulamanıza yardımcı olur.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Palo Alto Unit 42 – Değerli Taşlar: Kerberos Saldırılarının Yeni Nesli (2022)](https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/)
- [2] [Core Security – Impacket: Biletlerle Oynamayı Seviyoruz (2023)](https://www.coresecurity.com/core-labs/articles/impacket-we-love-playing-tickets)
- [3] [Huntress – Kerberos Diamond Ticket'ı Yeniden Kesmek (2025)](https://www.huntress.com/blog/recutting-the-kerberos-diamond-ticket)
- [4] [Splunk Security Content – Diamond Ticket saldırı verileri ve algılamaları (2023)](https://research.splunk.com/attack_data/be469518-9d2d-4ebb-b839-12683cd18a7c/)
- [5] [Хабр – Mücevherlerin gölge tarafı: Diamond & Sapphire Ticket (2025)](https://habr.com/ru/articles/891620/)
- [6] [Microsoft – CVE-2026-20833 için RC4 hizmet bileti zorunluluğu](https://support.microsoft.com/en-us/topic/how-to-manage-kerberos-kdc-usage-of-rc4-for-service-account-ticket-issuance-changes-related-to-cve-2026-20833-1ebcda33-720a-4da8-93c1-b0496e1910dc)

{{#include ../../banners/hacktricks-training.md}}
