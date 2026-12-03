# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>AD Dinamik Nesneler (dynamicObject) Adli Bilişimi Engelleme

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>İşleyiş ve Tespit Temelleri

- Yardımcı **`dynamicObject`** sınıfıyla oluşturulan her nesne, **`entryTTL`** (saniye cinsinden geri sayım) ve **`msDS-Entry-Time-To-Die`** (mutlak sona erme zamanı) özelliklerini kazanır. `entryTTL` 0'a ulaştığında **ve nesnenin alt öğeleri olmadığında**, Çöp Toplayıcı nesneyi tombstone/geri dönüşüm kutusu olmadan siler; oluşturucu ve zaman damgalarını yok eder ve kurtarmayı engeller.<sup>[[4]](#references)</sup>
- **`entryTTL` operasyonel/oluşturulmuş bir özelliktir**: LDAP sorgularında açıkça isteyin. TTL, süre dolmadan `entryTTL` güncellenerek veya LDAP TTL yenileme OID'si **`1.3.6.1.4.1.1466.101.119.1`** aracılığıyla yenilenebilir.
- TTL minimumu/varsayılanı, orman genelinde geçerli AVA'lardır: **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` ve `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft, varsayılan TTL olarak **86400s** ve geçerli en düşük varsayılan TTL olarak **900s** değerlerini belgeliyor; `entryTTL` şema aralığı **1–31557600s** (bir saniye ile bir yıl arasıdır).<sup>[[3]](#references)</sup> Dinamik nesneler **Configuration/Schema bölümlerinde desteklenmez**.
- **Statik nesneden dinamik nesneye dönüştürme yoktur** ve süre dolduktan sonra tombstone aşaması bulunmaz. Olay müdahale ekipleri silinmiş nesne denetimlerine veya Geri Dönüşüm Kutusu'na güvenemez; GC nesneyi kaldırmadan önce canlı nesneyi/metadata'yı yakalamaları gerekir.
- Yenileme **çoğaltmaya duyarlıdır**: TTL süre dolumuna çok yakın yenilenirse, başka bir yazılabilir çoğaltma veya GC, yenileme çoğaltılmadan önce nesneyi yerel olarak yine de silebilir. Bu nedenle çok kısa TTL'ler, saldırganın kötüye kullanım için hangi DC'nin hizmet vereceğini bildiği durumlarda en iyi sonucu verirken savunmacılar olay incelemesi sırasında **tüm adlandırma bağlamlarını/çoğaltmaları** sorgulamalıdır.
- Çalışma süresi kısa (<24h) olan DC'lerde silme işlemi birkaç dakika gecikebilir; bu da öznitelikleri sorgulamak/yedeklemek için dar bir müdahale aralığı bırakır. **`entryTTL`/`msDS-Entry-Time-To-Die` taşıyan yeni nesneler için uyarı oluşturarak** ve bunu sahipsiz SID'ler/kırık bağlantılarla ilişkilendirerek tespit edin.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Sona erme grafiği ve başvuru temizliğine ilişkin uç durumlar

- Dinamik bir nesnenin altındaki her alt öğe de dinamik olmalıdır. Süresi dolmuş dinamik bir üst nesne, ancak yaprak haline geldikten sonra çöp toplayıcı tarafından toplanır; bir alt öğenin `msDS-Entry-Time-To-Die` değeri daha sonraki bir zamandaysa DC, üst nesnenin sona erme zamanını en geç alt öğenin sona erme zamanına uzatır. Sonuç olarak, yazılabilir bir dinamik alt ağaç **yok olmak üzere görünen bir üst nesnenin süresini uzatabilir**: alt ağacın tamamını listeleyin ve temizleme son tarihi olarak üst nesnenin gözlemlenen `entryTTL` değerini kullanmayın.<sup>[[4]](#references)</sup>
- Sona erme temizliği **şema bağlantılarını dikkate alır**. Çoğaltmalar, silinen dinamik nesneye başvuran bağlantılı öznitelik değerlerini kaldırır ancak bağlantısız değerleri korur. Olağan ileri/geri bağlantı üyeliklerinin temizlenmesini bekleyin; ancak `primaryGroupID` gibi tamsayı/SID/dize başvuruları, `nTSecurityDescriptor` içine gömülü SID'ler veya `gPLink` metni adli inceleme kalıntısı olarak varlığını sürdürebilir.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Hızlı Sayım / Canlı İnceleme

- Yalnızca etki alanı NC'sini değil, RootDSE'den **tüm `namingContexts` değerlerini** sorgulayın. Dinamik nesne kötüye kullanımı, **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) veya uygulama bölümlerinde bulunabilir.
- Nesne hâlâ canlıyken **çoğaltma metadata'sını** ve bağlantılı öznitelikleri/ACL'leri hemen dökümleyin. Süresi dolduktan sonra geriye yalnızca **bozuk `gPLink` değerleri, sahipsiz SID'ler veya önbelleğe alınmış DNS yanıtları** kalabilir.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Kendini Silen Bilgisayarlarla MAQ Atlatma

- Varsayılan **`ms-DS-MachineAccountQuota` = 10** değeri, kimliği doğrulanmış her kullanıcının bilgisayar oluşturmasına olanak tanır. Bilgisayar oluşturulurken `dynamicObject` ekleyerek bilgisayarın kendini silmesini sağlayın; böylece kanıtları silerken **kota yuvasını boşaltırsınız** .
- `New-MachineAccount` içindeki Powermad düzenlemesi (objectClass listesi):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- İstenen TTL **`DynamicObjectMinTTL` değerinden düşükse**, oluşturma yoluna bağlı olarak sunucu tarafında ayarlama yapılmasını veya isteğin reddedilmesini bekleyin; birçok etki alanında geçerli alt sınır **900s** değeridir ve yedek/varsayılan değer **86400s** olarak kalır. ADUC `entryTTL` değerini gizleyebilir, ancak LDP/LDAP sorguları bu değeri gösterir.
- Nesne var olduğu sürece savunmacılar, bilgisayar nesnesindeki **`msDS-CreatorSID`** üzerinden ayrıcalıksız oluşturucuyu hâlâ tespit edebilir. Dinamik bilgisayarın süresi dolduğunda bu ilişkilendirme nesneyle birlikte kaybolur.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Gizli Birincil Grup Üyeliği

- Bir **dinamik güvenlik grubu** oluşturun, ardından etkili üyelik kazanmak için kullanıcının **`primaryGroupID`** değerini bu grubun RID'si olarak ayarlayın; bu üyelik **`memberOf` içinde görünmez** , ancak Kerberos/erişim belirteçlerinde dikkate alınır.<sup>[[1]](#references)</sup>
- TTL süresinin dolması, birincil grup silme korumasına rağmen **grubu siler**; böylece kullanıcının `primaryGroupID` değeri var olmayan bir RID'yi göstererek bozulur ve ayrıcalığın nasıl verildiğini araştırmak için geride hiçbir tombstone kalmaz.
- Raporlama kullanılan araca bağlıdır: **`Get-ADGroupMember` / `net group`** genellikle birincil gruptan kaynaklanan üyeliği çözümlerken **`memberOf`** ve **`Get-ADGroup -Properties member`** bunu yapmaz. Daha kapsamlı `primaryGroupID` yöntemleri için [DCShadow ve PGID istismarı hakkındaki diğer sayfaya](dcshadow.md) bakın.
- **AdminSDHolder koruması olmayan** hedeflerde saldırganlar, dinamik grup hilesini **`primaryGroupID` değerinin okunmasını engelleyen bir DACL** (veya grubun `member` özniteliği) ile birleştirerek grup süresi dolmadan önce bile bağlantıyı pek çok LDAP/PowerShell iş akışından gizleyebilir.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>AdminSDHolder'da Yetim SID Kirliliği

- **`CN=AdminSDHolder,CN=System,...`** öğesine **kısa ömürlü bir dinamik kullanıcı/grup** için ACE'ler ekleyin. TTL süresi dolduktan sonra SID, şablon ACL'sinde **çözümlenemez hâle gelir (“Bilinmeyen SID”)** ve **SDProp (~60 dakika)** bu yetim SID'yi korunan tüm Tier-0 nesnelerine yayar.
- Asıl kimlik ortadan kalktığından adli incelemede ilişkilendirme yapılamaz (silinmiş nesne DN'si yoktur). **Yeni dinamik asılları ve AdminSDHolder/ayrıcalıklı ACL'lerde aniden beliren yetim SID'leri** izleyin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Kendi Kendini Yok Eden Kanıtlarla Dinamik GPO Yürütme

- Kötü amaçlı bir **`gPCFileSysPath`** (ör. GPODDITY'deki gibi bir SMB paylaşımı) içeren **dinamik bir `groupPolicyContainer`** nesnesi oluşturun ve bunu bir hedef OU'ya **`gPLink` üzerinden bağlayın** .
- İstemciler ilkeyi işler ve içeriği saldırganın SMB'sinden alır. TTL süresi dolduğunda GPO nesnesi (ve `gPCFileSysPath`) kaybolur; geriye yalnızca **bozuk bir `gPLink`** GUID'si kalır ve yürütülen yükün LDAP kanıtı ortadan kalkar.
- Bu, klasik **GPODDITY tarzı** temizliğe kıyasla operasyonel açıdan daha kolaydır: özgün `gPCFileSysPath` değerini kendiniz geri yüklemek yerine, AD, süre dolduğunda kötü amaçlı GPC'yi otomatik olarak kaldırır.<sup>[[1]](#references)</sup> Protokol ve araç ayrıntılarını burada yinelemek yerine [ACL kalıcılığı istismarı](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) sayfasına bakın.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Geçici AD Tümleşik DNS Yönlendirmesi

- AD DNS kayıtları, **DomainDnsZones/ForestDnsZones** içindeki **`dnsNode`** nesneleridir. Bunları **dinamik nesneler** olarak oluşturmak, geçici ana makine yönlendirmesine (kimlik bilgisi yakalama/MITM) olanak tanır. İstemciler kötü amaçlı A/AAAA yanıtını önbelleğe alır; kayıt daha sonra kendini silerek bölgenin temiz görünmesini sağlar (görünümün yenilenmesi için DNS Manager'da bölgenin yeniden yüklenmesi gerekebilir).
- Algılama: çoğaltma/olay günlükleri üzerinden **`dynamicObject`/`entryTTL` taşıyan tüm DNS kayıtları** için uyarı oluşturun; geçici kayıtlar standart DNS günlüklerinde nadiren görünür.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Hibrit Entra ID Delta Eşitleme Boşluğu (Not)

- Entra Connect delta eşitlemesi, silme işlemlerini algılamak için **tombstone'lara** dayanır. **Dinamik bir şirket içi kullanıcı** Entra ID ile eşitlenebilir, süresi dolup tombstone olmadan silinebilir; delta eşitlemesi bulut hesabını kaldırmaz ve **yetim, etkin bir Entra kullanıcısı** , bir **ilk/tam eşitleme** gerçekleştirilene veya buluttaki hesap elle temizlenene kadar kalır.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Active Directory'de Dinamik Nesneler: Sinsi Tehdit](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Birincil Grup Davranışı, Raporlama ve İstismara Dair Maceralar](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [TTL Sınırlarının Yapılandırılması](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: DynamicObject Gereksinimleri](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
