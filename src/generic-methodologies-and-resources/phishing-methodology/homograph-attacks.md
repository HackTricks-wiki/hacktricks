# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Kimlik Avında Homograf / Homoglif Saldırıları

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Genel Bakış

Homograf (diğer adıyla homoglif) saldırısı, **Latin dışı alfabelerdeki birçok Unicode kod noktasının ASCII karakterleriyle görsel olarak aynı ya da son derece benzer olmasından** yararlanır. Saldırgan, bir veya daha fazla Latin karakterini benzer görünümlü karşılıklarıyla değiştirerek şunları oluşturabilir:

* İnsan gözüne meşru görünen ancak anahtar kelime tabanlı tespitleri atlatan görünen adlar, konular veya ileti gövdeleri.
* Kurbanları güvenilir bir siteyi ziyaret ettiklerine inandıran etki alanları, alt etki alanları veya URL yolları.<sup>[[1]](#references)</sup>

Her glif dahili olarak **Unicode kod noktasıyla** tanımlandığından, tek bir karakterin değiştirilmesi bile basit dize karşılaştırmalarını boşa çıkarmaya yeter (ör. `"Παypal.com"` ile `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Tipik Kimlik Avı İş Akışı

1. **İleti içeriğini oluşturma** – Taklit edilen marka / anahtar kelimedeki belirli Latin harflerini başka bir alfabeden (Yunanca, Kiril, Ermenice, Cherokee vb.) görsel olarak ayırt edilemeyen karakterlerle değiştirin.
2. **Destekleyici altyapıyı kaydetme** – İsteğe bağlı olarak bir homoglif etki alanı kaydedin ve TLS sertifikası edinin (çoğu sertifika yetkilisi görsel benzerlik denetimi yapmaz).
3. **E-posta / SMS gönderme** – İleti, aşağıdaki konumlardan birinde veya birkaçında homoglifler içerir:
   * Gönderenin görünen adı (ör. `Ηеlрdеѕk`)
   * Konu satırı (`Urgеnt Аctіon Rеquіrеd`)
   * Köprü metni veya tam nitelikli etki alanı adı
4. **Yönlendirme zinciri** – Kurban, kimlik bilgilerini ele geçiren / kötü amaçlı yazılım sunan zararlı sunucuya ulaşmadan önce görünüşte zararsız web siteleri veya URL kısaltıcılar üzerinden yönlendirilir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Ayırıcıya benzeyen ana bilgisayar adları

Görsel bir ayırıcı, saldırganın sahip olduğu bir **alt alan adını** , ardından bir yol gelen güvenilir bir ana bilgisayar gibi gösterebilir. Bazı yazı tiplerinde Hiragana `ん` (U+3093), `/n` veya `/~` karakterlerine benzer. `/` karakterinden farklı olarak DNS etiketinin bir parçası olarak kalır. Bu, ana bilgisayar adının sol tarafının güvenilir bir alan adının altındaki yol gibi görünmesine, gerçek kayıt edilebilir alan adının ise sağ tarafta bulunmasına yol açabilir.<sup>[[7]](#references)</sup>

Yetkili bir kimlik avı testi için, güvenilir ana bilgisayar adını ve görünürdeki bir yolu kontrolünüzdeki bir alan adının **önüne** yerleştirin. `https://login.example.comんverify.attacker.invalid/` örneği, `login.example.com` altındaki bir yol gibi görünebilir; ancak `attacker.invalid`, kayıt edilebilir alan adı yer tutucusudur. Tam ana bilgisayar adı için DNS ve TLS'yi yapılandırın, ardından bağlantıyı hedeflenen e-posta istemcisinde ve tarayıcıda test edin: IDN görüntüleme kuralları, Unicode yerine kodlanmış `xn--` etiketini gösterebilir.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

Görünürdeki `verify` segmenti `parts.path` içinde **değildir** ; ana bilgisayar adının içindedir. Daha kapsamlı kampanya kurulumu için [Kimlik Avı Metodolojisi](./), benzer alan adlarını izleme içinse [Kimlik Avını Tespit Etme](detecting-phising.md) konusuna bakın.

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Sıklıkla Kötüye Kullanılan Unicode Aralıkları

Aşağıdaki örnekler, alfabeler arası benzer görünümlü karakterler oluşturmak için sıkça kullanılan karakterleri içeren Unicode bloklarıdır.<sup>[[2]](#references)[[3]](#references)</sup>

| Betik | Aralık | Örnek glif | Şuna benzer |
|--------|-------|---------------|------------|
| Yunanca  | U+0370-03FF | `Η` (U+0397) | Latince `H` |
| Yunanca  | U+0370-03FF | `ρ` (U+03C1) | Latince `p` |
| Kiril alfabesi | U+0400-04FF | `а` (U+0430) | Latince `a` |
| Kiril alfabesi | U+0400-04FF | `е` (U+0435) | Latince `e` |
| Ermenice | U+0530-058F | `օ` (U+0585) | Latince `o` |
| Çerokice | U+13A0-13FF | `Ꭲ` (U+13A2) | Latin `T` |

> İpucu: Blokları ve kod noktalarını aramak için Unicode kod çizelgelerini kullanın.

## <span class="translation-source-anchor" id="detection-techniques"></span>Tespit Teknikleri

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Karma Yazı Sistemi İncelemesi

İngilizce konuşan bir kuruluşu hedef alan kimlik avı e-postalarında farklı yazı sistemlerinden karakterlerin bir arada kullanılması nadirdir. Basit ama etkili bir yöntem olarak şunları yapabilirsiniz:

1. İncelenen dizenin her karakteri üzerinde yineleme yapın.
2. Kod noktasını betik adına veya Unicode bloğuna eşleyin.
3. Birden fazla betik varsa **veya** beklenmeyen yerlerde (görünen ad, alan adı, konu, URL vb.) Latin dışı betikler kullanılmışsa uyarı verin.<sup>[[3]](#references)</sup>

Python kavram kanıtı:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Punycode normalleştirmesi (alan adları)

Uluslararasılaştırılmış alan adlarının (IDN'ler) hem Unicode biçimi hem de `xn--` önekiyle başlayan ASCII uyumlu **Punycode** biçimi vardır. İzin listesine eklemeden veya karşılaştırmadan önce ana bilgisayar adlarını IDNA/Punycode biçimine dönüştürün; görüntüleme için Unicode biçimini koruyun.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Homoglif sözlükleri / algoritmaları

**dnstwist** (`--fuzzers homoglyph`) veya **urlcrazy** gibi araçlar, görsel olarak benzer alan adı varyasyonlarını sıralayabilir ve proaktif kaldırma işlemleri / izleme için kullanışlıdır.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Önleme ve azaltma

* Sıkı DMARC/DKIM/SPF ilkelerini uygulayın – yetkisiz alan adlarından sahteciliği önleyin.
* Yukarıdaki algılama mantığını **Güvenli E-posta Ağ Geçitlerinde** ve **SIEM/XSOAR** çalışma kitaplarında uygulayın.
* Görünen adın alan adı ile gönderenin alan adının farklı olduğu iletileri işaretleyin veya karantinaya alın.
* Kullanıcıları eğitin: Şüpheli metinleri bir Unicode denetleyicisine kopyalayıp yapıştırın, bağlantıların üzerine gelin ve URL kısaltıcılarına asla güvenmeyin.

## <span class="translation-source-anchor" id="real-world-examples"></span>Gerçek dünyadan örnekler

* Görünen ad: `Сonfidеntiаl Ꭲiꮯkеt` (Kiril `С`, `е`, `а`; Çeroki `Ꭲ`; Latin küçük büyük harf `ꮯ`).
* Alan adı zinciri: `bestseoservices.com` ➜ belediyeye ait `/templates` dizini ➜ `kig.skyvaulyt.ru` ➜ özel OTP CAPTCHA ile korunan `mlcorsftpsswddprotcct.approaches.it.com` adresindeki sahte Microsoft oturum açma sayfası.
* Spotify taklidi: Bağlantısı `redirects.ca` arkasına gizlenmiş `Sρօtifս` göndereni.

Bu örnekler, Unit 42'nin Temmuz 2025 tarihli araştırmasından alınmıştır ve homograf kötüye kullanımının otomatik analizi atlatmak için URL yönlendirme ve CAPTCHA atlatma yöntemleriyle nasıl birleştirildiğini gösterir.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Homograf Yanılsaması: Her Şey Göründüğü Gibi Değil](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Unicode Karakter Kod Tabloları](https://www.unicode.org/charts/)
- [3] [Unicode Teknik Standardı #39: Unicode Güvenlik Mekanizmaları](https://unicode.org/reports/tr39/)
- [4] [dnstwist – alan adı varyasyonları oluşturma aracı](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – alan adı yazım hataları ve varyasyonları oluşturma aracı](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: Uygulamalar için Uluslararasılaştırılmış Alan Adları (IDNA): Tanımlar ve Belge Çerçevesi](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [Hiragana Deliğine Düşüş: Yeni Bir Benzer Alan Adı Dalgasını Keşfetmek](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Google Chrome’da Uluslararasılaştırılmış Alan Adları (IDN)](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
