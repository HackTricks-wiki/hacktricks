# <span class="translation-source-anchor" id="external-recon-methodology"></span>Harici Keşif Metodolojisi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Varlık keşifleri

Ek OSINT ve web keşif projelerinin kategorilere ayrılmış listesi için [Üçüncü Taraf Araçlar ve Kaynaklar](../third-party-tools-and-resources.md#osint) bölümüne bakın.

> Bana, bir şirkete ait olan her şeyin kapsam dahilinde olduğu söylendi; şimdi bu şirketin gerçekte nelerin sahibi olduğunu öğrenmek istiyorsun.

Bu aşamanın amacı, **ana şirketin sahip olduğu tüm şirketleri** ve ardından bu şirketlerin tüm **varlıklarını** belirlemektir. Bunu yapmak için:<sup>[[1]](#references)</sup>

1. Ana şirketin satın aldığı şirketleri bulun; bu, kapsam dahilindeki şirketleri belirlememizi sağlayacak.
2. Her şirketin ASN'sini (varsa) bulun; bu, her şirketin sahip olduğu IP aralıklarını belirlememizi sağlayacak.
3. İlk kayıtla ilişkili diğer kayıtları (kuruluş adları, alan adları vb.) aramak için ters whois sorgularını kullanın (bu işlem yinelemeli olarak yapılabilir).
4. Diğer varlıkları aramak için Shodan `org` ve `ssl` filtreleri gibi başka teknikler kullanın (`ssl` yöntemi yinelemeli olarak uygulanabilir).

Çözümlenmiş alt alan adlarından HTTP taramasına ve port keşfine geçiş için [Sızma Testi Metodolojisi](../pentesting-methodology.md#11-modern-recon-pipeline) bölümüne bakın.

### <span class="translation-source-anchor" id="acquisitions"></span>**Satın almalar**

Öncelikle, **ana şirketin sahip olduğu diğer şirketleri** öğrenmemiz gerekiyor.\
Bir seçenek, [https://www.crunchbase.com/](https://www.crunchbase.com) adresini ziyaret edip **ana şirketi aramak** ve **şirket ana sayfasını** ziyaret edip **tıklamak** : “**satın almalar**”. Burada ana şirket tarafından satın alınan diğer şirketleri görebilirsiniz.\
Diğer bir seçenek, ana şirketin **Wikipedia** sayfasını ziyaret edip **satın almalar** konusunu aramaktır.\
Halka açık şirketler için **SEC/EDGAR bildirimlerini**, **yatırımcı ilişkileri** sayfalarını veya yerel şirket sicillerini (ör. Birleşik Krallık'taki **Companies House** ) inceleyin.\
Küresel şirket yapıları ve bağlı kuruluşlar için **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) ve **GLEIF LEI** veritabanını ([https://www.gleif.org/](https://www.gleif.org/)) deneyin.

> Tamam, bu noktada kapsam dahilindeki tüm şirketleri biliyor olmalısınız. Şimdi bu şirketlerin varlıklarını nasıl bulacağımıza bakalım.

### <span class="translation-source-anchor" id="asns"></span>**ASN'ler**

Otonom sistem numarası (**ASN**), **Internet Assigned Numbers Authority (IANA)** tarafından bir **otonom sisteme** (AS) atanan **benzersiz bir numaradır** .\
Bir **AS** , dış ağlara erişim için belirgin şekilde tanımlanmış bir politikaya sahip **IP adresleri** **bloklarından** oluşur. Bu bloklar tek bir kuruluş tarafından yönetilir, ancak birden fazla operatörden oluşabilir.

Şirketin **herhangi bir ASN tahsis edip etmediğini** öğrenerek **IP aralıklarını** bulmak ilginçtir. **Güvenlik açığı testi** yapmak ve **ana bilgisayarların** tümüne karşı ... içindeki **kapsam** ve bu IP'lerin içinde **alan adlarını aramak** .\
Şirket adına, IP'ye veya etki alanına [https://bgp.he.net/](https://bgp.he.net) ya da [https://ipinfo.io/](https://ipinfo.io/) üzerinden göre arama yapabilirsiniz.\
**Şirketin bulunduğu bölgeye bağlı olarak, daha fazla veri toplamak için şu bağlantılar faydalı olabilir:** [**AFRINIC**](https://www.afrinic.net) **(Afrika),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Kuzey Amerika),** [**APNIC**](https://www.apnic.net) **(Asya),** [**LACNIC**](https://www.lacnic.net) **(Latin Amerika),** [**RIPE NCC**](https://www.ripe.net) **(Avrupa). Her neyse, muhtemelen tüm** faydalı bilgiler **(IP aralıkları ve Whois)** zaten ilk bağlantıda yer alıyor.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Ayrıca, [**BBOT**](https://github.com/blacklanternsecurity/bbot)**'nin** 
 enumerasyonu taramanın sonunda ASN'leri otomatik olarak bir araya getirip özetler.

```bash
bbot -t tesla.com -f subdomain-enum
...
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.244.131.0/24      | 5            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS16509  | 54.148.0.0/15       | 4            | AMAZON-02      | Amazon.com, Inc.           | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.45.124.0/24       | 3            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.32.0.0/12         | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.0.0.0/9           | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+

```

Bir kuruluşun IP aralıklarını, ücretsiz API kullanımı sınırlı olan [ASNLookup](https://asnlookup.com/) aracılığıyla da bulabilirsiniz.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Güvenlik açıklarını arama**

Bu aşamada **kapsam içindeki tüm varlıkları** biliyoruz; bu nedenle izniniz varsa tüm ana makinelerde bir **güvenlik açığı tarayıcısı** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) çalıştırabilirsiniz.\
Ayrıca, [**bağlantı noktası taramaları**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **yapabilir veya şu hizmetleri kullanabilirsiniz:** Shodan, Censys, veya ZoomEye ile açık bağlantı noktalarını **bulabilir** ; **bulduklarınıza bağlı olarak** çalışan çeşitli hizmetlerin sızma testlerinin nasıl yapılacağını öğrenmek için bu kitaba göz atabilirsiniz.\
**Ayrıca, varsayılan kullanıcı adı** ve **parola** **listeleri hazırlayıp** [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray) ile hizmetlere kaba kuvvet saldırısı uygulamayı da değerlendirebilirsiniz.

## <span class="translation-source-anchor" id="domains"></span>Etki alanları

> Kapsam içindeki tüm şirketleri ve varlıklarını biliyoruz; şimdi kapsam içindeki etki alanlarını bulma zamanı.

_Lütfen, aşağıda önerilen tekniklerle alt etki alanlarını da bulabileceğinizi ve bu bilgilerin göz ardı edilmemesi gerektiğini unutmayın._

Öncelikle her şirketin **ana etki alanını** veya alanlarını aramalısınız. Örneğin, _Tesla Inc._ için bu alan _tesla.com_ olacaktır.

### <span class="translation-source-anchor" id="reverse-dns"></span>**Ters DNS**

Etki alanlarının IP aralıklarını bulduktan sonra, kapsam içindeki başka etki alanlarını keşfetmek için bu IP'lerde **ters DNS sorguları** çalıştırabilirsiniz. Kurbanın DNS sunucusunu veya bilinen bir DNS sunucusunu (1.1.1.1, 8.8.8.8) kullanın.

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Bunun çalışması için yöneticinin PTR'yi elle etkinleştirmiş olması gerekir.\
Bu bilgileri almak için [SecurityTrails](https://securitytrails.com/)'ı da kullanabilirsiniz; ancak geçmiş DNS verileri için ücretli bir plan gerekir.\
Geniş aralıklarda ters sorguları ve zenginleştirmeyi otomatikleştirmek için [**massdns**](https://github.com/blechschmidt/massdns) ve [**dnsx**](https://github.com/projectdiscovery/dnsx) gibi araçlar kullanışlıdır.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Ters Whois (döngü)**

Bir **whois** kaydında **kuruluş adı**, **adres**, **e-posta adresleri**, telefon numaraları gibi pek çok ilginç **bilgi** bulabilirsiniz... Ancak daha da ilginç olanı, **şirketle ilişkili daha fazla varlık** bulabilmenizdir; bunun için **bu alanlardan herhangi biriyle ters whois sorguları** gerçekleştirebilirsiniz (örneğin, aynı e-posta adresinin geçtiği diğer whois kayıt kuruluşlarını bulabilirsiniz).\
Şu çevrimiçi araçları kullanabilirsiniz:

- [https://ip.thc.org/](https://ip.thc.org/) - **Ücretsiz** (Web ve API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Ücretsiz**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Ücretsiz**
- [https://www.whoxy.com/](https://www.whoxy.com) - **Ücretsiz** web arayüzü; ücretli API.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - Ücretli
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Ücretsiz değil (yalnızca **100 ücretsiz** arama)
- [https://www.domainiq.com/](https://www.domainiq.com) - Ücretsiz değil
- [https://securitytrails.com/](https://securitytrails.com/) - Mevcut DNS/alt alan adları için sınırlı ücretsiz API erişimi; geçmiş ve ters aramalar ücretli plan gerektirir.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - Kaydolunca 500 ücretsiz API kredisi; sonrasında ücretli.

Bu görevi [**DomLink** ](https://github.com/vysecurity/DomLink)kullanarak otomatikleştirebilirsiniz (whoxy API anahtarı gerekir).\
Ayrıca [amass](https://github.com/owasp-amass/amass) ile bazı otomatik ters WHOIS keşifleri de yapabilirsiniz: `amass intel -d tesla.com -whois`

**Yeni bir alan adı bulduğunuz her seferde daha fazla alan adı keşfetmek için bu tekniği kullanabileceğinizi unutmayın.**

### <span class="translation-source-anchor" id="trackers"></span>**İzleyiciler**

2 farklı sayfada **aynı izleyicinin aynı kimliğini** bulursanız, **her iki sayfanın** da **aynı ekip tarafından yönetildiğini** varsayabilirsiniz.\
Örneğin, birkaç sayfada aynı **Google Analytics kimliğini** veya aynı **AdSense kimliğini** görürseniz.

Bu izleyicilere ve daha fazlasına göre arama yapmanızı sağlayan bazı sayfalar ve araçlar:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - **Ücretli** web ve API hizmeti ([fiyatlandırma](https://www.stackscan.com/pricing)); şu anda ücretsiz plan sunulmuyor. Yalnızca izleyici kimlikleriyle değil, sunulan herhangi bir varlıkla iz sürün: bir betik yolu, kendi sunucunuzda barındırılan bir paket adı veya bir varlığın yüklendiği sunucu; bu varlığı içeren tüm siteleri döndürür.

API, tek bir alan adı için teknoloji yığınını döndürür; bu da aday bir varlığın aynı dijital varlık grubuna ait olduğunu doğrulamak için kullanışlıdır:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Algılanan her teknolojiyi kategorisiyle birlikte döndürür. Varlıklar üzerinden iz sürme şu anda yalnızca web'de kullanılabilir; API, alan adı başına aramayı destekler.

### <span class="translation-source-anchor" id="favicon"></span>**Site simgesi**

Aynı favicon simgesinin karmasına bakarak hedefimizle ilişkili alan adlarını ve alt alan adlarını bulabileceğimizi biliyor muydunuz? [@m4ll0k2](https://twitter.com/m4ll0k2) tarafından geliştirilen [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) aracı tam olarak bunu yapar. Kullanımı şöyle:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Favicon karmasını paylaşan alan adlarını keşfetmek için kullanılan Favihash sonuçları](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Basitçe söylemek gerekirse favihash, hedefimizle aynı favicon simge karmasına sahip alan adlarını keşfetmemizi sağlar.

![Aynı favicon karmasına sahip alan adlarını keşfetmek için kullanılan favihash çıktısı](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Aynı teknolojinin internete açık diğer örneklerini bulmak için bilinen bir favicon karmasını Shodan veya FOFA’da pivot olarak kullanın.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Bir web sitesinin **favicon karmasını hesaplama** yöntemi şöyledir (**base64 ile kodlanmış** favicon baytları üzerinde MMH3):

```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url, timeout=10)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

Ayrıca [**httpx**](https://github.com/projectdiscovery/httpx) ile büyük ölçekte favicon karmaları elde edebilir (`httpx -l targets.txt -favicon`) ve ardından Shodan/Censys’te pivot olarak kullanabilirsiniz.

Favicon parmak izlerini ipucu olarak değerlendirin ve çevresindeki sinyallerle doğrulayın.<sup>[[3]](#references)[[4]](#references)</sup>

- **Karmayı kanıt değil, bir gösterge olarak değerlendirin**: MMH3 kısadır; çakışmalar, yeniden kullanılan simgeler ve kasıtlı sahtecilik mümkündür.
- **`/favicon.ico` dışında da araştırma yapın** : framework/build yollarını, manifest dosyalarını, `browserconfig.xml` dosyasını, `site.webmanifest` dosyasını, `apple-touch-icon*` dosyalarını, satır içi data URL’lerini ve HTML `<link rel="icon">` etiketlerini inceleyin.
- **Statik varlıklara WAF/SSO/IdP kontrollerinin arkasından hâlâ erişilebilir olabilir**: simgeyi doğrudan isteyin ve `ETag`, `Last-Modified`, yönlendirmeler ile önbellek başlıklarını inceleyin.
- **Eşleşmeleri çevresindeki sinyallerle doğrulayın**: başlığı, HTML/gövde karmasını, başlıkları, TLS sertifikası konu adlarını/SAN’ları, ürün bileşenlerini ve açık portları karşılaştırın.
- **HTML/gövde karmasına göre kümelendirin**: tutarlı bir şablon parmak izini güçlendirir; farklı şablonlar ise genel veya paylaşılan bir simgeye işaret eder.
- **İlişkisiz imzalar, portlar ve ürünlerde görünen bir karmayı potansiyel bir honeypot veya yer tutucu olarak değerlendirin.**
- **Belirsiz hedeflerde gerçek bir sayfayı var olmayan bir yolla karşılaştırın** ; `/_favicon_probe_<8-hex>` benzer barındırma veya park etme yanıtları paylaşılan simgeyi açıklayabilir.
- **Ürünleri ve CPE’leri favicon karmalarıyla eşleştiren Nuclei tespit kurallarından veya herkese açık veri kümelerinden** ilk incelemeyi başlatın.
- **IP merkezli kapsam boşluğunu unutmayın**: CDN arkasındaki, SNI ile yönlendirilen, anycast ve yalnızca alan adıyla erişilen yüzeyler Shodan benzeri veri kümelerinde bulunmayabilir.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Telif hakkı / benzersiz dize**

Web sayfalarında **aynı kuruluştaki farklı web sitelerinde paylaşılabilecek dizeleri** arayın. **Telif hakkı dizesi** buna iyi bir örnek olabilir. Ardından bu dizeyi **Google’da**, diğer **tarayıcılarda** veya hatta **Shodan’da** arayın: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Sertifika zamanı**

Tüm sertifikaları bir sunucuda aynı anda yenilemek için şu tür bir cron işi kullanılması yaygındır:

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

Sertifika zaman damgalarını veya sertifika şeffaflığı günlüklerindeki konumları ilişkilendirmek, bağlantılı alan adlarını ortaya çıkarabilir.<sup>[[6]](#references)</sup>

Ayrıca **sertifika şeffaflığı** günlüklerini doğrudan kullanın:

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**kaos istemcisi**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>E-posta DMARC bilgileri

Aynı DMARC bilgilerini paylaşan **alan adlarını ve alt alan adlarını** bulmak için [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) gibi bir web sitesi ya da [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) gibi bir araç kullanabilirsiniz.\
Bir diğer kullanışlı hizmet de [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Pasif Devralma**

Terk edilmiş bir A kaydı, bulut sağlayıcısının bir IP adresini yeniden atamasıyla erişilebilir hâle gelebilir. Atıfta bulunulan araştırma, bir örnek oluşturup adresini pasif DNS verileriyle eşleştiren fırsatçı bir iş akışını gösteriyor; devralma senaryolarını yalnızca yetkilendirilmiş kapsam içinde test edin.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Diğer yöntemler**

Yeni bir alan adı bulduğunuzda ilgili keşif adımlarını tekrarlayın: her sonuç, başlangıçtaki tohumdan görülemeyen ek sertifika adlarını, pasif DNS ilişkilerini, favicon eşleşmelerini ve kuruluş tanımlayıcılarını ortaya çıkarabilir.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

IP aralığının sahibi olan kuruluşun adını zaten biliyorsunuz. Shodan'da şu sorguyla bu veriye göre arama yapabilirsiniz: `org:"Tesla, Inc."` Bulunan ana makinelerde TLS sertifikasında yer alan yeni ve beklenmedik alan adlarını kontrol edin.

Ana web sayfasının **TLS sertifikasına** erişip **Kuruluş adını** alabilir, ardından **shodan** tarafından bilinen tüm web sayfalarının **TLS sertifikalarında** bu adı şu filtreyle arayabilirsiniz: `ssl:"Tesla Motors"` ya da [**sslsearch**](https://github.com/HarshVaragiya/sslsearch) gibi bir araç kullanabilirsiniz.

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder), bir ana alan adıyla **ilişkili alan adlarını** ve bunların **alt alan adlarını** arayan, oldukça etkileyici bir araçtır.

**Pasif DNS / Geçmiş DNS**

Pasif DNS verileri, hâlâ çözümlenen ya da ele geçirilebilecek **eski ve unutulmuş kayıtları** bulmak için çok yararlıdır. Şunlara göz atın:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Güvenlik açıklarını arama**

Bazı [alan adı devralma](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover) durumlarını kontrol edin. Belki bir şirket **bir alan adı kullanıyordur** ama **sahipliğini kaybetmiştir**. (Yeterince ucuzsa) alan adını kaydedin ve şirkete haber verin.

Varlık keşfinde daha önce bulduklarınızdan **farklı bir IP adresine sahip bir alan adı** bulursanız, Nessus veya OpenVAS kullanarak **temel bir güvenlik açığı taraması** ve [**port taraması**](../pentesting-network/index.html#discovering-hosts-from-the-outside) yapmalı, bunun için **nmap/masscan/shodan** kullanmalısınız. Çalışan hizmetlere bağlı olarak, **bu kitapta onlara "saldırmak" için bazı yöntemler bulabilirsiniz**.\
_Bazen alan adının, istemcinin kontrolünde olmayan ve dolayısıyla kapsam dışında kalan bir IP adresinde barındırıldığını unutmayın; dikkatli olun._

## <span class="translation-source-anchor" id="subdomains"></span>Alt alan adları

> Kapsamdaki tüm şirketleri, her şirketin tüm varlıklarını ve şirketlerle ilişkili tüm alan adlarını biliyoruz.

Şimdi bulunan her alan adının olası tüm alt alan adlarını bulma zamanı.

> [!TIP]
> Alan adlarını bulmaya yönelik bazı araç ve tekniklerin alt alan adlarını bulmaya da yardımcı olabileceğini unutmayın

### **DNS**

**Alt alan adlarını** **DNS** kayıtlarından bulmaya çalışalım. Ayrıca **Zone Transfer** 'ı da deneyelim (Güvenlik açığı varsa bildirmelisiniz).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Altyapı, itibar, ihlal kayıtları ve alt alan adı keşfinin ötesinde zenginleştirme hizmetleri sunan API'ler ve platformlar için [Keşif ve Tehdit İstihbaratı API'leri kataloğuna](reconnaissance-and-threat-intelligence-apis.md) bakın.

Çok sayıda alt alan adı elde etmenin en hızlı yolu harici kaynaklarda arama yapmaktır. En sık kullanılan **araçlar** şunlardır (daha iyi sonuçlar için API anahtarlarını yapılandırın):


- [**BBOT**](https://github.com/blacklanternsecurity/bbot)

```bash
# subdomains
bbot -t tesla.com -f subdomain-enum

# subdomains (passive only)
bbot -t tesla.com -f subdomain-enum -rf passive

# subdomains + port scan + web screenshots
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
```

- [**Amass**](https://github.com/owasp-amass/amass)

```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com # To just list subdomains
```

- [**subfinder**](https://github.com/projectdiscovery/subfinder)

```bash
# Subfinder, use -silent to only have subdomains in the output
./subfinder-linux-amd64 -d tesla.com [-silent]
```

- [**findomain**](https://github.com/Findomain/Findomain)

```bash
# findomain, use -silent to only have subdomains in the output
./findomain-linux -t tesla.com [--quiet]
```

- [**OneForAll**](https://github.com/shmilylty/OneForAll/tree/master/docs/en-us)

```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

- [**assetfinder**](https://github.com/tomnomnom/assetfinder)

```bash
assetfinder --subs-only <domain>
```

- [**Sudomy**](https://github.com/Screetsec/Sudomy)

```bash
# It requires that you create a sudomy.api file with API keys
sudomy -d tesla.com
```

- [**vita**](https://github.com/junnlikestea/vita)

```
vita -d tesla.com
```

- [**theHarvester**](https://github.com/laramies/theHarvester)

```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, linkedin_links, n45ht, omnisint, otx, pentesttools, projectdiscovery, qwant, rapiddns, rocketreach, securityTrails, spyse, sublist3r, threatcrowd, threatminer, trello, twitter, urlscan, virustotal, yahoo, zoomeye"
```

Alt alan adı bulma konusunda doğrudan uzmanlaşmamış olsalar da alt alan adlarını bulmak için yararlı olabilecek **başka ilgi çekici araçlar/API'ler** de vardır; örneğin:

- [**IP.THC.ORG**](https://ip.thc.org) ücretsiz API

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB ücretsiz API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) ücretsiz API

```bash
# Get Domains from rapiddns free API
rapiddns(){
 curl -s "https://rapiddns.io/subdomain/$1?full=1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
rapiddns tesla.com
```

- [**https://crt.sh/**](https://crt.sh)

```bash
# Get Domains from crt free API
crt(){
 curl -s "https://crt.sh/?q=%25.$1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
crt tesla.com
```

- [**gau**](https://github.com/lc/gau): herhangi bir etki alanı için AlienVault'un Open Threat Exchange, Wayback Machine ve Common Crawl hizmetlerinden bilinen URL'leri getirir.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): Web'i tarayarak JS dosyalarını arar ve buradaki alt alan adlarını çıkarırlar.

```bash
# Get only subdomains from SubDomainizer
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com

# Get only subdomains from subscraper, this already perform recursion over the found results
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f
```

- [**Shodan**](https://www.shodan.io/)

```bash
# Get info about the domain
shodan domain <domain>
# Get other pages with links to subdomains
shodan search "http.html:help.domain.com"
```

- [**Censys alt alan adı bulucu**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/), güncel DNS ve alt alan adı verileri için sınırlı ücretsiz API erişimi sunar; geçmiş DNS/IP verileri için ücretli bir plan gerekir.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Bu proje, **hata ödül programlarıyla ilgili tüm alt alan adlarını ücretsiz** sunar. Bu verilere [chaospy](https://github.com/Moaaz-0x/chaospy) kullanarak veya bu projenin kullandığı kapsamı [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs) kullanarak da erişebilirsiniz.

Bu araçların çoğunun **karşılaştırmasını** burada bulabilirsiniz: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**DNS kaba kuvveti**

Olası alt alan adı adlarını kullanarak DNS sunucularına kaba kuvvet uygulayıp yeni **alt alan adları** bulmaya çalışalım.

Bu işlem için aşağıdakiler gibi bazı **yaygın alt alan adı kelime listelerine** ihtiyacınız olacak:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

Ayrıca iyi DNS çözümleyicilerinin IP adresleri de gerekir. Güvenilir DNS çözümleyicilerinin listesini oluşturmak için çözümleyicileri [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) adresinden indirebilir ve bunları filtrelemek için [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) kullanabilirsiniz. Ya da şunu kullanabilirsiniz: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

DNS kaba kuvveti için en çok önerilen araçlar:

- [**massdns**](https://github.com/blechschmidt/massdns): Etkili DNS kaba kuvveti uygulayan ilk araç buydu. Çok hızlıdır ancak yanlış pozitif sonuçlar verme eğilimindedir.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Sanırım bu araç yalnızca bir çözümleyici kullanıyor.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns), Go ile yazılmış `massdns` için bir sarmalayıcıdır. Etkin kaba kuvvet kullanarak geçerli alt alan adlarını numaralandırmanın yanı sıra joker karakterleri hesaba katarak alt alan adlarını çözümlemenize ve kolay giriş-çıkış desteğinden yararlanmanıza olanak tanır.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): Bu araç da `massdns` kullanır.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute), alan adlarına eşzamansız olarak kaba kuvvet uygulamak için asyncio kullanır.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>İkinci DNS Kaba Kuvvet Turu

Açık kaynakları kullanarak ve kaba kuvvet uygulayarak alt alan adlarını bulduktan sonra, daha fazlasını bulmaya çalışmak için bulunan alt alan adlarının varyasyonlarını oluşturabilirsiniz. Bu amaçla çeşitli araçlar yararlıdır:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen): Verilen etki alanları ve alt etki alanlarından permütasyonlar oluşturur.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): Alan adları ve alt alan adlarından permütasyonlar oluşturur.
  - goaltdns permütasyonları için **kelime listesini** [**burada**](https://github.com/subfinder/goaltdns/blob/master/words.txt) bulabilirsiniz.

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator): Verilen etki alanları ve alt etki alanlarından permütasyonlar oluşturur. Bir permütasyon dosyası belirtilmezse gotator kendi dosyasını kullanır.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Alt alan adı permütasyonları oluşturmanın yanı sıra bunları çözümlemeyi de deneyebilir (ancak daha önce bahsedilen araçları kullanmak daha iyidir).
  - altdns permütasyon **kelime listesini** [**buradan**](https://github.com/infosec-au/altdns/blob/master/words.txt) edinebilirsiniz.

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Alt alan adlarında permütasyon, mutasyon ve değişiklikler gerçekleştiren başka bir araçtır. Sonuçları kaba kuvvetle bulur (DNS joker karakterlerini desteklemez).
  - dmut permütasyon kelime listesini [**buradan**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt) edinebilirsiniz.

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx): Bir alan adına göre, belirtilen kalıpları temel alarak daha fazla alt alan adı keşfetmeye çalışmak için **yeni olası alt alan adı adları oluşturur** .

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Akıllı permütasyon oluşturma

- [**regulator**](https://github.com/cramppet/regulator): Keşfedilen alt alan adlarından düzenli ifade benzeri kalıpları öğrenir ve çözümlenmesi için aday adlar oluşturur.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf): _subzuf_ , son derece basit ama etkili, DNS yanıtlarıyla yönlendirilen bir algoritmayla birleştirilmiş, alt alan adları için bir kaba kuvvet bulucusudur. Özel olarak hazırlanmış bir kelime listesi veya geçmiş DNS/TLS kayıtları gibi sağlanan girdi verilerini kullanarak, karşılık gelen daha fazla alan adını doğru biçimde sentezler ve DNS taraması sırasında toplanan bilgilere dayanarak bunları döngü içinde daha da genişletir.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Alt Alan Adı Keşif İş Akışı**

Trickest iş akışı örnekleri, tekrarlanabilir alt alan adı taraması için OSINT, DNS kaba kuvveti ve permütasyon aşamalarını bir araya getirir.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHost'lar / Sanal Ana Bilgisayarlar**

Alt alan adlarına ait **bir veya birkaç web sayfası** içeren bir IP adresi bulduysanız, IP'deki alan adlarını **OSINT kaynaklarında** arayarak veya o IP'deki VHost alan adlarını **kaba kuvvetle deneyerek** **aynı IP'de web sitesi bulunan başka alt alan adlarını bulmayı** deneyebilirsiniz.

#### OSINT

[**HostHunter**](https://github.com/SpiderLabs/HostHunter) **veya diğer API'leri kullanarak** **IP adreslerindeki VHost'ları bulabilirsiniz** .

**Kaba Kuvvet**

Bir web sunucusunda bazı alt alan adlarının gizlenmiş olabileceğinden şüpheleniyorsanız, bunları kaba kuvvetle bulmayı deneyebilirsiniz:

Ad tabanlı vhost'lar için `Host` başlığını fuzz'layın ve varsayılan yanıtı filtrelemek üzere ffuf'un otomatik kalibrasyonunu kullanın.<sup>[[2]](#references)</sup>

```bash
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
```

```bash
ffuf -c -w /path/to/wordlist -u http://victim.com -H "Host: FUZZ.victim.com"

gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

#From https://github.com/allyshka/vhostbrute
vhostbrute.py --url="example.com" --remoteip="10.1.1.15" --base="www.example.com" --vhosts="vhosts_full.list"

#https://github.com/codingo/VHostScan
VHostScan -t example.com
```

> [!TIP]
> Bu teknikle dahili/gizli uç noktalara bile erişebilirsiniz.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**CORS Kaba Kuvveti**

Bazen, _**Origin**_ başlığında geçerli bir alan adı/alt alan adı ayarlandığında yalnızca _**Access-Control-Allow-Origin**_ başlığını döndüren sayfalar bulabilirsiniz. Bu senaryolarda, bu davranışı kötüye kullanarak yeni **alt alan adlarını** **keşfedebilirsiniz**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Bucket Kaba Kuvveti**

**Alt alan adlarını** ararken, bunların herhangi bir **bucket** türüne **yönlendirilip yönlendirilmediğine** dikkat edin, bu durumda [**izinleri kontrol edin**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Ayrıca, bu noktada kapsam içindeki tüm alan adlarını biliyor olacağınızdan, olası bucket adlarını kaba kuvvetle tahmin etmeye ve izinleri kontrol etmeye [**çalışın**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**İzleme**

[**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)aracının yaptığı **Sertifika Şeffaflığı** günlüklerini izleyerek bir alan adının **yeni alt alan adları** oluşturup oluşturmadığını **izleyebilirsiniz** .

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Güvenlik açıklarını arama**

Olası [**alt alan adı ele geçirme**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover) durumlarını kontrol edin.\
**Alt alan adı** bir **S3 bucket'ına** yönlendiriyorsa, [**izinleri kontrol edin**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Varlık keşfi sırasında daha önce bulduklarınızdan **farklı bir IP adresine sahip bir alt alan adı** bulursanız, (Nessus veya OpenVAS kullanarak) **temel bir güvenlik açığı taraması** ve **nmap/masscan/shodan** ile bir [**port taraması**](../pentesting-network/index.html#discovering-hosts-from-the-outside) yapmalısınız. Çalışan hizmetlere bağlı olarak, **bu kitapta onlara "saldırmak" için bazı yöntemler bulabilirsiniz**.\
_Bazen alt alan adının, istemcinin kontrolünde olmayan ve dolayısıyla kapsam dışı olan bir IP adresinde barındırıldığını unutmayın; dikkatli olun._

## <span class="translation-source-anchor" id="ips"></span>IP'ler

İlk adımlarda **bazı IP aralıkları, alan adları ve alt alan adları bulmuş** olabilirsiniz.\
Şimdi **bu aralıklardaki tüm IP'leri** ve **alan adları/alt alan adları için olanları (DNS sorgularıyla)** derleme zamanı.

Aşağıdaki gibi hizmetleri kullanarak, **alan adları ve alt alan adları tarafından daha önce kullanılmış IP adreslerini** de bulabilirsiniz. Bu IP'ler hâlâ istemciye ait olabilir (ve [**CloudFlare atlatma yöntemleri**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md) bulmanızı sağlayabilir).

- [**SecurityTrails**](https://securitytrails.com/) (geçmiş DNS/IP verileri ücretli bir plan gerektirir)

Belirli bir IP adresine yönlenen alan adlarını [**hakip2host**](https://github.com/hakluke/hakip2host) aracıyla veya [**NetAPI**](https://netapi.com/lookup-ip/) gibi çevrimiçi bir ters IP sorgulama hizmetiyle de kontrol edebilirsiniz.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Güvenlik açıklarını arama**

**CDN'lere ait olmayan tüm IP adreslerini port taramasından geçirin** (çünkü büyük olasılıkla orada ilginç bir şey bulamazsınız). Bulunan çalışan hizmetlerde **güvenlik açıkları bulabilirsiniz**.

**Ana makinelerin nasıl taranacağı hakkında bir** [**kılavuz**](../pentesting-network/index.html) **bulun.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Web sunucularını arama

> Tüm şirketleri ve varlıklarını bulduk; kapsam içindeki IP aralıklarını, alan adlarını ve alt alan adlarını biliyoruz. Şimdi web sunucularını arama zamanı.

Önceki adımlarda muhtemelen keşfedilen IP adresleri ve alan adları üzerinde bazı **keşif çalışmaları** yaptınız; bu nedenle **olası tüm web sunucularını** zaten bulmuş olabilirsiniz. Bulmadıysanız, şimdi kapsam içinde web sunucularını aramak için bazı **hızlı yöntemlere** bakacağız.

Lütfen bunun **web uygulamalarını keşfetmeye yönelik** olduğunu unutmayın; bu nedenle (kapsam **izin veriyorsa** ) **güvenlik açığı taraması** ve **port taraması** da yapmalısınız.

**Hızlı bir yöntem** bulmak için **açık portları** **web** sunucularıyla ilişkili olarak keşfetmekte kullanarak [**masscan** burada bulunabilir](../pentesting-network/index.html#http-port-discovery).\
Web sunucularını aramak için kullanabileceğiniz bir başka kullanışlı araç [**httprobe**](https://github.com/tomnomnom/httprobe), [**fprobe**](https://github.com/theblackturtle/fprobe) ve [**httpx**](https://github.com/projectdiscovery/httpx). Yalnızca bir alan adı listesi verin; araç 80 (http) ve 443 (https) bağlantı noktalarına bağlanmayı dener. Ayrıca başka bağlantı noktalarını denemesini de belirtebilirsiniz:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Ekran görüntüleri**

Kapsam dahilindeki **tüm web sunucularını** (şirkete ait **IP'ler** ile tüm **alan adları** ve **alt alan adları** arasında) keşfettiğinize göre, muhtemelen **nereden başlayacağınızı bilmiyorsunuzdur**. Öyleyse işi basitleştirelim ve hepsinin ekran görüntülerini alarak başlayalım. Yalnızca **ana sayfaya** **göz atarak** , **savunmasız** olma **olasılığı** daha yüksek olan **garip** uç noktaları bulabilirsiniz.

Önerilen fikri uygulamak için [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) veya [**webscreenshot**](https://github.com/maaaaz/webscreenshot) kullanabilirsiniz.

Ayrıca, tüm **ekran görüntülerini** tarayıp **hangilerinin muhtemelen güvenlik açıkları içerdiğini** söylemesi için [**eyeballer**](https://github.com/BishopFox/eyeballer) aracını kullanabilirsiniz.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Genel Bulut Varlıkları

Bir şirkete ait olabilecek bulut varlıklarını bulmak için önce **şirketi tanımlayan anahtar sözcüklerden oluşan bir liste hazırlayın**. Örneğin, bir kripto şirketi için şu tür sözcükleri kullanabilirsiniz: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Ayrıca **kovalarda yaygın olarak kullanılan sözcüklerden** oluşan sözcük listelerine de ihtiyacınız olacak:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Ardından, bu sözcüklerle **permütasyonlar** oluşturun (daha fazla bilgi için [**İkinci Tur DNS Kaba Kuvvet Saldırısı**](#second-dns-bruteforce-round) bölümüne bakın).

Elde edilen sözcük listeleriyle [**cloud_enum**](https://github.com/initstring/cloud_enum), [**CloudScraper**](https://github.com/jordanpotti/CloudScraper), [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **veya** [**S3Scanner**](https://github.com/sa7mon/S3Scanner) gibi araçları kullanabilirsiniz.

Bulut varlıklarını ararken **AWS'de yalnızca kovalara bakmamanız** gerektiğini unutmayın.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Güvenlik açıklarını arama**

**Açık kovalar veya internete açık bulut işlevleri** gibi şeyler bulursanız, **bunlara erişin** ve neler sunduklarını, ayrıca bunları kötüye kullanıp kullanamayacağınızı görmeye çalışın.

## <span class="translation-source-anchor" id="emails"></span>E-posta adresleri

Kapsam dahilindeki **alan adları** ve **alt alan adları** sayesinde, **e-posta adreslerini aramaya başlamak** için gereken her şeye sahipsiniz. Bir şirketin e-postalarını bulmak için benim için en iyi sonucu veren **API'ler** ve **araçlar** şunlar:

- [**theHarvester**](https://github.com/laramies/theHarvester) - API'lerle
- [**https://hunter.io/**](https://hunter.io/) API'si (ücretsiz sürüm)
- [**https://app.snov.io/**](https://app.snov.io/) API'si (ücretsiz sürüm)
- [**https://minelead.io/**](https://minelead.io/) API'si (ücretsiz sürüm)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Güvenlik açıklarını arama**

E-postalar daha sonra **web girişlerini ve kimlik doğrulama hizmetlerini (SSH gibi) kaba kuvvet saldırılarıyla ele geçirmek** için işe yarar. Ayrıca **kimlik avı saldırıları** için de gereklidir. Üstelik bu API'ler, kimlik avı kampanyası için yararlı olan e-postanın arkasındaki **kişi hakkında daha fazla bilgi** sağlar.

## <span class="translation-source-anchor" id="credential-leaks"></span>Kimlik Bilgisi Sızıntıları

**Alan adları** , **alt alan adları** ve **e-postalar** ile bu e-posta adreslerine ait geçmişte sızdırılmış kimlik bilgilerini aramaya başlayabilirsiniz:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Güvenlik açıklarını arama**

**Geçerli ve sızdırılmış** kimlik bilgileri bulursanız bu, kolayca elde edilebilecek bir başarıdır.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Gizli Bilgi Sızıntıları

Kimlik bilgisi sızıntıları, **hassas bilgilerin sızdırıldığı ve satıldığı** şirket saldırılarıyla ilişkilidir. Ancak şirketler, bilgileri bu veritabanlarında bulunmayan **başka sızıntılardan** da etkilenmiş olabilir:

### <span class="translation-source-anchor" id="github-leaks"></span>GitHub Sızıntıları

Kimlik bilgileri ve API'ler, **şirketin** veya o şirkette çalışan **kullanıcıların** **herkese açık depolarından** sızdırılmış olabilir.\
**Araç** [**Leakos**](https://github.com/carlospolop/Leakos)'u kullanarak bir **kuruluşun** ve **geliştiricilerinin** tüm **herkese açık depolarını** **indirebilir** ve üzerlerinde [**gitleaks**](https://github.com/gitleaks/gitleaks)'ı otomatik olarak çalıştırabilirsiniz.

**Leakos** , bazen **web sayfalarında da gizli bilgiler bulunduğundan**, kendisine **URL'ler olarak iletilen** tüm **metinler** üzerinde **gitleaks** çalıştırmak için de kullanılabilir.

#### <span class="translation-source-anchor" id="github-dorks"></span>GitHub Dork'ları

Kuruluşta arama yapabileceğiniz olası **GitHub dork'ları** için [GitHub dork'ları ve sızıntılar sayfasına](github-leaked-secrets.md) göz atın.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Paste Sızıntıları

Bazen saldırganlar ya da çalışanlar **şirket içeriğini bir paste sitesinde yayımlar**. Bu içerik **hassas bilgiler** içerebilir de içermeyebilir de; ancak bunu aramak oldukça ilgi çekicidir.\
Aynı anda 80'den fazla paste sitesinde arama yapmak için [**Pastos**](https://github.com/carlospolop/Pastos) aracını kullanabilirsiniz.

### <span class="translation-source-anchor" id="google-dorks"></span>Google Dork'ları

Eskimeyen Google dork'ları, **orada olmaması gereken ifşa edilmiş bilgileri bulmak** için her zaman işe yarar. Tek sorun, [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) içinde elle çalıştıramayacağınız **binlerce** olası sorgunun bulunması. Bu yüzden en sevdiğiniz 10 tanesini seçebilir ya da **şunun gibi bir araç** [**Gorks**](https://github.com/carlospolop/Gorks) **hepsini çalıştırmak için** kullanabilirsiniz.

_Veritabanının tamamını normal Google tarayıcısı üzerinden çalıştırmayı bekleyen araçların asla bitmeyeceğini unutmayın; Google sizi çok kısa sürede engeller._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Güvenlik açıklarını arama**

**Geçerli, sızdırılmış** kimlik bilgileri veya API belirteçleri bulursanız bu, kolayca başarıya ulaşmanızı sağlar.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Herkese Açık Kodlardaki Güvenlik Açıkları

Şirketin **açık kaynak kodu** olduğunu fark ederseniz, kodu **analiz** edebilir ve içinde **güvenlik açıkları** arayabilirsiniz.

**Dile bağlı olarak** kullanabileceğiniz farklı **araçlar** vardır; [kaynak kodu inceleme araçları](../../network-services-pentesting/pentesting-web/code-review-tools.md) listesine göz atın.

Ayrıca, **herkese açık depoları taramanıza** olanak tanıyan ücretsiz hizmetler de vardır. Örneğin:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Web Sızma Testi Metodolojisi**](../../network-services-pentesting/pentesting-web/index.html)

Hata avcılarının bulduğu **güvenlik açıklarının çoğu** **web uygulamalarında** yer alır. Bu nedenle bu noktada bir **web uygulaması test metodolojisinden** bahsetmek istiyorum, ve [**bu bilgilere buradan ulaşabilirsiniz**](../../network-services-pentesting/pentesting-web/index.html).

Ayrıca [**Web Otomatik Tarayıcıları açık kaynak araçları**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners) bölümünü özellikle belirtmek istiyorum; çünkü çok hassas güvenlik açıkları bulmalarını beklememelisiniz, ancak başlangıç seviyesinde web bilgisi edinmek için bunları **iş akışlarına** dahil etmek kullanışlıdır.

## <span class="translation-source-anchor" id="recapitulation"></span>Özet

> Tebrikler! Bu noktada **temel keşif çalışmalarının tamamını** gerçekleştirmiş oldunuz. Evet, bunlar temel çalışmalar; çünkü çok daha fazla keşif yapılabilir (ileride başka yöntemler göreceğiz).

Artık şunları yaptınız:

1. Kapsam içindeki tüm **şirketleri** buldunuz
2. Şirketlere ait tüm **varlıkları** buldunuz (kapsam dahilindeyse bazı güvenlik açığı taramaları da yaptınız)
3. Şirketlere ait tüm **alan adlarını** buldunuz
4. Alan adlarının tüm **alt alan adlarını** buldunuz (alt alan adı ele geçirilmesi mümkün mü?)
5. Kapsam içindeki tüm **IP'leri** (CDN'lerden gelen ve **gelmeyen**) buldu.
6. Tüm **web sunucularını** buldu ve bunların **ekran görüntüsünü** aldı (daha yakından incelenmeye değer tuhaf bir şey var mı?)
7. Şirkete ait tüm **potansiyel genel bulut varlıklarını** buldu.
8. Kolayca **büyük bir kazanç** sağlayabilecek **e-postalar**, **kimlik bilgisi sızıntıları** ve **gizli bilgi sızıntıları** .
9. **Bulduğun tüm web sitelerine sızma testi uygulamak**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Tam Otomatik Keşif Araçları**

Belirli bir kapsama karşı önerilen eylemlerin bir kısmını gerçekleştiren çeşitli araçlar mevcut.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - Biraz eski ve güncellenmiyor



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Jason Haddix – Hata Avcısının Metodolojisi v4.0: Keşif Sürümü](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Guardian](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – Favicon'lar Üzerine: Tarayıcı Simgelerinden Saldırı Yüzeyi İstihbaratına](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Bug Bounty'ler, OSINT ve daha fazlası için favicon.ico'yu silahlandırmak](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Sertifika Şeffaflığı üzerinde Zaman Korelasyonu Saldırısıyla Alan Adlarını Keşfetme](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Pasif Ele Geçirme: Pahalı Bir Alt Alan Adı Ele Geçirme Kampanyasını Ortaya Çıkarma (ve Taklit Etme)](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: Alt Alan Adı Numaralandırma için Benzersiz Bir Yöntem](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Eksiksiz Alt Alan Adı Keşif İş Akışı, Bölüm 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Otomatik Trickest İş Akışını Kullanarak Tam Alt Alan Adı Kaba Kuvvet Keşfi, Bölüm 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – favihash çıktı ekran görüntüsü](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
