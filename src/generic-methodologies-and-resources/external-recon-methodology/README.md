# <span class="translation-source-anchor" id="external-recon-methodology"></span>Harici Keşif Metodolojisi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Varlık keşifleri

Ek OSINT ve web keşif projelerinin kategorilere ayrılmış listesi için [Üçüncü Taraf Araçlar ve Kaynaklar](../third-party-tools-and-resources.md#osint) bölümüne bakın.

> Bir şirkete ait her şeyin kapsamda olduğu söylendi ve bu şirketin gerçekte nelerin sahibi olduğunu öğrenmek istiyorsunuz.

Bu aşamanın amacı, **ana şirketin sahip olduğu tüm şirketleri** ve ardından bu şirketlerin tüm **varlıklarını** bulmaktır. Bunu yapmak için:<sup>[[1]](#references)</sup>

1. Ana şirketin satın almalarını bulun; bu, kapsam içindeki şirketleri belirlememizi sağlayacaktır.
2. Her şirketin ASN'sini (varsa) bulun; bu, her şirketin sahip olduğu IP aralıklarını belirlememizi sağlayacaktır.
3. İlk kayıtla ilişkili diğer kayıtları (kuruluş adları, alan adları...) bulmak için ters whois sorgularını kullanın (bu işlem özyinelemeli olarak yapılabilir).
4. Diğer varlıkları bulmak için shodan `org` ve `ssl` filtreleri gibi başka teknikler kullanın (`ssl` yöntemi özyinelemeli olarak uygulanabilir).

Çözümlenmiş alt alan adlarından HTTP taramasına ve bağlantı noktası keşfine geçişin aşamalı süreci için [Sızma Testi Metodolojisi](../pentesting-methodology.md#11-modern-recon-pipeline) bölümüne bakın.

### <span class="translation-source-anchor" id="acquisitions"></span>**Satın Almalar**

Öncelikle, **ana şirketin sahip olduğu diğer şirketleri** öğrenmemiz gerekiyor.\
Bir seçenek de [https://www.crunchbase.com/](https://www.crunchbase.com) adresini ziyaret etmek, **ana şirketi** **aramak** ve "**satın almalar** " seçeneğine **tıklamaktır**. Burada ana şirketin satın aldığı diğer şirketleri görebilirsiniz.\
Diğer bir seçenek de ana şirketin **Wikipedia** sayfasını ziyaret edip **satın almalar** ifadesini aramaktır.\
Halka açık şirketler için **SEC/EDGAR bildirimlerini**, **yatırımcı ilişkileri** sayfalarını veya yerel şirket sicillerini (ör. Birleşik Krallık'taki **Companies House** ) kontrol edin.\
Küresel şirket ağaçları ve iştirakler için **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) ve **GLEIF LEI** veri tabanını ([https://www.gleif.org/](https://www.gleif.org/)) deneyin.

> Tamam, bu noktada kapsam içindeki tüm şirketleri biliyor olmalısınız. Şimdi varlıklarını nasıl bulacağımıza bakalım.

### <span class="translation-source-anchor" id="asns"></span>**ASN'ler**

Bir otonom sistem numarası (**ASN**), **İnternet Tahsisli Sayılar Otoritesi (IANA)** tarafından bir **otonom sisteme** (AS) atanan **benzersiz bir numaradır** .\
Bir **AS** , dış ağlara erişim için açıkça tanımlanmış bir politikası olan ve tek bir kuruluş tarafından yönetilen **IP adresi** **bloklarından** oluşur; ancak birden fazla operatörden meydana gelebilir.

Şirketin **herhangi bir ASN atayıp atamadığını** öğrenerek **IP aralıklarını** bulmak ilginçtir. **Güvenlik açığı testi** yaparak **ana bilgisayarların** tümüne karşı, kapsam içinde yer alan **kapsam** içinde ve bu IP'lerdeki **alan adlarını arayın** .\
Şirket adı, IP veya alan adıyla [https://bgp.he.net/](https://bgp.he.net) ya da [https://ipinfo.io/](https://ipinfo.io/) içinde arama yapabilirsiniz.\
**Şirketin bulunduğu bölgeye bağlı olarak, daha fazla veri toplamak için şu bağlantılar yararlı olabilir:** [**AFRINIC**](https://www.afrinic.net) **(Afrika),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Kuzey Amerika),** [**APNIC**](https://www.apnic.net) **(Asya),** [**LACNIC**](https://www.lacnic.net) **(Latin Amerika),** [**RIPE NCC**](https://www.ripe.net) **(Avrupa). Her neyse, muhtemelen tüm** yararlı bilgiler **(IP aralıkları ve Whois)** ilk bağlantıda zaten yer alıyor.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Ayrıca, [**BBOT**](https://github.com/blacklanternsecurity/bbot)**'un** 
 sayım işlemi, taramanın sonunda ASN'leri otomatik olarak bir araya getirip özetler.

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

Bir kuruluşun IP aralıklarını, sınırlı ücretsiz API kullanım kotası sunan [ASNLookup](https://asnlookup.com/) aracılığıyla da bulabilirsiniz.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Güvenlik açıklarını arama**

Bu noktada **kapsam içindeki tüm varlıkları** biliyoruz; dolayısıyla izniniz varsa tüm ana makinelerde bir **güvenlik açığı tarayıcısı** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) çalıştırabilirsiniz.\
Ayrıca, bazı [**bağlantı noktası taramaları**](../pentesting-network/index.html#discovering-hosts-from-the-outside) yapabilir **veya** Shodan, Censys, gibi hizmetleri kullanabilirsiniz; ya da ZoomEye **açık bağlantı noktalarını bulmak için** kullanılabilir. **Bulduklarınıza bağlı olarak, çalışan çeşitli olası hizmetlerin sızma testinin nasıl yapılacağına dair bilgi edinmek için** bu kitaba göz atmalısınız.\
**Ayrıca, bazı varsayılan kullanıcı adı** ve **parola** listeleri hazırlayıp **hizmetlere karşı** [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray) kaba kuvvet saldırısı denemeye de değer olabilir.

## <span class="translation-source-anchor" id="domains"></span>Etki alanları

> Kapsam içindeki tüm şirketleri ve varlıklarını biliyoruz; şimdi kapsam içindeki etki alanlarını bulma zamanı.

_Lütfen aşağıda önerilen tekniklerle alt etki alanlarını da bulabileceğinizi ve bu bilgilerin göz ardı edilmemesi gerektiğini unutmayın._

Öncelikle her şirketin **ana etki alanını** bulmalısınız. Örneğin, _Tesla Inc._ için bu _tesla.com_ olacaktır.

### <span class="translation-source-anchor" id="reverse-dns"></span>**Ters DNS**

Alan adlarının IP aralıklarını bulduktan sonra, kapsam dahilindeki başka alan adlarını bulmak için bu IP'lerde **ters DNS sorgulamaları** yapabilirsiniz. Kurbanın DNS sunucusunu veya bilinen bir DNS sunucusunu (1.1.1.1, 8.8.8.8) kullanın.

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Bunun çalışması için yöneticinin PTR'yi elle etkinleştirmiş olması gerekir.\
Bu bilgiler için [SecurityTrails](https://securitytrails.com/)'ı da kullanabilirsiniz; ancak geçmiş DNS verileri ücretli bir plan gerektirir.\
Geniş aralıklarda, [**massdns**](https://github.com/blechschmidt/massdns) ve [**dnsx**](https://github.com/projectdiscovery/dnsx) gibi araçlar ters sorgulamaları ve zenginleştirmeyi otomatikleştirmek için kullanışlıdır.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Ters Whois (döngü)**

Bir **whois** kaydında **kuruluş adı**, **adres**, **e-posta adresleri**, telefon numaraları gibi pek çok ilginç **bilgi** bulabilirsiniz... Ancak daha da ilginç olan, **şirketle ilgili daha fazla varlık** bulmak için bu alanlardan herhangi biriyle **ters WHOIS sorguları** gerçekleştirebilmenizdir (örneğin, aynı e-posta adresinin yer aldığı diğer WHOIS kayıtları).\
Şu tür çevrimiçi araçları kullanabilirsiniz:

- [https://ip.thc.org/](https://ip.thc.org/) - **Ücretsiz** (Web ve API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Ücretsiz**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Ücretsiz**
- [https://www.whoxy.com/](https://www.whoxy.com) - **Ücretsiz** web arayüzü; ücretli API.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - Ücretli
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Ücretsiz değil (yalnızca **100 ücretsiz** arama)
- [https://www.domainiq.com/](https://www.domainiq.com) - Ücretsiz değil
- [https://securitytrails.com/](https://securitytrails.com/) - Güncel DNS/alt alan adları için sınırlı ücretsiz API erişimi; geçmişe dönük ve ters sorgular ücretli plan gerektirir.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - Kaydolduğunuzda 500 ücretsiz API kredisi; sonrasında ücretli.

Bu görevi [**DomLink** ](https://github.com/vysecurity/DomLink)kullanarak otomatikleştirebilirsiniz (whoxy API anahtarı gerekir).\
Ayrıca [amass](https://github.com/owasp-amass/amass) ile bazı ters WHOIS keşiflerini otomatik olarak gerçekleştirebilirsiniz: `amass intel -d tesla.com -whois`

**Yeni bir alan adı bulduğunuz her seferinde, bu tekniği kullanarak daha fazla alan adı keşfedebileceğinizi unutmayın.**

### <span class="translation-source-anchor" id="trackers"></span>**İzleyiciler**

İki farklı sayfada **aynı izleyicinin aynı kimliğini** bulursanız, **her iki sayfanın** da **aynı ekip tarafından yönetildiğini** varsayabilirsiniz.\
Örneğin, birden fazla sayfada aynı **Google Analytics kimliğini** veya aynı **AdSense kimliğini** görürseniz.

Bu izleyicilere ve daha fazlasına göre arama yapmanızı sağlayan bazı sayfalar ve araçlar vardır:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - **Ücretli** web ve API hizmeti ([fiyatlandırma](https://www.stackscan.com/pricing)); şu anda ücretsiz bir plan sunulmuyor. Yalnızca izleyici kimlikleriyle değil, sunulan herhangi bir varlıkla da ilişkilendirme yapabilirsiniz: bir betik yolu, kendi sunucunuzda barındırılan bir paket adı veya bir varlığın yüklendiği sunucu; bu, söz konusu varlığı kullanan tüm siteleri döndürür.

API, tek bir alan adı için teknoloji yığınını döndürür; bu da aday bir varlığın aynı varlık grubuna ait olduğunu doğrulamak için kullanışlıdır:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Algılanan her teknolojiyi kategorisiyle birlikte döndürür. Varlık üzerinden ilişkilendirme şu anda yalnızca web arayüzünde kullanılabilir; API, alan adı başına sorgulamayı destekler.

### <span class="translation-source-anchor" id="favicon"></span>**Site simgesi**

Aynı favicon simgesi karmasını arayarak hedefimizle ilişkili alan adlarını ve alt alan adlarını bulabileceğimizi biliyor muydunuz? [@m4ll0k2](https://twitter.com/m4ll0k2) tarafından geliştirilen [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) aracı tam olarak bunu yapıyor. İşte nasıl kullanıldığı:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Aynı favicon karmasını paylaşan alan adlarını keşfetmek için kullanılan Favihash sonuçları](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Basitçe söylemek gerekirse favihash, hedefimizle aynı favicon simgesi karmasına sahip alan adlarını keşfetmemizi sağlar.

![Aynı favicon karmasına sahip alan adlarını keşfetmek için kullanılan favihash çıktısı](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Bilinen bir favicon karmasını Shodan veya FOFA'da pivot olarak kullanarak aynı teknolojinin dışarıya açık diğer örneklerini bulun.<sup>[[5]](#references)</sup>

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

Ayrıca [**httpx**](https://github.com/projectdiscovery/httpx) ile toplu olarak favicon karmaları alabilir (`httpx -l targets.txt -favicon`) ve ardından Shodan/Censys'te pivot araması yapabilirsiniz.

Favicon parmak izlerini ipucu olarak değerlendirin ve çevresindeki sinyallerle doğrulayın.<sup>[[3]](#references)[[4]](#references)</sup>

- **Karmayı kanıt olarak değil, gösterge olarak değerlendirin**: MMH3 kısadır; çakışmalar, yeniden kullanılan simgeler ve kasıtlı taklitler mümkündür.
- **Daha fazlasını araştırın** `/favicon.ico`: çerçeve/derleme yollarını, manifest dosyalarını, `browserconfig.xml` dosyasını, `site.webmanifest` dosyasını, `apple-touch-icon*` dosyalarını, satır içi veri URL'lerini ve HTML `<link rel="icon">` etiketlerini inceleyin.
- **Statik varlıklar, WAF/SSO/IdP denetimlerinin arkasından hâlâ erişilebilir olabilir**: simgeyi doğrudan isteyin ve `ETag`, `Last-Modified`, yönlendirmeleri ve önbellek başlıklarını inceleyin.
- **Eşleşmeleri çevresindeki sinyallerle doğrulayın**: başlığı, HTML/gövde karmasını, başlıkları, TLS sertifikası konu adlarını/SAN'larını, ürün bileşenlerini ve açık portları karşılaştırın.
- **HTML/gövde karmasına göre kümeleyin**: tutarlı bir şablon parmak izini güçlendirir; farklı şablonlar genel veya paylaşılan bir simgeye işaret eder.
- **Bir karma, birbiriyle ilgisiz imzalar, portlar ve ürünlerde görülüyorsa bunu olası bir honeypot veya yer tutucu olarak değerlendirin.**
- **Belirsiz hedeflerde gerçek bir sayfayı var olmayan bir yol ile karşılaştırın** ; örneğin `/_favicon_probe_<8-hex>`. Eşleşen barındırma veya park sayfası yanıtları, paylaşılan simgeyi açıklayabilir.
- **Ürünleri ve CPE'leri favicon karmalarıyla eşleştiren Nuclei tespit kurallarından veya herkese açık veri kümelerinden yararlanarak ilk incelemeyi başlatın.**
- **IP merkezli kapsama boşluğunu unutmayın**: CDN arkasındaki, SNI yönlendirmeli, anycast kullanan ve yalnızca alan adı üzerinden erişilen yüzeyler Shodan benzeri veri kümelerinde bulunmayabilir.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Telif hakkı / Benzersiz dize**

Web sayfalarında **aynı kuruluştaki farklı web sitelerinin paylaşabileceği dizeleri** arayın. **Telif hakkı dizesi** buna iyi bir örnek olabilir. Ardından bu dizeyi **Google**'da, diğer **tarayıcılarda** veya hatta **Shodan**'da arayın: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Sertifika zamanı**

Tüm sertifikaları bir sunucuda aynı anda yenilemek için şöyle bir cron işi kullanılması yaygındır:

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

Sertifika zaman damgalarını veya sertifika şeffaflığı günlüğündeki konumları ilişkilendirmek, bağlantılı alan adlarını ortaya çıkarabilir.<sup>[[6]](#references)</sup>

Ayrıca **sertifika şeffaflığı** günlüklerini doğrudan da kullanın:

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>E-posta DMARC bilgileri

[https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) gibi bir web sitesini veya [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) gibi bir aracı kullanarak **aynı DMARC bilgilerini paylaşan alan adlarını ve alt alan adlarını** bulabilirsiniz.\
Bir diğer kullanışlı hizmet de [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Pasif Devralma**

Terk edilmiş bir A kaydı, bulut sağlayıcısı bir IP'yi yeniden atadığında erişilebilir hâle gelebilir. Atıfta bulunulan araştırma, bir bulut sunucu örneği oluşturup adresini pasif DNS verileriyle ilişkilendiren fırsatçı bir iş akışını gösteriyor; devralma senaryolarını yalnızca yetkili kapsam dâhilinde test edin.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Diğer yöntemler**

Yeni bir alan adı bulduğunuzda, ilgili keşif adımlarını tekrarlayın: her sonuç, başlangıçta görülemeyen ek sertifika adlarını, pasif DNS ilişkilerini, favicon eşleşmelerini ve kuruluş tanımlayıcılarını ortaya çıkarabilir.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

IP aralığının sahibi olan kuruluşun adını zaten biliyorsunuz. Bu bilgiyi kullanarak Shodan'da şu şekilde arama yapabilirsiniz: `org:"Tesla, Inc."` Bulunan ana makinelerde TLS sertifikasındaki beklenmedik yeni alan adlarını kontrol edin.

Ana web sayfasının **TLS sertifikasına** erişip **Kuruluş adını** edinebilir, ardından bu adı **Shodan** tarafından bilinen tüm web sayfalarının **TLS sertifikalarında** şu filtreyle arayabilirsiniz: `ssl:"Tesla Motors"` veya [**sslsearch**](https://github.com/HarshVaragiya/sslsearch) gibi bir araç kullanabilirsiniz.

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder), ana alan adıyla **ilişkili alan adlarını** ve bunların **alt alan adlarını** arayan, oldukça etkileyici bir araçtır.

**Pasif DNS / Geçmiş DNS**

Pasif DNS verileri, hâlâ çözümlenen veya devralınabilecek **eski ve unutulmuş kayıtları** bulmak için çok faydalıdır. Şunlara göz atın:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Güvenlik açıklarını arama**

Bazı [alan adı devralma](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover) durumlarını kontrol edin. Belki bir şirket **bir alan adı kullanıyordur** ama **sahipliğini kaybetmiştir**. (Yeterince ucuzsa) alan adını kaydedip şirkete haber verin.

Varlık keşfinde bulduklarınızdan **farklı bir IP adresine sahip bir alan adı** bulursanız, **temel bir güvenlik açığı taraması** (Nessus veya OpenVAS kullanarak) ve [**bağlantı noktası taraması**](../pentesting-network/index.html#discovering-hosts-from-the-outside) yapmalısınız; bunun için **nmap/masscan/shodan** kullanabilirsiniz. Çalışan hizmetlere bağlı olarak, bu kitapta onları "saldırmak" için bazı **ipuçları bulabilirsiniz**.\
_Bazen alan adının, istemcinin kontrolünde olmayan ve dolayısıyla kapsam dışında kalan bir IP üzerinde barındırıldığını unutmayın; dikkatli olun._

## <span class="translation-source-anchor" id="subdomains"></span>Alt alan adları

> Kapsamdaki tüm şirketleri, her şirketin tüm varlıklarını ve şirketlerle ilişkili tüm alan adlarını biliyoruz.

Bulunan her alan adının olası tüm alt alan adlarını bulma zamanı.

> [!TIP]
> Alan adlarını bulmak için kullanılan bazı araç ve tekniklerin alt alan adlarını bulmaya da yardımcı olabileceğini unutmayın

### **DNS**

**alt alan adlarını** **DNS** kayıtlarından bulmaya çalışalım. Ayrıca **Zone Transfer** (Bölge Aktarımı) işleminde de şansımızı deneyelim. (Güvenlik açığı varsa bunu bildirmeniz gerekir.)

```bash
dnsrecon -a -d tesla.com
```

### **Açık Kaynak İstihbaratı (OSINT)**

Alt alan adı keşfinin yanı sıra altyapı, itibar, ihlal kayıtları ve veri zenginleştirme konularını kapsayan API ve platformlar için [Keşif ve Tehdit İstihbaratı API'leri kataloğuna](reconnaissance-and-threat-intelligence-apis.md) bakın.

Çok sayıda alt alan adı edinmenin en hızlı yolu, harici kaynaklarda arama yapmaktır. En yaygın kullanılan **araçlar** şunlardır (daha iyi sonuçlar için API anahtarlarını yapılandırın):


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

Doğrudan alt alan adı bulma konusunda uzmanlaşmamış olsalar da alt alan adı bulmakta işe yarayabilecek **başka ilgi çekici araçlar/API'ler** de vardır. Örneğin:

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

- [**gau**](https://github.com/lc/gau)**:** Verilen herhangi bir alan adı için AlienVault'un Open Threat Exchange, Wayback Machine ve Common Crawl kaynaklarından bilinen URL'leri getirir.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): Web'de JS dosyalarını arar ve bu dosyalardan alt alan adlarını çıkarırlar.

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

- [**SecurityTrails**](https://securitytrails.com/), güncel DNS ve alt alan adı verileri için sınırlı ücretsiz API erişimi sunar; geçmiş DNS/IP verileri için ücretli plan gerekir.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Bu proje, **hata ödülü programlarıyla ilgili tüm alt alan adlarını ücretsiz olarak** sunar. Bu verilere [chaospy](https://github.com/Moaaz-0x/chaospy) kullanarak veya bu projenin kullandığı kapsama [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs) erişebilirsiniz.

Bu araçların birçoğunun **karşılaştırmasını** burada bulabilirsiniz: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**DNS kaba kuvvet taraması**

Olası alt alan adı adlarını kullanarak DNS sunucularında kaba kuvvet taraması yapıp yeni **alt alan adları** bulmaya çalışalım.

Bu işlem için **şu tür yaygın alt alan adı kelime listelerine** ihtiyacınız olacak:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

Ayrıca iyi DNS çözümleyicilerinin IP adresleri de gerekir. Güvenilir DNS çözümleyicilerinin bir listesini oluşturmak için çözümleyicileri [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) adresinden indirebilir ve filtrelemek için [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) kullanabilirsiniz. Ya da şunu kullanabilirsiniz: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

DNS kaba kuvvet taraması için en çok önerilen araçlar şunlardır:

- [**massdns**](https://github.com/blechschmidt/massdns): Etkili DNS kaba kuvvet taraması gerçekleştiren ilk araçtı. Çok hızlıdır, ancak yanlış pozitif sonuçlara yatkındır.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Bu araç sanırım yalnızca 1 çözümleyici kullanıyor.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns), Go ile yazılmış bir `massdns` sarmalayıcısıdır. Etkin kaba kuvvet kullanarak geçerli alt alan adlarını numaralandırmanın yanı sıra joker karakterleri işleyerek alt alan adlarını çözümlemenizi ve kolayca girdi-çıktı desteğinden yararlanmanızı sağlar.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): Bu da `massdns` kullanır.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute), alan adlarını eşzamansız olarak kaba kuvvetle taramak için asyncio kullanır.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>İkinci DNS Kaba Kuvvet Taraması Turu

Açık kaynakları kullanıp kaba kuvvet taraması yaparak alt alan adlarını bulduktan sonra, daha fazlasını bulmak için bulunan alt alan adlarının varyasyonlarını oluşturabilirsiniz. Bu amaçla çeşitli araçlar kullanışlıdır:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** Alan adları ve alt alan adları verildiğinde permütasyonlar oluşturur.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): Alan adları ve alt alan adları verildiğinde permütasyonlar oluşturur.
  - goaltdns permütasyon **kelime listesini** [**burada**](https://github.com/subfinder/goaltdns/blob/master/words.txt) bulabilirsiniz.

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** Alan adları ve alt alan adları verildiğinde permütasyonlar oluşturur. Permütasyon dosyası belirtilmezse gotator kendi dosyasını kullanır.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Alt alan adı permütasyonları oluşturmanın yanı sıra bunları çözümlemeyi de deneyebilir (ancak önceki yorumlarda belirtilen araçları kullanmak daha iyidir).
  - altdns permütasyon **kelime listesini** [**burada**](https://github.com/infosec-au/altdns/blob/master/words.txt) bulabilirsiniz.

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Alt alan adlarında permütasyon, mutasyon ve değişiklik yapmak için başka bir araç. Bu araç sonucu kaba kuvvetle arar (DNS joker karakterini desteklemez).
  - dmut permütasyon kelime listesini [**burada**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt) bulabilirsiniz.

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** Bir alan adını temel alarak, belirtilen kalıplara göre **daha fazla alt alan adı keşfetmek için kullanılabilecek yeni alt alan adı adayları oluşturur** .

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Akıllı permütasyon oluşturma

- [**regulator**](https://github.com/cramppet/regulator): Keşfedilen alt alan adlarından regex benzeri kalıpları öğrenir ve çözümlenmek üzere aday adlar oluşturur.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ , son derece basit ama etkili, DNS yanıtlarıyla yönlendirilen bir algoritmayla birlikte çalışan bir alt alan adı kaba kuvvet bulucusudur. Özel hazırlanmış bir kelime listesi veya geçmiş DNS/TLS kayıtları gibi sağlanan girdi verilerini kullanarak, karşılık gelen daha fazla alan adını doğru biçimde oluşturur ve DNS taraması sırasında toplanan bilgilere dayanarak bunları döngü halinde daha da genişletir.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Alt Alan Adı Keşif İş Akışı**

Trickest iş akışı örnekleri, tekrarlanabilir alt alan adı numaralandırması için OSINT, DNS kaba kuvveti ve permütasyon aşamalarını bir araya getirir.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHost'lar / Sanal Ana Bilgisayarlar**

Alt alan adlarına ait **bir veya birkaç web sayfası içeren** bir IP adresi bulduysanız, IP'deki alan adlarını **OSINT kaynaklarında** arayarak veya o IP'deki VHost alan adlarına **kaba kuvvet uygulayarak** **aynı IP'de web sitesi bulunan başka alt alan adlarını bulmayı** deneyebilirsiniz.

#### <span class="translation-source-anchor" id="osint-1"></span>OSINT

[**HostHunter**](https://github.com/SpiderLabs/HostHunter) **veya diğer API'leri** kullanarak **IP adreslerindeki VHost'ları bulabilirsiniz** .

**Kaba Kuvvet**

Bir web sunucusunda bazı alt alan adlarının gizlenmiş olabileceğinden şüpheleniyorsanız kaba kuvvet uygulamayı deneyebilirsiniz:

Ad tabanlı vhost'lar için `Host` üstbilgisini fuzz edin ve varsayılan yanıtı filtrelemek üzere ffuf'un otomatik kalibrasyonunu kullanın.<sup>[[2]](#references)</sup>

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

Bazen yalnızca _**Origin**_ üstbilgisinde geçerli bir alan adı/alt alan adı ayarlandığında _**Access-Control-Allow-Origin**_ üstbilgisini döndüren sayfalarla karşılaşırsınız. Bu senaryolarda, yeni **alt alan adlarını** **keşfetmek** için bu davranıştan yararlanabilirsiniz.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Kova Kaba Kuvveti**

**alt alan adlarını** ararken, herhangi bir tür **bucket'a** **yönlenip yönlenmediğine** dikkat edin; bu durumda [**izinleri kontrol edin**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Ayrıca, bu noktada kapsam içindeki tüm alan adlarını biliyor olacağınızdan, olası bucket adlarını [**kaba kuvvet yöntemiyle deneyin ve izinleri kontrol edin**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**İzleme**

Bir alan adının **yeni alt alan adları** oluşturup oluşturmadığını, [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)'in yaptığı gibi **Sertifika Şeffaflığı** günlüklerini izleyerek **izleyebilirsiniz** .

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Güvenlik açıklarını arama**

Olası [**alt alan adı ele geçirme**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover) durumlarını kontrol edin.\
**Alt alan adı** bir **S3 bucket'ına** yönleniyorsa [**izinleri kontrol edin**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Varlık keşfinde daha önce bulduklarınızdan **farklı bir IP adresine sahip bir alt alan adı** bulursanız, **temel bir güvenlik açığı taraması** (Nessus veya OpenVAS kullanarak) ve **nmap/masscan/shodan** ile bir [**bağlantı noktası taraması**](../pentesting-network/index.html#discovering-hosts-from-the-outside) yapmalısınız. Çalışan hizmetlere bağlı olarak, bu kitapta onları "saldırmak" için bazı **ipuçları bulabilirsiniz**.\
_Alt alan adının bazen istemci tarafından kontrol edilmeyen ve dolayısıyla kapsam dışında olan bir IP adresinde barındırılabileceğini unutmayın; dikkatli olun._

## <span class="translation-source-anchor" id="ips"></span>IP'ler

İlk adımlarda bazı **IP aralıkları, alan adları ve alt alan adları bulmuş** olabilirsiniz.\
Şimdi bu aralıklardaki tüm IP'leri **yeniden derleme** ve **alan adları/alt alan adları (DNS sorguları)** zamanı.

Aşağıdakiler gibi hizmetleri kullanarak **alan adları ve alt alan adları tarafından daha önce kullanılmış IP adreslerini** de bulabilirsiniz. Bu IP adresleri hâlâ istemciye ait olabilir (ve [**CloudFlare'i atlatma yöntemlerini**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md) bulmanızı sağlayabilir).

- [**SecurityTrails**](https://securitytrails.com/) (geçmiş DNS/IP verileri için ücretli plan gerekir)

Belirli bir IP adresine yönlenen alan adlarını [**hakip2host**](https://github.com/hakluke/hakip2host) aracıyla veya [**NetAPI**](https://netapi.com/lookup-ip/) gibi çevrimiçi bir ters IP arama hizmetiyle de kontrol edebilirsiniz.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Güvenlik açıklarını arama**

**CDN'lere ait olmayan tüm IP adreslerini bağlantı noktası taramasından geçirin** (çünkü büyük olasılıkla oralarda ilginç bir şey bulamazsınız). Keşfedilen çalışan hizmetlerde **güvenlik açıkları bulabilirsiniz**.

**Sunucuların nasıl taranacağı hakkında bir** [**kılavuz**](../pentesting-network/index.html) **bulun.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Web sunucularını arama

> Tüm şirketleri ve varlıklarını bulduk; kapsam içindeki IP aralıklarını, alan adlarını ve alt alan adlarını biliyoruz. Şimdi web sunucularını arama zamanı.

Önceki adımlarda muhtemelen keşfedilen IP'ler ve alan adları üzerinde zaten bir **keşif çalışması yaptınız**; bu nedenle **olası tüm web sunucularını** zaten bulmuş olabilirsiniz. Ancak bulmadıysanız, kapsam içinde web sunucularını aramak için bazı **hızlı yöntemlere** şimdi göz atacağız.

Lütfen bunun **web uygulamalarının keşfine yönelik** olacağını unutmayın; bu nedenle kapsam izin veriyorsa **güvenlik açığı** ve **port taraması** da yapmalısınız (**izin veriliyorsa** ).

<açık olan **portları** keşfetmenin **hızlı bir yöntemi** , **web** sunucularıyla ilgili olarak [**masscan** burada bulunabilir](../pentesting-network/index.html#http-port-discovery).\
Web sunucularını aramak için kullanışlı bir başka araç da [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) ve [**httpx**](https://github.com/projectdiscovery/httpx). Bir alan adı listesi vermeniz yeterlidir; araç 80 (http) ve 443 (https) portlarına bağlanmayı dener. Ayrıca, başka portları denemesini de belirtebilirsiniz:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Ekran görüntüleri**

Kapsam dahilindeki **tüm web sunucularını** (şirketin **IP** adresleriyle tüm **alan adları** ve **alt alan adları** arasında) keşfettikten sonra muhtemelen **nereden başlayacağınızı bilmiyorsunuzdur**. Öyleyse işi basitleştirelim ve hepsinin ekran görüntülerini alarak başlayalım. Yalnızca **ana sayfaya** **göz atarak** , **güvenlik açığı** içerme **olasılığı** daha yüksek olan **tuhaf** uç noktalar bulabilirsiniz.

Önerilen yöntemi uygulamak için [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) veya [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Ayrıca, [**eyeballer**](https://github.com/BishopFox/eyeballer) aracını tüm **ekran görüntülerini** tarayıp **hangilerinin muhtemelen güvenlik açığı içerdiğini** ve hangilerinin içermediğini belirlemesi için kullanabilirsiniz.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Genel Bulut Varlıkları

Bir şirkete ait olabilecek bulut varlıklarını bulmak için öncelikle **şirketi tanımlayan anahtar kelimelerden oluşan bir liste hazırlamalısınız**. Örneğin, bir kripto para şirketi için şu tür sözcükleri kullanabilirsiniz: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Ayrıca, **bucket adlarında sık kullanılan sözcüklerden** oluşan kelime listelerine de ihtiyacınız olacak:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Ardından, bu sözcüklerden **varyasyonlar** oluşturmalısınız (daha fazla bilgi için [**İkinci Tur DNS Kaba Kuvvet Taraması**](#second-dns-bruteforce-round) bölümüne bakın).

Ortaya çıkan kelime listeleriyle [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** gibi araçları kullanabilirsiniz; [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **veya** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Bulut varlıklarını ararken **yalnızca AWS'deki bucket'lara bakmamanız** gerektiğini unutmayın.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Güvenlik açıklarını arama**

**Açık bucket'lar veya dışarıya açık bulut işlevleri** gibi şeyler bulursanız, size neler sunduklarını ve bunları kötüye kullanıp kullanamayacağınızı görmek için **erişmeyi** deneyin.

## <span class="translation-source-anchor" id="emails"></span>E-postalar

Kapsam içindeki **alan adları** ve **alt alan adlarıyla** , e-posta aramaya **başlamak için ihtiyacınız olan her şeye** sahipsiniz. Bir şirkete ait e-posta adreslerini bulmak için en çok işe yarayan **API'ler** ve **araçlar** şunlar:

- [**theHarvester**](https://github.com/laramies/theHarvester) - API'lerle
- [**https://hunter.io/**](https://hunter.io/) API'si (ücretsiz sürüm)
- [**https://app.snov.io/**](https://app.snov.io/) API'si (ücretsiz sürüm)
- [**https://minelead.io/**](https://minelead.io/) API'si (ücretsiz sürüm)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Güvenlik açıklarını arama**

E-postalar daha sonra **web girişlerini ve kimlik doğrulama hizmetlerini (SSH gibi) kaba kuvvetle denemek** için işinize yarar. Ayrıca **oltalama saldırıları** için de gereklidir. Dahası, bu API'ler e-postanın arkasındaki **kişi hakkında** daha fazla bilgi verir; bu da oltalama kampanyası için kullanışlıdır.

## <span class="translation-source-anchor" id="credential-leaks"></span>Kimlik Bilgisi Sızıntıları

**Alan adları** , **alt alan adları** ve **e-posta adresleriyle** , geçmişte bu e-posta adreslerine ait sızdırılmış kimlik bilgilerini aramaya başlayabilirsiniz:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Güvenlik açıklarını arama**

**Geçerli sızdırılmış** kimlik bilgileri bulursanız, bu çok kolay bir kazanım olur.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Gizli Bilgi Sızıntıları

Kimlik bilgisi sızıntıları, **hassas bilgilerin sızdırılıp satıldığı** şirket saldırılarıyla bağlantılıdır. Ancak şirketler, bilgileri bu veri tabanlarında bulunmayan **başka sızıntılardan** da etkilenmiş olabilir:

### <span class="translation-source-anchor" id="github-leaks"></span>Github Sızıntıları

Kimlik bilgileri ve API'ler, **şirketin** veya şirkette çalışan **kullanıcıların** **herkese açık depolarından** sızmış olabilir.\
**Araç** olarak [**Leakos**](https://github.com/carlospolop/Leakos)'u kullanarak bir **kuruluşun** ve **geliştiricilerinin** tüm **herkese açık depolarını** **indirebilir** ve [**gitleaks**](https://github.com/gitleaks/gitleaks)'ı bunlar üzerinde otomatik olarak çalıştırabilirsiniz.

**Leakos** , bazen **web sayfalarında da gizli bilgiler bulunduğundan**, kendisine **URL'lerle sağlanan** tüm **metinler** üzerinde **gitleaks** çalıştırmak için de kullanılabilir.

#### <span class="translation-source-anchor" id="github-dorks"></span>Github Dork'ları

Kuruluşta aramak için olası **GitHub dork'ları** için [GitHub dork'ları ve sızıntıları sayfasına](github-leaked-secrets.md) bakın.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Pastes Sızıntıları

Bazen saldırganlar ya da yalnızca çalışanlar şirket içeriğini **bir paste sitesinde yayımlar**. Bu içerik **hassas bilgiler** içerebilir de içermeyebilir de; ancak bunları aramak oldukça ilgi çekicidir.\
Aynı anda 80'den fazla paste sitesinde arama yapmak için [**Pastos**](https://github.com/carlospolop/Pastos) aracını kullanabilirsiniz.

### <span class="translation-source-anchor" id="google-dorks"></span>Google Dork'ları

Eski ama altın değerindeki Google dork'ları, **orada bulunmaması gereken ifşa olmuş bilgileri** bulmak için her zaman kullanışlıdır. Tek sorun, [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database)'in elle çalıştıramayacağınız **binlerce** olası sorgu içermesidir. Böylece en sevdiğiniz 10 tanesini seçebilir ya da [**Gorks**](https://github.com/carlospolop/Gorks) **gibi bir araç** kullanarak **hepsini çalıştırabilirsiniz**.

_Veritabanının tamamını normal Google tarayıcısını kullanarak çalıştırmayı bekleyen araçların asla bitmeyeceğini unutmayın; Google sizi çok ama çok kısa sürede engeller._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Güvenlik açıklarını arama**

**Geçerli sızdırılmış** kimlik bilgileri veya API belirteçleri bulursanız, bu kolayca sonuç alabileceğiniz bir iştir.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Herkese Açık Kod Güvenlik Açıkları

Şirketin **açık kaynak kodu** olduğunu fark ederseniz, bu kodu **analiz edip** içindeki **güvenlik açıklarını** arayabilirsiniz.

Kullanacağınız **araçlar** **programlama diline bağlıdır** ; [kaynak kodu inceleme araçları](../../network-services-pentesting/pentesting-web/code-review-tools.md) listesine bakın.

Ayrıca, **halka açık depoları taramanıza** olanak tanıyan ücretsiz hizmetler de vardır; örneğin:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Web Sızma Testi Metodolojisi**](../../network-services-pentesting/pentesting-web/index.html)

Hata avcıları tarafından bulunan **güvenlik açıklarının çoğu** **web uygulamalarında** yer alır; bu nedenle bu noktada bir **web uygulaması test metodolojisinden** söz etmek istiyorum; bu bilgiyi [**burada bulabilirsiniz**](../../network-services-pentesting/pentesting-web/index.html).

Ayrıca [**Web Otomatik Tarayıcıları açık kaynak araçları**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners) bölümüne özellikle değinmek istiyorum; bunların çok hassas güvenlik açıklarını bulmasını beklememelisiniz, ancak başlangıç düzeyinde web bilgisi edinmek için bunları **iş akışlarına dahil etmek kullanışlıdır.**

## <span class="translation-source-anchor" id="recapitulation"></span>Özet

> Tebrikler! Bu noktada **temel keşif çalışmalarının tamamını** gerçekleştirdiniz. Evet, bu temel düzeyde; çünkü çok daha fazla keşif yapılabilir (ileride daha fazla yöntemi göreceğiz).

Yani artık şunları yaptınız:

1. Kapsam dahilindeki tüm **şirketleri** buldunuz
2. Şirketlere ait tüm **varlıkları** bulun (kapsamdaysa bazı güvenlik açığı taramaları da yapın)
3. Şirketlere ait tüm **alan adlarını** bulun
4. Alan adlarının tüm **alt alan adlarını** bulun (alt alan adı ele geçirme olasılığı var mı?)
5. Kapsam içindeki tüm **IP adreslerini** bulun (**CDN'lerden gelen ve gelmeyen**).
6. Tüm **web sunucularını** bulun ve bunların **ekran görüntülerini** alın (daha yakından incelenmeye değer tuhaf bir şey var mı?)
7. Şirkete ait tüm **potansiyel genel bulut varlıklarını** bulun.
8. Size **çok kolay bir şekilde büyük bir kazanç** sağlayabilecek **e-postalar**, **kimlik bilgisi sızıntıları** ve **gizli bilgi sızıntıları** .
9. Bulduğunuz tüm web sitelerinde **sızma testi yapın**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Tam Otomatik Keşif Araçları**

Belirli bir kapsamda önerilen eylemlerin bir kısmını gerçekleştirebilen çeşitli araçlar mevcut.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - Biraz eski ve güncellenmiyor



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Jason Haddix – Bug Avcısının Metodolojisi v4.0: Keşif Sürümü](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Muhafız](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – Favicon'lar Üzerine: Tarayıcı Simgelerinden Saldırı Yüzeyi İstihbaratına](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Bug Bounty'ler, OSINT ve daha fazlası için favicon.ico'yu silahlandırmak](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Sertifika Şeffaflığı Üzerinde Zaman Korelasyonu Saldırısıyla Alan Adlarını Keşfetme](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Pasif Ele Geçirme: Maliyetli Bir Alt Alan Adı Ele Geçirme Kampanyasını Ortaya Çıkarma (ve Taklit Etme)](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: Alt Alan Adı Numaralandırma İçin Benzersiz Bir Yöntem](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Eksiksiz Alt Alan Adı Keşif İş Akışı, Bölüm 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Otomatik Trickest İş Akışıyla Tam Kapsamlı Alt Alan Adı Kaba Kuvvet Keşfi, Bölüm 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – favihash çıktı ekran görüntüsü](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
