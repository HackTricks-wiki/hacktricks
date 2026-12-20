# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Endüstriyel Kontrol Sistemlerine Saldırı

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>Bu Bölüm Hakkında

Bu bölümde endüstriyel kontrol sistemi (ICS) bileşenleri, mimarileri, protokolleri ve güvenlik değerlendirme yöntemleri tanıtılmaktadır. ICS, fiziksel süreçlerdeki değişiklikleri izleyen veya bu değişikliklere neden olan programlanabilir sistem ve cihazları kapsayan daha geniş operasyonel teknoloji (OT) alanının bir parçasıdır. Yaygın örnekler arasında denetleyici kontrol ve veri toplama (SCADA) sistemleri, dağıtık kontrol sistemleri (DCS'ler) ve programlanabilir lojik denetleyiciler (PLC'ler) bulunur.<sup>[[1]](#references)</sup>

Bu ortamlardaki güvenlik çalışmaları; proses güvenliği, güvenilirlik, kullanılabilirlik, deterministik çalışma ve ekipman yaşam döngüleri de dâhil olmak üzere geleneksel BT'den farklı gereksinimleri hesaba katmalıdır. Teknik açıdan geçerli bir güvenlik denetimi bile fiziksel süreci aksatıyorsa uygun olmayabilir; bu nedenle test ve iyileştirme çalışmaları sistem sahibi ve operasyon personeliyle koordineli yürütülmelidir.<sup>[[1]](#references)</sup>

Sistemin ele geçirilmesi veya kazara aksatılması üretimi durdurabilir, ekipmana zarar verebilir, tehlikeli maddelerin açığa çıkmasına yol açabilir, çevreye zarar verebilir ya da yaralanmalara ve can kaybına neden olabilir. Fiziksel etkilerin bu potansiyeli, aktif testlerden önce kontrol edilen sürecin ve güvenli çalışma sınırlarının anlaşılmasının neden gerekli olduğunu açıklar.<sup>[[1]](#references)</sup>

Birçok OT kurulumu, ekipmanların uzun kullanım ömrü ve değişikliklerin operasyonel ve güvenlik testleri gerektirmesi nedeniyle eski işletim sistemlerini, uygulamaları ve protokolleri kullanmaya devam etmektedir. Bazı protokoller modern kimlik doğrulama veya şifreleme özellikleri olmadan tasarlanmıştır ve yama uygulamaları, üretici desteği ya da bakım zaman aralıkları nedeniyle kısıtlanabilir; doğrudan yükseltmenin mümkün olmadığı durumlarda ağ bölümlendirme, erişim denetimi ve izlemeyle bu eksiklikleri telafi edin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Değerlendirme Öncelikleri

Kontrol edilen süreci, sistem sınırlarını, ağ topolojisini, varlıkları, veri akışlarını, güven ilişkilerini ve harici bağlantıları anlayarak başlayın. Benzer cihaz türleri farklı tesislerde farklı işlevler görebilir; bu nedenle bir kurulumun mimarisinin veya etki modelinin diğerleri için de geçerli olduğunu varsaymayın.<sup>[[1]](#references)</sup>

Mümkün olduğunda pasif keşfi ve mevcut mühendislik belgelerini tercih edin. Her türlü aktif tarama veya istismar girişimi; güvenlik kısıtlarını, bakım zaman aralıklarını, kurtarma prosedürlerini ve durdurma koşullarını tanımlayan onaylı bir test planına uygun yürütülmelidir. Bulgular hem siber güvenlik etkileri hem de fiziksel süreç üzerindeki olası etkileri açısından değerlendirilmelidir.<sup>[[1]](#references)</sup>

Aynı mimari bilgi; varlık envanteri, ağ bölümlendirme, izleme, olay müdahalesi ve risk temelli güvenlik açığı yönetimi gibi savunma faaliyetlerini de destekler.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Üst düzey soğutma kontrol cihazlarının kötüye kullanılması

Bir soğutma sistemi yöneticisi, kompresör ve reyon kontrol cihazlarını koordine eder ancak reyonları kendisi soğutmaz. Bu nedenle yönetim arayüzüne erişim, normal yapılandırma dağıtımı yoluyla çok sayıda alt cihazın kontrolünü sağlayabilir. Bu, tek bir termostatı değiştirmekten veya bir kompresörü doğrudan çalıştırmaktan farklıdır.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Tarihe dayalı bakım koduyla oturum açma

Etkilenen Danfoss sistem yöneticilerinde, alternatif bir XML oturum açma yöntemi hesap parolası yerine denetleyicinin tarihinden türetilen bir kodu kabul eder.<sup>[[2]](#references)[[3]](#references)</sup> SM800 ve SC255 modellerinde, Synacktiv, `eds_only` ve `quantum_only` özniteliklerinin `xml_load_file` ve `check_authorize` üzerinden `check_code_of_day` işlevine kadar olan izini sürdü. Danışma bildirimi ayrıca, kimlik doğrulaması olmadan denetleyicinin tarihini açığa çıkardığını gösteriyor: `read_date_time`, `xml.cgi` üzerinde çalışıyor.<sup>[[2]](#references)</sup> Claroty, AK-SM 800A üzerinde buna karşılık gelen bir `getauth` yolu buldu; ancak tetikleyici özniteliklerini sansürledi; eski modellerin öznitelik adlarının bu platformda çalışacağı varsayılmamalıdır.<sup>[[3]](#references)</sup>

Synacktiv, kimlik doğrulaması gerektirmeyen tarih sorgusunu şöyle belgeliyor:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Kodda cihaza özgü bir gizli bilgi yoktur: [bellenimden](../hardware-physical-access/firmware-analysis/) algoritmanın çıkarılması, etkilenen aynı uygulamaya sahip cihazlar için tarihe bağlı geçerli bir kimlik bilgisi sağlayabilir.<sup>[[2]](#references)[[3]](#references)</sup> Önce modeli ve bellenim sürümünü doğrulayın. Tek başına bir tarih yanıtı, alternatif oturum açma yönteminin mevcut olduğunu veya bir oturum açıldığını kanıtlamaz.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Toplu yapılandırma ve defrost ısıtıcısının kötüye kullanılması

Yönetici erişimi sağlandıktan sonra, sistem yöneticisinin eşlediği vitrin denetleyicilerini ve yapılandırma dağıtım işlevinin bunları birlikte güncelleyip güncelleyemediğini belirleyin. Vitrin ayar sıcaklığını değiştirmek normalde kabini yalnızca oda sıcaklığına doğru ısıtır. Ortam sıcaklığının üzerine çıkarmak için ilgili kontrol, vitrin denetleyicisinin elektrikli evaporatör defrost ısıtıcısıdır: defrost sırasında soğutma durur ve bir sensör ya da zamanlayıcı döngüyü sonlandırana kadar bu ısıtıcı çalışır. Defrost yöntemini, programını, sonlandırma sıcaklığını ve zaman sınırını değiştirmek, ısıtıcının bunun yerine sürekli etkin kalmasına neden olabilir. Yönetici bu değişiklikleri birçok vitrinde dağıtabilir ve ilgili alarmları bastırabilir; böylece tek bir üst düzey sistem ihlali, mağaza genelinde bir süreç değişikliğine dönüşür.<sup>[[4]](#references)</sup>

Bu, canlı bir sistemde güvenli bir kavram kanıtı değil, fiziksel süreç kaynaklı bir tehlikedir. Varsa termal kesiciler ısıtıcının çalışmasını sınırlayabilir; ancak sürekli çalışma, önceden zayıflamış bir elektrik bağlantısının aşırı ısınmasına yine de yol açabilir. Yapılandırmayı ve etkileri yalnızca onaylı bir laboratuvarda veya işletmecinin süreç güvenliği planına uygun biçimde doğrulayın.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Protokol giriş noktaları

Protokole özgü test bölümleri Ağ Hizmetleri'nde yer alır; bu OT değerlendirme genel bakışını hizmet kontrollerinin yerine koymak yerine, hedefte gözlemlenen protokolü seçin:

- [DDS/RTPS keşfi ve hizmet kimliğine bürünme](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface), robotik ve diğer gerçek zamanlı sistemlerde katılımcı, konu ve hizmet ağ geçidi güven sınırlarını kapsar.
- [Modbus (TCP ve seri çeşitleri)](../network-services-pentesting/pentesting-modbus.md), işlev kodlarını ve yazmaç erişimini ele alır.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md), MMS hizmetini ve ilgili GOOSE/SV trafiğini ele alır.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md), hizmet numaralandırmasını ve kontrol noktalarını ele alır.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md), işlev kodlarını ve kontrol anlambilimini ele alır.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md), cihaz kimliğini ve CIP numaralandırmasını ele alır.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md), DCP, RT ve CM-RPC'yi ele alır.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md), endüstriyel veri alışverişi hizmetini ele alır.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md), bina otomasyonu kontrol ağlarını kapsar.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [NIST SP 800-82 Rev. 3 - Operasyonel Teknoloji (OT) Güvenliği Kılavuzu](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv - Danfoss System-Managers SM800 ve SC255'te kimlik doğrulama atlatma](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 - Kontrol Cihazını Dondurun, Yiyecekleri Çözün](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - Bir buzdolabını ısıtmak için ulus devlet olmanız gerekmez](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
