# <span class="translation-source-anchor" id="shadow-credentials"></span>Gölge Kimlik Bilgileri

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Giriş <a href="#3f17" id="3f17"></a>

**Bu teknikle ilgili tüm bilgiler için [orijinal gönderiye](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) göz atın.**<sup>[[1]](#references)</sup>

Özetle, bir kullanıcının veya bilgisayarın **`msDS-KeyCredentialLink`** özniteliği üzerinde denetim sahibi olmak, saldırganın bir anahtar kimlik bilgisi eklemesine, PKINIT ile söz konusu nesne olarak kimlik doğrulaması yapmasına ve KDC ile hesap gerekli akışları desteklediğinde, nesnenin NT karmasını elde etmek için ortaya çıkan bileti `S4U2Self`/kullanıcıdan kullanıcıya yöntemiyle kullanmasına olanak tanır.<sup>[[1]](#references)</sup>

Gönderide, hedefin NTLM karmasını içeren benzersiz bir **Hizmet Bileti** edinmek için **açık-özel anahtar kimlik doğrulama kimlik bilgilerinin** ayarlanmasına yönelik bir yöntem açıklanmaktadır. Bu işlem, çözülebilen Ayrıcalık Öznitelik Sertifikası (PAC) içindeki şifrelenmiş NTLM_SUPPLEMENTAL_CREDENTIAL değerini içerir.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Gereksinimler

Bu tekniği uygulamak için bazı koşulların karşılanması gerekir:<sup>[[1]](#references)</sup>

- En az bir Windows Server 2016 Etki Alanı Denetleyicisi gerekir.
- Etki Alanı Denetleyicisine sunucu kimlik doğrulaması için bir dijital sertifika yüklenmiş olmalıdır.
- Dizin şeması `msDS-KeyCredentialLink` içermelidir; araştırmada açıklanan pratik platform gereksinimleri, Windows Server 2016 veya daha yeni bir DC ve KDC üzerinde PKINIT'i destekleyen bir sertifikadır. Etki alanının işlev düzeyi etiketinin tek başına istismar edilebilirliği belirlediğini varsaymak yerine etki alanının şemasını ve DC bileşimini doğrulayın.
- Hedef nesnenin msDS-KeyCredentialLink özniteliğini değiştirmek için devredilmiş haklara sahip bir hesap gerekir.

## <span class="translation-source-anchor" id="abuse"></span>Kötüye Kullanım

Bilgisayar nesnelerinde Key Trust'ı kötüye kullanmak, Bilet Verme Bileti (TGT) ve NTLM karmasını elde etmenin ötesinde adımlar içerir. Seçenekler şunlardır:<sup>[[1]](#references)</sup>

1. Hedef ana bilgisayarda ayrıcalıklı kullanıcılar gibi davranmak için bir **RC4 silver ticket** oluşturmak.
2. **S4U2Self** ile TGT'yi kullanarak **ayrıcalıklı kullanıcıları** taklit etmek; bunun için hizmet adına bir hizmet sınıfı eklemek üzere Hizmet Biletinde değişiklik yapmak gerekir.

Key Trust'ı kötüye kullanmanın önemli bir avantajı, saldırganın oluşturduğu özel anahtarla sınırlı kalmasıdır; böylece potansiyel olarak savunmasız hesaplara yetki devretmek gerekmez ve silinmesi zor olabilecek bir bilgisayar hesabı oluşturma ihtiyacı ortadan kalkar.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Araçlar

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker, C# üzerinden `msDS-KeyCredentialLink` özniteliğini işlemek için DSInternals'ı kullanır. Whisker ve Python karşılığı **pyWhisker** ; anahtar kimlik bilgilerini ekleme, listeleme, kaldırma ve temizleme işlemlerini destekler.<sup>[[2]](#references)[[4]](#references)</sup>

**Whisker** işlevleri şunlardır:

- **Ekle**: Bir anahtar çifti oluşturur ve anahtar kimlik bilgisi ekler.
- **Listele**: Tüm anahtar kimlik bilgisi kayıtlarını görüntüler.
- **Kaldır**: Belirtilen bir anahtar kimlik bilgisini siler.
- **Temizle**: Tüm anahtar kimlik bilgilerini siler; bu, meşru WHfB kullanımını aksatabilir.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker, Impacket ve PyDSInternals ile iş akışını **UNIX benzeri sistemlere** taşır; listeleme/ekleme/kaldırma ve JSON içe/dışa aktarma işlemlerini içerir.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray, operatörün `GenericWrite`/`GenericAll` gibi haklara sahip olduğu etki alanı nesnelerini numaralandırır, geniş kapsamlı olarak anahtar kimlik bilgileri eklemeyi dener ve temizleme/yinelemeli modlar içerir. Geniş kapsamlı püskürtme aksatıcı ve dikkat çekicidir; açık hedefler kullanın ve hassas biçimde kaldırmak için eklenen her DeviceID'yi saklayın.<sup>[[3]](#references)</sup>

Doğrudan LDAP filtrelendiğinde anahtar kimlik bilgisi yazma işlemi ADWS üzerinden gerçekleştirilebilir. [SOAPy ADWS iş akışına](../adws-enumeration.md#shadow-credentials-over-adws) bakın.<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Shadow Credentials: Hesap Ele Geçirme için Key Trust Hesap Eşlemesinin Kötüye Kullanılması](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - msDS-KeyCredentialLink'i değiştirerek AD hesaplarını ele geçirme aracı](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - Shadow Credentials'ı etki alanına yayma aracı](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Shadow Credentials aracının Python sürümü](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – Sızma Sonrası](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
