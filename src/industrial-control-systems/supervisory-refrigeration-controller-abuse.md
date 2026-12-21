# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Üst Düzey Soğutma Kontrol Cihazının Kötüye Kullanımı

{{#include ../banners/hacktricks-training.md}}

Aktif değerlendirme öncesindeki OT süreç güvenliği ön koşulları için [OT/ICS Değerlendirmesi ve Güvenliği](README.md#assessment-priorities) bölümüne bakın.

Bir soğutma sistemi yöneticisi, kompresör ve reyon kontrol cihazlarını koordine eder ancak reyonları kendisi soğutmaz. Bu nedenle yönetim arayüzüne erişim, normal yapılandırma dağıtımı yoluyla çok sayıda alt cihazın kontrolünü sağlayabilir. Bu, tek bir termostatı değiştirmekten veya bir kompresörü doğrudan çalıştırmaktan farklıdır.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Tarihe dayalı bakım koduyla oturum açma

Etkilenen Danfoss sistem yöneticilerinde alternatif bir XML oturumu açma yöntemi, hesap parolası yerine kontrol cihazının tarihinden türetilen bir kodu kabul eder.<sup>[[1]](#references)[[2]](#references)</sup> SM800 ve SC255 modellerinde Synacktiv, `eds_only` ve `quantum_only` özniteliklerinin `xml_load_file` ve `check_authorize` üzerinden `check_code_of_day` işlevine kadar izini sürdü. Danışma belgesi ayrıca `read_date_time` üzerindeki `xml.cgi` işlevinin, kimlik doğrulaması olmadan kontrol cihazının tarihini ifşa ettiğini gösteriyor.<sup>[[1]](#references)</sup> Claroty, AK-SM 800A'da buna karşılık gelen bir `getauth` yolu buldu; ancak tetikleyici özniteliklerin üzerini kapattı; eski modellerin öznitelik adlarının bu platformda da çalışacağı varsayılmamalıdır.<sup>[[2]](#references)</sup>

Synacktiv, kimlik doğrulaması gerektirmeyen tarih sorgusunu şöyle belgeliyor:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Kodda cihaza özgü bir gizli bilgi yoktur: [donanım yazılımından](../hardware-physical-access/firmware-analysis/) algoritmayı çözmek, etkilenen aynı uygulamaya sahip cihazlar için tarihe bağlı geçerli bir kimlik bilgisi sağlayabilir.<sup>[[1]](#references)[[2]](#references)</sup> Önce model ve donanım yazılımını doğrulayın. Tek başına bir tarih yanıtı, alternatif oturum açma yönteminin mevcut olduğunu veya bir oturum açıldığını kanıtlamaz.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Toplu yapılandırma ve defrost ısıtıcısının kötüye kullanılması

Yönetici erişimi sağlandıktan sonra, sistem yöneticisinin eşlediği vitrin denetleyicilerini ve yapılandırma dağıtım işlevinin bunları birlikte güncelleyip güncelleyemediğini belirleyin. Vitrin ayar sıcaklığını değiştirmek normalde kabini yalnızca oda sıcaklığına doğru ısıtır. Ortam sıcaklığının üzerine çıkarmak için ilgili kontrol, vitrin denetleyicisinin elektrikli evaporatör defrost ısıtıcısıdır: defrost sırasında soğutma durur ve bir sensör ya da zamanlayıcı döngüyü sonlandırana kadar bu ısıtıcı çalışır. Defrost yöntemini, programını, sonlandırma sıcaklığını ve zaman sınırını değiştirmek, ısıtıcının bunun yerine sürekli etkin kalmasına neden olabilir. Yönetici, bu değişiklikleri çok sayıda soğutma kabinine dağıtabilir ve ilgili alarmları bastırabilir; böylece tek bir üst düzey sistem ihlali, mağaza genelinde bir süreç değişikliğine dönüşebilir.<sup>[[3]](#references)</sup>

Bu, canlı bir sistemde güvenli bir kavram kanıtı değil, fiziksel süreç kaynaklı bir tehlikedir. Varsa termal kesiciler ısıtıcının çalışmasını sınırlayabilir; ancak sürekli çalışma, önceden zayıflamış bir elektrik bağlantısının aşırı ısınmasına yine de yol açabilir. Yapılandırmayı ve etkileri yalnızca onaylanmış bir laboratuvarda veya operatörün süreç güvenliği planına uygun olarak doğrulayın.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Synacktiv - Danfoss System-Managers SM800 ve SC255'te kimlik doğrulama atlatma](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Denetleyiciyi Dondurun, Yiyeceklerin Buzunu Çözün](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - Bir buzdolabını ısıtmak için ulus devlet olmanız gerekmez](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
