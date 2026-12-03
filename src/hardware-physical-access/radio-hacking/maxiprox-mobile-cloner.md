# <span class="translation-source-anchor" id="building-a-portable-hid-maxiprox-125-khz-mobile-cloner"></span>Taşınabilir HID MaxiProx 125 kHz Mobil Klonlayıcı Oluşturma

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="goal"></span>Amaç
Şebeke elektriğiyle çalışan HID MaxiProx 5375 uzun menzilli 125 kHz okuyucuyu, fiziksel güvenlik değerlendirmelerinde yakınlık kartlarını sessizce toplayan, sahada kullanılabilir pilli bir kart klonlayıcıya dönüştürün.

Burada ele alınan dönüşüm, TrustedSec’in “Let’s Clone a Cloner – Part 3: Putting It All Together” araştırma serisine dayanır ve son cihazın bir sırt çantasına atılıp sahada hemen kullanılabilmesi için mekanik, elektriksel ve RF hususlarını bir araya getirir.<sup>[[1]](#references)</sup>

> [!warning]
> Şebeke elektriğiyle çalışan ekipmanları ve lityum iyon güç bankalarını kullanmak tehlikeli olabilir. Devreye enerji **vermeden önce** tüm bağlantıları doğrulayın ve okuyucunun ayarının bozulmasını önlemek için antenleri, koaksiyel kabloları ve toprak düzlemlerini fabrikadaki tasarımlarında olduğu gibi bırakın.

## <span class="translation-source-anchor" id="bill-of-materials-bom"></span>Malzeme Listesi (BOM)

* HID MaxiProx 5375 okuyucu (veya herhangi bir 12 V HID Prox® uzun menzilli okuyucu)
* ESP RFID Tool v2.2 (ESP32 tabanlı Wiegand dinleyici/kayıt aracı)
* 12 V @ ≥3 A değerini görüşerek sağlayabilen USB-PD (Güç Dağıtımı) tetikleme modülü
* 100 W USB-C güç bankası (12 V PD profili çıkışı)
* 26 AWG silikon yalıtımlı bağlantı kablosu – kırmızı/beyaz
* Panel montajlı SPST açma-kapama anahtarı (buzzer susturma anahtarı için)
* NKK AT4072 anahtar koruyucusu / kazara çalıştırmayı önleyen kapak
* Havya, lehim fitili ve lehim pompası
* ABS uyumlu el aletleri: kıl testere, maket bıçağı, düz ve yarım yuvarlak eğeler
* 1/16″ (1,5 mm) ve 1/8″ (3 mm) matkap uçları
* 3 M VHB çift taraflı bant ve kablo bağları

## <span class="translation-source-anchor" id="1-power-sub-system"></span>1. Güç Alt Sistemi

1. Mantık PCB'sine 5 V sağlamak için kullanılan fabrika çıkışlı buck dönüştürücü kartını lehimlerini sökerek çıkarın.
2. USB-PD tetikleyicisini ESP RFID Tool'un yanına monte edin ve tetikleyicinin USB-C yuvasını muhafazanın dışına yönlendirin.
3. PD tetikleyicisi güç bankasından 12 V alır ve bunu doğrudan MaxiProx'a iletir (okuyucu doğal olarak 10–14 V bekler). Aksesuarları beslemek için ESP kartından ikincil bir 5 V hattı alınır.
4. 100 W pil takımı, ferrit antenin üzerinden **hiçbir** güç kablosu geçmeyecek ve böylece RF performansı korunacak şekilde iç destek parçasına sıfır aralıkla yerleştirilir.

## <span class="translation-source-anchor" id="2-beeper-kill-switch--silent-operation"></span>2. Buzzer Susturma Anahtarı – Sessiz Çalışma

1. MaxiProx mantık kartındaki iki hoparlör pedini bulun.
2. *Oba* pedi temizleyin, ardından yalnızca **negatif** pedi yeniden lehimleyin.
3. 26 AWG kabloları (beyaz = negatif, kırmızı = pozitif) uyarı sesi veren parçanın pedlerine lehimleyin ve yeni açtığınız yuvadan geçirerek panele monte edilen bir SPST anahtara bağlayın.
4. Anahtar açıkken uyarı sesi devresi kesilir ve okuyucu tamamen sessiz çalışır; gizlice kart bilgisi toplamak için idealdir.
5. Anahtarın üzerine NKK AT4072 yaylı güvenlik kapağı takın. Kapağın anahtar gövdesine geçip yerine oturana kadar deliği dekupaj testeresi/törpüyle dikkatlice genişletin. Koruyucu, sırt çantasının içindeyken yanlışlıkla etkinleştirilmesini önler.

## <span class="translation-source-anchor" id="3-enclosure--mechanical-work"></span>3. Muhafaza ve Mekanik İşlemler

• Büyük USB-C pilinin çıkıntı üzerinde düz durması için içteki ABS “çıkıntıyı” yan keski, ardından bıçak ve törpüyle *çıkarın* .
• USB-C kablosu için muhafaza duvarına birbirine paralel iki kanal açın; bu, pili yerinde sabitler ve hareketi/titreşimi önler.
• Pilin **güç** düğmesi için dikdörtgen bir açıklık açın:
  1. Konumun üzerine kâğıttan bir şablon bantlayın.
  2. Dört köşenin her birine 1/16″ çapında kılavuz delikler açın.
  3. 1/8″ uçla delikleri genişletin.
  4. Delikleri dekupaj testeresiyle birleştirin; kenarları törpüyle düzeltin.  
  ✱  Döner Dremel *kullanılmadı* – yüksek hızlı uç kalın ABS’yi eritir ve kenarı çirkin bırakır.

## <span class="translation-source-anchor" id="4-final-assembly"></span>4. Son Montaj

1. MaxiProx mantık kartını yeniden takın ve SMA pigtail kablosunu okuyucunun PCB’sindeki topraklama pedine yeniden lehimleyin.
2. ESP RFID Tool’u ve USB-PD tetikleyicisini 3M VHB ile sabitleyin.
3. Tüm kabloları kelepçelerle toparlayın; güç kablolarını anten halkasından **uzak** tutun.
4. Pil hafifçe sıkışana kadar muhafaza vidalarını sıkın; iç sürtünme, her kart okumasından sonra cihaz geri tepince pil paketinin kaymasını önler.

## <span class="translation-source-anchor" id="5-range--shielding-tests"></span>5. Menzil ve Kalkanlama Testleri

* 125 kHz’lik bir **Pupa** test kartı kullanıldığında, taşınabilir kopyalayıcı açık havada **≈ 8 cm** mesafeden tutarlı okumalar gerçekleştirdi; bu, şebeke elektriğiyle çalıştırıldığındakiyle aynıydı.<sup>[[1]](#references)</sup>
* Okuyucuyu ince duvarlı metal bir para kutusuna (banka lobisindeki masayı taklit etmek için) koymak menzili ≤ 2 cm’ye düşürdü; bu da büyük metal muhafazaların etkili RF kalkanları olduğunu doğruladı.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="usage-workflow"></span>Kullanım Akışı

1. USB-C pilini şarj edip bağlayın ve ana güç anahtarını açın.
2. (İsteğe bağlı) Tezgâh testleri sırasında sesli geri bildirimi açmak için uyarı sesi koruyucusunu açın; gizli saha kullanımından önce koruyucuyu kapatıp sabitleyin.
3. Hedef kart sahibinin yanından geçin – MaxiProx kartı etkinleştirir ve ESP RFID Tool Wiegand akışını kaydeder.
4. Kaydedilen kimlik bilgilerini Wi-Fi veya USB-UART üzerinden aktarın ve gerektiğinde yeniden oynatın/kopyalayın.

## <span class="translation-source-anchor" id="troubleshooting"></span>Sorun giderme

| Belirti | Olası Neden | Çözüm |
|---------|--------------|------|
| Kart okutulduğunda okuyucu yeniden başlıyor | PD tetikleyicisi 12 V yerine 9 V için anlaşma yaptı | Tetikleyici köprülerini kontrol edin / daha yüksek güçlü bir USB-C kablosu deneyin |
| Okuma mesafesi yok | Pil veya kablo, antenin *üstüne* yerleştirilmiş | Kabloların güzergâhını değiştirin ve ferrit döngüsünün çevresinde 2 cm boşluk bırakın |
| Bip sesi hâlâ geliyor | Anahtar, negatif hat yerine pozitif hatta bağlanmış | Kesme anahtarını, hoparlörün **negatif** izini kesecek şekilde taşıyın |

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Bir Klonlayıcıyı Klonlayalım – 3. Bölüm (TrustedSec)](https://trustedsec.com/blog/lets-clone-a-cloner-part-3-putting-it-all-together)

{{#include ../../banners/hacktricks-training.md}}