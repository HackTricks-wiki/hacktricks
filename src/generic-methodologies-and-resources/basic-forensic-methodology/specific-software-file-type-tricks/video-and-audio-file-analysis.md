# <span class="translation-source-anchor" id="video-and-audio-file-analysis"></span>Video ve Ses Dosyası Analizi

{{#include ../../../banners/hacktricks-training.md}}

**Ses ve video dosyalarının işlenmesi** , **CTF adli bilişim yarışmalarında** sıkça karşılaşılan bir konudur; gizli mesajları saklamak veya ortaya çıkarmak için **steganografi** ve meta veri analizinden yararlanılır. Dosya meta verilerini incelemek ve içerik türlerini belirlemek için **[mediainfo](https://mediaarea.net/en/MediaInfo)** ve **`exiftool`** gibi araçlar gereklidir.<sup>[[1]](#references)</sup>

Sesle ilgili görevlerde **[Audacity](http://www.audacityteam.org/)** , dalga biçimlerini görüntülemek ve ses içine kodlanmış metni ortaya çıkarmak için gerekli olan spektrogramları analiz etmekte öne çıkan bir araçtır. Ayrıntılı spektrogram analizi için **[Sonic Visualiser](http://www.sonicvisualiser.org/)** özellikle tavsiye edilir. **Audacity** , gizli mesajları tespit etmek için parçaları yavaşlatmak veya tersine çevirmek gibi ses düzenleme işlemlerine olanak tanır. Bir komut satırı aracı olan **[Sox](http://sox.sourceforge.net/)**, ses dosyalarını dönüştürme ve düzenleme konusunda oldukça başarılıdır.<sup>[[1]](#references)</sup>

**En Az Anlamlı Bit (LSB)** manipülasyonu, verileri gizlice yerleştirmek için medya dosyalarının sabit boyutlu parçalarından yararlanan, ses ve video steganografisinde yaygın bir tekniktir. **[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** , **DTMF tonları** veya **Mors kodu** olarak gizlenmiş mesajların kodunu çözmek için kullanışlıdır.<sup>[[1]](#references)</sup>

Ses özelindeki spektrogram, WAV LSB ve DTMF çıkarma işlemleri için [Ses Steganografisi](../../../stego/audio/README.md) bölümüne bakın.

Video görevlerinde genellikle ses ve video akışlarını bir araya getiren kapsayıcı biçimler kullanılır. Bu biçimleri analiz etmek ve düzenlemek için başvurulan araç **[FFmpeg](http://ffmpeg.org/)** 'dir; içerikleri çoklayıcılara ayırabilir ve oynatabilir. Geliştiriciler için **[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** , gelişmiş ve betiklerle kontrol edilebilir etkileşimler sağlamak üzere FFmpeg'in yeteneklerini Python'a taşır.<sup>[[1]](#references)</sup>

Bu araç çeşitliliği, katılımcıların ses ve video dosyalarındaki gizli verileri ortaya çıkarmak için geniş bir analiz ve düzenleme tekniği yelpazesinden yararlanmasını gerektiren CTF görevlerinde ihtiyaç duyulan çok yönlülüğü gösterir.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Video ve Ses Dosyası Analizi – Trail of Bits CTF Saha Rehberi](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
