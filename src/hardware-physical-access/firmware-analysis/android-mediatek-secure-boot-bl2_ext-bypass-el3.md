# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>MediaTek bl2_ext Güvenli Önyükleme Atlatma (EL3 Kod Yürütme)

{{#include ../../banners/hacktricks-training.md}}

Bu sayfa, cihazın önyükleyici yapılandırması (seccfg) "kilidi açık" olduğunda ortaya çıkan bir doğrulama açığından yararlanarak birden fazla MediaTek platformunda güvenli önyüklemenin pratikte nasıl aşıldığını belgeliyor. Bu açık, ARM EL3'te yamalanmış bir bl2_ext çalıştırarak sonraki imza doğrulamasını devre dışı bırakmaya, güven zincirini çökertmeye ve imzasız TEE/GZ/LK/Kernel görüntülerinin keyfî biçimde yüklenmesine olanak tanır.<sup>[[1]](#references)</sup>

> Dikkat: Önyüklemenin ilk aşamalarında yapılan yamalar, ofsetler yanlışsa cihazları kalıcı olarak kullanılmaz hâle getirebilir. Her zaman tam dökümleri ve güvenilir bir kurtarma yöntemini hazır bulundurun.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Etkilenen önyükleme akışı (MediaTek)

- Normal yol: BootROM → Preloader → bl2_ext (EL3, doğrulanmış) → TEE → GenieZone (GZ) → LK/AEE → Linux çekirdeği (EL1)
- Savunmasız yol: seccfg kilidi açık olarak ayarlandığında Preloader, bl2_ext'i doğrulamayı atlayabilir. Preloader yine de EL3'te bl2_ext'e geçiş yapar; bu nedenle hazırlanmış bir bl2_ext sonrasında doğrulanmamış bileşenleri yükleyebilir.

Temel güven sınırı:
- bl2_ext, EL3'te çalışır ve TEE, GenieZone, LK/AEE ile çekirdeği doğrulamaktan sorumludur. bl2_ext'in kendisi doğrulanmazsa zincirin geri kalanını atlatmak son derece kolaydır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Kök neden

Etkilenen cihazlarda Preloader, seccfg "kilidi açık" durumunu gösterdiğinde bl2_ext bölümünün kimliğini doğrulamayı zorunlu kılmaz. Böylece saldırganın denetimindeki bir bl2_ext'in flaşlanıp EL3'te çalıştırılması mümkün olur.

bl2_ext içindeki doğrulama ilkesi işlevine, doğrulamanın gerekli olmadığını koşulsuz olarak bildirmesi (veya doğrulamanın her zaman başarılı olduğunu bildirmesi) için yama uygulanabilir; böylece önyükleme zinciri imzasız TEE/GZ/LK/Kernel görüntülerini kabul etmeye zorlanır. Bu yama EL3'te çalıştığından, sonraki bileşenlerin kendi denetimlerini uygulaması durumunda bile etkilidir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Uygulamalı istismar zinciri

1. OTA/üretici yazılımı paketleri, EDL/DA geri okuması veya donanım dökümü yoluyla önyükleyici bölümlerini (Preloader, bl2_ext, LK/AEE vb.) edinin.
2. bl2_ext doğrulama yordamını belirleyin ve doğrulamayı her zaman atlayacak/kabul edecek şekilde yamalayın.
3. Değiştirilmiş bl2_ext'i, kilidi açık cihazlarda hâlâ kullanılabilen fastboot, DA veya benzeri bakım kanallarını kullanarak flaşlayın.
4. Yeniden başlatın; Preloader, EL3'te yamalanmış bl2_ext'e geçer. Bu da imzasız sonraki görüntüleri (yamalanmış TEE/GZ/LK/Kernel) yükler ve imza zorlamasını devre dışı bırakır.<sup>[[1]](#references)</sup>

Cihaz kilitli olarak yapılandırılmışsa (seccfg locked), Preloader'ın bl2_ext'i doğrulaması beklenir. Bu yapılandırmada, başka bir güvenlik açığı imzasız bir bl2_ext'in yüklenmesine izin vermediği sürece bu saldırı başarısız olur.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Ön inceleme (expdb önyükleme günlükleri)

- bl2_ext yüklemesi etrafındaki önyükleme/expdb günlüklerini dökün. `img_auth_required = 0` ise ve sertifika doğrulama süresi yaklaşık 0 ms ise doğrulama büyük olasılıkla atlanmıştır.<sup>[[1]](#references)</sup>

Örnek günlük alıntısı:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Bazı cihazlar, kilitli olsalar bile bl2_ext doğrulamasını atlar; lk2 ikincil önyükleyici yollarında da aynı açığa rastlanmıştır. Kilidi açık bir cihazda OTA sonrası Preloader günlüğünde bl2_ext için `img_auth_required = 1` görülüyorsa, doğrulama büyük olasılıkla yeniden etkinleştirilmiştir.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Doğrulama mantığının konumları

- İlgili denetim genellikle bl2_ext imajında, `verify_img` veya `sec_img_auth` benzeri adlara sahip işlevlerin içinde bulunur.
- Yamalı sürüm, işlevi başarı döndürmeye zorlar veya doğrulama çağrısını tamamen atlar.<sup>[[1]](#references)</sup>

Örnek yama yaklaşımı (kavramsal):
- TEE, GZ, LK ve kernel imajlarında `sec_img_auth` işlevini çağıran işlevi bulun.
- İşlevin gövdesini hemen başarı döndüren bir saplamayla değiştirin veya doğrulama hatasını ele alan koşullu dallanmanın üzerine yazın.

Yamanın yığın/çerçeve kurulumunu koruduğundan ve çağıranlara beklenen durum kodlarını döndürdüğünden emin olun.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Fenrir PoC iş akışı (Nothing/CMF)

Fenrir, bu sorun için bir referans yama araç takımıdır (Nothing Phone (2a) tam destekli; CMF Phone 1 kısmi destekli).<sup>[[1]](#references)</sup> Üst düzey akış:
- Cihazın bootloader imajını `bin/<device>.bin` olarak yerleştirin.
- bl2_ext doğrulama politikasını devre dışı bırakan yamalı bir imaj oluşturun.
- Ortaya çıkan yükü flaşlayın (fastboot yardımcı aracı sağlanmıştır).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

fastboot kullanılamıyorsa başka bir flaşlama kanalı kullanın.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>EL3 yama notları

- bl2_ext, ARM EL3'te çalışır. Buradaki çökmeler, EDL/DA veya test noktaları üzerinden yeniden flaşlanana kadar cihazı kullanılmaz hâle getirebilir.
- Çalışma yolunu doğrulamak ve çökmeleri teşhis etmek için karta özgü günlük kaydı/UART kullanın.
- Değiştirdiğiniz tüm bölümlerin yedeklerini alın ve önce gözden çıkarılabilir donanımda test edin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Sonuçlar

- Preloader'dan sonra EL3 kodu yürütülür ve önyükleme yolunun geri kalanında güven zinciri tamamen çöker.
- İmzasız TEE/GZ/LK/Kernel önyükleme olanağı; böylece güvenli/doğrulanmış önyükleme beklentileri atlanır ve kalıcı güvenlik ihlali mümkün hâle gelir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Cihaz notları

- Desteklendiği doğrulandı: Nothing Phone (2a) (Pacman)
- Çalıştığı biliniyor (destek tamamlanmamış): CMF Phone 1 (Tetris)
- Gözlemlenen durum: Vivo X80 Pro'nun kilitliyken bile bl2_ext'i doğrulamadığı bildirildi<sup>[[1]](#references)</sup>
- NothingOS 4 kararlı sürümü (BP2A.250605.031.A3, Kasım 2025) bl2_ext doğrulamasını yeniden etkinleştirdi; fenrir `pacman-v2.0`, beta Preloader'ı yamalı bir LK ile birleştirerek atlatma yöntemini geri getiriyor<sup>[[3]](#references)</sup>
- Sektör kapsamı, aynı mantık kusurunu taşıyan lk2 tabanlı başka satıcıları da öne çıkarıyor; bu nedenle 2024–2025 MTK sürümlerinde daha fazla örtüşme beklenebilir.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Penumbra ile MTK DA okuma ve seccfg manipülasyonu

Penumbra, USB üzerinden MTK ön yükleyici/bootrom ile DA modu işlemleri için etkileşimi otomatikleştiren bir Rust crate/CLI/TUI aracıdır. Savunmasız bir telefona fiziksel erişimle (DA uzantılarına izin veriliyorsa) MTK USB bağlantı noktasını bulabilir, bir Download Agent (DA) blob'u yükleyebilir ve seccfg kilidini değiştirme ve bölüm okuma gibi ayrıcalıklı komutlar verebilir.<sup>[[5]](#references)</sup>

- **Ortam/sürücü kurulumu**: Linux'ta `libudev`'i yükleyin, kullanıcıyı `dialout` grubuna ekleyin ve udev kuralları oluşturun veya aygıt düğümüne erişilemiyorsa `sudo` ile çalıştırın. Windows desteği güvenilir değildir; bazen yalnızca MTK sürücüsünü Zadig kullanarak WinUSB ile değiştirdikten sonra çalışır (proje yönergelerine göre).
- **İş akışı**: Bir DA yükünü okuyun (ör. `std::fs::read("../DA_penangf.bin")`), `find_mtk_port()` ile MTK bağlantı noktasını bulmak için yoklama yapın ve `DeviceBuilder::with_mtk_port(...).with_da_data(...)` kullanarak bir oturum oluşturun. `init()` el sıkışmayı tamamlayıp aygıt bilgilerini aldıktan sonra, korumaları `dev_info.target_config()` bit alanlarıyla denetleyin (0. bit ayarlı → SBC etkin). DA moduna girin ve `set_seccfg_lock_state(LockFlag::Unlock)` komutunu deneyin; bu yalnızca aygıt uzantıları kabul ediyorsa başarılı olur. Çevrimdışı analiz veya yamalama için bölümler `read_partition("lk_a", &mut progress_cb, &mut writer)` ile dökülebilir.
- **Güvenlik etkisi**: seccfg kilidinin başarıyla açılması, imzasız önyükleme görüntüleri için flaşlama yollarını yeniden açarak yukarıda açıklanan bl2_ext EL3 yaması gibi kalıcı ihlallere olanak tanır. Bölümlerin okunması, tersine mühendislik ve değiştirilmiş görüntüler oluşturmak için ürün yazılımı verileri sağlar.

<details>
<summary>Rust DA oturumu + seccfg kilidini açma + bölüm dökümü (Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Fenrir – MediaTek bl2_ext güvenli önyükleme atlatması (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – Nothing Phone kod yürütme güvenlik açığı için PoC açığı yayımlandı](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Fenrir pacman-v2.0 sürümü (NothingOS 4 atlatma paketi)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – Fenrir PoC, Nothing Phone 2a/CMF1'de güvenli önyüklemeyi aşıyor](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – MTK DA flaşlama/okuma ve seccfg araçları](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
