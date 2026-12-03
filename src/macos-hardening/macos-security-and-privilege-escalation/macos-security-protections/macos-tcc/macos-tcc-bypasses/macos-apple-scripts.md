# <span class="translation-source-anchor" id="macos-apple-scripts"></span>macOS AppleScript'leri

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>AppleScript'ler

AppleScript, betiklenebilir uygulamalara Apple Events gönderebilen bir otomasyon dilidir. Gerekli izinler verildiğinde kötü amaçlı yazılımlar, betiklenebilir bir tarayıcı sekmesine JavaScript enjekte edebilir veya bir izin iletişim kutusuna tıklamak için System Events/Accessibility'yi kullanabilir. Apple Events ve Accessibility farklı TCC hizmetleridir ve genellikle her biri için kullanıcı onayı gerekir.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

`abbeycode/AppleScripts` deposunda otomasyon örnekleri bulunur.<sup>[[7]](#references)</sup>\
AppleScript'leri kullanan kötü amaçlı yazılımlar hakkında daha fazla bilgiyi [**burada**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/) bulabilirsiniz.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Otomasyon / TCC incelikleri

Apple Events onayları **yönlüdür**: istem, bir **kaynak işlem -> hedef işlem** çifti içindir. Kullanıcı **İzin Ver**'e tıkladığında, aynı kaynaktan aynı hedefe yapılan sonraki istekler, kayıt sıfırlanana kadar izinli olur. Test sırasında, izni daha sonra başka bir açılır pencere olmadan yeniden kullanmak için `Terminal -> Finder` veya `Terminal -> System Events` için bir kez izin vermek yeterlidir.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Bu, **hedef** **Finder** olduğunda özellikle önemlidir; çünkü Finder, FDA kullanıcı arayüzünde görünmese bile her zaman **Tam Disk Erişimi** iznine sahiptir. Bu nedenle, Finder üzerinde Otomasyon izni zaten bulunan herhangi bir ana makine, TCC tarafından korunan dosyalara erişmek için AppleScript/JXA vekili olarak kullanılabilir.<sup>[[1]](#references)</sup> Genel Finder ve System Events yükleri zaten [ana TCC sayfasında](../README.md) ve [Apple Events sayfasında](../macos-apple-events.md) belgelenmiştir.

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Modern saldırı teknikleri

`/usr/bin/osascript` yalnızca en görünür giriş noktasıdır. AppleScript ve JXA, **`NSAppleScript`** / **`OSAScript`** aracılığıyla **Mach-O ikili dosyalarından** da çalıştırılabilir; bu, hem tespit edilmekten kaçınmak hem de ilgi çekici TCC izinlerine zaten sahip bir ana makinenin içinde çalışmak açısından kullanışlıdır.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Apple Events'i doğrudan gönderen özel bir yardımcı araç oluşturuyorsanız, ona **gerçek bir uygulama kimliği** vermek testleri ve operasyonları çok daha güvenilir hâle getirir. Uygulamada bu; `CFBundleIdentifier` ve `NSAppleEventsUsageDescription` içeren bir `Info.plist` yerleştirmek, ikili dosyayı imzalamak ve `com.apple.security.automation.apple-events` yetkisini vermek anlamına gelir. Aksi takdirde Apple Events istemi sıklıkla **üst ana makineye** (örneğin `Terminal`) atfedilir ya da `NSAppleScript` yürütmesi anlaşılması güç `-1750` / `errOSASystemError` hatalarıyla başarısız olur.<sup>[[2]](#references)</sup>

AppleScript'ler derlenmiş biçimde kaydedilebilir ve genellikle `osadecompile` ile kaynak koda dönüştürülebilir.

Ancak bu betikler, "Export..." seçeneğiyle **"Salt okunur" olarak dışa aktarılabilir** :

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

Bu durumda `osadecompile` normal kaynak kodu kurtarmayı reddeder; ancak bayt kodu ve Apple Event terminolojisi yine de analiz edilebilir.

SentinelOne'ın yalnızca çalıştırılabilir betiklere ilişkin araştırması, bu kısıtlamaya rağmen yapının nasıl kurtarılabileceğini açıklar. `applescript-disassembler` ve `aevt_decompile`, derlenmiş betiği ve Apple Event verilerini incelemeye yardımcı olur.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [macOS TCC Kullanıcı Gizliliği Korumalarının Yanlışlıkla ve Bilinçli Olarak Aşılması](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [macOS CLI Araçlarında AppleScript'i Çalıştırmak: Belgelenmemiş Kısımlar](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Saldırganlar macOS'a Saldırmak için AppleScript'i Nasıl Kullanıyor?](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Kötü Amaçlı Yalnızca Çalıştırılabilir AppleScript'leri Tersine Mühendislik Etme Maceraları](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/AppleScripts örnekleri](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
