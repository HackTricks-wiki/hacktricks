# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>KIOSK Uygulamalarından Çıkma

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Fiziksel cihazı kontrol edin

| Bileşen      | İşlem                                                              |
| ------------ | ------------------------------------------------------------------ |
| Güç düğmesi  | Cihazı kapatıp yeniden açmak başlangıç ekranını gösterebilir       |
| Güç kablosu  | Güç kısa süreliğine kesildiğinde cihazın yeniden başlayıp başlamadığını kontrol edin |
| USB portları | Daha fazla kısayol kullanmak için fiziksel bir klavye bağlayın     |
| Ethernet     | Ağ taraması veya trafik dinleme, daha fazla istismara olanak sağlayabilir |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>GUI uygulaması içinde yapılabilecek işlemleri kontrol edin

**Yaygın iletişim kutuları**, **dosya kaydetme**, **dosya açma**, yazı tipi veya renk seçme gibi seçeneklerde görünür... Bunların çoğu **Explorer'ın tüm işlevlerini sunar**. Bu, şu seçeneklere erişebiliyorsanız Explorer işlevlerini de kullanabileceğiniz anlamına gelir:

- Kapat/Farklı kapat
- Aç/Birlikte aç
- Yazdır
- Dışa aktar/İçe aktar
- Ara
- Tara

Şunları yapıp yapamadığınızı kontrol etmelisiniz:

- Dosyaları değiştirmek veya yeni dosyalar oluşturmak
- Sembolik bağlantılar oluşturmak
- Kısıtlı alanlara erişmek
- Başka uygulamaları çalıştırmak

### <span class="translation-source-anchor" id="command-execution"></span>Komut Çalıştırma

Belki **bir `Open with` seçeneğini kullanarak** bir tür shell açabilir veya çalıştırabilirsiniz.

#### Windows

Örneğin _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ Komut çalıştırmak (ve beklenmedik işlemler yapmak) için kullanılabilecek diğer ikili dosyaları burada bulabilirsiniz: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Daha fazlası burada: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Yol kısıtlamalarını aşma

- **Ortam değişkenleri**: Belirli yollara işaret eden çok sayıda ortam değişkeni vardır
- **Diğer protokoller**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Sembolik bağlantılar**
- **Kısayollar**: CTRL+N (yeni oturum aç), CTRL+R (Komutları Çalıştır), CTRL+SHIFT+ESC (Görev Yöneticisi), Windows+E (Explorer'ı aç), CTRL-B, CTRL-I (Sık Kullanılanlar), CTRL-H (Geçmiş), CTRL-L, CTRL-O (Dosya/Aç iletişim kutusu), CTRL-P (Yazdır iletişim kutusu), CTRL-S (Farklı Kaydet)
  - Gizli Yönetim menüsü: CTRL-ALT-F8, CTRL-ESC-F9
- **Shell URI'leri**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **UNC yolları**: Paylaşılan klasörlere bağlanmak için kullanılan yollar. Yerel makinenin C$ paylaşımına bağlanmayı denemelisiniz ("\\\127.0.0.1\c$\Windows\System32")
  - **Diğer UNC yolları:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Kısıtlı Masaüstü Ortamlarından Çıkma (Citrix/RDS/VDI)

- **İletişim kutularını geçiş noktası olarak kullanma**: *Aç/Kaydet/Dosyaya yazdır* iletişim kutularını sınırlı bir Explorer gibi kullanın. Dosya adı alanında `*.*` / `*.exe` deneyin, klasörlere sağ tıklayarak **Yeni pencerede aç** seçeneğini kullanın ve gezinme olanaklarını genişletmek için **Özellikler → Dosya konumunu aç** seçeneğini kullanın.<sup>[[1]](#references)</sup>
- **İletişim kutularından çalıştırma yolları oluşturma**: Yeni bir dosya oluşturup adını `.CMD` veya `.BAT` olarak değiştirin ya da `%WINDIR%\System32` konumunu (veya `%WINDIR%\System32\cmd.exe` gibi belirli bir ikili dosyayı) hedefleyen bir kısayol oluşturun.
- **Shell başlatmak için geçiş noktaları**: `cmd.exe` konumuna göz atabiliyorsanız bir komut istemi başlatmak için herhangi bir dosyayı üzerine **sürükleyip bırakmayı** deneyin. Görev Yöneticisi'ne erişilebiliyorsa (`CTRL+SHIFT+ESC`), **Yeni görev çalıştır** seçeneğini kullanın.
- **Görev Zamanlayıcı ile kısıtlamayı aşma**: Etkileşimli shell'ler engellenmiş ancak görev zamanlamaya izin verilmişse `cmd.exe` çalıştıran bir görev oluşturun (GUI üzerinden `taskschd.msc` veya `schtasks.exe`).
- **Zayıf izin listeleri**: Çalıştırma izni **dosya adına/uzantısına** göre veriliyorsa payload'unuzun adını izin verilen bir adla değiştirin. İzin **dizine** göre veriliyorsa payload'u izin verilen bir program klasörüne kopyalayıp orada çalıştırın.
- **Yazılabilir hazırlık yolları bulma**: `%TEMP%` ile başlayın ve Sysinternals AccessChk kullanarak yazılabilir klasörleri listeleyin.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Sonraki adım**: Bir shell elde ederseniz Windows LPE kontrol listesine geçin:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>İkili Dosyalarınızı İndirin

Konsol: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Dosya gezgini: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Kayıt defteri düzenleyicisi: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Tarayıcıdan dosya sistemine erişme

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Klavye Kısayolları

- Yapışkan Tuşlar – SHIFT tuşuna 5 kez basın
- Fare Tuşları – SHIFT+ALT+NUMLOCK
- Yüksek Karşıtlık – SHIFT+ALT+PRINTSCN
- Geçiş Tuşları – NUMLOCK tuşunu 5 saniye basılı tutun
- Filtre Tuşları – Sağ SHIFT tuşunu 12 saniye basılı tutun
- WINDOWS+F1 – Windows Arama
- WINDOWS+D – Masaüstünü Göster
- WINDOWS+E – Windows Gezgini'ni başlat
- WINDOWS+R – Çalıştır
- WINDOWS+U – Erişim Kolaylığı Merkezi
- WINDOWS+F – Ara
- SHIFT+F10 – Bağlam Menüsü
- CTRL+SHIFT+ESC – Görev Yöneticisi
- CTRL+ALT+DEL – Yeni Windows sürümlerinde açılış ekranı
- F1 – Yardım F3 – Ara
- F6 – Adres Çubuğu
- F11 – Internet Explorer'da tam ekranı aç veya kapat
- CTRL+H – Internet Explorer Geçmişi
- CTRL+T – Internet Explorer – Yeni Sekme
- CTRL+N – Internet Explorer – Yeni Sayfa
- CTRL+O – Dosya Aç
- CTRL+S – Kaydet CTRL+N – Yeni RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Kaydırma Hareketleri

- Açık tüm pencereleri görmek, KIOSK uygulamasını simge durumuna küçültmek ve doğrudan işletim sisteminin tamamına erişmek için ekranın solundan sağına kaydırın;
- Eylem Merkezi'ni açmak, KIOSK uygulamasını simge durumuna küçültmek ve doğrudan işletim sisteminin tamamına erişmek için ekranın sağından soluna kaydırın;
- Tam ekran modunda açılmış bir uygulamanın başlık çubuğunu görünür kılmak için üst kenardan içeri doğru kaydırın;
- Tam ekran bir uygulamada görev çubuğunu göstermek için alttan yukarı kaydırın.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Internet Explorer Püf Noktaları

#### <span class="translation-source-anchor" id="image-toolbar"></span>'Görüntü Araç Çubuğu'

Görüntüye tıklandığında sol üst köşesinde beliren bir araç çubuğudur. Kaydetme, Yazdırma, Mailto işlemlerini yapabilir ve Explorer'da "Resimlerim" klasörünü açabilirsiniz. Kiosk'un Internet Explorer kullanıyor olması gerekir.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Shell Protokolü

Explorer görünümü elde etmek için şu URL'leri yazın:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Denetim Masası
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Bilgisayarım
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Ağ Bağlantılarım
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Dosya Uzantılarını Gösterme

Daha fazla bilgi için şu sayfaya bakın: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Tarayıcı püf noktaları

Yedek iKat sürümleri:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

JavaScript kullanarak bir ortak iletişim kutusu oluşturun ve dosya gezginine erişin: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Kaynak: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Hareketler ve düğmeler

- Dört (veya beş) parmakla yukarı kaydırın / Ana Ekran düğmesine iki kez dokunun: Çoklu görev görünümünü açmak ve uygulama değiştirmek için
- Dört veya beş parmakla bir yöne ya da diğerine kaydırın: Sonraki/önceki uygulamaya geçmek için
- Ekranı beş parmakla sıkıştırın / Ana Ekran düğmesine dokunun / Ekranın altından bir parmağınızı hızlıca yukarı kaydırın: Ana Ekran'a erişmek için
- Bir parmağınızı ekranın altından yalnızca 1-2 inç yukarı kaydırın (yavaşça): Dock görünür
- Bir parmağınızı ekranın üstünden aşağı kaydırın: Bildirimlerinizi görüntülemek için
- Bir parmağınızı ekranın sağ üst köşesinden aşağı kaydırın: iPad Pro'nun Denetim Merkezi'ni görmek için
- Bir parmağınızı ekranın solundan 1-2 inç içeri kaydırın: Bugün görünümünü görmek için
- Bir parmağınızı ekranın ortasından sağa veya sola hızla kaydırın: Sonraki/önceki uygulamaya geçmek için
- **iPad +** cihazını kapatmak için sağ üst köşedeki Açma/**Kapama**/Uyku düğmesini basılı tutun ve “**gücü kapat**” sürgüsünü tamamen sağa kaydırın: Gücü kapatmak için
- Sağ üst köşedeki Açma/**Kapama**/Uyku düğmesine ve **iPad'in Ana Ekran düğmesine birkaç saniye boyunca** basın: Cihazı zorla tamamen kapatmak için
- iPad'in sağ üst köşesindeki Açık/**Kapalı**/Uyku düğmesine ve **iPad'in Ana Ekran düğmesine hızlıca** basın: Böylece ekranın sol alt köşesinde belirecek bir ekran görüntüsü alırsınız. Her iki düğmeye de aynı anda çok kısa süreyle basın; birkaç saniye basılı tutarsanız cihaz zorla kapatılır.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Kısayollar

Bir iPad klavyeniz veya USB klavye adaptörünüz olmalıdır. Burada yalnızca uygulamadan çıkmanıza yardımcı olabilecek kısayollar gösterilecektir.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Tuş | Ad           |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Sol Ok       |
| →   | Sağ Ok       |
| ↑   | Yukarı Ok    |
| ↓   | Aşağı Ok     |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Sistem kısayolları

Bu kısayollar, iPad'in kullanımına bağlı olarak görüntü ve ses ayarları içindir.

| Kısayol  | İşlem                                                                          |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Ekranı karart                                                                  |
| F2       | Ekran parlaklığını artır                                                        |
| F7       | Bir önceki şarkıya dön                                                         |
| F8       | Oynat/duraklat                                                                 |
| F9       | Sonraki şarkıya geç                                                            |
| F10      | Sesi kapat                                                                     |
| F11      | Ses düzeyini azalt                                                              |
| F12      | Ses düzeyini artır                                                              |
| ⌘ Space  | Kullanılabilir dillerin listesini göster; birini seçmek için boşluk tuşuna tekrar bas. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>iPad'de gezinme

| Kısayol                                            | İşlem                                                   |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Ana Ekran'a git                                         |
| ⌘⇧H (Command-Shift-H)                              | Ana Ekran'a git                                         |
| ⌘ (Space)                                          | Spotlight'ı aç                                          |
| ⌘⇥ (Command-Tab)                                   | Son kullanılan on uygulamayı listele                    |
| ⌘\~                                                | Son uygulamaya git                                      |
| ⌘⇧3 (Command-Shift-3)                              | Ekran görüntüsü al (kaydetmek veya üzerinde işlem yapmak için sol altta belirir) |
| ⌘⇧4                                                | Ekran görüntüsü al ve düzenleyicide aç                  |
| ⌘ tuşunu basılı tutun                              | Uygulama için kullanılabilir kısayolların listesi       |
| ⌘⌥D (Command-Option/Alt-D)                         | Dock'u aç                                               |
| ^⌥H (Control-Option-H)                             | Ana Ekran düğmesi                                       |
| ^⌥H H (Control-Option-H-H)                         | Çoklu görev çubuğunu göster                             |
| ^⌥I (Control-Option-i)                             | Öğe seçici                                              |
| Escape                                             | Geri düğmesi                                            |
| → (Sağ ok)                                         | Sonraki öğe                                             |
| ← (Sol ok)                                         | Önceki öğe                                              |
| ↑↓ (Yukarı ok, Aşağı ok)                           | Seçili öğeye aynı anda dokun                            |
| ⌥ ↓ (Option-Aşağı ok)                              | Aşağı kaydır                                            |
| ⌥↑ (Option-Yukarı ok)                              | Yukarı kaydır                                           |
| ⌥← veya ⌥→ (Option-Sol ok veya Option-Sağ ok)      | Sola veya sağa kaydır                                   |
| ^⌥S (Control-Option-S)                             | VoiceOver konuşmasını aç veya kapat                     |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Önceki uygulamaya geç                                   |
| ⌘⇥ (Command-Tab)                                   | İlk uygulamaya geri dön                                 |
| ←+→, ardından Option + ← veya Option+→            | Dock'ta gezin                                           |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Safari kısayolları

| Kısayol                 | İşlem                                            |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Konum'u aç                                       |
| ⌘T                      | Yeni bir sekme aç                                |
| ⌘W                      | Geçerli sekmeyi kapat                            |
| ⌘R                      | Geçerli sekmeyi yenile                           |
| ⌘.                      | Geçerli sekmenin yüklenmesini durdur             |
| ^⇥                      | Sonraki sekmeye geç                              |
| ^⇧⇥ (Control-Shift-Tab) | Önceki sekmeye geç                               |
| ⌘L                      | Değiştirmek için metin girişi/URL alanını seç    |
| ⌘⇧T (Command-Shift-T)   | Son kapatılan sekmeyi aç (birkaç kez kullanılabilir) |
| ⌘\[                     | Tarama geçmişinde bir sayfa geri git             |
| ⌘]                      | Tarama geçmişinde bir sayfa ileri git            |
| ⌘⇧R                     | Okuyucu Modu'nu etkinleştir                      |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Mail kısayolları

| Kısayol                    | İşlem                          |
| -------------------------- | ------------------------------ |
| ⌘L                         | Konum'u aç                     |
| ⌘T                         | Yeni bir sekme aç              |
| ⌘W                         | Geçerli sekmeyi kapat          |
| ⌘R                         | Geçerli sekmeyi yenile         |
| ⌘.                         | Geçerli sekmenin yüklenmesini durdur |
| ⌘⌥F (Command-Option/Alt-F) | Posta kutunuzda ara            |

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Citrix ve Diğer Kısıtlı Masaüstü Ortamlarından Çıkma](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Bana bir tarayıcı verin, size bir shell vereyim](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [Bilmeniz gereken, yalnızca iPad'e özgü 6 hareket](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [iPad kısayolları rehberi](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [En İyi iPad Klavye Kısayolları](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [iPad Klavye Kısayolları](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Windows Gezgini'nde Dosya Uzantılarını Gösterme](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
