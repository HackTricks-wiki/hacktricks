# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Tersine Mühendislik Araçları ve Temel Yöntemler

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>ImGui Tabanlı Tersine Mühendislik Araçları

Software:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>WinDbg kullanıcı modu otomasyonu

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Office belge makrolarının analizi

Şüpheli Office belgelerinde [VBA makro gereksiz kodlarını ve gizli UserForm denetimlerini](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms) inceleyin.

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Windows istisna güdümlü denetim akışı

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Windows çekirdek hata ayıklaması

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Wasm ayrıştırıcısı / Wat derleyicisi

Online:

- Wasm'den (ikili) wat'a (okunabilir metin) **ayrıştırmak** için [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) kullanın
- Wat'tan wasm'a **derlemek** için [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) kullanın
- Ayrıştırma için [web-wasmdec](https://wwwg.github.io/web-wasmdec/)'i de deneyebilirsiniz.

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Node.js / V8 önbelleğe alınmış bayt kodu

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Sanallaştırılmış yükler ve özel sanal makineler

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>.NET ayrıştırıcısı

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek, **kitaplıklar** (.dll), **Windows meta veri dosyaları** (.winmd) ve **çalıştırılabilir dosyalar** (.exe) dâhil olmak üzere çeşitli biçimleri **ayrıştırıp inceler**. Bir derleme ayrıştırıldıktan sonra Visual Studio projesi (.csproj) olarak kaydedilebilir.

Buradaki avantajı, kaybolmuş kaynak kodunun eski bir derlemeden geri yüklenmesi gerektiğinde bu işlemin zaman kazandırmasıdır. Ayrıca dotPeek, ayrıştırılan kodda kullanışlı gezinme olanağı sunarak onu **Xamarin algoritma analizi** için ideal araçlardan biri hâline getirir.

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Kapsamlı bir eklenti modeli ve aracı tam ihtiyaçlarınıza uyarlayan bir API sayesinde .NET Reflector zamandan tasarruf sağlar ve geliştirmeyi kolaylaştırır. Bu aracın sunduğu çok sayıda tersine mühendislik hizmetine göz atalım:

- Bir kitaplık veya bileşen içindeki veri akışını anlamanızı sağlar
- .NET dillerinin ve çerçevelerinin uygulama biçimi ve kullanımı hakkında bilgi verir
- Kullanılan API ve teknolojilerden daha fazla yararlanmak için belgelenmemiş ve dışarıya açılmamış işlevleri bulur.
- Bağımlılıkları ve farklı derlemeleri bulur
- Kodunuzdaki, üçüncü taraf bileşenlerdeki ve kitaplıklardaki hataların tam konumunu belirler.
- Üzerinde çalıştığınız tüm .NET kodlarının kaynak kodunda hata ayıklamanızı sağlar.

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) ve [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Visual Studio Code için ILSpy eklentisi](https://github.com/icsharpcode/ilspy-vscode): Herhangi bir işletim sisteminde kullanabilirsiniz (doğrudan VSCode'dan yükleyebilirsiniz; git'i indirmeniz gerekmez. **Extensions** 'a tıklayın ve **ILSpy'ı arayın**).\
Yeniden **derlemeyi çözmeniz**, **değişiklik yapmanız** ve **yeniden derlemeniz** gerekiyorsa [**dnSpy**](https://github.com/dnSpy/dnSpy/releases)'ı veya aktif olarak sürdürülen bir çatallanmasını kullanabilirsiniz; [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (Bir işlevin içindeki bir şeyi değiştirmek için **Sağ tıklayın -> Yöntemi değiştir** .)

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>REA ile çalıştırma gerektirmeyen yönetilen inceleme

**REA** , derlemeyi yüklemeden PE/CLI meta verilerini ve CIL'i inceleyebilir. Önce yapıtın kimliğiyle başlayın, ardından üyeleri ve bildirilen yerel kod sınırlarını inceleyin; bu, bir derleyici çözümleyici kullanmadan veya programı çalıştırmadan önce şüpheli çağrıları gözden geçirirken işe yarar.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Sürümler arasındaki farkları karşılaştırmak için `compare_managed_members`, meta veri belirteçlerini derlemeler arasında sabit kabul etmek yerine ham CIL/imza kimliğini ve çözümlenmiş talimat parmak izlerini kullanır. P/Invoke bildirimi, yerel kodun çalıştırıldığının kanıtı değildir; `verify_managed_native_boundaries`, bu sınırı denetlemek için eşleşen yerel dışa aktarma veya işlev kanıtı gerektirir. Yapıt özetini, MVID'yi ve çözümlenmemiş eşlemeleri sonuçla birlikte saklayın.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>DNSpy günlüğü

**DNSpy'ın bazı bilgileri bir dosyaya kaydetmesini** sağlamak için şu kod parçacığını kullanabilirsiniz:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>DNSpy ile hata ayıklama

DNSpy kullanarak kodda hata ayıklamak için şunları yapmanız gerekir:

Önce **hata ayıklamayla** ilgili **derleme özniteliklerini** değiştirin:

![DNSpy günlüğü - DNSpy ile hata ayıklama: Önce hata ayıklamayla ilgili derleme özniteliklerini değiştirin](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Ardından **derle**'ye tıklayın:

![DNSpy günlüğü - DNSpy ile hata ayıklama: Ardından derle'ye tıklayın](<../../images/image (314) (1).png>)

Ardından yeni dosyayı _**File >> Save module...**_ aracılığıyla kaydedin:

![DNSpy günlüğü - DNSpy ile hata ayıklama: Ardından yeni dosyayı File Save module aracılığıyla kaydedin](<../../images/image (602).png>)

Bu gereklidir; çünkü bunu yapmazsanız **çalışma zamanında** koda çeşitli **optimizasyonlar** uygulanır ve hata ayıklarken bir **kesme noktasına hiçbir zaman ulaşılamayabilir** veya bazı **değişkenler mevcut olmayabilir**.

Ardından, .NET uygulamanız **IIS** tarafından **çalıştırılıyorsa** , uygulamayı şu komutla **yeniden başlatabilirsiniz** :

```
iisreset /noforce
```

Ardından hata ayıklamayı başlatmak için açık tüm dosyaları kapatmalı ve **Debug sekmesinden** **Attach to Process...**'i seçmelisiniz:

![DNSpy Günlüğü - DNSpy Hata Ayıklama: Ardından hata ayıklamayı başlatmak için açılmış tüm dosyaları kapatmalı ve Hata Ayıklama sekmesinde İşleme Ekle'yi seçmelisiniz](<../../images/image (318).png>)

Ardından **w3wp.exe** 'yi **IIS sunucusuna** bağlanmak için seçin ve **ekle**'ye tıklayın:

![DNSpy Günlüğü - DNSpy Hata Ayıklama: Ardından w3wp.exe'yi IIS sunucusuna bağlanmak için seçin ve ekle'ye tıklayın](<../../images/image (113).png>)

Artık işlemde hata ayıklama yaptığımıza göre, onu durdurup tüm modülleri yükleme zamanı. Önce _Hata Ayıklama >> Tümünü Durdur_ 'a, ardından _**Hata Ayıklama >> Pencereler >> Modüller**_'e tıklayın:

![DNSpy Günlüğü - DNSpy Hata Ayıklama: Artık işlemde hata ayıklama yaptığımıza göre, onu durdurup tüm modülleri yükleme zamanı. Önce Hata Ayıklama Tümünü Durdur'a, ardından Hata Ayıklama Pencereler Modüller'e tıklayın](<../../images/image (132).png>)

![DNSpy Günlüğü - DNSpy Hata Ayıklama: Artık işlemde hata ayıklama yaptığımıza göre, onu durdurup tüm modülleri yükleme zamanı. Önce Hata Ayıklama Tümünü Durdur'a, ardından Hata Ayıklama Pencereler Modüller'e tıklayın](<../../images/image (834).png>)

**Modüller** bölümünde herhangi bir modüle tıklayın ve **Tüm Modülleri Aç**'ı seçin:

![DNSpy Günlüğü - DNSpy Hata Ayıklama: Modüller bölümünde herhangi bir modüle tıklayın ve Tüm Modülleri Aç'ı seçin](<../../images/image (922).png>)

**Derleme Gezgini** 'nde herhangi bir modüle sağ tıklayın ve **Derlemeleri Sırala**'ya tıklayın:

![DNSpy Günlüğü - DNSpy Hata Ayıklama: Derleme Gezgini'nde herhangi bir modüle sağ tıklayın ve Derlemeleri Sırala'ya tıklayın](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Java kaynak koda dönüştürücü

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>DLL'lerde hata ayıklama

### <span class="translation-source-anchor" id="using-ida"></span>IDA kullanımı

- **rundll32'yi yükleyin** (64 bit için C:\Windows\System32\rundll32.exe, 32 bit için C:\Windows\SysWOW64\rundll32.exe)
- **Windbg** hata ayıklayıcısını seçin
- "**Kütüphane yüklenirken/kaldırılırken askıya al**" seçeneğini seçin

![DLL'lerde Hata Ayıklama - IDA Kullanımı: "Kütüphane yüklenirken/kaldırılırken askıya al" seçeneğini seçin](<../../images/image (868).png>)

- Yürütmenin **parametrelerini** , **DLL'nin yolunu** ve çağırmak istediğiniz işlevi belirterek yapılandırın:

![DLL'lerde Hata Ayıklama - IDA Kullanımı: DLL'nin yolunu ve çağırmak istediğiniz işlevi belirterek yürütme parametrelerini yapılandırın](<../../images/image (704).png>)

Ardından, hata ayıklamayı başlattığınızda **her DLL yüklendiğinde yürütme durdurulur**; rundll32 DLL'nizi yüklediğinde de yürütme durdurulur.

Bu yöntem modül yükleme olaylarında durur; ancak yüklenen DLL'nin giriş noktasına ulaşmak, aşağıdaki x64dbg iş akışına kıyasla daha dolaylıdır.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>x64dbg/x32dbg kullanımı

- **rundll32'yi yükleyin** (64 bit için C:\Windows\System32\rundll32.exe, 32 bit için C:\Windows\SysWOW64\rundll32.exe)
- **Komut Satırını Değiştir** seçeneğini seçin ( _Dosya --> Komut Satırını Değiştir_ ) ve DLL'nin yolunu ve çağırmak istediğiniz işlevi belirtin; örneğin: "C:\Windows\SysWOW64\rundll32.exe" "Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll",DLLMain
- _Seçenekler --> Ayarlar_ bölümünü değiştirin ve "**DLL Girişi**" seçeneğini belirleyin.
- Ardından **yürütmeyi başlatın**; hata ayıklayıcı her DLL ana işlevinde duracak ve bir noktada **DLL'nizin giriş noktasında duracaktır**. Buradan, kesme noktası koymak istediğiniz yerleri aramanız yeterlidir.

win64dbg'de yürütme herhangi bir nedenle durduğunda, **win64dbg penceresinin üst kısmına** bakarak **hangi kodda olduğunuzu** görebileceğinizi unutmayın:

![IDA'yı Kullanma - x64dbg/x32dbg'yi Kullanma: win64dbg'de yürütme herhangi bir nedenle durduğunda, win64dbg penceresinin üst kısmına bakarak hangi kodda olduğunuzu görebileceğinizi unutmayın](<../../images/image (842).png>)

Bu gösterge, yürütmenin hata ayıklamak istediğiniz DLL'nin içinde durduğunu doğrular.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>GUI Uygulamaları / Video Oyunları

[**Cheat Engine**](https://www.cheatengine.org/downloads.php), çalışan bir oyunun belleğinde önemli değerlerin nerede saklandığını bulmak ve bunları değiştirmek için kullanışlı bir programdır. Daha fazla bilgi:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE), oyunlara odaklanan GNU Hata Ayıklayıcı (GDB) için bir ön uç/tersine mühendislik aracıdır. Ancak tersine mühendislikle ilgili her türlü işte kullanılabilir.

[**Decompiler Explorer**](https://dogbolt.org/), çeşitli ayrıştırıcılara yönelik web tabanlı bir ön uçtur. Bu web hizmeti, küçük çalıştırılabilir dosyalarda farklı ayrıştırıcıların çıktılarını karşılaştırmanıza olanak tanır.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Godot PCK şifre çözme ve proje kurtarma

Dağıtılmış bir Godot oyunu için PCK dosyasını bağımsız bir `.pck` dosyasında, eklenmiş veya gömülü bir çalıştırılabilir dosya paketinde ya da bir APK'nın `assets` dizininde bulun. [gore](https://github.com/figurophobia/gore) paketi inceleyip çıkarabilir, tam betik ve kaynakların yeniden oluşturulması için GDRE Tools gerekir (`gore setup` bunu yükler veya `--gdre` kullanın). Bu iş akışında araç, Godot 4.x PCK biçimlerinin v2–v4 sürümlerini destekler; v1 başlıklarını algılayabilir ancak v1 için sağlanan bir anahtar gerekir.<sup>[[25]](#references)</sup>

Otomatik anahtar kurtarma için şifrelenmiş bir dosya tablosu gerekir; yalnızca dosya içerikleri şifrelenmişse bunun yerine bilinen bir anahtar sağlayın. Kurtarma işleminin başarısız olması, paketin şifrelenmemiş olduğunu göstermez.<sup>[[28]](#references)</sup>

Anahtar arama, AES-256 anahtar uzayına yönelik bir saldırı **değildir** . Şifrelenmiş bir dosya tablosu, düz metninin MD5 özetini, düz metin uzunluğunu, IV ve AES-256-CFB şifreli metnini açığa çıkarır.<sup>[[27]](#references)</sup> `gore`, oyun çalıştırılabilir dosyasının veya yakındaki dosyaların 32 baytlık bölümlerini olası anahtarlar olarak dener. Olası şifresi çözülmüş yol uzunluğuna ve önekine göre adayları filtreler, ardından tablonun tamamının şifresini çözüp MD5 özetini kontrol ederek ikili taramada bulunan eşleşmeleri doğrular.<sup>[[26]](#references)[[28]](#references)</sup> Önce PE/ELF'nin başlatılmış veri bölümlerini arar ve sonuç alınamazsa dosyanın tamamını tarar; `--scan` diğer aday dosyaları da taramaya ekler.<sup>[[28]](#references)</sup>

Gömülü bir anahtar bulunamazsa yerleşik küçük bir parola listesi denenir; `--wordlist` başka adaylar sağlar. Her parola, motorun paroladan türetilen anahtar gösterimi, sıfırlarla doldurulmuş düz bir değer veya 64 onaltılık karakterden oluşan bir anahtar olarak denenir. İkili tarama eşleşmelerinin aksine, sözcük listesi eşleşmeleri bu uygulamada yalnızca yol yapısı filtresini geçer. Paketi açıp çıkarılan varlıkları doğrulayarak bunları teyit edin.<sup>[[26]](#references)[[28]](#references)</sup>

Oyun dosyası yerel olarak hazırsa analiz için gereken aşamayı seçin. `recover`, açılabilir bir projeyi yeniden oluşturmak için GDRE'yi çağırırken `extract` yalnızca ham dosyaları çıkarır. `key`, başka bir araçta kullanılmak üzere olası bir anahtarı yazdırır.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>REA ile kanıta dayalı yerel inceleme

**REA** , Hopper, Ghidra ve IDA analizlerini CLI ve MCP üzerinden sunar. Node.js 22.x (en az 22.19), 24.x (en az 24.11) veya 26+ ile npm gerektirir. Önce mevcut bir yerel sağlayıcıyı yapılandırın; `rea providers --json` komutunu kontrol edin ve hedefi destekleyen birden fazla sağlayıcı varsa açıkça bir sağlayıcı seçin. Aşağıda `0x1000` yerine envanterde gözlemlediğiniz bir işlev adını veya adresini kullanın.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Bir özellik dizgesinden veya sembolden başlayın, başvuruları ve çağıranları izleyin; ardından `rea decompile` ile seçilen işlev dosyasını ve sözde kodunu inceleyin. REA, bir hata sonrasında sağlayıcıyı sessizce değiştirmek yerine oturumu seçilen sağlayıcıya bağlar. Tekrarlanabilir sorgular için `--snapshot PATH` yalnızca eşleşen yapıt baytlarını, sağlayıcıyı, ayarları, işlemi ve parametreleri yeniden kullanır; anlık görüntü yerel bir önbellektir, kaydedilmiş bir sağlayıcı veritabanı değildir. Döndürülen Kanıtı ve açıkça belirtilen bilinmeyenleri koruyun; çıkarımla belirlenen yolları veya ayrıştırıcı metnini özgün kaynak kodu olarak değerlendirmeyin.<sup>[[16]](#references)[[18]](#references)</sup>

Yerel eklentilere giden JavaScript/Electron giriş noktaları için [Electron Masaüstü Uygulamaları](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea) bölümüne bakın.

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Yerel TCP köprüsüyle betiklenmiş IDA ve Ghidra analizi

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge), **zaten açık olan** bir IDA veritabanının veya Ghidra CodeBrowser programının içinde çalışır ve ayrı bir betiğin bu analiz veritabanını sorgulayıp değiştirmesini sağlar. IDA'nın Python CLI'ından (`ID_Server.py`) `import ID_Server` dosyasını veya Ghidra'nın Script Manager'ından `Ghidra_Server.py` dosyasını çalıştırın. IDA, `127.0.0.1` adresine `5073` numaralı bağlantı noktasından başlayarak bağlanır ve daha yüksek numaralı bağlantı noktalarını tarar. Mevcut Ghidra betiği `5093` numaralı bağlantı noktasından başlar ve `5102` dahil on bağlantı noktasını dener; Java soketi yalnızca döngüsel arabirimine değil, joker adrese bağlanır. Bağlanmadan önce örneğin yazdırdığı bağlantı noktasını kontrol edin. Başsız bir analiz aracından farklı olarak bu köprü, GUI örneğinde o anda açık olan program üzerinde çalışır.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

**Her bağlantıda satır sonlandırma karakteriyle biten tek bir komut** gönderin ve satır sonlandırma karakteriyle biten yanıtı okuyun. Sonuç genellikle JSON biçimindedir. Örneğin, bir giriş yolu için ilgili içe aktarılmış API'yi bulduktan sonra `IMPORTXREF` onun çağrı noktalarını bulur; ardından `DECOMP_XREF`, seçilen bir adresin çağıranlarını toplu olarak ayrıştırır. `FUNC` bir işlevi inceler, `PCODE` ise ayrıştırıcının ara gösterimini döndürür. Farklı bir taban adresine yeniden yerleştirilmiş bir ikiliden kopyaladığınız adresi değil, etkin veritabanındaki adresi kullanın. Aşağıdaki örnek IDA'nın varsayılan bağlantı noktasını kullanır; Ghidra için betiğin yazdırdığı bağlantı noktasını kullanın.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

Aynı kanal **analiz veritabanını değiştirebilir**: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` ve `PATCH`; adları, türleri, yapı tanımlarını, işlev sınırlarını veya saklanan baytları değiştirir. `PATCH`, veritabanında yapılan bir düzenlemedir; canlı süreçte yama uygulandığının **kanıtı değildir** . Her iki dinleyici için de kimlik doğrulama belgelenmemiştir. IDA yalnızca döngüsel arabirimde dinler, ancak Ghidra'ya ağ arabirimleri üzerinden erişilebilir; Ghidra'yı kullanırken dinleyiciye erişimi kısıtlayın. `QUIT` her iki dinleyiciyi de durdurur, IDA ayrıca `ida_bridge_stop()` işlevini de sunar.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM ve MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Shellcode’lar

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>blobrunner ile bir shellcode’da hata ayıklama

[**BlobRunner**](https://github.com/OALabs/BlobRunner), **shellcode**'u belleğe ayırır, **bellek adresini** yazdırır ve yürütmeyi duraklatır.\
IDA veya x64dbg gibi bir hata ayıklayıcı bağlayın, yazdırılan adrese kesme noktası koyun ve shellcode’da hata ayıklamak için yürütmeye devam edin.

GitHub'daki releases sayfasında derlenmiş sürümleri içeren ZIP dosyaları bulunur: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Blobrunner'ın biraz değiştirilmiş bir sürümünü aşağıdaki bağlantıda bulabilirsiniz. Derlemek için **Visual Studio Code'da bir C/C++ projesi oluşturun, kodu kopyalayıp yapıştırın ve derleyin**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>jmp2it ile bir shellcode’da hata ayıklama

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4), BlobRunner'a benzer. Shellcode'u belleğe ayırır ve sonsuz bir döngüye girer. Hata ayıklayıcıyı bağlayın, **2–5 saniye** boyunca devam ettirin, bu döngünün içinde duraklatın ve yürütmeyi belleğe ayrılan shellcode'a aktaran sonraki çağrıya adım adım ilerleyin.

![Hata ayıklayıcı, jmp2it'in sonsuz döngüsünde, belleğe ayrılan shellcode'a yapılan çağrının hemen öncesinde duraklatılmış](<../../images/image (509).png>)

[jmp2it'in derlenmiş sürümünü releases sayfasından](https://github.com/adamkramer/jmp2it/releases/) indirebilirsiniz.

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Cutter kullanarak shellcode’da hata ayıklama

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0), radare'ın grafik arayüzüdür. Cutter'ı kullanarak shellcode'u emüle edebilir ve dinamik olarak inceleyebilirsiniz.

Cutter'ın "Dosya Aç" ve "Shellcode Aç" seçenekleri sunduğunu unutmayın. Benim durumumda shellcode'u dosya olarak açtığımda doğru şekilde derlemesini çıkardı, ancak shellcode olarak açtığımda bunu yapmadı:

![Aynı baytlar dosya veya shellcode olarak açıldığında Cutter'ın farklı analiz sonuçları göstermesi](<../../images/image (562).png>)

Emülasyonu istediğiniz konumda başlatmak için oraya bir bp koyun; görünüşe göre Cutter emülasyonu otomatik olarak o noktadan başlatacaktır:

![Cutter emülasyonunu başlatmadan önce istenen shellcode giriş noktasına kesme noktası koyma](<../../images/image (589).png>)

![Cutter emülatörü, seçilen shellcode kesme noktasında duraklatılmış](<../../images/image (387).png>)

Örneğin yığını bir hex dökümünde görebilirsiniz:

![Emüle edilen shellcode yığınının Cutter'ın hex dökümünde görüntülenmesi](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Shellcode'un gizlemesini kaldırma ve yürütülen işlevleri bulma

[**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152)'yi denemelisiniz.\
Shellcode'un **hangi işlevleri** kullandığı ve bellekte kendi kendini **çözüp çözmediği** gibi bilgileri verir.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg ayrıca istediğiniz seçenekleri belirleyip shellcode'u çalıştırabileceğiniz grafiksel bir başlatıcı da sunar.

![Shellcode öykünme ve izleme seçeneklerini belirlemek için scDbg grafiksel başlatıcısı](<../../images/image (258).png>)

**Dump Oluştur** seçeneği, shellcode bellekte dinamik olarak değiştirilirse son hâlini döker (çözümlenmiş shellcode'u indirmek için kullanışlıdır). **başlangıç ofseti** , shellcode'u belirli bir ofsetten başlatmak için kullanışlı olabilir. **Shell'i Hata Ayıkla** seçeneği, scDbg terminalini kullanarak shellcode'da hata ayıklamak için kullanışlıdır (ancak bu amaçla daha önce açıklanan seçeneklerden herhangi birini daha iyi buluyorum; çünkü Ida veya x64dbg kullanabilirsiniz).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>CyberChef ile disassembly

Shellcode dosyanızı girdi olarak yükleyin ve derlemesini çözmek için şu tarifi kullanın: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>MBA gizlemesini çözme

**Karışık Boole-Aritmetik (MBA)** gizlemesi, `x + y` gibi basit ifadeleri aritmetik (`+`, `-`, `*`) ve bitsel işleçleri (`&`, `|`, `^`, `~`, kaydırmalar) bir araya getiren formüllerin arkasına gizler. Önemli nokta, bu özdeşliklerin genellikle yalnızca **sabit genişlikli modüler aritmetik** altında doğru olmasıdır; bu nedenle elde oluşumu ve taşmalar önemlidir:

```c
(x ^ y) + 2 * (x & y) == x + y
```

Bu tür ifadeleri genel amaçlı cebir araçlarıyla basitleştirirseniz, bit genişliği semantiği göz ardı edildiğinden kolayca yanlış bir sonuç elde edebilirsiniz.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Uygulamalı iş akışı

1. Yükseltilmiş kodun/IR'nin derleyici çıktısındaki **orijinal bit genişliğini koruyun** (`8/16/32/64` bit).
2. Basitleştirmeye çalışmadan önce **ifadeyi sınıflandırın** :
   - **Doğrusal**: bitsel atomların ağırlıklı toplamları
   - **Yarı doğrusal**: `x & 0xFF` gibi sabit maskelerle birlikte doğrusal ifadeler
   - **Polinom**: çarpımlar içerir
   - **Karışık**: çarpımlar ve bitsel mantık iç içe geçmiştir; genellikle alt ifadeler tekrarlanır
3. **Her yeniden yazma adayını** rastgele testlerle veya bir SMT kanıtıyla doğrulayın. Eşdeğerlik kanıtlanamıyorsa tahminde bulunmak yerine özgün ifadeyi koruyun.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Dar kapsamlı bir yürütme dilimiyle düzleştirilmiş kontrol akışını aşma

Kontrol akış grafiğinin tamamını yeniden oluşturmak çoğu zaman gereksizdir. Kontrol akışı düzleştirme, opak yüklemler, büyük dağıtıcılar veya MBA ağırlıklı kod söz konusu olduğunda, şifrelenmiş blob'lara ve çıktı arabelleklerine yapılan başvuruları izleyerek bunları dönüştüren en küçük yordamı bulun. Ardından yalnızca bu veri akışı dilimini yeniden üretin veya bağımsız olarak yürütün; ilgili durum doğrudan başlatılabiliyorsa dağıtıcı gerekli çözümün bir parçası değildir.<sup>[[7]](#references)</sup>

Uygulanabilir bir iş akışı şöyledir:<sup>[[7]](#references)</sup>

1. Çalıştırılabilir ve veri bölümlerini, yeniden konumlandırmaları ve çapraz başvuruları envanterleyin. Bayt sırasını ve öğe genişliğini koruyarak `.rodata` içindeki aday tabloları dökün.
2. Düz metne veya çıktı arabelleğine yazan son yordamı belirleyin. Girdilerini, başvurduğu tabloları, içe aktarılan çağrıları ve gereken genel durumu kaydedin.
3. Yalnızca bu işlemleri sabit genişlikli bir Python modeline aktarın. Bu kesit hâlâ çok fazla duruma bağlıysa tüm programı taklit etmek yerine yordamı Unicorn, QEMU veya bir hata ayıklayıcı altında çalıştırın ve ilgisiz içe aktarımlara kanca ekleyin.
4. Çıkarıcının çıktısını gerçekten sağlanan ikili dosyadan ürettiğini doğrulayın: sessiz geri dönüşleri kaldırın, gömülü yanıtları arayın ve değiştirilmiş dizeler, anahtarlar, tanımlayıcılar, yerleşimler ve karmaşıklaştırma tohumları içeren, daha önce görülmemiş derlemelerde çalıştırın.

İlk geçişte yararlı olabilecek komutlar:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Görünüşte sabit olan MBA ifadelerini saptama

Girdiye bağlıymış gibi görünen bir bayt ifadesi, girdiyi tamamen iptal edebilir. Tablolarını çıkardıktan sonra ifadeyi 8 bitlik alanın tamamında değerlendirin; tekil bir çıktı kümesi, çevresindeki durum makinesini çözmeden o baytın sabit olduğunu kanıtlar.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Özgün toplama bayt genişliğinde taşma yaptığından son maskeyi koruyun. Daha geniş bir alan için, bir SMT çözücüsüne aynı genişlikteki iki sembolik girdi için `f(x1) != f(x2)` koşulunun sağlanabilir olup olmadığını sorun: `unsat` değişmezliği kanıtlarken, `sat` bir karşı örnek sunar ve girdinin göz ardı edilemeyeceği anlamına gelir.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Ortam koşullarına bağlı kod çözmeyi tanıma

Analiz karşıtı denetimlerin dallanması veya çökmeye yol açması gerekmez. Bir kod çözücü; sensör sonucunu bir anahtar bitine, örtük yüklem sabitine ya da düzleştirilmiş dağıtıcının durumuna karıştırabilir, normal biçimde çalışmayı sürdürebilir ve öykünücüde makul görünen ama yanlış düz metin üretebilir. Bu nedenle, yalnızca görünür hata dallarını yamamak yeterli değildir; ortam yoklamalarından kod çözücü durumuna giden veri bağımlılıklarını izleyin, gerçek cihazdaki ve öykünücüdeki aynı kesiti karşılaştırın, ve her sensör sonucunu zorlamanın son arabelleği nasıl değiştirdiğini sınayın.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA), kötü amaçlı yazılım analizi ve korumalı ikili dosyaların tersine mühendisliği için kullanışlı bir MBA sadeleştiricisidir. Her şeye tek bir genel yeniden yazım geçişi uygulamak yerine ifadeyi sınıflandırır ve özel işlem hatlarına yönlendirir.<sup>[[2]](#references)</sup>

Hızlı kullanım:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Yararlı olduğu durumlar:

- **Doğrusal MBA**: CoBRA, ifadeyi Boole girdileri üzerinde değerlendirir, bir imza türetir ve örüntü eşleme, ANF dönüşümü ve katsayı interpolasyonu gibi çeşitli kurtarma yöntemlerini yarıştırır.
- **Yarı doğrusal MBA**: Sabitle maskelenmiş atomlar, maskelenmiş bölgelerin doğruluğu korunacak şekilde bit bölümlü yeniden yapılandırmayla oluşturulur.
- **Polinom/Karma MBA**: Çarpımlar bileşenlerine ayrılır ve dış ilişkiyi sadeleştirmeden önce yinelenen alt ifadeler geçici değişkenlere aktarılabilir.

Yeniden elde edilmeye değebilecek karma bir özdeşlik örneği:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Bu, şu ifadeye indirgenebilir:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Tersine mühendislik notları

- CoBRA'yı, tam hesaplamayı yalıttıktan sonra **aktarılmış IR ifadeleri** veya derleyici çözümleyicisinin çıktısı üzerinde çalıştırmayı tercih edin.
- İfade maskeli aritmetikten veya dar yazmaçlardan kaynaklanıyorsa `--bitwidth` seçeneğini açıkça kullanın.
- Daha güçlü bir kanıtlama adımına ihtiyacınız varsa, yerel Z3 notlarına buradan göz atın:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA ayrıca bir **LLVM geçiş eklentisi** (`libCobraPass.so`) olarak da sunulur; bu, sonraki analiz geçişlerinden önce MBA ağırlıklı LLVM IR'yi normalleştirmek istediğinizde kullanışlıdır.
- Desteklenmeyen, taşımaya duyarlı karma alan kalıntıları; özgün ifadeyi koruyup taşıma yolunu elle incelemek gerektiğine işaret eder.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>XOR durumlu kontrol akışı düzleştirmesini geri çıkarma

OLLVM tarzı bir düzleştirici, geçerli temel blok durumunu iki 64 bitlik yazmaçta tutabilir ve bir dağıtıcıda XOR kullanarak yeniden oluşturabilir. Her özgün blok, sonraki durum için yazmaç çiftini yazar ve dağıtıcıya geri atlar. Koşullu bir blok, CPU bayraklarına göre çiftin bir yarısını değiştirmek için `CMOVcc` kullanabilir; bu nedenle yalnızca görünür dallanma yönergelerini izlemek, iki ardılı gözden kaçırır. Dolaylı atlamalı bir dağıtıcıdan farklı olarak bu yapıda baştan sona doğrudan geri kenarlar kullanılabilir.<sup>[[19]](#references)[[20]](#references)</sup>

Grafiği geri çıkarmak için dağıtıcının karşılaştırma ağacını ve iki durum yazmacını belirleyin, karşılaştırılan her XOR durumunu hedef bloğuyla eşleyin ve ardından her özgün blokta yazmaç çiftine ulaşan yazmaları izleyin. Koşullu yazmalar için bayrakları ayarlayan yönergeyi ve her iki `CMOVcc` sonucunu da ekleyin. Her bloğun dağıtıcıdan çıkışını, çözümlenmiş doğrudan ardılına veya koşullu dallanmaya yönlendirin; böylece ikili dosyaya yama uygulamadan dağıtıcı erişilemez hâle gelir. Bu, tam CFG yaklaşımıdır; yalnızca tek bir çözücüyü incelemek önemliyse yukarıdaki [dar yürütme dilimi iş akışı](#bypass-flattened-control-flow-with-a-narrow-execution-slice) daha hızlı olabilir.<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis), Binary Ninja'da bu yapıyı otomatikleştirir. `plugins/DispatchThis` klasörünü Binary Ninja kullanıcı eklentileri dizinine kopyalayıp uygulamayı yeniden başlatın. Etkilenen işlevde **Function Settings** 'i açıp `OLLVM_XOR_64`'ü seçin; analiz başlamazsa **Analysis → Reanalyze All Functions** seçeneğini kullanın. Bu mod dosya baytlarını değil, MLIL kontrol akışı kenarlarını yeniden yazar ve Z3'e ya da dolaylı atlama çözümleyicisine ihtiyaç duymaz. Binary Ninja 5.3.9757+ sürümlerinde denenmiştir; blok başına ölü durum yazmalarını kaldırmaz, bu nedenle bunları hâlâ etkin olan geçişlerle karıştırmayın.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Bu gizleme aracı, program işlemlerini `mov` tabanlı yönerge dizileriyle değiştirir ve kontrol akışını değiştirmek için sinyal/istisna işlemeyi kullanır. Ayrıntılar için:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Desteklenen ikili dosyalarda [demovfuscator](https://github.com/kirschju/demovfuscator) sonucu gizleme işleminden arındırabilir. Birkaç bağımlılığı vardır.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

Ayrıca [keystone'u yükleyin](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Bir **CTF oynuyorsanız, bayrağı bulmaya yönelik bu geçici çözüm** çok işe yarayabilir: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

**Giriş noktasını** bulmak için işlev adlarında `::main` araması yapın; örneğin:

![Ghidra’da işlev adlarında çift iki nokta üst üste ve main araması yaparak Rust giriş noktasını bulma](<../../images/image (1080).png>)

Bu durumda ikilinin adı authenticator olduğundan, ilgi çekici main işlevinin hangisi olduğu oldukça açık.\
Çağrılan **işlevlerin** **adlarını** öğrendikten sonra, **İnternet’te** arama yaparak **girdileri** ve **çıktıları** hakkında bilgi edinin.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>ELF aygıt yazılımından Rust dizelerini kurtarma

**Rust ELF** ikililerindeki birçok statik dize, C tarzı NUL ile sonlandırılmış işaretçiler olarak gösterilmez. Yaygın bir `rustc` düzeninde, **`.data.rel.ro`** bölümünde gerçek dize bloğuna işaret eden bir **işaretçi/uzunluk ikilisi** bulunur; gerçek dize bloğu **`.rodata`** bölümünde saklanır:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Bu nedenle, `strings` veya Ghidra’nın varsayılan analizi, bitişik dizeleri birleştirebilir ya da çapraz başvuruları tamamen gözden kaçırabilir.<sup>[[3]](#references)</sup>

Hızlı iş akışı:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. **`.rodata`** bölümünün sanal adresini ve boyutunu alın.
2. **`.data.rel.ro`** bölümünü sözcük sözcük tarayın.
3. `.rodata` adres aralığındaki her değeri olası bir dize işaretçisi olarak değerlendirin.
4. Sonraki sözcüğü olası uzunluk olarak değerlendirin.
5. Sağlamlık filtreleri uygulayın (örneğin, uzunluğu **4** ile **100** bayt arasında olanları alın).
6. `0x00` değerine kadar taramak yerine, `.rodata` bölümünden tam olarak `length` kadar bayt okuyun.

En basit çıkarıcı mantığı:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Bu, aygıt yazılımı tersine mühendisliğinde özellikle yararlıdır; çünkü kurtarılan Rust dizeleri genellikle **HTTP rotalarını, RPC adlarını, günlük iletilerini, doğrulamaları, dosya adlarını, yapılandırma anahtarlarını, komut işleyicilerini ve kimlik doğrulamayla ilgili mantığı** ortaya çıkarır.

Ghidra bu dizeleri bulamazsa aynı sezgisel yöntemi uygulayan ve başvurulan `.rodata` konumlarında dize verileri oluşturan özel bir betik/eklenti çalıştırın. Pen Test Partners tarafından yayımlanan `rust-strings` ve `RustStrings.py` araçları, bu yaklaşımı diğer **sözcük boyutlarına, bayt sıralarına ve bölüm düzenlerine** uyarlamak için iyi başvuru kaynaklarıdır.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Delphi ile derlenmiş ikililer için [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR) kullanabilirsiniz.

Bir Delphi ikilisini tersine mühendislikle incelemeniz gerekiyorsa, [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi) IDA eklentisini kullanmanızı öneririm.

Bir Python eklentisi yüklemek için IDA’da **Alt+F7** tuşlarına basın, ardından eklenti dosyasını seçin.

Bu eklenti ikiliyi çalıştırır ve hata ayıklama başladığında işlev adlarını dinamik olarak çözümler. Hata ayıklamayı başlattıktan sonra Başlat düğmesine (yeşil olan ya da F9) tekrar basın; gerçek kodun başlangıcında bir kesme noktası tetiklenir.

Grafik uygulamada bir düğmeye basarsanız hata ayıklayıcı, bu düğmenin çağırdığı işlevde durabilir.

## <span class="translation-source-anchor" id="golang"></span>Go dili

Standart Go ikilileri için [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper), çalışma zamanı yapılarını kurtarabilir ve IDA'daki işlev adlarını iyileştirebilir. Python eklentisini **Alt+F7** ile yükleyin.

Bir Golang ikilisini tersine mühendisliğe tabi tutmanız gerekiyorsa IDA eklentisi [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)'ni kullanmanızı öneririm.

Bir Python eklentisi yüklemek için IDA'da **Alt+F7** tuşlarına basın, ardından eklenti dosyasını seçin.

Bu, işlev adlarını çözümler.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Sembol tablosu olmadan meta verileri kurtarma

Sembolleri ayıklanmış bir Go yürütülebilir dosyası, program sayaçlarını işlevlerle eşleştirmek için yine de çalışma zamanı meta verilerine ihtiyaç duyar. [GoReSym](https://github.com/mandiant/GoReSym), Go çalışma zamanından türetilen kodu kullanarak `pclntab` ve `moduledata` gibi yapıları bulup ayrıştırır. Böylece geleneksel sembol tablosuna bağlı kalmadan işlev sınırları, adları, kaynak yolları, türleri ve derleme ayrıntıları kurtarılabilir.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Bir gizleyici, kurtarılan adları değiştirirken bu yapıları kullanılabilir durumda bırakabilir. Örneğin Garble, tanımlayıcıları ve paket yollarını özetler; derleme, modül ve hata ayıklama bilgilerini kaldırır.<sup>[[12]](#references)</sup> Gizlenmiş paket belirteci, o paketteki işlevler arasında tutarlı kalmalıdır. İşlevleri yinelenen belirtece göre gruplayın, çağıran işlevlerden, dizelerden ve API'lerden bir paketi çıkarın, ardından bu paket etiketini grubun tamamına uygulayın.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>GoResolver ile Garble adlarını kurtarma

[GoResolver](https://github.com/volexity/GoResolver), çalışma zamanı sembollerini çıkarmayı temiz başvuru üretimi ve kontrol akış grafiği (CFG) eşleştirmesiyle birleştirir. Şu sırayı izleyin:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Derleyici sürümünü belirleyin.** Önce `BuildInfo` ve gömülü sürüm dizelerini deneyin. Gizleyici bunları kaldırdıysa, paketlenmiş Go çalışma zamanının bölümlerini sürümlenmiş başvuru çalışma zamanlarıyla karşılaştırın. Volexity'nin testlerinde, Go'nun ana sürümlerini ayırt etmek için çalışma zamanının yaklaşık `2%`'si yeterliydi. Bunu evrensel bir eşik değil, deneysel bir optimizasyon olarak değerlendirin.<sup>[[13]](#references)</sup>
2. **Eşleştirme başvuruları oluşturun.** Belirlenen Go sürümü, hedef mimari ve olası kitaplıklar için temiz ikililer üretin. Araç zincirini eşleştirmek, derleyicinin oluşturduğu CFG farklılıklarını azaltır.<sup>[[10]](#references)[[13]](#references)</sup>
3. **İşlevleri karşılaştırın.** GoGrapher, işlev CFG'lerini eşleştirir ve `0.0` ile `1.0` arasında normalize edilmiş puanlar üretir. Temel blok eşleştirmesi, benzer talimatların ağırlıklı karşılaştırmasına dayanır. Yüksek güvenli eşleşmeler, rastgeleleştirilmiş işlevleri temiz uygulamayla eşleştirir. Daha düşük güvenli eşleşmeler bile bir paketi veya modülü belirleyebilir.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Doğrulayın ve içe aktarın.** Önerilen adları çağrı ilişkileri, sabitler, dizeler ve yan etkilerle doğrulayın; ardından JSON raporunu IDA veya Ghidra için GoResolver eklentisiyle içe aktarın.<sup>[[10]](#references)[[13]](#references)</sup>

Araç zincirini kurun ve birleşik çıkarıcı ile grafik eşleştiriciyi çalıştırın:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

Varsayılan anlamlı eşleşme eşiği `0.9`'dur. `--extract` ve `--graph` anahtarları aşamalardan birini yalıtabilir; varsayılan ayar ise her ikisini de çalıştırır, çünkü kurtarılan çalışma zamanı meta verileri ve CFG kanıtları birbirini tamamlar.<sup>[[10]](#references)</sup> CFG puanları sezgiseldir: Satır içi yerleştirme, derleme bayrakları, mimari ve kitaplık sürümü farklılıkları grafik yapısını değiştirebilir; bu nedenle düşük güvenli adları zorla atamak yerine çözümlenemeyen işlevleri koruyun.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Go dize tablosunu kurtarma

Go ikilileri, bağlanan her paketteki dize baytlarını tek bir bitişik tabloya yerleştirir. Girdiler NUL ile sonlandırılmaz ve çalışma zamanı yapıları tablonun taban adresini veya boyutunu göstermez. Ancak derleyici, farklı işletim sistemleri ve mimarilerde girdileri önce uzunluklarına, ardından alfabetik sıraya göre düzenler. Bu nedenle analist, bir girdi bulduktan sonra bitişik girdiler arasında ilerleyebilir ve dizeleri kodla ilişkilendirmek için veri çapraz başvurularından yararlanabilir.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor), bu iş akışını IDA Pro ve Ghidra'da otomatikleştirir. Eklenti veri bölümü çapraz başvurularına dayandığından önce otomatik analizin tamamlanmasını bekleyin. Varsayılan çıpası, çalışma zamanı dizesi `entersyscall`'dır; ardından her iki yönde tarama yapabilir, kurtarılan dizeleri veritabanında tanımlayabilir ve dizeler ile bunlara başvuran işlevlerin eşlemesini JSON olarak dışa aktarabilir.<sup>[[14]](#references)</sup>

Uygulama veya kötü amaçlı yazılım kodunu bağlı kitaplıklardan kaynaklanan gürültüden ayırmak için raporu başvuran işlevin paketine göre filtreleyin. Bu teknik, Garble'ın `-literals` dönüşümü gibi gizleme yöntemleriyle yok edilmiş değişmez değerleri kurtaramaz. Yine de gizlenmemiş çalışma zamanı dizelerini düzenleyebilir.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Go çalışma zamanı türlerini kurtarma

Go, çöp toplama gibi özellikler tarafından kullanılan çalışma zamanı türü bilgilerini içerir. Derleme bilgileri ayıklandığında veya ayrıştırıcı bu meta verileri ayrıştıramadığında, yönergeler gelişigüzel veri adreslerini yüklüyor gibi görünebilir ve hedef bölgenin türü tanımlanmamış kalır. Meta verilerin kurtarılması, bu adresleri okunabilir tür başvurularına dönüştürür ve paketlerin yeteneklerini anlamayı kolaylaştırır.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver), sembolleri çıkarabilir ve çalışma zamanı türlerini ayrıştırarak bir JSON raporu oluşturabilir. Geçerli CLI'da `resolve` alt komutu kullanılır:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

Tür ayrıştırmayı etkinleştirmek için `-y`/`--types` seçeneğini kullanın. Kurtarılan türleri tanımlamak ve başvurularını analiz veritabanına uygulamak için raporu GoResolver'ın IDA Pro veya Ghidra eklentisiyle içe aktarın. Bu özellikle tanıtılan rapor biçiminde `-y` seçeneğinin kullanılmaması, RTTI adresi ile kurtarılan türler üyelerinin null kalmasına neden olur.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver, x86, AMD64, ARM ve ARM64 için PE, ELF ve Mach-O örneklerini destekler; bu nedenle aynı iş akışı Windows, Linux ve macOS'taki Go ikililerine uygulanabilir.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Derlenmiş Python

Bu sayfada, ELF/EXE biçiminde derlenmiş bir Python ikilisinden Python kodunun nasıl elde edileceğini bulabilirsiniz:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA - Gelişmiş Game Boy

Bir GBA oyununun **ikili dosyasını** edinirseniz, oyunu **taklit etmek** ve **hata ayıklamak** için farklı araçlar kullanabilirsiniz:

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Hata ayıklama sürümünü indirin_) - Arayüzlü bir hata ayıklayıcı içerir
- [**mgba** ](https://mgba.io)- CLI hata ayıklayıcısı içerir
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Ghidra eklentisi
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Ghidra eklentisi

[**no$gba**](https://problemkaputt.de/gba.htm) içinde, Game Boy Advance **düğmelerine** nasıl basılacağını _**Options --> Emulation Setup --> Controls**_ bölümünde görebilirsiniz

![Game Boy Advance düğme eşlemelerini gösteren no$gba kontrol yapılandırması](<../../images/image (581).png>)

Basılınca, her **tuşun onu tanımlayan bir değeri** vardır:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

Dolayısıyla, bu tür programlarda ilgi çekici kısım **programın kullanıcı girdisini nasıl işlediğidir**. **0x4000130** adresinde sıkça karşılaşılan **KEYINPUT** işlevini bulabilirsiniz.

![0x4000130 adresinde KEYINPUT'e başvuran bir GBA ikili dosyasının Ghidra görünümü](<../../images/image (447).png>)

Önceki görselde, işlevin **FUN_080015a8** içinden çağrıldığını görebilirsiniz (adresler: _0x080015fa_ ve _0x080017ac_).

Bu işlevde, bazı başlatma işlemlerinden sonra (önemli değiller):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

Şu kod bulunuyor:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

Son if, **`uVar4`** değerinin **son tuşlar** arasında olup olmadığını ve geçerli tuş olmadığını kontrol eder; bu, bir düğmeyi bırakmak olarak da adlandırılır (geçerli tuş **`uVar1`** içinde saklanır).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

Önceki kodda, **uVar1** değerini (**basılan düğmenin değerinin** bulunduğu yer) bazı değerlerle karşılaştırdığımızı görebilirsiniz:

- Önce **4 değeriyle** (**SELECT** düğmesi) karşılaştırılır: Bu meydan okumada bu düğme ekranı temizler.
- Ardından değer **8** ile (**START** düğmesi) karşılaştırılır; bu meydan okumada bu yol, girilen kodun geçerli olup olmadığını kontrol eder.
  - Bu durumda **`DAT_030000d8`** değişkeni 0xf3 ile karşılaştırılır ve değer aynıysa bazı kodlar çalıştırılır.
- Diğer tüm durumlarda bir sayaç (`DAT_030000d4`) kontrol edilip artırılır.\
 Sayaç 8'in altındayken basılan tuşların değerleri `DAT_030000d8` içinde biriktirilir.

Dolayısıyla bu meydan okumada, düğmelerin değerlerini bilerek, toplamı 0xf3 eden ve uzunluğu 8'den küçük bir kombinasyona **basmanız gerekiyordu.**

**Bu eğitim için kaynak:** [Nostalgia meydan okuması için arşivlenmiş çözüm yazısı](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Kurslar

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (İkili kod gizlemesini kaldırma)

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [CoBRA ile MBA gizlemesini basitleştirme](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Trail of Bits CoBRA deposu](https://github.com/trailofbits/CoBRA)
- [3] [Rust dizelerinin kodunu çözme - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/tersine-mühendislik - Rust dizeleri](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalji - GBA tersine mühendislik öğreticisi (arşivlenmiş)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Yapay zekâ destekli tersine mühendisliğin üstesinden gelmek ya da en azından denemek](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Temel blok eşleştirmeye dayalı kontrol akış grafiği karşılaştırma yaklaşımı](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Volexity GoResolver deposu](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Garble gizleme mekanizması](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: Go ikili dosyalarının gizlemesini otomatik olarak kaldırmak için kontrol akış grafiği benzerliğinden yararlanma](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Volexity GoStringExtractor deposu](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: Volexity Go araçlarındaki güncellemeler](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: Her Şeyi Tersine Mühendislikle İnceleyin](https://github.com/morluto/rea)
- [17] [REA yönetilen kod analizi](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [REA CLI ve Kanıt kılavuzu](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: Binary Ninja kontrol akışını düzleştirmeyi kaldırma iş akışı](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: PaperCut MF sıfırıncı gün izinsiz erişimi, Java yükleyicisi, web kabuğu ve AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [IDA-Ghidra-bridge README dosyası](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [IDA köprü sunucusu uygulaması](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Ghidra köprü sunucusu uygulaması](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int), joker adresine bağlanır](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: Godot tersine mühendislik araç takımı](https://github.com/figurophobia/gore)
- [26] [gore anahtar kurtarma uygulaması](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [gore şifrelenmiş blob biçimi](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [gore komut ve kurtarma uygulaması](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
