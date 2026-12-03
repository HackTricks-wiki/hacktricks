# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Windows İstisna Tabanlı Denetim Akışı ve Hata Ayıklama Karşıtı Teknikler

{{#include ../banners/hacktricks-training.md}}

Korunan bir Windows programı, kasıtlı bir istisnayı dallanma olarak kullanabilir: hataya neden olan komut, yalnızca sonraki kullanıcı kodu adresini seçen bir işleyiciye giriş noktasıdır. Bu, doğrusal çözümlemede kenarları gizler ve sonraki adımı istisna dağıtımına taşır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>Dağıtım önemlidir

Sürece bağlı bir hata ayıklayıcı, uygulama işleyicilerinden önce **ilk şans** istisnasını alır. Olayı işlenmemiş olarak iletirse Windows, sürecin işleyicilerini arar; işleyicisi olmayan bir istisna, **son şans** olarak hata ayıklayıcıya döner. Bu nedenle, bir kesme noktası veya tek adımlama olayını tüketen hata ayıklayıcı, programın işleyicisinin çalışıp çalışmamasını değiştirebilir.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)`, süreç genelinde bir VEH'yi vektör listesinin başına kaydeder. Çerçeve tabanlı SEH'den önce çalışır, ancak daha sonra yapılan bir ilk öncelikli kayıt başka bir işleyiciyi bunun önüne taşıyabilir. `EXCEPTION_CONTINUE_SEARCH` döndürmek, istisnayı diğer işleyicilere bırakır; `EXCEPTION_CONTINUE_EXECUTION` ise işleyicinin yaptığı kayıt değişiklikleri de dâhil olmak üzere kaydedilmiş `CONTEXT` üzerinden yürütmeyi sürdürür.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

Klasik x86 SEH, `!exchain` ile incelenebilen yığına bağlı kayıtlar kullanır. Yerel x64, bu x86 zincirini değil, `.pdata` içindeki `RUNTIME_FUNCTION` girdilerini ve `.xdata` içindeki yığın çözme verilerini kullanır. Yerel bir x64 sürecine [x86 SEH üzerine yazma iş akışını](../binary-exploitation/stack-overflow/windows-seh-overflow.md) uygulamayın.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Bir hatayı denetim akışı kenarına dönüştürün

Örneğin, sıfıra bölme bir hatayı temsil etmek yerine kasıtlı olarak `EXCEPTION_INT_DIVIDE_BY_ZERO` istisnasını oluşturabilir. İşleyici istisnayı ve hata adresini tanımalı, ardından `ContextRecord->Rip` (veya x86'da `Eip`) değerini geçerli bir devam noktasına ayarlayıp `EXCEPTION_CONTINUE_EXECUTION` döndürmelidir.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Aşağıdaki işleyici çekirdeği, `fault_site` ile `continuation` adreslerinin aynı denetim akışı bağlamında bilindiğini varsayar. Gerçek bir uygulama beklenen yığını ve kayıtları korumalı; aynı hataya neden olan komutta yürütmeyi sürdürmemelidir, aksi hâlde hata yeniden oluşur.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

Aynı mekanizma, kasıtlı bir `INT3`/`__debugbreak()` (`EXCEPTION_BREAKPOINT`) olayını da tüketip yürütmeyi başka bir adrese yönlendirebilir. "Kesme noktasını atlamak" için `Rip` değerini gelişigüzel artır**mayın** : kaydedilen adres ve gerekli düzeltme; tuzağa, komut kodlamasına ve hata ayıklayıcının davranışına bağlıdır. Devam noktasını seçmeden önce `ExceptionRecord->ExceptionAddress` değerini kaydedilen komut işaretçisiyle karşılaştırın ve baytları çözümleyin.<sup>[[8]](#references)</sup> [Vectored Overloading yükleyicisi](../binary-exploitation/windows-vectored-overloading.md) yükleyici sistem çağrısının dönüş durumunu değiştiren, donanım kesme noktalarına dayalı ayrı bir örnektir.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Hata tetiklemeli sayfa oluşturma

Bir VEH, yalnızca atlama yapmakla kalmayıp sayfa hatasını **geç yükleyiciye** dönüştürebilir. Ayrılmamış sayfalar içeren özel bir görüntü aralığı ayırın veya desteklenen durumlarda eşlenmiş sayfalara koruma koyun. Görüntüyü çalıştırmadan önce yeniden konumlandırma noktalarını ve IAT thunk'larını hedef sayfalarına göre indeksleyin. Bu aralıktaki bir hatada işleyici, dokunulan sayfayı commit eder veya yazılabilir hâle getirir, bölüm baytlarını kopyalar, o sayfanın yer değiştirmelerini ve içe aktarımlarını uygular, son koruma ayarını yapar ve `EXCEPTION_CONTINUE_EXECUTION` döndürür. Özgün komut yeniden denenir; hatayı atlayan bir işleyicideki gibi `Rip` değerini **ilerletmeyin** . Hiç dokunulmayan sayfaların yükü bellekte barındırması gerekmez.<sup>[[11]](#references)</sup>

Erişim ihlalinde `ExceptionRecord->ExceptionAddress`, hata veren **komutu** belirtirken `ExceptionInformation[1]` erişilen adresi belirtir.<sup>[[10]](#references)</sup> İstisna kodunu, parametre sayısını ve erişilen adres aralığını sayfayı bellekte oluşturmadan önce denetleyin; aksi takdirde ilgisiz bir hata, yükleyici isteği sanılabilir.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD`, ilk erişimde `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) oluşturur ve Windows koruma bitini otomatik olarak temizler; bu nedenle korumayı yeniden etkinleştirmek ayrı bir adımdır; sürekli çalışan bir kanca değildir.<sup>[[12]](#references)</sup> VEH'yi ve ihtiyaç duyduğu tüm meta verileri olay işleme sırasında erişilebilir tutun.<sup>[[11]](#references)</sup> x64'te, çözümleme verilerinin ilk hatadan önce kullanılabilir olması gerekebilir; başvuruda belirtilen yükleyici, başlatma yarışlarını önlemek için `DllMain` çağrılmadan önce sayfaları bellekte önceden oluşturur.<sup>[[11]](#references)</sup> Komut önbelleğini temizleme işlemini, kodu yazdıktan ve yürütmeden önce yapın.<sup>[[13]](#references)</sup>

Tersine mühendislik sırasında bu akışı yeniden oluşturmak için, ilk fırsatta gerçekleşen korumalı sayfa ihlallerinde ve erişim ihlallerinde kesme koyun, istisna kaydını inceleyin, ardından olayı `gn` ile uygulamanın işleyicisine iletin.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Geçerli sayfa korumasını incelemek için erişilen adreste `!vprot` kullanın.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

İşleyici sayfayı bellekte oluşturduktan sonra baytlarını dökümleyin ve dosya görüntüsüyle karşılaştırın.<sup>[[11]](#references)</sup> Hata sonrasında alınan `!vprot` çıktısı, koruma durumunun tek kullanımlık olması nedeniyle sayfanın önceden korumalı olduğunu kanıtlayamaz.<sup>[[11]](#references)[[12]](#references)</sup> İlgili görüntü aralığı belirlendikten sonra, ilgisiz hataları önlemek için istisna filtrelerini veya işleyici kesme noktalarını daraltın.<sup>[[16]](#references)</sup> Filtre ayarları için [WinDbg istisna otomasyonu](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) sayfasına bakın.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Hata ayıklayıcıya bağlı bir geçit olarak Trap Flag

`EFLAGS`/`RFLAGS` içindeki `0x100` biti Trap Flag'dir (TF). Bu biti ayarlamak, sonraki komut sınırında `STATUS_SINGLE_STEP` (`0x80000004`) istisnasının oluşturulmasına neden olur. Bir VEH veya SEH dalı, uygulamaya iletilen tek-adım olayını hata ayıklayıcının tükettiği olaydan ayırt edebilir; ancak bu, hata ayıklayıcının varlığına dair güvenilir bir kanıt değil, **hata ayıklayıcının istisna ilkesine bağlı bir sezgiseldir**. bir hata ayıklayıcının var olduğuna dair güvenilir kanıt değildir.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

İşleyici yalnızca tek adım istiyorsa, devam etmeden önce sürdürülen bağlamın `EFlags` değerindeki `0x100` bitini temizleyin. Ayrıca, TF kaynaklı adımları donanım kesme noktası olaylarından, tetiklenen adresi ve hata ayıklama durumunu denetleyerek ayırt edin; her ikisi de `EXCEPTION_SINGLE_STEP` olarak görünebilir.<sup>[[8]](#references)[[9]](#references)</sup> WinDbg'nin `sxe` ayarı için `sxd` ve `sxi` birinci/ikinci şans ayarları hakkında [WinDbg istisna otomasyonu](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) sayfasına bakın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Check Point Research - Hata Ayıklama Karşıtı: İstisnalar](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - Hata Ayıklayıcı İstisna İşleme](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn - AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - Vektör Tabanlı Özel Durum İşleme](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - x64 özel durum işleme](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn - !Exchange](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - Vektör Tabanlı Özel Durum İşleyicisi Kullanma](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - Hata Ayıklamayı Önleme: Assembly Talimatları](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - x86 Mimarisi](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn - EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - Hata güdümlü görüntü yükleme](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - Koruma Sayfaları Oluşturma](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (Özel Durum Kaydını Görüntüleme)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft Learn – !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - sx özel durum filtreleri](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (İşlenmeyen Özel Durumla Devam Et)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
