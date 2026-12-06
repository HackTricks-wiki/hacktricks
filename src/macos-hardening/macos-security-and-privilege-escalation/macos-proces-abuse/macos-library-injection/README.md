# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS Kitaplık Enjeksiyonu

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
>  **dyld'nin kaynak kodu açıktır** ve [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) adresinde bulunabilir; ayrıca **şu tür bir URL** kullanılarak tar arşivi indirilebilir: [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld Süreci**

Dyld'nin ikili dosyaların içindeki kitaplıkları nasıl yüklediğine göz atın:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Ayrıca bkz.: [Yansıtmalı Mach-O Yükleme](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Bu, [**Linux'taki LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload) gibidir. Bir sürecin çalıştırılacağını ve bir yoldaki belirli bir kitaplığı yükleyeceğini belirtmeye olanak tanır (ortam değişkeni etkinse)<sup>[[4]](#references)</sup>

Bu teknik, **ASEP tekniği olarak da kullanılabilir** ; çünkü yüklenen her uygulamanın, `LSEnvironmental` adlı bir anahtar aracılığıyla **ortam değişkenlerinin atanmasına** olanak tanıyan "Info.plist" adlı bir plist dosyası vardır.

> [!TIP]
> 2012'den beri **`DYLD_INSERT_LIBRARIES`**'ın **gücünü Apple büyük ölçüde azalttı** . Aşağıdakilerden herhangi biri geçerliyse süreç **kısıtlanmış** sayılır ve `dyld` ortamından her `DYLD_*` değişkenini siler:
>
> - İkili dosya `setuid/setgid` olarak ayarlanmıştır
> - Mach-O'da **`__RESTRICT/__restrict`** bölümü bulunur
> - İkili dosya güçlendirilmiş çalışma zamanı ile imzalanmıştır ve AMFI ona "path/print variables" izinlerini vermez; yani [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables) yetkisi yoktur<sup>[[3]](#references)</sup>
>   - Bir ikili dosyanın **yetkilerini** şu komutla kontrol edin: `codesign -dv --entitlements :- </path/to/bin>`
>
> Mevcut `dyld` sürümünde buna artık yalnızca `dyld` karar vermez: `ProcessConfig::Security::Security()`, `amfi_check_dyld_policy_self()` aracılığıyla **AMFI** 'ye danışır ve ardından `pruneEnvVars()` işlevini çağırır. Tam kod akışı aşağıda, [`DYLD_*` ortam değişkenlerini budama](#prune-dyld_-env-variables) bölümünde ele alınmaktadır.

### <span class="translation-source-anchor" id="library-validation"></span>Kitaplık Doğrulaması

İkili dosya **`DYLD_INSERT_LIBRARIES`** ortam değişkenine izin verse bile, kitaplığın imzasını doğruluyorsa özel bir kitaplığı yüklemez.

Özel bir kitaplık yüklemek için ikili dosyanın **aşağıdaki yetkilerden birine** sahip olması gerekir:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

ya da ikili dosyada **güçlendirilmiş çalışma zamanı bayrağı** veya **kitaplık doğrulama bayrağı** **bulunmamalıdır** .

Bir ikili dosyanın **güçlendirilmiş çalışma zamanına** sahip olup olmadığını, `codesign --display --verbose <bin>` **`CodeDirectory`** içindeki çalışma zamanı işaretini şu şekilde kontrol ederek öğrenebilirsiniz: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Bir kitaplığı, **ikili dosyayla aynı sertifikayla imzalanmışsa** da yükleyebilirsiniz.

Bunun nasıl (kötüye) kullanılacağına dair bir örnek bulun ve kısıtlamaları şu bölümde inceleyin:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Dylib korsanlığı

> [!CAUTION]
> Dylib korsanlığı saldırıları gerçekleştirmek için **önceki Library Validation kısıtlamalarının da geçerli olduğunu** unutmayın.

Windows'ta olduğu gibi macOS'te de **dylib'leri ele geçirerek** **uygulamaların rastgele kod çalıştırmasını** sağlayabilirsiniz. Normal bir kullanıcı hesabından bu mümkün olmayabilir; çünkü bir kitaplığı ele geçirmek için `.app` paketinin içine yazmak TCC izni gerektirebilir.\
Ancak **macOS** uygulamalarının kitaplıkları **yükleme** biçimi, Windows'a kıyasla **daha kısıtlıdır** . Kötü amaçlı yazılım geliştiricileri bu tekniği yine de **gizlenmek** için kullanabilir, ancak ayrıcalıkları yükseltmek amacıyla kötüye kullanılması çok daha düşük bir olasılıktır.

İlk olarak, **daha yaygın olan** durum, **MacOS ikili dosyalarının yüklenecek kitaplıkların tam yolunu belirtmesidir** . İkinci olarak, kitaplıklar için **$PATH** klasörlerinde **MacOS asla arama yapmaz** .

Bu işlevle ilgili **kodun** **ana** bölümü, `ImageLoader.cpp` içindeki **`ImageLoader::recursiveLoadLibraries`** işlevindedir.

Bir Mach-O ikili dosyasının kitaplıkları yüklemek için kullanabileceği **4 farklı başlık komutu** vardır:

- **`LC_LOAD_DYLIB`** komutu, bir dylib yüklemek için kullanılan yaygın komuttur.
- **`LC_LOAD_WEAK_DYLIB`** komutu önceki gibi çalışır, ancak dylib bulunamazsa yürütme herhangi bir hata olmadan devam eder.
- **`LC_REEXPORT_DYLIB`** komutu, farklı bir kitaplıktaki sembolleri vekil olarak sunar (veya yeniden dışa aktarır).
- **`LC_LOAD_UPWARD_DYLIB`** komutu, iki kitaplık birbirine bağlı olduğunda kullanılır (buna _yukarı yönlü bağımlılık_ denir).

Ancak **2 tür dylib korsanlığı** vardır:

- **Eksik zayıf bağlantılı kitaplıklar**: Bu, uygulamanın **LC_LOAD_WEAK_DYLIB** ile yapılandırılmış ancak mevcut olmayan bir kitaplığı yüklemeye çalışacağı anlamına gelir. Ardından, **saldırgan beklenen konuma bir dylib yerleştirirse, bu dylib yüklenir**.
  - Bağlantının "zayıf" olması, kitaplık bulunmasa bile uygulamanın çalışmaya devam edeceği anlamına gelir.
  - Bununla **ilgili kod** , `ImageLoaderMachO.cpp` dosyasındaki `ImageLoaderMachO::doGetDependentLibraries` işlevindedir; burada `lib->required` yalnızca `LC_LOAD_WEAK_DYLIB` doğru olduğunda `false` olur.
  - İkili dosyalardaki **zayıf bağlantılı kitaplıkları** bulmak için şunu kullanın (korsanlık için kitaplık oluşturma örneğini ileride göreceksiniz):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **@rpath ile yapılandırılmış**: Mach-O ikili dosyalarında **`LC_RPATH`** ve **`LC_LOAD_DYLIB`** komutları bulunabilir. Bu komutların **değerlerine** bağlı olarak **kitaplıklar** **farklı dizinlerden** **yüklenir** .
  - **`LC_RPATH`** , ikili dosyanın kitaplıkları yüklemek için kullandığı bazı klasörlerin yollarını içerir.
  - **`LC_LOAD_DYLIB`** , yüklenecek belirli kitaplıkların yolunu içerir. Bu yollarda **`@rpath`** bulunabilir; bu ifade, **`LC_RPATH`** içindeki değerlerle **değiştirilir** . **`LC_RPATH`** içinde birden fazla yol varsa kitaplığın aranmasında bunların her biri kullanılır. Örnek:
    - Eğer **`LC_LOAD_DYLIB`** `@rpath/library.dylib` içeriyorsa ve **`LC_RPATH`** `/application/app.app/Contents/Framework/v1/` ile `/application/app.app/Contents/Framework/v2/` yollarını içeriyorsa. Her iki klasör de `library.dylib` yüklenirken kullanılacaktır. Yol sırası **`LC_LOAD_DYLIB`** içinde izleneceğinden, kitaplık `[...]/v1/` içinde yoksa ve saldırgan buraya bir kitaplık yerleştirebilirse, `[...]/v2/` içindeki kitaplığın yüklenmesini ele geçirebilir.
  - İkili dosyalardaki **rpath yollarını ve kitaplıkları şu komutla bulun** : `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: **ana yürütülebilir dosyanın** bulunduğu dizinin **yoludur** .
>
> **`@loader_path`**: Yükleme komutunu içeren **Mach-O ikili dosyasının** bulunduğu **dizinin** **yoludur** .
>
> - Bir yürütülebilir dosyada kullanıldığında, **`@loader_path`** **`@executable_path`** ile işlevsel olarak **aynıdır** .
> - Bir **dylib** içinde kullanıldığında, **`@loader_path`** **dylib'in** **yolunu** verir.

Bu işlevselliği kötüye kullanarak **ayrıcalıkları yükseltmenin** yolu, nadir görülen bir durumda, **root** tarafından **çalıştırılan** bir **uygulamanın** **aradığı** bir saldırganın yazma iznine sahip olduğu bir klasördeki **kitaplığı aramasıdır.**

> [!TIP]
> Uygulamalardaki **eksik kitaplıkları** bulmak için iyi bir **tarayıcı** , [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) veya [**CLI sürümüdür**](https://github.com/pandazheng/DylibHijack).\
> Bu teknik hakkında **teknik ayrıntılar içeren güzel bir rapora** [**buradan**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) ulaşabilirsiniz.

**Örnek**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Sembolik Bağlantı Verilmiş Yürütülebilir Dosya ve Uygulama Taşıması

İndirilen bir disk görüntüsünden veya ZIP dosyasından ilk kez başlatıldığında [App Translocation](../../macos-security-protections/macos-gatekeeper.md), uygulamayı normalde rastgele belirlenen salt okunur bir konumdan çalıştırır. Özgün pakete göreli olarak adreslenen harici dosyalara artık erişilemez.<sup>[[6]](#references)</sup> macOS 26'daki bir gösterimde, `.app` yerine **uygulamanın yürütülebilir dosyasına yönelik bir sembolik bağlantı** açıldığında uygulama özgün disk görüntüsü yolundan başlatıldı. Bu, aksi hâlde geçerli olacak bir ele geçirme saldırısı için harici göreli dylib konumunun erişilebilir kalmasını sağlar.<sup>[[5]](#references)</sup>

Bu varyantı sınamak için önce harici bir dylib'i göreli yoldan arayan güvenilir bir uygulama belirleyin ve [kitaplık doğrulaması](#library-validation) koşullarını kontrol edin. İmzalı uygulamada değişiklik yapmayın. Aday dylib'i yükleyicinin arayacağı daha önceki yola yerleştirin, ardından test kapsayıcısını paketlemeden önce uygulamanın `Contents/MacOS` yürütülebilir dosyasına göreli bir sembolik bağlantı oluşturun. Kapsayıcıyı indirip bağladıktan sonra Finder'da bu sembolik bağlantıyı açın ve işlem yoluyla yüklenen görüntüleri inceleyin; `AppTranslocation` altındaki bir yol, atlatmanın gerçekleşmediği anlamına gelir. Kitaplık sürümlerini ve dışa aktarımları eşleştirmek için [ele geçirme oluşturma örneğini](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) kullanın.<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

Bu yalnızca taşıma sorununu ele alır. Gatekeeper değerlendirmesi, noter tasdiki ve kitaplık doğrulaması uygulamayı veya dylib'i hâlâ reddedebilir; `ps` çıktısında `AppTranslocation` bulunmaması, ele geçiren kitaplığın yüklendiğini kanıtlamaz.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen Ele Geçirme

> [!CAUTION]
> Dlopen ele geçirme saldırılarını gerçekleştirmek için **önceki Kitaplık Doğrulama kısıtlamalarının da geçerli olduğunu** unutmayın.

**`man dlopen`**'dan:

- Yol **eğik çizgi karakteri içermiyorsa** (yani yalnızca bir yaprak adından ibaretse), **dlopen() arama yapar**. **`$DYLD_LIBRARY_PATH`** başlatma sırasında ayarlanmışsa, dyld önce o **dizinde arama yapar**. Ardından, çağıran mach-o dosyası veya ana çalıştırılabilir dosya bir **`LC_RPATH`** belirtiyorsa, dyld **bu dizinlerde arama yapar** . Ardından, süreç **kısıtlanmamışsa**, dyld **geçerli çalışma dizininde** arama yapar. Son olarak, eski ikili dosyalar için dyld bazı yedek konumları dener. **`$DYLD_FALLBACK_LIBRARY_PATH`** başlatma sırasında ayarlanmışsa, dyld **bu dizinlerde** arama yapar; aksi hâlde (süreç kısıtlanmamışsa) **`/usr/local/lib/`** konumuna bakar, ardından **`/usr/lib/`** konumuna bakar (bu bilgi **`man dlopen`**'dan alınmıştır).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD` (kısıtlanmamışsa)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (kısıtlanmamışsa)
  6. `/usr/lib/`

> [!CAUTION]
> Ad içinde eğik çizgi yoksa, ele geçirme için iki yol vardır:
>
> - Herhangi bir **`LC_RPATH`** **yazılabilir** durumdaysa (ancak imza denetlendiğinden, bunun için ikili dosyanın da kısıtlanmamış olması gerekir)
> - İkili dosya **kısıtlanmamışsa** , geçerli çalışma dizininden (CWD) bir şey yüklemek veya belirtilen ortam değişkenlerinden birini kötüye kullanmak mümkündür.

- Yol **bir framework yoluna benziyorsa** (ör. `/stuff/foo.framework/foo`) ve **`$DYLD_FRAMEWORK_PATH`** başlatma sırasında ayarlanmışsa, dyld önce **framework kısmi yolunu** (ör. `foo.framework/foo`) bu dizinde arar. Ardından, dyld **sağlanan yolu olduğu gibi** dener (göreli yollar için geçerli çalışma dizinini kullanır). Son olarak, eski ikili dosyalar için dyld bazı yedek konumları dener. **`$DYLD_FALLBACK_FRAMEWORK_PATH`** başlatma sırasında ayarlanmışsa, dyld bu dizinlerde arama yapar. Aksi hâlde önce (süreç kısıtlanmamışsa macOS'ta) **`/Library/Frameworks`** , ardından **`/System/Library/Frameworks`** konumunda arama yapar.
  1. `$DYLD_FRAMEWORK_PATH`
  2. sağlanan yol (kısıtlanmamışsa göreli yollar için geçerli çalışma dizinini kullanır)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (kısıtlanmamışsa)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Yol bir framework yoluyla ilgiliyse, ele geçirme yöntemi şöyle olur:
>
> - Süreç **kısıtlanmamışsa**, belirtilen ortam değişkenlerinden yararlanarak **geçerli çalışma dizinine (CWD) göreli yolu** kötüye kullanmak (süreç kısıtlıysa ortam değişkenlerinin belgelerde belirtilmemiş olsa bile DYLD\_\* kaldırıldığını unutmayın)

- Yol **bir eğik çizgi içeriyor ancak framework yolu değilse** (yani bir dylib'e giden tam veya kısmi bir yolsa), dlopen() önce (ayarlanmışsa) **`$DYLD_LIBRARY_PATH`** konumuna bakar (yoldaki yaprak kısmını kullanarak). Ardından dyld **sağlanan yolu dener** (göreli yollar için geçerli çalışma dizinini kullanır; ancak yalnızca kısıtlanmamış süreçlerde). Son olarak, eski ikili dosyalar için dyld yedek konumları dener. **`$DYLD_FALLBACK_LIBRARY_PATH`** başlatma sırasında ayarlanmışsa, dyld bu dizinlerde arama yapar; aksi hâlde (süreç kısıtlanmamışsa) **`/usr/local/lib/`** konumuna, ardından **`/usr/lib/`** konumuna bakar.
  1. `$DYLD_LIBRARY_PATH`
  2. sağlanan yol (kısıtlanmamışsa göreli yollar için geçerli çalışma dizinini kullanır)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (sınırsızsa)
  5. `/usr/lib/`

> [!CAUTION]
> Adında eğik çizgiler varsa ve bir framework değilse, ele geçirmenin yolu şöyle olur:
>
> - İkili dosya **sınırsızsa** , CWD'den veya `/usr/local/lib` dizininden bir şey yüklemek (ya da belirtilen ortam değişkenlerinden birini kötüye kullanmak) mümkündür.

> [!TIP]
> Not: **dlopen aramasını denetlemek** için **hiçbir** yapılandırma dosyası yoktur.
>
> Not: Setuid/setgid çalıştırılabilir dosyalarında veya AMFI'nin kısıtlı kabul ettiği başka bir süreçte **`DYLD_*` değişkenleri ayıklanır**; tüm ortam değişkenleri değil. Yalnızca yetkilendirmeler bu kısıtlamanın uygulandığı anlamına gelmez; [AMFI ayıklamasını](#prune-dyld_-env-variables) ve [kitaplık doğrulamasını](#library-validation) ayrı ayrı kontrol edin.<sup>[[1]](#references)</sup>
>
> Not: Apple platformları, 32 bit ve 64 bit kitaplıkları birleştirmek için "evrensel" dosyalar kullanır. Bu, **32 bit ve 64 bit için ayrı arama yolları olmadığı** anlamına gelir.
>
> Not: Apple platformlarında çoğu işletim sistemi dylib'i **dyld önbelleğinde birleştirilir** ve diskte bulunmaz. Bu nedenle, bir işletim sistemi dylib'inin mevcut olup olmadığını önceden kontrol etmek için **`stat()`** çağırmak **işe yaramaz**. Ancak **`dlopen_preflight()`** , uyumlu bir mach-o dosyasını bulmak için **`dlopen()`** ile aynı adımları kullanır.

**Yolları kontrol edin**

Tüm seçenekleri aşağıdaki kodla inceleyelim:

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

Derleyip çalıştırdığınızda, **her kitaplığın hangi konumlarda bulunmaya çalışıldığını ancak başarılı olunamadığını** görebilirsiniz. Ayrıca, **FS günlüklerini filtreleyebilirsiniz**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Göreli Yolun Ele Geçirilmesi

**ayrıcalıklı bir ikili dosya/uygulama** (SUID’li veya güçlü yetkilere sahip bir ikili dosya gibi) bir kitaplığı **göreli bir yoldan yüklüyorsa** (örneğin `@executable_path` ya da `@loader_path` kullanarak) ve **Kitaplık Doğrulaması devre dışıysa**, ikili dosyayı, saldırganın **göreli yol üzerinden yüklenen kitaplığı değiştirebileceği** bir konuma taşımak ve bunu sürece kod enjekte etmek için kötüye kullanmak mümkün olabilir.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>`DYLD_*` ortam değişkenlerini ayıklama

Eski `dyld` sürümleri (`dyld2.cpp`) bu kararı süreç içinde `issetugid()`, `hasRestrictedSegment()` ve `csops(CS_OPS_STATUS)` ile veriyordu. **Güncel `dyld` sürümünde bu karar AMFI'ye devredilmiştir** ve kod, `dyld/DyldProcessConfig.cpp` dosyasındaki `ProcessConfig::Security::Security()` içinde yer alır:<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

Buradan çıkarılması gereken iki nokta var:

- Ayıklama yalnızca **macOS / Mac Catalyst / DriverKit** üzerinde gerçekleşir ve yalnızca AMFI `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache` seçeneklerinin **hiçbirine** izin vermediğinde uygulanır.
- AMFI sorgusunda çalıştırılabilir dosyanın kendi özellikleri kullanılır:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

burada `isRestricted()`, doğrudan `__RESTRICT` segmenti kontrolüdür (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Ardından `pruneEnvVars()`, adı `DYLD_` ile başlayan **tüm** değişkenleri kaldırır ve `apple[]` parametrelerini aşağı kaydırır; böylece kısıtlı bir sürecin alt süreçleri de bunları devralmaz:

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> Pratik sonuç: **`DYLD_*`, işlem kısıtlandığında budanır** — setuid/setgid, `__RESTRICT/__restrict` bölümü veya AMFI'nin yol/yazdırma işaretlerini vermeyi reddettiği, güçlendirilmiş çalışma zamanı/entitlement içeren ikililer. Bunun yerine işlemde yalnızca **kitaplık doğrulaması** (`CS_REQUIRE_LV`) varsa değişkenler korunur, ancak eklenen dylib'in **aynı Team ID** ile (veya Apple tarafından) imzalanmış olması gerekir; dolayısıyla kodu gerçekten yüklemek için kitaplık doğrulamasını devre dışı bırakan entitlement'lardan birine ihtiyacınız vardır.

Kararı artık AMFI verdiğinden, belirli bir ikilinin ne alacağını öğrenmenin en hızlı yolu `dyld`'in kendisine değil, AMFI'nin dayandığı şeylere — entitlement'lara ve imzalama işaretlerine — bakmaktır:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Kısıtlamaları denetle

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID ve SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>`__RESTRICT` bölümü ve `__restrict` segmenti

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Güçlendirilmiş çalışma zamanı

Keychain'de yeni bir sertifika oluşturun ve ikiliyi imzalamak için kullanın:

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> İşaretleri **`0x0(none)`** olan ikililer bulunsa bile, çalıştırıldıklarında dinamik olarak **`CS_RESTRICT`** işaretini alabileceklerini ve bu nedenle bu tekniğin bunlarda işe yaramayacağını unutmayın.
>
> Bir sürecin bu işarete sahip olup olmadığını [**buradaki csops**](https://github.com/axelexic/CSOps) ile denetleyebilirsiniz:
>
> ```bash
> csops -status <pid>
> ```
>
> ardından 0x800 işaretinin etkin olup olmadığını denetleyin.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT` denetimi)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (işlem başlatma ve kitaplık ekleme)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — macOS'ta Dylib Ele Geçirme: Öldü mü, Yaşıyor mu?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Mac yazılımlarını dağıtım için paketleme](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
