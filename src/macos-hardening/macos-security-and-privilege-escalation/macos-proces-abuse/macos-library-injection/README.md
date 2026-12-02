# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS Kütüphane Enjeksiyonu

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> **dyld'nin kaynak kodu açıktır** ve [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) adresinde bulunabilir; ayrıca **şu tür bir URL** kullanılarak tar arşivi olarak indirilebilir: [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld Süreci**

Dyld'nin kütüphaneleri ikili dosyalara nasıl yüklediğine şuradan göz atın:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Ayrıca bkz.: [Yansıtmalı Mach-O Yükleme](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Bu, Linux'taki [**LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload) gibidir. Çalıştırılacak bir sürece, belirli bir yoldaki kütüphaneyi yüklemesini belirtmeyi sağlar (ortam değişkeni etkinse)<sup>[[4]](#references)</sup>

Bu teknik, **bir ASEP tekniği olarak da kullanılabilir**; çünkü yüklü her uygulamanın, `LSEnvironmental` adlı bir anahtar kullanarak **ortam değişkenlerinin atanmasına** olanak tanıyan "Info.plist" adlı bir plist dosyası vardır.

> [!TIP]
> Apple, 2012'den beri **`DYLD_INSERT_LIBRARIES`** değişkeninin **etkisini önemli ölçüde azaltmıştır**. Aşağıdaki durumlardan herhangi biri geçerliyse bir süreç **kısıtlanmış** kabul edilir; bu durumda `dyld`, ortamındaki tüm `DYLD_*` değişkenlerini siler:
>
> - İkili dosya `setuid/setgid`
> - Mach-O dosyasında bir **`__RESTRICT/__restrict`** bölümü bulunur
> - İkili dosya hardened runtime ile imzalanmıştır ve AMFI ona "path/print variables" izinlerini vermemiştir; yani [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup> bulunmaz
>   - Bir ikili dosyanın **entitlement'larını** şu komutla kontrol edin: `codesign -dv --entitlements :- </path/to/bin>`
>
> Güncel `dyld` sürümünde buna artık yalnızca `dyld` karar vermez: `ProcessConfig::Security::Security()`, `amfi_check_dyld_policy_self()` aracılığıyla **AMFI**'ye danışır ve ardından `pruneEnvVars()` çağrısını yapar. Kodun ayrıntıları aşağıdaki [`DYLD_*` ortam değişkenlerini temizleme](#prune-dyld_-env-variables) bölümünde adım adım incelenmektedir.

### <span class="translation-source-anchor" id="library-validation"></span>Kütüphane Doğrulaması

İkili dosya **`DYLD_INSERT_LIBRARIES`** ortam değişkenine izin verse bile kütüphanenin imzasını doğruluyorsa özel bir kütüphaneyi yüklemez.

Özel bir kütüphanenin yüklenebilmesi için ikili dosyanın **aşağıdaki entitlement'lardan birine** sahip olması gerekir:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

veya ikili dosya **hardened runtime bayrağına** ya da **library validation bayrağına** sahip **olmamalıdır**.

Bir ikili dosyada **hardened runtime** olup olmadığını şu yöntemle kontrol edebilirsiniz: `codesign --display --verbose <bin>` çalışma zamanı bayrağını **`CodeDirectory`** içinde kontrol ederek görebilirsiniz. Örneğin: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Bir kütüphane, **binary ile aynı sertifikayla imzalanmışsa** onu da yükleyebilirsiniz.

Bunun nasıl kötüye kullanılabileceğine dair bir örnek bulun ve şu konudaki kısıtlamaları inceleyin:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dylib Hijacking

> [!CAUTION]
> Dylib hijacking saldırıları gerçekleştirmek için **önceki Library Validation kısıtlamalarının da geçerli olduğunu** unutmayın.

Windows'ta olduğu gibi macOS'te de **uygulamaların rastgele kod yürütmesini sağlamak** için **dylib'leri hijack edebilirsiniz**. Normal bir kullanıcı hesabıyla bu mümkün olmayabilir, çünkü bir yere yazmak `.app` bir kütüphaneyi ele geçirmek için kullanılan bir bundle, TCC izni gerektirebilir.\
Ancak **macOS** uygulamalarının kütüphaneleri **yükleme** biçimi, Windows'a göre **daha kısıtlıdır**. Kötü amaçlı yazılım geliştiricileri bu tekniği **gizlenmek** için hâlâ kullanabilir, ancak ayrıcalıkları yükseltmek amacıyla kötüye kullanılması çok daha düşük bir olasılıktır.

Her şeyden önce, yüklenecek kütüphanelerin **tam yolunun belirtilmesi**, **MacOS ikili dosyalarında daha yaygındır**. İkincisi, **MacOS hiçbir zaman** kütüphaneleri **$PATH** klasörlerinde aramaz.

Bu işlevsellikle ilgili **ana** **kod**, **`ImageLoader::recursiveLoadLibraries`** içinde, `ImageLoader.cpp` dosyasında bulunur.

Bir macho ikili dosyasının kütüphaneleri yüklemek için kullanabileceği **4 farklı başlık komutu** vardır:

- **`LC_LOAD_DYLIB`** komutu, bir dylib yüklemek için yaygın olarak kullanılan komuttur.
- **`LC_LOAD_WEAK_DYLIB`** komutu önceki komut gibi çalışır, ancak dylib bulunamazsa yürütme herhangi bir hata olmadan devam eder.
- **`LC_REEXPORT_DYLIB`** komutuyla sembolleri başka bir kütüphaneden proxy’ler (veya yeniden dışa aktarır).
- **`LC_LOAD_UPWARD_DYLIB`** komutu, iki kütüphane birbirine bağımlı olduğunda kullanılır (buna _yukarı yönlü bağımlılık_ denir).

Ancak **2 tür dylib hijacking** vardır:

- **Eksik zayıf bağlantılı kütüphaneler**: Bu, uygulamanın **LC_LOAD_WEAK_DYLIB** ile yapılandırılmış ancak mevcut olmayan bir kütüphaneyi yüklemeye çalışacağı anlamına gelir. Dolayısıyla, **bir saldırgan beklenen konuma bir dylib yerleştirirse bu dylib yüklenir**.
  - Bağlantının "zayıf" olması, kütüphane bulunmasa bile uygulamanın çalışmaya devam edeceği anlamına gelir.
  - Bununla **ilgili kod** şu fonksiyondadır `ImageLoaderMachO::doGetDependentLibraries` -in `ImageLoaderMachO.cpp` nerede `lib->required` yalnızca budur `false` ne zaman `LC_LOAD_WEAK_DYLIB` doğrudur.
  - İkili dosyalardaki **zayıf bağlantılı kütüphaneleri bulun** (ileride hijacking kütüphanelerinin nasıl oluşturulacağına dair bir örnek bulacaksınız):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **@rpath ile yapılandırılmış**: Mach-O ikili dosyaları şu komutları içerebilir: **`LC_RPATH`** ve **`LC_LOAD_DYLIB`**. Bu komutların **değerlerine** bağlı olarak **kütüphaneler**, **farklı dizinlerden** **yüklenecek**.
  - **`LC_RPATH`** binary tarafından kütüphaneleri yüklemek için kullanılan bazı klasörlerin yollarını içerir.
  - **`LC_LOAD_DYLIB`** yüklenecek belirli kütüphanelerin yollarını içerir. Bu yollar **`@rpath`** içerebilir; bu ifade **değiştirilerek** **`LC_RPATH`** değerleri kullanılır. Birden fazla **`LC_RPATH`** yolu varsa her biri kütüphaneyi aramak için kullanılır. Örnek:
    - **`LC_LOAD_DYLIB`** içinde `@rpath/library.dylib` ve **`LC_RPATH`** içinde `/application/app.app/Contents/Framework/v1/` ile `/application/app.app/Contents/Framework/v2/` varsa, `library.dylib` yüklenirken her iki klasör de aranır. Kütüphane `[...]/v1/` içinde yoksa saldırgan onu buraya yerleştirerek `[...]/v2/` içindeki gerçek kütüphanenin yüklenmesini ele geçirebilir; **`LC_LOAD_DYLIB`** içindeki yol sırası izlenir.
  - İkili dosyalardaki **rpath yollarını ve kütüphaneleri bulun**: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: **Ana yürütülebilir dosyayı** içeren dizinin **yoludur**.
>
> **`@loader_path`**: Yükleme komutunu içeren **Mach-O ikili dosyasının** bulunduğu **dizinin** **yoludur**.
>
> - Bir yürütülebilir dosyada kullanıldığında, **`@loader_path`** pratikte **aynı** şeydir **`@executable_path`**.
> - Bir **dylib** içinde kullanıldığında, **`@loader_path`** **dylib** dosyasının **yolunu** verir.

Bu işlevi kötüye kullanarak **ayrıcalıkları yükseltmek**, **root** **tarafından** çalıştırılan bir **uygulamanın**, **saldırganın yazma iznine sahip olduğu bir klasördeki kütüphaneyi** **aradığı** nadir durumda mümkündür.

> [!TIP]
> Uygulamalardaki **eksik kütüphaneleri** bulmak için kullanışlı bir **tarayıcı**: [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) veya bir [**CLI sürümü**](https://github.com/pandazheng/DylibHijack).\
> Bu teknik hakkında **teknik ayrıntılar içeren güzel bir rapor** [**burada**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Örnek**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen Ele Geçirme

> [!CAUTION]
> Dlopen hijacking saldırılarını gerçekleştirmek için **önceki Library Validation kısıtlamalarının da geçerli olduğunu** unutmayın.

Şuradan **`man dlopen`**:

- Yol **eğik çizgi karakteri içermiyorsa** (yani yalnızca bir dosya adından oluşuyorsa), **dlopen() arama yapar**. Başlatma sırasında **`$DYLD_LIBRARY_PATH`** ayarlanmışsa dyld önce **o dizinde arama yapar**. Ardından, çağrıyı yapan mach-o dosyası veya ana yürütülebilir dosya bir **`LC_RPATH`** belirtiyorsa dyld **bu dizinlerde arama yapar**. Sonra, süreç **kısıtlanmamışsa** dyld **geçerli çalışma dizininde** arama yapar. Son olarak dyld, eski ikili dosyalar için bazı alternatif konumları dener. Başlatma sırasında **`$DYLD_FALLBACK_LIBRARY_PATH`** ayarlanmışsa dyld **bu dizinlerde** arama yapar; aksi hâlde dyld önce **`/usr/local/lib/`** içinde (süreç kısıtlanmamışsa), ardından **`/usr/lib/`** içinde arama yapar (bu bilgi **`man dlopen`** kaynağından alınmıştır).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(kısıtlanmamışsa)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (kısıtlanmamışsa)
  6. `/usr/lib/`

> [!CAUTION]
> Adında eğik çizgi yoksa ele geçirme için 2 yol vardır:
>
> - Herhangi bir **`LC_RPATH`** **yazılabilir durumdaysa** (ancak imza kontrol edilir; dolayısıyla bunun için ikili dosyanın da kısıtlanmamış olması gerekir)
> - İkili dosya **kısıtlanmamışsa** CWD'den bir şey yüklemek (veya belirtilen ortam değişkenlerinden birini kötüye kullanmak) mümkündür

- Yol **bir framework yoluna benziyorsa** (ör. `/stuff/foo.framework/foo`), başlatma sırasında **`$DYLD_FRAMEWORK_PATH`** ayarlanmışsa dyld önce **framework yolunun kalan kısmını** (ör. `foo.framework/foo`) bu dizinde arar. Ardından dyld **belirtilen yolu olduğu gibi** dener (göreli yollar için geçerli çalışma dizinini kullanarak). Son olarak dyld, eski ikili dosyalar için bazı alternatif konumları dener. Başlatma sırasında **`$DYLD_FALLBACK_FRAMEWORK_PATH`** ayarlanmışsa dyld bu dizinlerde arama yapar. Aksi hâlde önce **`/Library/Frameworks`** içinde (macOS'te süreç kısıtlanmamışsa), ardından **`/System/Library/Frameworks`** içinde arama yapar.
  1. `$DYLD_FRAMEWORK_PATH`
  2. belirtilen yol (kısıtlanmamışsa göreli yollar için geçerli çalışma dizinini kullanarak)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (kısıtlanmamışsa)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Bir framework yolu söz konusuysa onu ele geçirmenin yolu şudur:
>
> - Süreç **kısıtlanmamışsa**, **CWD'den başlayan göreli yolu** veya belirtilen ortam değişkenlerini kötüye kullanmak (belgelerde belirtilmese de süreç kısıtlanmışsa DYLD\_\* ortam değişkenleri kaldırılır)

- Yol **eğik çizgi içeriyorsa ancak bir framework yolu değilse** (yani bir dylib’e giden tam veya kısmi bir yolsa), dlopen() önce (ayarlanmışsa) **`$DYLD_LIBRARY_PATH`** içinde arar (yolun son bileşenini kullanarak). Ardından dyld **sağlanan yolu dener** (göreli yollar için geçerli çalışma dizinini kullanır; ancak bunu yalnızca kısıtlanmamış süreçlerde yapar). Son olarak, eski ikili dosyalar için dyld alternatif konumları dener. Başlatma sırasında **`$DYLD_FALLBACK_LIBRARY_PATH`** ayarlanmışsa dyld bu dizinlerde arama yapar; aksi takdirde dyld **`/usr/local/lib/`** içinde (süreç kısıtlanmamışsa), ardından **`/usr/lib/`** içinde arama yapar.
  1. `$DYLD_LIBRARY_PATH`
  2. sağlanan yol (kısıtlanmamışsa göreli yollar için geçerli çalışma dizinini kullanarak)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (kısıtlanmamışsa)
  5. `/usr/lib/`

> [!CAUTION]
> Ad eğik çizgiler içeriyorsa ve bir framework değilse, bunu ele geçirmenin yolu şudur:
>
> - İkili dosya **kısıtlanmamışsa**, geçerli çalışma dizininden veya `/usr/local/lib` konumundan bir şey yüklemek mümkündür (ya da belirtilen ortam değişkenlerinden biri kötüye kullanılabilir).

> [!TIP]
> Not: **dlopen aramasını kontrol etmek** için **hiçbir** yapılandırma dosyası yoktur.
>
> Not: Ana yürütülebilir dosya bir **set\[ug]id ikili dosyasıysa veya yetkilerle kod imzalanmışsa**, **tüm ortam değişkenleri yok sayılır** ve yalnızca tam yol kullanılabilir (daha ayrıntılı bilgi için [DYLD_INSERT_LIBRARIES kısıtlamalarına bakın](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions)).
>
> Not: Apple platformları, 32 bit ve 64 bit kütüphaneleri birleştirmek için “universal” dosyalar kullanır. Bu, **ayrı 32 bit ve 64 bit arama yolları olmadığı** anlamına gelir.
>
> Not: Apple platformlarında işletim sistemi dylib’lerinin çoğu **dyld önbelleğinde birleştirilmiştir** ve diskte bulunmaz. Bu nedenle, bir işletim sistemi dylib’inin varlığını önceden kontrol etmek için **`stat()`** çağırmak **işe yaramaz**. Ancak **`dlopen_preflight()`**, uyumlu bir mach-o dosyası bulmak için **`dlopen()`** ile aynı adımları kullanır.

**Yolları kontrol etme**

Aşağıdaki kodla tüm seçenekleri kontrol edelim:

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

Derleyip çalıştırırsanız, **her kütüphanenin nerede arandığını ancak bulunamadığını** görebilirsiniz. Ayrıca **FS günlüklerini filtreleyebilirsiniz**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="göreli-yolun-ele-geçirilmesi"></span><span class="translation-source-anchor" id="relative-path-hijacking"></span>Göreli Yol Ele Geçirme

**Ayrıcalıklı bir ikili dosya/uygulama** (örneğin bir SUID veya güçlü yetkilere sahip bir ikili dosya) **göreli bir yoldan** kütüphane yüklüyorsa (örneğin ... kullanarak `@executable_path` veya `@loader_path`) ve **Library Validation devre dışıysa**, ikili dosyayı saldırganın **göreli yoldan yüklenen kütüphaneyi değiştirebileceği** bir konuma taşımak ve bunu kullanarak sürece kod enjekte etmek mümkün olabilir.

## <span class="translation-source-anchor" id="prune-dyld_-ortam-değişkenleri"></span><span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Prune `DYLD_*` env değişkenleri

Daha eski `dyld` sürümler (`dyld2.cpp`) buna süreç içinde şununla karar verdi `issetugid()`, `hasRestrictedSegment()` ve `csops(CS_OPS_STATUS)`. **mevcut durumda `dyld` karar AMFI'ye bırakılır**, ve kod şurada bulunur `ProcessConfig::Security::Security()` içinde `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

- Ayıklama yalnızca **macOS / Mac Catalyst / DriverKit** üzerinde ve AMFI `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache` öğelerinin **hiçbirini** vermediğinde gerçekleşir.
- AMFI sorgusuna yürütülebilir dosyanın kendi özellikleri sağlanır:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

burada `isRestricted()` kelimenin tam anlamıyla `__RESTRICT` segment kontrolüdür (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` ardından adı `DYLD_` ile başlayan **her** değişkeni kaldırır ve `apple[]` parametrelerini aşağı kaydırır; böylece kısıtlanmış bir işlemin alt işlemleri de bunları devralmaz:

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
> Pratik sonuç: **`DYLD_*`**, süreç kısıtlandığında ayıklanır — setuid/setgid, bir `__RESTRICT/__restrict` bölümü veya AMFI'nin path/print bayraklarını vermeyi reddettiği hardened-runtime/entitlement sahibi ikili dosyalar söz konusu olduğunda. Süreçte bunun yerine yalnızca **library validation** (`CS_REQUIRE_LV`) varsa değişkenler korunur, ancak eklenen dylib'in **aynı Team ID** ile (veya Apple tarafından) imzalanmış olması gerekir; dolayısıyla kodu gerçekten yerleştirmek için library validation'ı devre dışı bırakan entitlement'lardan birine ihtiyacınız vardır.

Karar artık AMFI'ye ait olduğundan, belirli bir ikili dosyanın hangi izinleri alacağını öğrenmenin en hızlı yolu `dyld` dosyasının kendisine bakmak değil, AMFI'nin karar verirken esas aldığı entitlement'lara ve imzalama bayraklarına bakmaktır:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Kısıtlamaları Kontrol Etme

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

### <span class="translation-source-anchor" id="bölüm-__restrict-__restrict-segmentiyle-birlikte"></span><span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Bölüm `__RESTRICT`, `__restrict` segmentiyle

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### Hardened runtime

Keychain'de yeni bir sertifika oluşturun ve binary'yi imzalamak için kullanın:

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
> **`0x0(none)`** bayraklarıyla imzalanmış binary'ler bile çalıştırıldıklarında dinamik olarak **`CS_RESTRICT`** bayrağını alabilir; bu nedenle bu teknik onlarda işe yaramaz.
>
> Bir proc'un bu bayrağa sahip olup olmadığını kontrol edebilirsiniz ([**csops'u buradan edinin**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> ve ardından 0x800 bayrağının etkin olup olmadığını kontrol edin.

## <span class="translation-source-anchor" id="kaynaklar"></span>References

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT` denetimi)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (süreç başlatma ve kütüphane ekleme)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
