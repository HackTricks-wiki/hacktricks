# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS Kütüphane Enjeksiyonu

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> **dyld'nin kaynak kodu açıktır** ve [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) adresinde bulunabilir. Ayrıca **şunun gibi bir URL** kullanılarak tar arşivi olarak indirilebilir: [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld Süreci**

Dyld'nin ikili dosyalar içinde kütüphaneleri nasıl yüklediğine şuradan göz atın:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Ayrıca bkz.: [Yansıtmalı Mach-O Yükleme](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Bu, Linux'taki [**LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload) gibidir. Çalıştırılacak bir sürecin, belirli bir yoldaki kütüphaneyi yüklemesini sağlar (ortam değişkeni etkinse)<sup>[[4]](#references)</sup>

Bu teknik, **ASEP tekniği olarak da kullanılabilir**; çünkü yüklü her uygulamanın, `LSEnvironmental` adlı bir anahtar kullanılarak **ortam değişkenlerinin atanmasına** olanak tanıyan "Info.plist" adlı bir plist dosyası vardır.

> [!TIP]
> Apple, 2012'den bu yana **`DYLD_INSERT_LIBRARIES`** değişkeninin **gücünü büyük ölçüde azalttı**. Aşağıdaki koşullardan herhangi biri geçerliyse bir süreç **kısıtlı** kabul edilir; bu durumda `dyld`, sürecin ortamındaki tüm `DYLD_*` değişkenlerini siler:
>
> - İkili dosya `setuid/setgid`
> - Mach-O dosyasında bir **`__RESTRICT/__restrict`** bölümü vardır
> - İkili dosya hardened runtime ile imzalanmıştır ve AMFI, dosyaya "path/print variables" izinlerini vermemiştir; yani [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup> yoktur
>   - Bir ikili dosyanın **entitlement'larını** şu komutla kontrol edin: `codesign -dv --entitlements :- </path/to/bin>`
>
> Güncel `dyld` sürümünde buna artık yalnızca `dyld` karar vermez: `ProcessConfig::Security::Security()`, `amfi_check_dyld_policy_self()` aracılığıyla **AMFI**'ye danışır ve ardından `pruneEnvVars()` çağrısını yapar. İlgili kod, aşağıdaki [`DYLD_*` ortam değişkenlerini temizleme](#prune-dyld_-env-variables) bölümünde adım adım incelenmektedir.

### <span class="translation-source-anchor" id="library-validation"></span>Kütüphane Doğrulaması

İkili dosya **`DYLD_INSERT_LIBRARIES`** ortam değişkenine izin verse bile kütüphanenin imzasını doğruluyorsa özel bir kütüphaneyi yüklemez.

Özel bir kütüphanenin yüklenebilmesi için ikili dosyanın **aşağıdaki entitlement'lardan birine** sahip olması gerekir:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

veya ikili dosya **hardened runtime bayrağına** ya da **library validation bayrağına** **sahip olmamalıdır**.

Bir ikili dosyada **hardened runtime** olup olmadığını şununla kontrol edebilirsiniz: `codesign --display --verbose <bin>` bayrağın çalışma zamanında kontrol edildiği yer **`CodeDirectory`** gibi: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Bir kütüphane, **binary ile aynı sertifikayla imzalanmışsa** onu da yükleyebilirsiniz.

Bunun nasıl kötüye kullanılabileceğine dair bir örnek bulun ve kısıtlamaları şurada inceleyin:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dylib Hijacking

> [!CAUTION]
> Dylib hijacking saldırıları gerçekleştirmek için **önceki Library Validation kısıtlamalarının da geçerli olduğunu** unutmayın.

Windows'ta olduğu gibi macOS'ta da **uygulamaların rastgele kod çalıştırmasını** sağlamak için **dylib'leri hijack edebilirsiniz**. Normal bir kullanıcı hesabıyla bu mümkün olmayabilir, çünkü bir yere yazmak `.app` bir kütüphaneyi ele geçirmek için kullanılan bir bundle, TCC izni gerektirebilir.\
Ancak **macOS** uygulamalarının kütüphaneleri **yükleme** biçimi, Windows'a göre **daha kısıtlıdır**. Kötü amaçlı yazılım geliştiricileri bu tekniği **gizlilik** için hâlâ kullanabilir, ancak ayrıcalıkları yükseltmek için kötüye kullanmaları çok daha düşük bir olasılıktır.

Öncelikle, **MacOS ikili dosyalarının yüklenecek kütüphanelerin tam yolunu belirtmesine daha sık rastlanır**. İkincisi, **MacOS kütüphaneleri asla** **$PATH** içindeki klasörlerde **aramaz**.

Bu işlevsellikle ilgili **kodun** **ana** bölümü şuradadır: **`ImageLoader::recursiveLoadLibraries`** içinde `ImageLoader.cpp`.

Bir macho ikili dosyası, kütüphaneleri yüklemek için **4 farklı başlık komutu** kullanabilir:

- **`LC_LOAD_DYLIB`** komutu, bir dylib yüklemek için kullanılan yaygın komuttur.
- **`LC_LOAD_WEAK_DYLIB`** komutu önceki komut gibi çalışır, ancak dylib bulunamazsa yürütme herhangi bir hata olmadan devam eder.
- **`LC_REEXPORT_DYLIB`** komutuyla farklı bir kütüphanedeki sembolleri proxy’ler (veya yeniden dışa aktarır).
- **`LC_LOAD_UPWARD_DYLIB`** komutu, iki kütüphane birbirine bağımlı olduğunda kullanılır (buna _yukarı yönlü bağımlılık_ denir).

Ancak **2 tür dylib hijacking** vardır:

- **Eksik weak linkli kütüphaneler**: Bu, uygulamanın **LC_LOAD_WEAK_DYLIB** ile yapılandırılmış ancak mevcut olmayan bir kütüphaneyi yüklemeye çalışacağı anlamına gelir. Bu durumda, **bir saldırgan beklenen konuma bir dylib yerleştirirse bu dylib yüklenir**.
  - Bağın "weak" olması, kütüphane bulunmasa bile uygulamanın çalışmaya devam edeceği anlamına gelir.
  - Bununla **ilgili kod**, şu fonksiyondadır `ImageLoaderMachO::doGetDependentLibraries` -in `ImageLoaderMachO.cpp` nerede `lib->required` yalnızca `false` ne zaman `LC_LOAD_WEAK_DYLIB` doğrudur.
  - İkili dosyalarda **zayıf bağlanmış kütüphaneleri bulun** (ileride kütüphane ele geçirme amacıyla kullanılacak kütüphanelerin nasıl oluşturulacağına dair bir örnek var):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **@rpath ile yapılandırılmış**: Mach-O ikili dosyaları şu komutlara sahip olabilir **`LC_RPATH`** ve **`LC_LOAD_DYLIB`**. Bu komutların **değerlerine** göre **kütüphaneler**, **farklı dizinlerden** **yüklenecek**.
  - **`LC_RPATH`** binary tarafından kütüphaneleri yüklemek için kullanılan bazı klasörlerin yollarını içerir.
  - **`LC_LOAD_DYLIB`** yüklenecek belirli kütüphanelerin yollarını içerir. Bu yollar **`@rpath`** içerebilir; bunlar **değiştirilecek** ve yerlerine şu konumdaki değerler konacak: **`LC_RPATH`**. **`LC_RPATH`** içinde birden fazla yol varsa her biri yüklenecek kütüphaneyi aramak için kullanılacaktır. Örnek:
    - Eğer **`LC_LOAD_DYLIB`** içerir `@rpath/library.dylib` ve **`LC_RPATH`** içerir `/application/app.app/Contents/Framework/v1/` ve `/application/app.app/Contents/Framework/v2/`. Her iki klasör de yükleme yapmak için kullanılacak `library.dylib`. Kütüphane içinde mevcut değilse `[...]/v1/` ve bir saldırgan, kütüphanenin şu konumdaki yüklenmesini ele geçirmek için onu oraya yerleştirebilir `[...]/v2/` **`LC_LOAD_DYLIB`** içindeki yol sırası takip edilir.
  - **rpath yollarını ve kütüphaneleri bulun** ikili dosyalarda şu komutla: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: **Ana yürütülebilir dosyayı** içeren dizinin **yoludur**.
>
> **`@loader_path`**: Yükleme komutunu içeren **Mach-O binary** dosyasının bulunduğu **dizinin** **yoludur**.
>
> - Yürütülebilir bir dosyada kullanıldığında, **`@loader_path`** fiilen **aynı** ile **`@executable_path`**.
> - Bir **dylib** içinde kullanıldığında, **`@loader_path`** **dylib** dosyasının **yolunu** verir.

Bu işlevi kötüye kullanarak **ayrıcalıkları yükseltmek**, **root** **tarafından** **çalıştırılan** bir **uygulamanın**, **saldırganın yazma iznine sahip olduğu bir klasörde bir kütüphane aradığı** nadir durumda mümkün olabilir.

> [!TIP]
> Uygulamalardaki **eksik kütüphaneleri** bulmak için kullanışlı bir **tarayıcı** [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) veya bir [**CLI sürümü**](https://github.com/pandazheng/DylibHijack).\
> Bu teknik hakkında **teknik ayrıntılar içeren kapsamlı bir raporu** [**burada**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Örnek**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen Ele Geçirme

> [!CAUTION]
> Dlopen ele geçirme saldırıları gerçekleştirmek için **önceki Library Validation kısıtlamalarının da geçerli olduğunu** unutmayın.

Şuradan **`man dlopen`**:

- Yol **eğik çizgi karakteri içermiyorsa** (yani yalnızca bir dosya adından oluşuyorsa), **dlopen() arama yapar**. Başlatma sırasında **`$DYLD_LIBRARY_PATH`** ayarlanmışsa dyld önce **o dizinde arama yapar**. Ardından, çağrıyı yapan mach-o dosyası veya ana yürütülebilir dosya bir **`LC_RPATH`** belirtiyorsa dyld **bu dizinlerde arama yapar**. Sonra, süreç **kısıtlanmamışsa** dyld **geçerli çalışma dizininde** arama yapar. Son olarak dyld, eski ikili dosyalar için bazı alternatifleri dener. Başlatma sırasında **`$DYLD_FALLBACK_LIBRARY_PATH`** ayarlanmışsa dyld **bu dizinlerde** arama yapar; aksi takdirde dyld **`/usr/local/lib/`** içinde (süreç kısıtlanmamışsa), ardından **`/usr/lib/`** içinde arama yapar (bu bilgi **`man dlopen`** kaynağından alınmıştır).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(kısıtlanmamışsa)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (kısıtlanmamışsa)
  6. `/usr/lib/`

> [!CAUTION]
> Ad eğik çizgi içermiyorsa hijacking gerçekleştirmenin 2 yolu vardır:
>
> - Herhangi bir **`LC_RPATH`** **yazılabilirse** (ancak imza denetlendiğinden, bunun için ikili dosyanın da kısıtlanmamış olması gerekir)
> - İkili dosya **kısıtlanmamışsa**, CWD'den bir şey yüklemek (veya belirtilen ortam değişkenlerinden birini kötüye kullanmak) mümkündür

- Yol **bir framework yoluna benziyorsa** (ör. `/stuff/foo.framework/foo`), başlatma sırasında **`$DYLD_FRAMEWORK_PATH`** ayarlanmışsa dyld önce bu dizinde **framework yolunun ilgili kısmını** (ör. `foo.framework/foo`) arar. Ardından dyld, **verilen yolu olduğu gibi** dener (göreli yollar için geçerli çalışma dizinini kullanarak). Son olarak dyld, eski ikili dosyalar için bazı alternatifleri dener. Başlatma sırasında **`$DYLD_FALLBACK_FRAMEWORK_PATH`** ayarlanmışsa dyld bu dizinlerde arama yapar. Aksi takdirde **`/Library/Frameworks`** içinde (macOS'te süreç kısıtlanmamışsa), ardından **`/System/Library/Frameworks`** içinde arama yapar.
  1. `$DYLD_FRAMEWORK_PATH`
  2. verilen yol (kısıtlanmamışsa göreli yollar için geçerli çalışma dizini kullanılarak)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (kısıtlanmamışsa)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Bir framework yolu söz konusuysa hijacking şu şekilde gerçekleştirilebilir:
>
> - Süreç **kısıtlanmamışsa**, **CWD'den göreli yolu** veya belirtilen ortam değişkenlerini kötüye kullanarak (belgelerde belirtilmese de süreç kısıtlanmışsa DYLD\_\* ortam değişkenleri kaldırılır)

- Yol **eğik çizgi içeriyor ancak bir framework yolu değilse** (yani bir dylib’e giden tam veya kısmi bir yolsa), dlopen() önce (ayarlanmışsa) **`$DYLD_LIBRARY_PATH`** içinde arar (yoldaki son bileşeni kullanarak). Ardından dyld **verilen yolu dener** (göreli yollar için geçerli çalışma dizinini kullanır; ancak bunu yalnızca kısıtlanmamış süreçlerde yapar). Son olarak dyld, eski binary’ler için alternatif yolları dener. Başlatma sırasında **`$DYLD_FALLBACK_LIBRARY_PATH`** ayarlanmışsa dyld bu dizinlerde arama yapar; aksi takdirde dyld önce **`/usr/local/lib/`** içinde (süreç kısıtlanmamışsa), ardından **`/usr/lib/`** içinde arama yapar.
  1. `$DYLD_LIBRARY_PATH`
  2. verilen yol (kısıtlanmamışsa göreli yollar için geçerli çalışma dizinini kullanarak)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (kısıtlanmamışsa)
  5. `/usr/lib/`

> [!CAUTION]
> Ad eğik çizgi içeriyor ve bir framework değilse onu ele geçirmenin yolu şudur:
>
> - Binary **kısıtlanmamışsa**, CWD’den veya `/usr/local/lib` konumundan bir şey yüklemek mümkündür (ya da belirtilen ortam değişkenlerinden biri kötüye kullanılabilir).

> [!TIP]
> Not: **dlopen aramasını denetlemek** için **hiçbir** yapılandırma dosyası yoktur.
>
> Not: Ana yürütülebilir dosya **set\[ug]id binary ise veya entitlements ile kod imzalıysa**, **tüm ortam değişkenleri yok sayılır** ve yalnızca tam yol kullanılabilir (daha ayrıntılı bilgi için [DYLD_INSERT_LIBRARIES kısıtlamalarını inceleyin](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions)).
>
> Not: Apple platformları, 32 bit ve 64 bit kütüphaneleri birleştirmek için “universal” dosyalar kullanır. Bu, **32 bit ve 64 bit için ayrı arama yolları olmadığı** anlamına gelir.
>
> Not: Apple platformlarında çoğu işletim sistemi dylib’i **dyld önbelleğinde birleştirilmiştir** ve diskte bulunmaz. Bu nedenle, bir işletim sistemi dylib’inin varlığını önceden kontrol etmek için **`stat()`** çağırmak **işe yaramaz**. Ancak **`dlopen_preflight()`**, uyumlu bir mach-o dosyası bulmak için **`dlopen()`** ile aynı adımları kullanır.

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

Derleyip çalıştırırsanız **her bir kütüphanenin nerelerde arandığını ancak bulunamadığını** görebilirsiniz. Ayrıca **FS günlüklerini filtreleyebilirsiniz**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Göreli Yolun Ele Geçirilmesi

**Ayrıcalıklı bir ikili dosya/uygulama** (SUID veya güçlü yetkilere sahip bir ikili dosya gibi) **göreli bir yoldan** kütüphane yüklüyorsa (örneğin, şunu kullanarak `@executable_path` veya `@loader_path`) ve **Library Validation devre dışıysa**, ikili dosyayı saldırganın **göreli yoldan yüklenen kütüphaneyi değiştirebileceği** bir konuma taşımak ve süreç içine kod enjekte etmek için bundan yararlanmak mümkün olabilir.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Prune `DYLD_*` ortam değişkenleri

Daha eski `dyld` sürümler (`dyld2.cpp`) buna işlem içinde şununla karar verdi `issetugid()`, `hasRestrictedSegment()` ve `csops(CS_OPS_STATUS)`. **mevcut durumda `dyld` karar AMFI'ye bırakılır**, kod ise şu konumda bulunur: `ProcessConfig::Security::Security()` içinde `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Buradan iki önemli sonuç çıkarılabilir:

- Budama yalnızca **macOS / Mac Catalyst / DriverKit** üzerinde ve yalnızca AMFI şu üçünden **hiçbirine** izin vermediğinde gerçekleşir: `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- AMFI sorgusuna çalıştırılabilir dosyanın kendi özellikleri verilir:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

burada `isRestricted()`, kelimenin tam anlamıyla `__RESTRICT` segment kontrolüdür (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` ardından adı `DYLD_` ile başlayan **her** değişkeni kaldırır ve `apple[]` parametrelerini aşağı kaydırır; böylece kısıtlanmış bir sürecin alt süreçleri de bu değişkenleri devralmaz:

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
> Pratik sonuç: **`DYLD_*` işlem kısıtlandığında ayıklanır** — setuid/setgid, bir `__RESTRICT/__restrict` bölümü veya AMFI'nin yol/yazdırma bayraklarını vermeyi reddettiği hardened-runtime/entitlement içeren ikili dosyalar söz konusu olduğunda. Bunun yerine işlemde yalnızca **library validation** (`CS_REQUIRE_LV`) varsa değişkenler korunur, ancak eklenen dylib'in **aynı Team ID** ile (veya Apple tarafından) imzalanmış olması gerekir; dolayısıyla kodu gerçekten yükleyebilmek için library validation'ı devre dışı bırakan entitlement'lardan birine ihtiyacınız vardır.

Kararı artık AMFI verdiğinden, belirli bir ikili dosyanın hangi izinleri alacağını öğrenmenin en hızlı yolu `dyld` dosyasının kendisine değil, AMFI'nin esas aldığı şeylere — entitlement'lara ve imzalama bayraklarına — bakmaktır:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Kısıtlamaları Kontrol Etme

### SUID & SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Bölüm `__RESTRICT`, `__restrict` segmentiyle birlikte

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### Hardened runtime

Keychain'de yeni bir sertifika oluşturun ve ikili dosyayı imzalamak için bu sertifikayı kullanın:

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
> **`0x0(none)`** flag'leriyle imzalanmış binary'ler olsa bile, çalıştırıldıklarında dinamik olarak **`CS_RESTRICT`** flag'ini alabileceklerini ve bu nedenle bu tekniğin onlarda işe yaramayacağını unutmayın.
>
> Bir proc'un bu flag'e sahip olup olmadığını kontrol edebilirsiniz (bunun için [**csops'a buradan ulaşın**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> ardından 0x800 bayrağının etkin olup olmadığını kontrol edin.

## <span class="translation-source-anchor" id="kaynaklar"></span>References

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT` denetimi)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (işlem başlatma ve kütüphane ekleme)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
