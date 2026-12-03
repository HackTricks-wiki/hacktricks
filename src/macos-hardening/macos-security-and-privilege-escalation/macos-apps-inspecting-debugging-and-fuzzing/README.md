# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>macOS Uygulamaları - İnceleme, hata ayıklama ve fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Statik Analiz

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool ve objdump ve nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (eski adıyla jtool2)

Şuradan [**disarm'ı indirebilirsiniz**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> **`disarm`** 'ın sıkıştırılmış IM4P dosyalarıyla (`kernelcache` gibi) da çalışabildiğini ve yalnızca gerekli kısımları çıkarabildiğini, hatta gerekli kısmı çıkarmadan analiz edebildiğini unutmayın.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### <span class="translation-source-anchor" id="codesign--ldid"></span>Kod imzalama / ldid

> [!TIP]
> **`Codesign`** **macOS** 'te bulunabilirken **`ldid`** **iOS**'ta bulunabilir.

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html), **.pkg** dosyalarını (yükleyicileri) incelemek ve yüklemeden önce içeriklerini görmek için kullanışlı bir araçtır.\
Bu yükleyicilerde, kötü amaçlı yazılım yazarlarının **kalıcı kılmak** için genellikle kötüye kullandığı `preinstall` ve `postinstall` bash betikleri bulunur; bunlar **bu** **kötü amaçlı yazılımı** hedef alır.

### hdiutil

Bu araç, Apple disk kalıbı (`.dmg`) dosyalarını **bağlar** ; böylece herhangi bir şey çalıştırılmadan önce incelenebilirler:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

`/Volumes` içine bağlanır.

### <span class="translation-source-anchor" id="packed-binaries"></span>Paketlenmiş ikililer

- Yüksek entropi olup olmadığını kontrol edin
- Dizeleri kontrol edin (anlaşılabilir neredeyse hiç dize yoksa dosya paketlenmiştir)
- macOS için UPX paketleyicisi, `__XHDR` adlı bir bölüm oluşturur.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Statik Objective-C analizi

### <span class="translation-source-anchor" id="metadata"></span>Üstveri

> [!CAUTION]
> Objective-C ile yazılmış programların **sınıf bildirimlerini koruduğunu** , [Mach-O ikililerine](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md) **derlendiği** **zaman** unutmayın. Bu sınıf bildirimleri şunların adını ve türünü **içerir** :

- Tanımlanan arayüzler
- Arayüz yöntemleri
- Arayüz örneği değişkenleri
- Tanımlanan protokoller

İkili dosyanın tersine mühendisliğini zorlaştırmak için bu adların gizlenebileceğini unutmayın.

### <span class="translation-source-anchor" id="function-calling"></span>Fonksiyon çağrısı

Objective-C kullanan bir ikili dosyada bir fonksiyon çağrıldığında, derlenmiş kod bu fonksiyonu çağırmak yerine **`objc_msgSend`** işlevini çağırır. Bu işlev de son işlevi çağırır:

![Üst veriler - Fonksiyon çağrısı: Objective-C kullanan bir ikili dosyada bir fonksiyon çağrıldığında, derlenmiş kod bu fonksiyonu çağırmak yerine objc msgSend işlevini çağırır. Bu işlev de...](<../../../images/image (305).png>)

Bu fonksiyonun beklediği parametreler:

- İlk parametre (**self**), "**mesajı alacak sınıf örneğine işaret eden bir işaretçidir**." Daha basit bir ifadeyle, yöntem çağrısının yapıldığı nesnedir. Yöntem bir sınıf yöntemi ise bu, sınıf nesnesinin (bütün olarak) bir örneğidir; örnek yöntemi içinse self, sınıfın örneklenmiş bir nesnesine işaret eder.
- İkinci parametre (**op**), "mesajı işleyen yöntemin seçicisidir". Daha basit bir ifadeyle bu, yalnızca **yöntemin adıdır.**
- Geri kalan parametreler, yöntemin gerektirdiği tüm **değerlerdir** (op).

Bu bilgiyi ARM64'te **`lldb` ile kolayca alın** şu sayfada:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Bağımsız değişken**      | **Yazmaç**                                                    | **(şunun için) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1. bağımsız değişken**  | **rdi**                                                         | **self: yöntem çağrısının yapıldığı nesne** |
| **2. bağımsız değişken**  | **rsi**                                                         | **op: yöntemin adı**                             |
| **3. bağımsız değişken**  | **rdx**                                                         | **Yönteme 1. bağımsız değişken**                         |
| **4. bağımsız değişken**  | **rcx**                                                         | **Yönteme 2. bağımsız değişken**                         |
| **5. bağımsız değişken**  | **r8**                                                          | **Yönteme 3. bağımsız değişken**                         |
| **6. bağımsız değişken**  | **r9**                                                          | **Yönteme 4. bağımsız değişken**                         |
| **7. ve sonraki bağımsız değişkenler** | <p><strong>rsp+</strong><br><strong>(yığında)</strong></p> | **Yönteme 5. ve sonraki bağımsız değişkenler**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Objective-C meta verilerini dökümle

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump), Objective-C ikili dosyalarının sınıf dökümünü oluşturmak için kullanılan bir araçtır. GitHub açıklamasında dylib dosyalarından söz ediliyor, ancak bu araç yürütülebilir dosyalarla da çalışır.

```bash
./dynadump dump /path/to/bin
```

Yazının yazıldığı sırada, **şu anda en iyi çalışan araç budur**.

#### <span class="translation-source-anchor" id="standart-araçlar"></span><span class="translation-source-anchor" id="regular-tools"></span>Genel araçlar

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/), Objective-C biçimindeki kodda sınıflar, kategoriler ve protokoller için bildirimler oluşturan özgün araçtır.

Eski ve bakımı yapılmıyor; bu nedenle muhtemelen düzgün çalışmayacaktır.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump), modern ve platformlar arası bir Objective-C sınıf döküm aracıdır. Mevcut araçlarla karşılaştırıldığında iCDump, Apple ekosisteminden bağımsız olarak çalışabilir ve Python bağlamalarını sunar.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Statik Swift analizi

Swift ikili dosyalarında Objective-C uyumluluğu bulunduğundan, bazen bildirimleri [class-dump](https://github.com/nygard/class-dump/) kullanarak çıkarabilirsiniz, ancak bu her zaman mümkün olmaz.

**`jtool -l`** veya **`otool -l`** komut satırı araçlarıyla **`__swift5`** önekiyle başlayan birkaç bölüm bulmak mümkündür:

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Bu bölümlerde depolanan [**bilgiler hakkında daha fazla bilgiyi bu blog yazısında bulabilirsiniz**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Ayrıca, **Swift ikili dosyalarında semboller bulunabilir** (örneğin, kütüphanelerin işlevlerinin çağrılabilmesi için sembolleri depolaması gerekir). **Semboller genellikle işlev adını** ve öznitelikleri çirkin bir biçimde içerir; bu nedenle oldukça kullanışlıdırlar ve özgün adı elde edebilen "**ad çözücüler** " vardır:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Dinamik Analiz

> [!WARNING]
> **SIP'yi varsayılan bir hata ayıklama adımı olarak devre dışı bırakmayın.** `com.apple.security.get-task-allow` içeren geliştirme derlemelerinde, SIP etkin durumdayken hata ayıklama yapılabilir. LLDB'yi denemeden önce hedefi `codesign -d --entitlements :- /path/to/binary` ile denetleyin. Tek başına hata ayıklama yetkisi, SIP tarafından korunan hedeflere erişim sağlamaz.<sup>[[15]](#references)</sup>
>
> Sertleştirilmiş çalışma zamanı kullanan dağıtılmış bir uygulamada genellikle `get-task-allow` bulunmaz ve hata ayıklayıcının bağlanması engellenir. Mümkünse geliştiricinin sağladığı bir hata ayıklama derlemesini kullanın; geçici bir kopyayı yeniden imzalamak, test edilen davranışı değiştirebilir. Korunan bir hedef için SIP'nin devre dışı bırakılması gerekiyorsa, güvendiğiniz bir makine yerine özel bir test makinesi veya sanal makine kullanın.<sup>[[16]](#references)</sup>
>
> Korunan bir hedefi yalıtılmış test ortamında incelemeye yönelik önceki kılavuzda şu alternatifler sıralanmıştı:
>
> İkili dosyalarda hata ayıklamak için SIP'nin devre dışı bırakılması gerektiğini (`csrutil disable` veya `csrutil enable --without debug`) ya da ikili dosyaların geçici bir klasöre kopyalanıp imzanın `codesign --remove-signature <binary-path>` ile kaldırılabileceğini unutmayın. ya da ikili dosyanın hata ayıklanmasına izin verin ([bu betiği](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b) kullanabilirsiniz).
>
> Bu, SIP için genel bir gereklilik değildir: öncelikle hata ayıklama derlemesini tercih edin ve kopyalamanın veya imzayı değiştirmenin test edilen davranışı değiştirebileceğini unutmayın.

> [!WARNING]
> macOS'te (örneğin `cloudconfigurationd` gibi) **sistem ikili dosyalarını araçlandırmak** için **SIP devre dışı bırakılmalıdır** (yalnızca imzayı kaldırmak işe yaramaz).

### <span class="translation-source-anchor" id="apis"></span>API'ler

macOS, süreçler hakkında bilgi sağlayan bazı ilgi çekici API'ler sunar:

- `proc_info`: Her süreç hakkında çok miktarda bilgi sağlayan başlıca API'dir. Diğer süreçlerin bilgilerini almak için root olmanız gerekir; ancak özel yetkilere veya mach bağlantı noktalarına ihtiyacınız yoktur.
- `libsysmon.dylib`: XPC işlevleri aracılığıyla süreç bilgilerini sunar, ancak çağıranların `com.apple.sysmond.client` yetkisine sahip olması gerekir.

### <span class="translation-source-anchor" id="stackshot-ve-microstackshots"></span><span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot ve microstackshot

**Stackshot alma** , çalışan tüm iş parçacıklarının çağrı yığınları da dahil olmak üzere süreçlerin durumunu yakalamak için kullanılan bir tekniktir. Bu, özellikle hata ayıklama, performans analizi ve sistemin belirli bir andaki davranışını anlamak için kullanışlıdır. iOS ve macOS'te stackshot alma, **`sample`** ve **`spindump`** gibi çeşitli araç ve yöntemlerle gerçekleştirilebilir.

### <span class="translation-source-anchor" id="sysdiagnose"></span>Sistem tanılama

Bu araç (`/usr/bini/ysdiagnose`), `ps`, `zprint` gibi onlarca farklı komut çalıştırarak bilgisayarınızdan çok sayıda bilgi toplar...

**root** olarak çalıştırılmalıdır ve `/usr/libexec/sysdiagnosed` arka plan programı, `com.apple.system-task-ports` ve `get-task-allow` gibi çok ilginç yetkilere sahiptir.

Plist dosyası `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist` konumundadır ve 3 MachService tanımlar:

- `com.apple.sysdiagnose.CacheDelete`: /var/rmp konumundaki eski arşivleri siler
- `com.apple.sysdiagnose.kernel.ipc`: Özel port 23 (çekirdek)
- `com.apple.sysdiagnose.service.xpc`: `Libsysdiagnose` Obj-C sınıfı üzerinden kullanıcı modu arayüzü. Bir sözlükte üç bağımsız değişken iletilebilir (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Birleşik Günlükler

macOS, bir uygulamanın davranışını analiz ederken işe yarayan kapsamlı günlükler oluşturur.

Bazı günlük alanlarında, kullanıcıyı veya aygıtı tanımlayabilecek bilgileri gizlemek için `<private>` etiketi bulunur. Eski yönergelerde bazen bu alanları açığa çıkarmak için sertifika yüklenmesi anlatılır; güncel hata ayıklama yönergelerinde ise kapsamı açıkça belirtilmiş bir yapılandırma profiliyle `Enable-Private-Data` ya da uygulama başına `OSLogPreferences` kullanılır, davranış alt sisteme ve macOS sürümüne göre değişebilir. Eski sertifika/profil açıklaması kaynaklarda korunmuştur. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Sol panel

Hopper'ın sol panelinde ikili dosyanın sembollerini (**Etiketler**), yordam ve işlev listesini (**Proc**) ve dizeleri (**Str**) görebilirsiniz. Bunlar tüm dizeler değildir; Mac-O dosyasının çeşitli bölümlerinde tanımlanan dizelerdir (ör. _cstring veya_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Orta panel

Orta panelde **ayrıştırılmış kodu** görebilirsiniz. Ayrıca ilgili simgeye tıklayarak kodu **ham** ayrıştırma, **grafik**, **derlenmiş kod** ve **ikili** biçimlerinde görüntüleyebilirsiniz:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Bir kod nesnesine sağ tıkladığınızda **bu nesneye yapılan/nesneden yapılan başvuruları** görebilir, hatta adını değiştirebilirsiniz (bu, derlenmiş sözde kodda çalışmaz):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Ayrıca, **orta panelin alt kısmına Python komutları yazabilirsiniz**.

#### <span class="translation-source-anchor" id="right-panel"></span>Sağ panel

Sağ panelde **gezinme geçmişi** (böylece mevcut duruma nasıl ulaştığınızı bilirsiniz), **çağrı grafi**ğinde tüm **bu işlevi çağıran işlevleri** ve bu işlevin **çağırdığı tüm işlevleri**, ayrıca **yerel değişkenlerle** ilgili bilgileri görebilirsiniz.

### dtrace

Kullanıcıların uygulamalara son derece **düşük düzeyde** erişmesini sağlar ve **programları** **izlemelerine** , hatta yürütme akışlarını değiştirmelerine olanak tanır. Dtrace, **çekirdek boyunca** sistem çağrılarının başlangıcı ve sonu gibi konumlara **yerleştirilen** probları kullanır.

DTrace, her sistem çağrısı için bir prob oluşturmak üzere **`dtrace_probe_create`** işlevini kullanır. Bu problar, her sistem çağrısının **giriş ve çıkış noktasında** tetiklenebilir. DTrace ile etkileşim, yalnızca root kullanıcısının erişebildiği /dev/dtrace üzerinden gerçekleşir.<sup>[[1]](#references)</sup>

> [!TIP]
> SIP korumasını tamamen devre dışı bırakmadan Dtrace'ı etkinleştirmek için kurtarma modunda şu komutu çalıştırabilirsiniz: `csrutil enable --without dtrace`
>
> **`dtrace`** veya **`dtruss`** ile **derlediğiniz** ikili dosyaları da inceleyebilirsiniz.

dtrace'ın kullanılabilir problarını şu komutla edinebilirsiniz:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Prob adı dört bölümden oluşur: sağlayıcı, modül, işlev ve ad (`fbt:mach_kernel:ptrace:entry`). Adın bazı bölümlerini belirtmezseniz Dtrace bu bölümler için joker karakter kullanır.

Probları etkinleştirmek ve tetiklendiklerinde gerçekleştirilecek eylemleri belirtmek için DTrace'ı yapılandırırken D dilini kullanmamız gerekir.

Daha ayrıntılı bir açıklama ve daha fazla örnek için [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html) sayfasına bakabilirsiniz.

#### <span class="translation-source-anchor" id="examples"></span>Örnekler

`man -k dtrace` komutunu çalıştırarak **kullanılabilir DTrace betiklerini** listeleyin. Örnek: `sudo dtruss -n binary`

- Satır içi

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- betik

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

Bu bir çekirdek izleme aracıdır. Belgelenen kodlar **`/usr/share/misc/trace.codes`** dosyasında bulunabilir.

`latency`, `sc_usage`, `fs_usage` ve `trace` gibi araçlar bunu kendi içlerinde kullanır.

`kdebug` ile etkileşim kurmak için `kern.kdebug` ad alanı üzerinden `sysctl` kullanılır. Kullanılacak MIB'ler `sys/sysctl.h` dosyasında bulunabilir; işlevler ise `bsd/kern/kdebug.c` içinde uygulanmıştır.

Özel bir istemciyle kdebug ile etkileşim kurmak için genellikle şu adımlar izlenir:

- KERN_KDSETREMOVE ile mevcut ayarları kaldırın
- KERN_KDSETBUF ve KERN_KDSETUP ile izlemeyi ayarlayın
- Arabellek girdilerinin sayısını öğrenmek için KERN_KDGETBUF kullanın
- KERN_KDPINDEX ile kendi istemcinizi izlemeden çıkarın
- İzlemeyi KERN_KDENABLE ile etkinleştirin
- Arabelleği KERN_KDREADTR çağrısıyla okuyun
- Her iş parçacığını ilgili süreçle eşleştirmek için KERN_KDTHRMAP çağrısını yapın.

Bu bilgileri edinmek için Apple'ın **`trace`** aracını veya özel [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html). aracını kullanabilirsiniz.

**Kdebug'in aynı anda yalnızca 1 müşteri için kullanılabildiğini unutmayın.** Bu nedenle k-debug kullanan araçlardan aynı anda yalnızca biri çalıştırılabilir.

### ktrace

`ktrace_*` API'leri, `Kdebug` API'lerini sarmalayan `libktrace.dylib` kitaplığından gelir. Böylece bir istemci, belirli kodlar için geri çağrımları ayarlamak üzere `ktrace_session_create` ve `ktrace_events_[single/class]` çağrılarını yapıp ardından `ktrace_start` ile başlatabilir.

Bunu **SIP etkin durumdayken** bile kullanabilirsiniz.

İstemci olarak `ktrace` yardımcı programını kullanabilirsiniz:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Ya da `tailspin`.

### kperf

Bu, çekirdek düzeyinde profil oluşturmak için kullanılır ve `Kdebug` çağrı noktaları kullanılarak oluşturulmuştur.

Temel olarak, genel `kernel_debug_active` değişkeni denetlenir ve etkinse, çağıran çekirdek çerçevesinin `Kdebug` kodu ve adresiyle `kperf_kdebug_handler` çağrılır. `Kdebug` kodu seçilen kodlardan biriyle eşleşirse, bitmap olarak yapılandırılmış "eylemler" alınır (seçenekler için `osfmk/kperf/action.h` dosyasına bakın).

Kperf'in bir sysctl MIB tablosu da vardır: (root olarak) `sysctl kperf`. Bu kodlar `osfmk/kperf/kperfbsd.c` dosyasında bulunabilir.

Ayrıca, Kperf işlevselliğinin bir alt kümesi, makine performans sayaçları hakkında bilgi sağlayan `kpc` içinde yer alır.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor), bir sürecin gerçekleştirdiği süreçle ilgili eylemleri denetlemek için çok kullanışlı bir araçtır (örneğin, bir sürecin oluşturduğu yeni süreçleri izlemek).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/), süreçler arasındaki ilişkileri yazdıran bir araçtır.\
Mac'inizi **`sudo eslogger fork exec rename create > cap.json`** benzeri bir komutla izlemeniz gerekir (bu komutu başlatan Terminal'e FDA izni verilmelidir). Ardından tüm ilişkileri görüntülemek için JSON dosyasını bu araca yükleyebilirsiniz:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor), oluşturma, değiştirme ve silme gibi dosya olaylarını izler.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) Microsoft Sysinternals’ın _Procmon_ aracından Windows kullanıcılarının aşina olabileceği görünüm ve hissiyata sahip bir GUI aracıdır. Bu araç, çeşitli olay türlerinin kaydını başlatıp durdurmaya, bu olayları dosya, işlem, ağ vb. kategorilere göre filtrelemeye ve kaydedilen olayları JSON biçiminde kaydetmeye olanak tanır.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html), uygulama performansını izlemek, bellek sızıntılarını belirlemek ve dosya sistemi etkinliğini takip etmek için kullanılan Xcode Geliştirici araçlarının bir parçasıdır.

![Crescendo - Apple Instruments: Apple Instruments, uygulama performansını izlemek, bellek sızıntılarını belirlemek ve dosya sistemi etkinliğini takip etmek için kullanılan Xcode Geliştirici araçlarının bir parçasıdır](<../../../images/image (1138).png>)

### fs_usage

İşlemler tarafından gerçekleştirilen eylemleri takip etmeyi sağlar:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**TaskExplorer**](https://objective-see.com/products/taskexplorer.html), bir ikili dosyanın kullandığı **kütüphaneleri** görmeye yarar, kullandığı **dosyaları** ve **ağ** bağlantılarını da gösterir.\
Ayrıca ikili dosya işlemlerini **virustotal** ile denetler ve ikili dosya hakkında bilgi gösterir.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

[**Bu blog yazısında**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html), SIP devre dışı olsa bile hata ayıklamayı önlemek için **`PT_DENY_ATTACH`** kullanan çalışan bir arka plan hizmetinde **nasıl hata ayıklanacağına** dair bir örnek bulabilirsiniz SIP devre dışı bırakılmış olsa bile hata ayıklamayı önlemek için.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH`, değeri **31** (`0x1f`) olan, Darwin'e özgü bir `ptrace(2)` isteğidir; diğer bağımsız değişkenler yok sayılır. Bir işlem, daha sonra üst süreç tarafından izlenmeyi reddetmek için çatallanma yapmadan bu isteği doğrudan çağırabilir.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>XNU durumu ve çağrı sıralaması

Sonuç, XNU'ya ilk ulaşan `ptrace` isteğine bağlıdır:<sup>[[11]](#references)[[12]](#references)</sup>

- **Önce LLDB bağlanır:** `debugserver`, `PT_ATTACHEXC` kullanır; XNU bunu `PT_ATTACH` olarak dönüştürür, `KAUTH_PROCESS_CANTRACE` yetkilendirmesini gerçekleştirir ve hedefte `P_LTRACED` bayrağını ayarlar. Sonraki `PT_DENY_ATTACH` bu bayrağı görür ve hedefi `W_EXITCODE(ENOTSUP, 0)` ile sonlandırır; LLDB bunu genellikle **45** (`0x2d`) durum kodu olarak gösterir.
- **Önce hedef reddeder:** XNU, `P_LNOATTACH` değerini ayarlar. Daha sonraki bir bağlanma girişimi, işlem izleme yetkilendirmesi tarafından reddedilir; bağlanma hatası yolu `P_LNOATTACH` değerini görür ve bağlanmaya çalışan işleme `SIGSEGV` gönderir. Bu durum LLDB'de `debugserver` bağlantısının kaybolması şeklinde görünebilir.

Bu yolları birbirinden ayırmak için, başlatmadan veya bağlanmadan önce `debugserver` günlük kaydını etkinleştirin ve `ptrace` isteklerini inceleyin:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>ARM64 statik tanımlama ve atlatma

Karartılmamış bir ARM64 Mach-O dosyasında, içe aktarılan `_ptrace` saplamasını bulun ve çağrı noktalarını inceleyin. İlk tamsayı bağımsız değişkeni `w0` üzerinden iletilir; bu nedenle bu komut dizisi hata ayıklama karşıtı isteği doğrudan ortaya çıkarır. Kod `ptrace` işlevini dinamik olarak çözümleyebileceğinden, içe aktarımın bulunmaması kesin kanıt değildir. İçe aktarılmış bir `_sysctl` da dinamik olarak çözümlenebilmesine rağmen hata ayıklama karşıtı kontrollerin göstergesi olabilir.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

Gösterilen örnekte, immediate değerini `0x1f` yerine `0x0` olarak yamalamak isteği `PT_TRACE_ME` olarak değiştirir ve programın LLDB altında devam etmesini sağlar. Bu, genel amaçlı bir no-op değil, **yalnızca bu örneğe özgü bir atlatma yöntemidir**: isteği değiştirmeye, çağrıyı atlamaya veya başarılı bir dönüşü zorlamaya karar vermeden önce çağıranın dönüş değeri kontrollerini ve kontrol akışını inceleyin.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** , **macOS** ikili dosyalarında **hata ayıklama** için **fiilî standart araçtır** .

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

lldb kullanırken Intel biçimini ayarlamak için ana klasörünüzde **`.lldbinit`** adlı bir dosya oluşturup aşağıdaki satırı ekleyebilirsiniz:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> lldb içinde bir süreci `process save-core` ile dökümleyin

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>(lldb) Komut</strong></td><td><strong>Açıklama</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Yürütmeyi başlatır; bir kesme noktasına ulaşılana veya işlem sonlanana kadar devam eder.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Yürütmeyi başlatır ve giriş noktasında durur.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Hata ayıklanan işlemin yürütülmesine devam eder.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Sonraki yönergeyi yürütür. Bu komut, işlev çağrılarının üzerinden atlar.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Sonraki yönergeyi yürütür. <code>nexti</code> komutundan farklı olarak bu komut, işlev çağrılarının içine adım atar.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Geçerli işlevdeki (çerçevedeki) kalan yönergeleri yürütür, işlevden döner ve durur.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Yürütmeyi duraklatır. İşlem çalıştırılmışsa (<code>r</code>) veya devam ettirilmişse (<code>c</code>), yürütülmekte olduğu yerde durmasını sağlar.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # main adlı herhangi bir işlev</p>
<p><code>b &lt;binname&gt;`main</code> # İkili dosyanın ana işlevi</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Belirtilen ikili dosyanın ana işlevi</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Herhangi bir NSFileManager yöntemi</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Bu kitaplığın tüm işlevlerinde dur</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Kesme noktası listesi</p>
<p><code>br e/dis &lt;num&gt;</code> # Kesme noktasını etkinleştir/devre dışı bırak kesme noktası</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Kesme noktası komutu için yardım al</p>
<p><code>help memory write</code> # Belleğe yazma hakkında yardım al</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Belleği, null karakteriyle sonlanan bir dize olarak görüntüler.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Belleği bir derleme yönergesi olarak görüntüler.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Belleği bayt olarak görüntüler.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Bu, parametrenin başvurduğu nesneyi yazdırır.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Çoğu Apple Objective-C API'leri veya yöntemleri nesne döndürür ve bu nedenle “nesneyi yazdır” (<code>po</code>) komutuyla görüntülenmelidir. <code>po</code> anlamlı bir çıktı üretmiyorsa <code>x/b</code> kullanın.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Bu adrese AAAA yaz<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Adrese AAAA yaz
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Geçerli işlevi çözümle</p>
<p><code>dis -n &lt;funcname&gt;</code> # Bir işlevi çözümle</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Bir işlevi<br>
<code>dis -c 6</code> # Altı satırı çözümle<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Bir adresten diğerine kadar çözümle<br>
<code>dis -p -c 4</code> # Geçerli adreste çözümlemeye başla</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # <code>x1</code> kaydındaki üç bileşenli bir diziyi incele</td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Geçerli işlemin belleğinin haritasını yazdırın.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # CoreNLP'deki her simgenin adresini alın</td></tr>
</tbody>
</table>

> [!TIP]
> **`objc_sendMsg`** işlevini çağırırken **rsi** yazmacı, yöntemin **adını** null ile sonlandırılmış (“C”) bir dize olarak tutar. Adı lldb ile yazdırmak için:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Dinamik Analiz Karşıtı

#### <span class="translation-source-anchor" id="vm-tespiti"></span><span class="translation-source-anchor" id="vm-detection"></span>VM algılama

- **`sysctl hw.model`** komutu, fiziksel donanımda normalde bir Mac model tanımlayıcısı döndürür; VM'de ise farklı bir değer döndürebilir.<sup>[[3]](#references)</sup>
- Bazı kötü amaçlı yazılımlar, bir VM olup olmadığını anlamak için **`hw.logicalcpu`** ve **`hw.physicalcpu`** değerleriyle oynar.<sup>[[4]](#references)</sup>
- Bir yükleyici, bir sonraki aşamasını açmadan önce VM kontrolü yaparken `kern.hv_vmm_present` ve `machdep.cpu.brand_string` değerlerini `sysctl` aracılığıyla da sorgulayabilir. Bu kontroller, aşağıda açıklanan hata ayıklayıcıya bağlanma kontrolünü tamamlar; onun yerine geçmez.<sup>[[20]](#references)</sup>
- Bazı kötü amaçlı yazılımlar, MAC adresine (00:50:56) bakarak makinenin **VMware** tabanlı olup olmadığını da **algılayabilir** .
- Basit bir kodla **bir sürecin hata ayıklanıp ayıklanmadığını** da öğrenmek mümkündür; örneğin:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Ayrıca `PT_DENY_ATTACH` bayrağıyla `ptrace` sistem çağrısını da yapabilir. Bu, hata ayıklayıcının sürece bağlanıp izleme yapmasını engeller. Sıra bağımlı XNU davranışı, `debugserver` günlükleri ve ARM64 yama iş akışı için [PT_DENY_ATTACH bölümüne](#page-title) bakın.<sup>[[7]](#references)[[12]](#references)</sup>
- Ayrıca **`PT_DENY_ATTACH`** bayrağıyla **`ptrace`** sistem çağrısını da yapabilir. Sıra bağımlı XNU davranışı, `debugserver` günlükleri ve ARM64 yama iş akışı için [PT_DENY_ATTACH bölümüne](#page-title) bakın.<sup>[[7]](#references)[[12]](#references)</sup>
  - **`sysctl`** veya **`ptrace`** işlevinin **içe aktarılıp aktarılmadığını** kontrol edebilirsiniz (ancak kötü amaçlı yazılım bu işlevi dinamik olarak içe aktarabilir).
  - Bu yazıda da belirtildiği gibi, “[Hata Ayıklama Karşıtı Teknikleri Aşmak: macOS ptrace çeşitleri](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    “_Process # exited with **status = 45 (0x0000002d)** iletisi, hata ayıklanan hedefin **PT_DENY_ATTACH** kullandığının genellikle açık bir göstergesidir_”
#### <span class="translation-source-anchor" id="fork-process-devri"></span><span class="translation-source-anchor" id="fork-process-handoff"></span>`fork()` süreci devretme

Bir süreç, başlangıca yakın bir noktada `fork()` çağırıp üst süreci sonlandırarak (`fork()` pozitif bir alt süreç PID'si döndürür) ve korunan mantığı yalnızca alt süreçte sürdürerek (`fork()`, `0` döndürür), özgün PID'ye bağlı kalmış bir hata ayıklayıcıdan kaçabilir. `fork` işlevini `dlsym(RTLD_DEFAULT, "fork")` ile çözümlemek, doğrudan `_fork` çağrı noktasını da ortadan kaldırır; ancak bu yalnızca analiz karşıtı bir engeldir: sembol adı dizesi ve dinamik çözümleme veri akışı Mach-O ikili dosyasında görünür kalır.<sup>[[13]](#references)[[14]](#references)</sup>

arm64'te bu örüntüyü sabit adresler yerine veri akışını izleyerek tespit edin: `dlsym`'in ilk iki argümanı `x0` ve `x1` üzerinden geçirilir, `RTLD_DEFAULT` `-2` olarak görünebilir (örneğin, `movn x0, #1`), ve `adrp`/`add` ikilisi genellikle `"fork"` dizgesinin adresini oluşturur. `dlsym` saplamasına yapılan `bl` çağrısından sonra, döndürülen işaretçiyi `x0`'dan başlayarak null denetimi ve saklama işlemi üzerinden daha sonraki bir dolaylı `blr` çağrısına kadar izleyin. Ardından `fork()` sonucunu `w0` içinde izleyin: sıfır çocuk akışını seçerken pozitif değerler ve `-1` üst süreç/hata yolunu seçer.<sup>[[13]](#references)[[14]](#references)</sup>

Statik bir atlatma yöntemi, dolaylı çağrıyı bastırmak ve mevcut sonuç denetimini çocuk yolunu izleyecek şekilde zorlamaktır. Örneğin, derleyici aşağıda gösterilen diziyi ürettiyse `blr` çağrısını ve sonuç saklama işlemini `nop` ile yamalayın, sıfır değerinde sentetik bir sonuç sağlayın ve karşılaştırma/dallanma mantığını koruyun. Uygulama daha sonra çocuk oluşturmadan özgün PID altında çalışmaya devam eder; komut yazmaçları ve dal hedefleri analiz edilen derlemeye uyarlanmalıdır.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumplar"></span><span class="translation-source-anchor" id="core-dumps"></span>Çekirdek Dökümleri

Çekirdek dökümleri şu koşullarda oluşturulur:

- `kern.coredump` sysctl değeri 1 ise (varsayılan)
- İşlem suid/sgid değilse veya `kern.sugid_coredump` değeri 1 ise (varsayılanı 0'dır)
- `AS_CORE` sınırı işleme izin veriyorsa. `ulimit -c 0` çağrısıyla çekirdek dökümü oluşturulmasını engellemek ve `ulimit -c unlimited` ile yeniden etkinleştirmek mümkündür.

Bu durumlarda çekirdek dökümleri `kern.corefile` sysctl ayarına göre oluşturulur ve genellikle `/cores/core/.%P` konumunda saklanır.

## <span class="translation-source-anchor" id="fuzzing"></span>Fuzz testi

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **çöken işlemleri analiz eder ve diske bir kilitlenme raporu kaydeder**. Kilitlenme raporu, geliştiricinin kilitlenmenin nedenini **teşhis etmesine yardımcı olabilecek** bilgiler içerir.\
**kullanıcı başına launchd bağlamında çalışan** uygulamalar ve diğer işlemler için ReportCrash, bir LaunchAgent olarak çalışır ve kilitlenme raporlarını kullanıcının `~/Library/Logs/DiagnosticReports/` dizinine kaydeder.\
Arka plan hizmetleri, **sistem launchd bağlamında çalışan** diğer işlemler ve diğer ayrıcalıklı işlemler için ReportCrash, bir LaunchDaemon olarak çalışır ve kilitlenme raporlarını sistemin `/Library/Logs/DiagnosticReports` dizinine kaydeder.

Kilitlenme raporlarının **Apple'a gönderilmesinden** endişe ediyorsanız bu özelliği devre dışı bırakabilirsiniz. Aksi hâlde kilitlenme raporları **bir sunucunun neden çöktüğünü anlamak** için yararlı olabilir.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Uyku

macOS'te fuzzing yaparken Mac'in uykuya geçmesini önleyin:

- systemsetup -setsleep Asla
- pmset, Sistem Ayarları
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>SSH Bağlantısının Kesilmesi

Bir SSH bağlantısı üzerinden fuzzing yapıyorsanız oturumun zaman aşımına uğramayacağından emin olmanız önemlidir. Bu nedenle sshd_config dosyasını şu şekilde değiştirin:

- TCPKeepAlive Evet
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Dahili İşleyiciler

**Belirtilen şema veya protokolü işlemekten sorumlu uygulamayı** bulmayı öğrenmek için **aşağıdaki sayfaya göz atın:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="ağ-süreçlerini-listeleme"></span><span class="translation-source-anchor" id="enumerating-network-processes"></span>Ağ Süreçlerini Numaralandırma

Ağ verilerini yöneten süreçleri bulmak için bu yararlıdır:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Ya da `netstat` veya `lsof` kullanın

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="durum-bilgisi-tutan-mach-ipc-fuzzing"></span><span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Durum Bilgili Mach IPC Fuzzing

Ayrıcalıklı arka plan programlarının sunduğu Mach hizmetleri, ayrıcalıksız veya korumalı alandaki bir istemcinin gönderme hakkı alabildiği durumlarda yararlı fuzz hedefleridir. Arka plan programının launchd girdisindeki `MachServices` ile başlayın ve ileti kimliklerini işleyicilerle eşleştirmek için [MIG analiz iş akışını](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) kullanın. Baytları değiştirmeden önce, normal bir istemci hizmeti kullanırken MIG sunucu yordamında kesme noktası koyun ve geçerli istek iletilerini başlangıç girdileri olarak kaydedin. Değişikliklerin hemen dağıtım aşamasında başarısız olmak yerine işleyiciye ulaşması için gerekli üstbilgi alanlarını, ileti boyutlarını ve tanımlayıcı düzenini koruyun.<sup>[[17]](#references)</sup>

Birçok işleyici önceki çağrılara bağlıdır. Test düzeneğinin hizmet durumunu başlatmasını sağlayın, ardından her fuzz girdisini **işlemler ve bağımsız değişkenlerden** oluşan bir dizi olarak işleyin: kurulum istekleri gönderin (ör. açma veya oluşturma), döndürülen tanımlayıcıları saklayın ve sonraki isteklerde kullanın. Böylece kapsam geri bildirimi, sürekli başlatılmamış nesne denetimine takılmak yerine durum geçişlerini keşfedebilir.<sup>[[17]](#references)</sup>

Kapalı kaynaklı bir hedef için MIG dağıtım yordamını çağıran süreç içi test düzeneği Jackalope/TinyInst ile enstrümante edilebilir. [CoreAudioFuzz test düzeneği](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz), diğer hizmetler için doğrudan kullanılabilecek bir test düzeneği değil, somut bir uygulamadır.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Her çöküşü gerçek IPC yolu üzerinden doğrulayın.** Doğrudan dağıtım kullanan bir test düzeneği, Mach iletilerinin çekirdek tarafından doğrulanmasını atlar ve özellikle geçersiz satır dışı (OOL) bellek veya bağlantı noktası tanımlayıcıları sağladığında yanlış pozitifler üretebilir. Test düzeneğinde geçerli OOL arka bellek ayırın, ardından küçültülmüş test vakasını özgün hizmet erişimine sahip bir istemciden `mach_msg` üzerinden yeniden oynatın ve arka plan programının hâlâ çöktüğünü doğrulayın.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Fuzzer'lar

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

CLI araçları için uygundur

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Birçok macOS GUI aracıyla "**doğrudan çalışır**". Bazı uygulamaların benzersiz dosya adları, belirli bir uzantı veya dosyaların korumalı alan kapsayıcılarından okunması (`~/Library/Containers/com.apple.Safari/Data`) gibi ek gereksinimleri vardır.

Bazı örnekler:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>macOS fuzzing hakkında daha fazla bilgi

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [OS X Olay Müdahalesi: Betik Yazımı ve Analiz](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Fuzz Yazı: MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Mac Kötü Amaçlı Yazılımları Sanatı, Cilt I: Analiz](https://taomm.org/)
- [4] [No Starch Press - Mac Kötü Amaçlı Yazılımları Sanatı: Kötü Amaçlı Yazılımları Analiz Etme Rehberi](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - bu blog yazısının bölümlerinde saklanan bilgiler](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Pt Deny Attach Kullanan Apple İkili Dosyalarında Hata Ayıklama](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Hata Ayıklama Karşıtı Teknikleri Aşmak: macOS ptrace varyantları](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Apple Geliştirici Forumları - Xcode yapılandırılmış günlükleri ve `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - macOS birleşik günlüğünde özel verileri gösterme](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Apple XNU `ptrace.h` istek tanımları](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Apple XNU `ptrace` uygulaması: `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - ptrace iç işleyişi: Hata ayıklayıcının bağlanmasını nasıl engeller?](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - fork örnekleri](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - dlsym ve fork kullanarak hata ayıklamayı önleme tekniği](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Hata ayıklama aracı yetkilendirmesi](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Apple Geliştirici Forumları - Güçlendirilmiş bir üçüncü taraf uygulamasında hata ayıklama](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Ses Bariyerini Aşmak Bölüm I: Mach Mesajlarıyla CoreAudio Fuzzing](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - CoreAudioFuzz test düzeneği](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Jackalope fuzz test aracı](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - MacSync macOS hırsızının yeni sürümü kripto meraklılarını ve geliştiricileri hedef alıyor](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
