# <span class="translation-source-anchor" id="macos-fs-tricks"></span>macOS dosya sistemi hileleri

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="posix-izin-kombinasyonları"></span><span class="translation-source-anchor" id="posix-permissions-combinations"></span>POSIX izin bileşimleri

Bir **dizin** için üç izin biti, normal bir dosyada ifade ettiklerinden farklı anlamlara gelir. `chmod(1)`, dizine uygulandığında yürütme bitini "**arama**" olarak adlandırır:<sup>[[2]](#references)</sup>

> `0100` Dosyalarda, sahibinin yürütmesine izin verir. Dizinlerde, sahibinin dizinde **arama** yapmasına izin verir.

- **okuma** - dizin girdilerini **listeleyebilirsiniz** (adlarını görebilirsiniz).
- **yazma** - dizinde **girdiler oluşturabilir, yeniden adlandırabilir ve silebilirsiniz** . Bunun dosyanın değil, *içeren* dizinin bir özelliği olduğunu unutmayın: üst dizinine yazabiliyorsanız okuyamadığınız veya yazamadığınız bir dosyayı silebilirsiniz.
  - Bir **alt dizini** silmek için dizinin boş olması gerekir; bu da içindeki her şeyi kaldırmaya yetecek haklara sahip olmayı gerektirir.
  - Dizinde **yapışkan bit** (`S_ISVTX`, `/tmp` gibi) varsa bu işlem kısıtlanır — POSIX'e göre bir süreç, bu durumda dizindeki dosyaları yalnızca dosyanın sahibi, dizinin sahibi veya uygun ayrıcalıklara sahip olması hâlinde kaldırabilir ya da yeniden adlandırabilir.<sup>[[1]](#references)</sup>
- **yürütme / arama** - dizinde **gezinmenize izin verilir** . Yol adı çözümlemesi her bileşeni "öncülünün belirttiği dizinde" bulur; bu nedenle **yol önekinin herhangi bir bileşenindeki arama izinlerini kaybetmek, o bileşenin altındaki her şeye yol üzerinden erişimi engeller**, yaprak dosyanın kendisi herkes tarafından okunabilir olsa bile.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tehlikeli-kombinasyonlar"></span><span class="translation-source-anchor" id="dangerous-combinations"></span>Tehlikeli izin bileşimleri

**root tarafından sahip olunan bir dosyanın/klasörün üzerine nasıl yazılır**, ancak:

- Yoldaki üst **dizinlerden birinin sahibi** kullanıcıdır
- Yoldaki üst **dizinlerden birinin sahibi** , **yazma erişimi** olan bir **kullanıcı grubudur**
- Bir kullanıcı **grubunun** **dosyaya** **yazma** erişimi vardır

Önceki bileşimlerden herhangi birinde saldırgan, ayrıcalıklı ve istenen konuma yazma elde etmek için beklenen yola bir **sembolik/sert bağlantı** **ekleyebilir** .

### <span class="translation-source-anchor" id="klasörde-root-rx-özel-durumu"></span><span class="translation-source-anchor" id="folder-root-rx-special-case"></span>Klasör: root için R+X özel durumu

Bu durum doğrudan yukarıdaki yol adı çözümleme kuralından çıkar. Bir **dizin yalnızca root'a R+X izni veriyorsa**, içindeki dosyalara diğer herkes *yol üzerinden* erişemez — ancak **dosyaların kendi izin bitleri hâlâ geniş erişim verebilir**. Aradaki tek engel dizindir.

Dolayısıyla dosyayı **bu dizinden dışarı** çıkarmanızı sağlayan herhangi bir yöntem — saldırganın seçtiği bir yolu *erişebildiğiniz* bir konuma **taşıyan/yeniden adlandıran/kopyalayan** ayrıcalıklı bir süreç — dosyanın kendi izinlerini aşmaya hiç gerek kalmadan keyfi dosya okuma olanağı sağlar:

```bash
# Reproduce the primitive locally
sudo mkdir -p /tmp/locked && sudo chmod 700 /tmp/locked
sudo sh -c 'echo secret > /tmp/locked/data.txt; chmod 644 /tmp/locked/data.txt'

ls -l /tmp/locked/data.txt   # Permission denied: cannot even stat through the directory
cat /tmp/locked/data.txt     # Permission denied

# The file itself is mode 644 - only the parent directory's search bit blocks you.
sudo ls -l /tmp/locked/
```

Daha düşük ayrıcalıklı bir kullanıcıdan kaynak yolu kabul eden ayrıcalıklı dosya taşıyıcılarını (yükleyiciler, günlük döndürücüler, çökme/tanı verisi toplayıcıları, yedekleme ve "dışa aktarma" özellikleri) arayın.

## <span class="translation-source-anchor" id="symbolic-link--hard-link"></span>Sembolik Bağlantı / Sert Bağlantı

### <span class="translation-source-anchor" id="izin-verilen-dosyaklasör"></span><span class="translation-source-anchor" id="permissive-filefolder"></span>Geniş izinli dosya/klasör

Ayrıcalıklı bir süreç, **daha düşük ayrıcalıklı bir kullanıcı** tarafından **kontrol edilebilecek** veya daha düşük ayrıcalıklı bir kullanıcı tarafından **daha önce oluşturulmuş** bir **dosyaya** veri yazıyorsa. Kullanıcı, sembolik veya sabit bir bağlantı aracılığıyla **başka bir dosyaya yönlendirebilir** ve ayrıcalıklı süreç bu dosyaya yazabilir.

Bir saldırganın **keyfi yazma yetkisini kötüye kullanarak ayrıcalıklarını yükseltebileceği** diğer bölümleri inceleyin.

### <span class="translation-source-anchor" id="o_nofollow-ile-açma"></span><span class="translation-source-anchor" id="open-o_nofollow"></span>`O_NOFOLLOW` kullanın

[`open(2)`](https://keith.github.io/xcode-man-pages/open.2.html)'ye göre: *"Maskede `O_NOFOLLOW` kullanılmışsa ve `open()`'e geçirilen hedef dosya sembolik bağlantıysa `open()` başarısız olur."* Yalnızca **son** bileşen denetlenir — her **ara** bileşen yine de çözümlenir ve izlenir. Dolayısıyla yazma işlemini `O_NOFOLLOW` ile “koruyan” bir geliştiriciye, hedef yolun herhangi bir **üst dizinine** sembolik bağlantı yerleştirilerek yine saldırılabilir.<sup>[[3]](#references)</sup>

Aynı man sayfasında bu açığı gerçekten kapatan bayraklar belgelenmiştir:<sup>[[3]](#references)</sup>

- **`O_NOFOLLOW_ANY`** — *"... `open()`'e geçirilen yolun herhangi bir bileşeni sembolik bağlantıysa `open()` başarısız olur."*
- **`O_RESOLVE_BENEATH`** — *"... belirtilen yol çözümlemesi fd ile ilişkilendirilmiş dizinin dışına çıkarsa `openat()` başarısız olur."*

Aksi hâlde, önceden doğruladığınız bir dizin FD'sine göreli olarak `openat()` kullanmak veya `realpath()` ile yolu alıp yeniden doğrulamak, yolun ortasındaki sembolik bağlantı değişikliklerini engellemenin geriye kalan yollarıdır.

## .fileloc

**`.fileloc`** uzantılı dosyalar başka uygulamalara veya ikili dosyalara işaret edebilir; bu nedenle açıldıklarında çalıştırılacak olan uygulama/ikili dosyadır.\
Örnek:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>URL</key>
    <string>file:///System/Applications/Calculator.app</string>
    <key>URLPrefix</key>
    <integer>0</integer>
</dict>
</plist>
```

## <span class="translation-source-anchor" id="dosya-tanımlayıcıları"></span><span class="translation-source-anchor" id="file-descriptors"></span>Dosya tanıtıcıları

### <span class="translation-source-anchor" id="leak-fd-no-o_cloexec"></span>FD sızıntısı (`O_CLOEXEC` yok)

`open` çağrısında `O_CLOEXEC` bayrağı yoksa dosya tanıtıcısı alt sürece miras kalır. Dolayısıyla ayrıcalıklı bir süreç ayrıcalıklı bir dosyayı açıp saldırganın denetimindeki bir süreci çalıştırırsa saldırgan, **ayrıcalıklı dosyanın FD'sini devralır**.

Bunun en bilinen örneği, **OS X 10.10'daki `DYLD_PRINT_TO_FILE` LPE'sidir** ([SektionEins](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html)):<sup>[[4]](#references)</sup>

- `dyld`, **kısıtlı (suid root) ikili dosyalarda** bile `DYLD_PRINT_TO_FILE=/path` değerini dikkate alıyordu; çünkü bu değişken, `processDyldEnvironmentVariable()` dışında ayrıştırılıyordu.
- `open(loggingPath, O_WRONLY | O_CREAT | O_APPEND, 0644)` çağrısını yaparak **istenen herhangi bir yolda root sahipliğinde bir dosya oluşturuyordu**.
- FD **hiç kapatılmıyor ve close-on-exec bayrağı taşımıyordu**; bu nedenle suid ikili dosyanın her alt süreci **root sahipliğinde bir dosyaya yazma yetkisi olan FD'yi** devralıyordu.
- Örneğin `DYLD_PRINT_TO_FILE=/etc/target suid_binary` komutunu çalıştırıp ardından alt süreçte devralınan FD numarasını okumak, root sahipliğinde dosyalara istenen yere yazma olanağı sağlıyordu; `fcntl(fd, F_SETFL, 0)` çağrısı, ekleme yerine üzerine yazılmasını sağlamak için `O_APPEND` bayrağını bile temizliyordu.

Aynı durum, ayrıcalıklı bir süreç denetiminizdeki bir şeyi `exec` etmeden **önce** bir dosya açtığında da ortaya çıkar (yardımcı araçlar, `$EDITOR` aracılığıyla çağrılan `crontab` tarzı düzenleyiciler, ortam değişkeniyle belirtilen bir yoldan açılan günlük/hata ayıklama dosyaları...). Devraldığınız FD'leri şu komutla listeleyin:

```bash
# From inside the child process
ls -l /dev/fd/
# or
lsof -p $$
```

Kendiniz açamadığınız bir dosyayı gösteren `2`'den büyük herhangi bir değer, istenen yere yazma (veya istenen yerden okuma) olanağı sağlayan bir ilkeldir.

## <span class="translation-source-anchor" id="quarantine-xattrs-hilelerinden-kaçının"></span><span class="translation-source-anchor" id="avoid-quarantine-xattrs-tricks"></span>Karantina xattr hilelerinden kaçının

### <span class="translation-source-anchor" id="remove-it"></span>Kaldırın

```bash
xattr -d com.apple.quarantine /path/to/file_or_app
```

### <span class="translation-source-anchor" id="uchg--uchange--uimmutable-flag"></span>uchg / uchange / uimmutable bayrağı

Bir dosya/klasör bu değiştirilemez özniteliğe sahipse üzerine xattr eklemek mümkün olmaz

```bash
echo asd > /tmp/asd
chflags uchg /tmp/asd # "chflags uchange /tmp/asd" or "chflags uimmutable /tmp/asd"
xattr -w com.apple.quarantine "" /tmp/asd
xattr: [Errno 1] Operation not permitted: '/tmp/asd'

ls -lO /tmp/asd
# check the "uchg" in the output
```

### <span class="translation-source-anchor" id="file-systems-without-xattr-support"></span>xattr desteği olmayan dosya sistemleri

macOS'un bağlayabildiği her dosya sistemi **genişletilmiş öznitelikleri** yerel olarak saklamaz. HFS+ ve APFS saklar; **FAT32, exFAT ve (çoğu) NFS bağlaması saklamaz** — macOS bunları, `._<filename>` adlı bir **AppleDouble** yan dosyası yazarak taklit eder ([The Eclectic Light Company](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)).<sup>[[5]](#references)</sup>

Bu, karantina açısından önemlidir; çünkü xattr yalnızca aynı birime gerçekten yazılıp **geri okunabiliyorsa** korunur:

```bash
# Check whether a mount point round-trips xattrs at all
xattr -w com.apple.quarantine "0081;00000000;test;" /Volumes/SOMEUSB/file
xattr -p com.apple.quarantine /Volumes/SOMEUSB/file
ls -a /Volumes/SOMEUSB/          # look for the ._file AppleDouble companion
```

Birim daha sonra `._` eşlikçi dosyasını yok sayan bir yol üzerinden okunursa (ya da eşlikçi dosya kaldırılır/silinirse), dosya **karantina bayrağı olmadan** gelir — ve karantinaya alınmamış bir `.app`, App Sandbox'tan kaçmak için yeterlidir; [macOS Sandbox Hata Ayıklama ve Atlatma](../macos-sandbox/macos-sandbox-debug-and-bypass/README.md#bypassing-quarantine-attribute) bölümünde ele alınmıştır.

### <span class="translation-source-anchor" id="writeextattr-acl-ve-appledouble-quarantine-davranışı"></span><span class="translation-source-anchor" id="writeextattr-acl-and-appledouble-quarantine-behavior"></span>writeextattr ACL ve AppleDouble karantina davranışı

`writeextattr` ACL örneği, `com.apple.acl.text` AppleDouble mekanizması ve yan dosyanın oluşturulması ile doğrulanması adımları için [AppleDouble/ACL karantina atlatma tekrarı](macos-appledouble-acl-quarantine-bypass.md) bölümüne bakın.

## <span class="translation-source-anchor" id="imza-kontrollerini-atlatma"></span><span class="translation-source-anchor" id="bypass-signature-checks"></span>İmza denetimlerini atlatma

### <span class="translation-source-anchor" id="platform-binary-kontrollerini-atlatma"></span><span class="translation-source-anchor" id="bypass-platform-binaries-checks"></span>Platform ikili dosyası denetimlerini atlatma

Bazı güvenlik denetimleri, örneğin bir XPC hizmetine bağlanmaya izin vermek için, ikili dosyanın **platform ikili dosyası** olup olmadığını kontrol eder. Ancak https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/ içindeki atlatma örneğinde gösterildiği üzere, bir platform ikili dosyası (ör. /bin/ls) edinip en env değişkenini kullanarak dyld üzerinden açığı enjekte ederek bu denetimi atlatmak mümkündür `DYLD_INSERT_LIBRARIES` değişkeniyle.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cs_require_lv-ve-cs_forced_lv-flaglerini-atlatma"></span><span class="translation-source-anchor" id="bypass-flags-cs_require_lv-and-cs_forced_lv"></span>`CS_REQUIRE_LV` ve `CS_FORCED_LV` bayraklarını atlatma

Çalışan bir ikili dosyanın aşağıdaki gibi bir kod kullanarak denetimleri atlatmak için kendi bayraklarını değiştirmesi mümkündür:<sup>[[7]](#references)</sup>

```c
// Code from https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/
int pid = getpid();
NSString *exePath = NSProcessInfo.processInfo.arguments[0];

uint32_t status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
status |= 0x2000; // CS_REQUIRE_LV
csops(pid, 9, &status, 4); // CS_OPS_SET_STATUS

status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
NSLog(@"=====Inject successfully into %d(%@), csflags=0x%x", pid, exePath, status);
```



## <span class="translation-source-anchor" id="code-signatures-atlatma"></span><span class="translation-source-anchor" id="bypass-code-signatures"></span>Kod imzalarını atlatma

Paketler, **`_CodeSignature/CodeResources`** dosyasını içerir; bu dosya **paketin** içindeki her bir **dosyanın** **karmasını** içerir. CodeResources karmasının ayrıca **çalıştırılabilir dosyaya gömülü** olduğunu unutmayın; dolayısıyla onu da değiştiremeyiz.

Ancak imzası denetlenmeyen bazı dosyalar vardır; plist'te omit anahtarı bulunan dosyalar, örneğin:

```xml
<dict>
...
	<key>rules</key>
	<dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
	</dict>
	<key>rules2</key>
...
		<key>^(.*/index.html)?\.DS_Store$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>2000</real>
		</dict>
...
		<key>^PkgInfo$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>20</real>
		</dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
</dict>
```

Bir kaynağın imzasını CLI üzerinden şu komutla hesaplamak mümkündür:

```bash
openssl dgst -binary -sha1 /System/Cryptexes/App/System/Applications/Safari.app/Contents/Resources/AppIcon.icns | openssl base64
```

## <span class="translation-source-anchor" id="dmgleri-mount-etme"></span><span class="translation-source-anchor" id="mount-dmgs"></span>DMG'leri bağlama

Kullanıcı, mevcut bazı klasörlerin üzerine bile özel olarak oluşturulmuş bir DMG bağlayabilir. Özel içerikli bir DMG paketini şöyle oluşturabilirsiniz:

```bash
# Create the volume
hdiutil create /private/tmp/tmp.dmg -size 2m -ov -volname CustomVolName -fs APFS 1>/dev/null
mkdir /private/tmp/mnt

# Mount it
hdiutil attach -mountpoint /private/tmp/mnt /private/tmp/tmp.dmg 1>/dev/null

# Add custom content to the volume
mkdir /private/tmp/mnt/custom_folder
echo "hello" > /private/tmp/mnt/custom_folder/custom_file

# Detach it
hdiutil detach /private/tmp/mnt 1>/dev/null

# Next time you mount it, it will have the custom content you wrote

# You can also create a dmg from an app using:
hdiutil create -srcfolder justsome.app justsome.dmg
```

Genellikle macOS, diski `com.apple.DiskArbitrarion.diskarbitrariond` Mach hizmetiyle iletişim kurarak bağlar (`/usr/libexec/diskarbitrationd` tarafından sağlanır). LaunchDaemons plist dosyasına `-d` parametresini ekleyip yeniden başlatırsanız, günlükleri `/var/log/diskarbitrationd.log` dosyasına kaydeder.\
Ancak `hdik` ve `hdiutil` gibi araçları kullanarak `com.apple.driver.DiskImages` kext'iyle doğrudan iletişim kurmak mümkündür.

## <span class="translation-source-anchor" id="rastgele-yazmalar"></span><span class="translation-source-anchor" id="arbitrary-writes"></span>Keyfî Yazma

### <span class="translation-source-anchor" id="periyodik-sh-scriptleri"></span><span class="translation-source-anchor" id="periodic-sh-scripts"></span>Periyodik kabuk betikleri

Betığınız bir **kabuk betiği** olarak yorumlanabiliyorsa, her gün çalıştırılacak **`/etc/periodic/daily/999.local`** kabuk betiğinin üzerine yazabilirsiniz.

Bu betiğin çalıştırılmasını şu komutla **taklit** edebilirsiniz: **`sudo periodic daily`**

### <span class="translation-source-anchor" id="daemons"></span>Arka plan hizmetleri

**`/Library/LaunchDaemons/xyz.hacktricks.privesc.plist`** gibi keyfî bir **LaunchDaemon** yazıp, plist dosyasında aşağıdaki gibi keyfî bir betiği çalıştıracak şekilde yapılandırın:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.sample.Load</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/Scripts/privesc.sh</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
    </dict>
</plist>
```

Yönetici olarak çalıştırmak istediğiniz **komutları** içeren `/Applications/Scripts/privesc.sh` betiğini oluşturmanız yeterlidir.

### <span class="translation-source-anchor" id="sudoers-file"></span>Sudoers Dosyası

**Keyfî yazma** izniniz varsa, kendinize **sudo** ayrıcalıkları vermek için **`/etc/sudoers.d/`** klasöründe bir dosya oluşturabilirsiniz.

### <span class="translation-source-anchor" id="path-files"></span>PATH dosyaları

**`/etc/paths`** dosyası, PATH ortam değişkenini oluşturan başlıca yerlerden biridir. Bu dosyanın üzerine yazmak için yönetici olmanız gerekir; ancak **ayrıcalıklı bir süreçten** bir betik **tam yolunu belirtmeden bir komut** çalıştırıyorsa, bu dosyayı değiştirerek komutu **ele geçirebilirsiniz** .

`PATH` ortam değişkenine yeni klasörler eklemek için **`/etc/paths.d`** içine de dosyalar yazabilirsiniz.

### cups-files.conf

Bu teknik [bu yazıda](https://www.kandji.io/blog/macos-audit-story-part1) kullanılmıştır.<sup>[[8]](#references)</sup>

Aşağıdaki içeriğe sahip `/etc/cups/cups-files.conf` dosyasını oluşturun:

```
ErrorLog /etc/sudoers.d/lpe
LogFilePerm 777
<some junk>
```

Bu işlem, 777 izinlerine sahip `/etc/sudoers.d/lpe` dosyasını oluşturur. Sondaki fazladan gereksiz içerik, hata günlüğünün oluşturulmasını tetiklemek içindir.

Ardından, `/etc/sudoers.d/lpe` dosyasına ayrıcalıkları yükseltmek için gereken yapılandırmayı, örneğin `%staff ALL=(ALL) NOPASSWD:ALL`, yazın.

Ardından `/etc/cups/cups-files.conf` dosyasını yeniden düzenleyip `LogFilePerm 700` değerini belirtin; böylece `cupsctl` komutunu çağırarak yeni sudoers dosyasını geçerli hâle getirebilirsiniz.

### <span class="translation-source-anchor" id="sandbox-escape"></span>Sandbox'tan Kaçış

Dosya sisteminde keyfî yazma izniyle macOS sandbox'ından kaçmak mümkündür. Bazı örnekler için [macOS Otomatik Başlatma](../../../../macos-auto-start-locations.md) sayfasına bakın; yaygın yöntemlerden biri, başlangıçta bir komut çalıştıran bir Terminal tercih dosyasını `~/Library/Preferences/com.apple.Terminal.plist` konumuna yazıp `open` komutuyla çağırmaktır.

## <span class="translation-source-anchor" id="generate-writable-files-as-other-users"></span>Diğer kullanıcılar olarak yazılabilir dosyalar oluşturma

Çok yaygın bir ayrıcalık yükseltme yöntemi, **ayrıcalıklı bir işlemin sizin için bir dosya oluşturmasını** kendi denetiminizdeki bir dizinde sağlamak ve ardından bu dosya üzerinde **yazma erişimini** korumaktır. Bunun için iki bileşen gerekir:

1. Sahibi olduğunuz (veya **devralınabilir bir ACL** ayarlayabildiğiniz) bir dizin; böylece içinde oluşturulan her şey izinlerinizi devralır.
2. Dosyanın **nerede** oluşturulacağının söylenebildiği ayrıcalıklı/`suid` bir işlem — genellikle bir hata ayıklama/günlükleme ortam değişkeni, yapılandırma dosyası veya bir yardımcı programın XPC API'si aracılığıyla.

Oluşturulan dosyanın başka bir kullanıcıya ait olmasına rağmen sizin tarafınızdan yazılabilir olmasını sağlayan, **devralınabilir ACL** kısmıdır. `file_inherit` / `directory_inherit` devralma bayrakları [`chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html) belgesinde açıklanmıştır:<sup>[[2]](#references)</sup>

```bash
DIRNAME=/tmp/inherit_test
mkdir -p "$DIRNAME"

# file_inherit + directory_inherit => everything created inside is writable by me
chmod +a "$(whoami) allow read,write,append,execute,readattr,writeattr,readextattr,writeextattr,chown,delete,writesecurity,readsecurity,list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit" "$DIRNAME"

ls -lde "$DIRNAME"   # confirm the ACE is present
```

Artık ayrıcalıklı bir işlemin `$DIRNAME` içinde oluşturduğu her dosya **sizin tarafınızdan yazılabilir**. Bu dizin daha sonra **root olarak yürütülen** bir konumsa (`/etc/periodic/*`, `/etc/cron.d`, `/etc/sudoers.d`, bir LaunchDaemon dizini...), bu doğrudan root yetkilerinin yükseltilmesini sağlar. Dosyayı aldıktan sonra içine ne yazacağınız için yukarıdaki [Sudoers Dosyası](#sudoers-file) ve [cups-files.conf](#cups-filesconf) bölümlerine bakın.

"Ortam değişkeni root işleminin bir dosya oluşturmasını sağlar ve FD size sızar" zincirinin baştan sona işlendiği bir örnek için yukarıdaki [FD sızıntısı (`O_CLOEXEC` yok)](#leak-fd-no-o_cloexec) bölümüne bakın.

## <span class="translation-source-anchor" id="posix-shared-memory"></span>POSIX Paylaşımlı Bellek

**POSIX paylaşımlı bellek** , POSIX uyumlu işletim sistemlerindeki işlemlerin ortak bir bellek alanına erişmesini sağlayarak diğer işlemler arası iletişim yöntemlerine kıyasla daha hızlı iletişimi mümkün kılar. Bu yöntem, `shm_open()` ile bir paylaşımlı bellek nesnesi oluşturmayı veya açmayı, boyutunu `ftruncate()` ile ayarlamayı ve `mmap()` kullanarak işlemin adres alanına eşlemeyi içerir. İşlemler daha sonra bu bellek alanından doğrudan okuyabilir ve buraya yazabilir. Eşzamanlı erişimi yönetmek ve verilerin bozulmasını önlemek için genellikle mutex veya semafor gibi eşitleme mekanizmaları kullanılır. Son olarak işlemler, paylaşımlı belleğin eşlemesini kaldırıp belleği `munmap()` ve `close()` ile kapatır; isteğe bağlı olarak bellek nesnesini `shm_unlink()` ile kaldırır. Bu sistem, birden fazla işlemin paylaşılan verilere hızla erişmesi gereken ortamlarda verimli ve hızlı IPC için özellikle etkilidir.

<details>

<summary>Üretici Kod Örneği</summary>

```c
// gcc producer.c -o producer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Create the shared memory object
    int shm_fd = shm_open(name, O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Configure the size of the shared memory object
    if (ftruncate(shm_fd, SIZE) == -1) {
        perror("ftruncate");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Write to the shared memory
    sprintf(ptr, "Hello from Producer!");

    // Unmap and close, but do not unlink
    munmap(ptr, SIZE);
    close(shm_fd);

    return 0;
}
```

</details>

<details>

<summary>Tüketici Kod Örneği</summary>

```c
// gcc consumer.c -o consumer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Open the shared memory object
    int shm_fd = shm_open(name, O_RDONLY, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Read from the shared memory
    printf("Consumer received: %s\n", (char *)ptr);

    // Cleanup
    munmap(ptr, SIZE);
    close(shm_fd);
    shm_unlink(name); // Optionally unlink

    return 0;
}

```

</details>

## <span class="translation-source-anchor" id="macos-korunan-dosya-tanımlayıcıları"></span><span class="translation-source-anchor" id="macos-guarded-descriptors"></span>macOS Korunan Tanımlayıcıları

**macOS korumalı tanımlayıcıları** , kullanıcı uygulamalarındaki **dosya tanımlayıcısı işlemlerinin** güvenliğini ve güvenilirliğini artırmak amacıyla macOS'te kullanıma sunulan bir güvenlik özelliğidir. Bu korumalı tanımlayıcılar, dosya tanımlayıcılarıyla belirli kısıtlamaları veya "korumaları" ilişkilendirmenin bir yolunu sunar; bu kısıtlamalar çekirdek tarafından uygulanır.

Bu özellik, **yetkisiz dosya erişimi** veya **yarış koşulları** gibi bazı güvenlik açığı türlerini önlemede özellikle kullanışlıdır. Bu güvenlik açıkları, örneğin bir iş parçacığının dosya açıklamasına erişirken **başka bir savunmasız iş parçacığına bu dosya açıklamasına erişim vermesi** ya da bir dosya tanımlayıcısının savunmasız bir alt süreç tarafından **devralınması** durumunda ortaya çıkar. Bu işlevle ilgili bazı fonksiyonlar şunlardır:

- `guarded_open_np`: Korumalı bir dosya tanımlayıcısı açar
- `guarded_close_np`: Tanımlayıcıyı kapatır
- `change_fdguard_np`: Bir dosya tanımlayıcısındaki koruma bayraklarını değiştirir (korumayı kaldırmak da dâhil)

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [POSIX.1-2024 — Temel Tanımlar, Bölüm 4 (Dosya Erişim İzinleri, Dizin Koruması, Yol Adı Çözümleme)](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
- [2] [`chmod(1)` man sayfası](https://keith.github.io/xcode-man-pages/chmod.1.html) (dizin arama/yürütme biti, ACL devralma bayrakları)
- [3] [`open(2)` man sayfası](https://keith.github.io/xcode-man-pages/open.2.html) (`O_NOFOLLOW`, `O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`)
- [4] [SektionEins - OS X 10.10 DYLD_PRINT_TO_FILE Yerel Yetki Yükseltme](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html) (close-on-exec olmadan sızdırılan FD)
- [5] [The Eclectic Light Company - Hangi dosya sistemleri ve bulut hizmetleri genişletilmiş öznitelikleri korur?](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)
- [7] [Mickey (Jhftss) - macOS Sandbox Kaçışlarında Yeni Bir Dönem](https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/)
- [8] [Kandji - Apple Güvenlik Açıklarının Ortaya Çıkarılması: diskarbitrationd ve storagekitd Denetim Hikâyesi, 1. Bölüm](https://www.kandji.io/blog/macos-audit-story-part1)

{{#include ../../../../banners/hacktricks-training.md}}
