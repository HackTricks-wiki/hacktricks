# macOS NVRAM

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

**NVRAM** (kalıcı olmayan rastgele erişimli bellek), ürün yazılımı ve erken önyükleme durumunu normal macOS dosya sisteminin dışında saklar. Güvenlik üzerindeki etkisi hem değişkene hem de önyükleme mimarisine bağlıdır:

| Değişken | Amaç / güvenlik açısından önemi |
|---|---|
| `boot-args` | Çekirdeğe iletilen bağımsız değişkenler. Hata ayıklama veya güvenliği azaltan bağımsız değişkenler, önyükleme ilkesi izin vermediği sürece filtrelenir. |
| `csr-active-config` | Intel Mac'lerde SIP bit maskesi. Apple silicon'da eşdeğer ilke, değişkenden doğrudan güvenilir kabul edilmek yerine birim başına `LocalPolicy` içinde taşınır. |
| `efi-boot-device` / `efi-boot-device-data` | Intel EFI önyükleme hedefi. |
| `boot-volume` | Apple silicon önyükleme birimi seçimi durumu. |
| `SystemAudioVolume`, `prev-lang:kbd` | Sıradan kalıcı ayarlara örnekler. |

Önemli ayrım, **NVRAM'de saklanan veriler** ile **önyükleme zinciri tarafından kabul edilen güvenlik ilkesi** arasındadır. Apple silicon'da Secure Enclave, önyükleme birimi grubu başına bir `LocalPolicy` imzalar; Secure Storage Component'te tutulan bir nonce, tekrar saldırılarına karşı koruma sağlar. Bu nedenle, benzer adlı bir NVRAM özelliğini değiştirmek kabul edilen önyükleme ilkesini tek başına yeniden yazmaz.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Kullanıcı Alanından NVRAM'e Erişim

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Okuma ve Temel Çizgi Toplama

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

Alışılmadık her anahtarı kötü amaçlı olarak sınıflandırmayın. Donanım, recoveryOS, güncellemeler, Bul ve önyükleme hataları; modele ve sürüme bağlı değişkenlerin tümünü oluşturabilir. Bir yakalamayı **aynı Mac** üzerindeki daha önce oluşturulmuş bir temel çizgiyle karşılaştırın; beklenmedik ikili verileri, değişen önyükleme seçimini veya güvenliği azaltan bağımsız değişkenleri, sistemin ele geçirildiğinin kanıtı değil, araştırma ipucu olarak değerlendirin.

### <span class="translation-source-anchor" id="writing-nvram"></span>NVRAM'e Yazma

Root, sıradan değişkenlerin çoğunu oluşturabilir veya değiştirebilir; ancak korumalı değişkenler ayrıca değişken ad alanına, SIP'ye, değişken başına çekirdek kurallarına ve kısıtlı Apple yetkilerine bağlıdır. Bu nedenle, zararsız bir özel anahtar için `sudo` komutunun başarılı olması, işlemin `boot-args`, SIP veya sistem bölgesi değişkenlerini değiştirebildiğini **kanıtlamaz** .

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Test sırasında `nvram -c` komutunu kullanmaktan kaçının: silinebilir tüm değişkenlerin silinmesini ister ve önyükleme/kurtarma davranışını değiştirebilir. Bazı değişkenlere yalnızca çekirdek erişebilir, bazıları yetki korumalıdır, okuma sırasında gizlenir veya yalnızca NVRAM sıfırlaması sırasında silinebilir.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>NVRAM Yetkileri ve `CS_NVRAM_UNRESTRICTED`

Exec sırasında XNU, `com.apple.rootless.restricted-nvram-variables.heritable` yetkisini süreç bayrağı **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`) ile eşler. Bu, sıradan etkin UID 0 denetimiyle eşdeğer değildir. Belirli değişkenler veya işlemler için daha dar kapsamlı özel yetkiler de vardır.

`codesign` tarafından yazdırılan genel bayraklar satırına güvenmek yerine yetkileri inceleyin:

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

Yetkili bir yardımcıyı denetlerken **gerçek istemci kimliğini ve istek yolunu** izleyin. Yetki verilmiş bir hizmetteki şaşkın vekil hatası, doğrudan `nvram` çağırmaktan daha işe yarar olabilir; ancak erişilebilir değişken/işlem XNU tarafından yine de kısıtlanmış olabilir.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Intel SIP Durumu ve Apple Silicon `LocalPolicy`

### Intel: `csr-active-config`

Intel'de `csr-active-config`, `CSR_ALLOW_*` istisnalarını kodlar. Genellikle ilgili olan bit konumları şunlardır:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Etkin ayarı `csrutil status` ile okuyun; ham `nvram` çıktısı yüzde kodlamalı little-endian baytlar kullanabilir. Koruma ve atlatma sonuçları için [macOS SIP](../macos-security-protections/macos-sip.md) bölümüne bakın.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: kabul edilen önyükleme politikasını inceleyin

Apple silicon'da, Secure Enclave imzalı `LocalPolicy` içindeki `sip0`, önceden NVRAM'de saklanan SIP politika bitlerini içerir. İlgili diğer politika alanları şunlardır: `sip1` (SSV kök karması doğrulama hatasına izin verir), `sip2` (çekirdek belleğini CTRR ile kilitlemez) ve `sip3` (iBoot'un `boot-args` izin listesini devre dışı bırakır). Bu alanlar yalnızca eşlenmiş One True recoveryOS'tan (1TR) değiştirilebilir; `sip3`'ü etkinleştirmek ayrıca Permissive Security'ye düşürmeyi gerektirir.<sup>[[4]](#references)</sup>

Sayım sırasında yalnızca görüntüleme işlemlerini kullanın:

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> Denetim sırasında politika değiştiren `bputil` seçeneklerini kullanmayın. Normal bir macOS güvenlik ihlali, yukarıdaki alanları sessizce etkinleştirememelidir: sürüm düşürme yolu, eşlenmiş 1TR'ye fiziksel olarak girilmesini ve sahibin kimliğinin doğrulanmasını özellikle gerektirir.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Güvenlik Etkileri

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>Güvenlik İhlali Sonrası Etki Artırıcı Olarak `boot-args`

Çekirdek hata ayıklama seçenekleri, `kcsuffix=development` veya `amfi_get_out_of_my_way=1` gibi bağımsız değişkenler sonraki önyükleme aşamalarını zayıflatabilir; ancak yalnızca platform bunları kabul ederse. Apple silicon'da Tam veya Azaltılmış Güvenlik modunda iBoot, güvenliği azaltan bağımsız değişkenleri filtreler; kısıtlanmamış bağımsız değişkenler için yukarıda açıklanan `sip3` politika düşürmesi gerekir. Intel'de SIP'in NVRAM kısıtlaması da root kabuğunun otomatik olarak `boot-args` denetimi sağladığı varsayımını engeller.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Geçmişte kullanılan bir bağımsız değişkenin her macOS sürümünde aynı şekilde çalıştığını varsaymak yerine [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) ve [çekirdek hata ayıklama](macos-kernel-extensions.md) bölümlerine bakın.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>NVRAM Destekli `rc.trampoline` Yürütmesi

Yakın tarihli araştırmalar, NVRAM verilerinin somut bir tüketicisini belgeledi: Apple platform ikilisi `/System/Library/CoreServices/rc.trampoline`. launchd, `rc.trampoline=1` önyükleme bağımsız değişkenini gördüğünde bu önyükleme görevi `IODeviceTree:/options` konumundaki `apple-trusted-trampoline` özelliğini okur, geçici bir yürütülebilir dosyaya yazar, dosyayı askıya alınmış durumda başlatır, kod imzalama durumunu denetler, bağlantısını kaldırır ve ardından yürütmeye devam etmesini sağlar. Önyükleme görevi, alt süreç çıkana kadar launchd'yi engeller.<sup>[[5]](#references)</sup>

Bu, **SIP'i atlatma yöntemi değil, sürüm düşürme sonrası kalıcılık sağlayan bir ilkeldir**. Gösterilen yol, önyükleme görevinin çalışması ve `boot-args`'ın ayarlanabilmesi için SIP'in devre dışı bırakılmasını gerektiriyordu. Araştırmada ayrıca yaklaşık 390 KB'lık bir değer boyutu üst sınırı gözlemlendi. Değeri, çalıştırılabilir baytların normal dosya sisteminin dışında bulunabilmesi ve saldırgan gerekli güvenlik düşürme işlemini zaten gerçekleştirdikten sonra önyükleme sırasında belleğe alınabilmesidir.<sup>[[5]](#references)</sup>

Gerekli her iki yapıyı ve launchd olayını da araştırın:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Keyfî özel NVRAM değişkenleri, aksi hâlde yalnızca **depolama** işlevi görür: Ürün yazılımı, bir Apple önyükleme bileşeni veya ayrı bir kalıcılık mekanizması bunları kullanmadığı sürece hiçbir şeyi çalıştırmazlar. Bu ayrım, `nvram attacker-config=...` gibi bir işaretçinin ürün yazılımı kodu çalıştırma yeteneğini abartılı biçimde nitelemesini önler.

## <span class="translation-source-anchor" id="enumeration-script"></span>Sayım betiği

<details>
<summary>NVRAM ve Apple silicon önyükleme politikası denetimi</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Apple Platform Güvenliği Kılavuzu — Önyükleme süreci](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Apple Güvenlik Güncellemeleri — NVRAM ile ilgili CVE'ler](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Apple T2 Güvenliği](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Apple Platform Güvenliği — Apple silicon yüklü bir Mac için LocalPolicy dosyasının içeriği](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [İyi Eski LaunchAgent'ların Ötesinde — apple-trusted-trampoline ile NVRAM üzerinden kalıcılık sağlama](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
