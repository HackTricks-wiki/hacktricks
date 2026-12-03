# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>SMB Üzerinden İsteğe Bağlı Bağlantı Noktasında Yerel NTLM Yansıması

{{#include ../../banners/hacktricks-training.md}}

Yeni Windows sürümleri **SMB istemcisi için alternatif TCP bağlantı noktası desteği** sundu. Saldırgan aşağıdakileri yapabiliyorsa bu özellik, **yerel NTLM kimlik doğrulamasını** **SYSTEM düzeyinde yerel ayrıcalık yükseltmesine** dönüştürmek için kötüye kullanılabilir:<sup>[[1]](#references)</sup>

1. Saldırganın kontrolündeki bir dinleyiciye, **445 dışındaki bir bağlantı noktasından** SMB bağlantısı açmak
2. Bu TCP bağlantısını açık tutmak
3. **Yerel, ayrıcalıklı bir istemciyi** **aynı SMB paylaşım yoluna** erişmeye zorlamak
4. Ortaya çıkan **yerel NTLM kimlik doğrulamasını** makinenin gerçek SMB hizmetine aktarmak

Bu, **CVE-2026-24294** açığının temelini oluşturur; açık **Mart 2026**'da yamalanmıştır.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>Neden işe yarıyor?

Eski CMTI / serileştirilmiş-SPN yansıtma numarası burada ele alınmıştır:

{{#ref}}
../ntlm/README.md
{{#endref}}

Bu yeni varyantın **serileştirilmiş bir ana makine adına** ihtiyacı yoktur. Bunun yerine, SMB istemcisinin iki davranışını kötüye kullanır:<sup>[[1]](#references)</sup>

- **Alternatif bağlantı noktası desteği** ; **Windows 11 24H2** ve **Windows Server 2025** sürümlerinde kullanıcılara `net use \\host\share /tcpport:<port>` ile sunulur
- **SMB bağlantısının yeniden kullanımı / çoklama**; birden fazla kimliği doğrulanmış oturumun aynı TCP bağlantısını kullanabilmesini sağlar

Bu, düşük ayrıcalıklı bir kullanıcının önce SMB istemcisinden yüksek bir bağlantı noktasındaki saldırgan SMB sunucusuna TCP bağlantısı kurabileceği, ardından ayrıcalıklı bir hizmeti **tam olarak aynı UNC yoluna** erişmeye zorlayabileceği anlamına gelir. Windows mevcut TCP bağlantısını yeniden kullanmaya karar verirse, ayrıcalıklı NTLM alışverişi saldırganın kontrolündeki taşıma üzerinden gönderilir ve yerel SMB sunucusuna aktarılabilir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>Ön koşullar

- Hedef, SMB alternatif bağlantı noktalarını desteklemelidir:<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** veya üzeri
  - **Windows Server 2025** veya üzeri
- Saldırgan, seçtiği yüksek bir bağlantı noktasında yerel ya da uzak bir SMB sunucusu çalıştırabilmelidir
- Saldırgan, ayrıcalıklı bir hizmeti bir UNC yoluna erişmeye zorlayabilmelidir
- Ayrıcalıklı kimlik doğrulaması **yerel NTLM kimlik doğrulaması** olmalıdır
- Hedef, kimlik bilgilerinin aktarılmasına elverişli olmalıdır:<sup>[[1]](#references)</sup>
  - Synacktiv, bunun varsayılan olarak **Windows Server 2025**'te çalıştığını bildirdi
  - Zincirleri, varsayılan olarak giden SMB imzalama zorunlu olduğu için **Windows 11 24H2** 'te **çalışmadı**

## <span class="translation-source-anchor" id="userland-and-internals"></span>Kullanıcı alanı ve iç işleyiş

Komut satırından bakıldığında özellik basit görünür:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Programatik olarak istemci, belgelenmemiş `WNetAddConnection4W` işlevini `lpUseOptions` verileriyle kullanır. İlgili seçenek, sonunda bir FSCTL aracılığıyla çekirdek SMB istemcisine ulaşan ve `mrxsmb` tarafından ayrıştırılan `TraP` (taşıma parametreleri) seçeneğidir.<sup>[[1]](#references)[[3]](#references)</sup>

Uygulamaya dönük önemli notlar:<sup>[[1]](#references)</sup>

- **UNC sözdiziminde hâlâ bir bağlantı noktası alanı yoktur**
- **`net use` oturum açma oturumu başına çalışır**
- Atlatma yöntemi yine de işe yarar; çünkü **TCP bağlantısı ile SMB oturumu ayrı nesnelerdir**
- İstismar, SMB istemcisinin önceden oluşturulmuş TCP bağlantısını yeniden kullanmasına bağlıysa **aynı paylaşım yolunu** yeniden kullanmak zorunludur

## <span class="translation-source-anchor" id="exploitation-flow"></span>İstismar akışı

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. Saldırganın denetimindeki SMB aktarımını oluşturun

Yüksek numaralı bir bağlantı noktasında SMB sunucusu çalıştırın ve Windows'un bu sunucuya bağlanmasını sağlayın:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Sunucu, denetiminizdeki herhangi bir kimlik bilgisi çiftini, örneğin `user:user` değerini kabul edebilir. Bu adımın amacı henüz ayrıcalık yükseltmek değil; yalnızca Windows SMB istemcisinin dinleyicinize yeniden kullanılabilir bir TCP bağlantısı açıp bu bağlantıyı sürdürmesini sağlamaktır.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. Ayrıcalıklı bir hizmeti aynı UNC yoluna yönlendirin

**PetitPotam** gibi bir zorlama tekniğini **aynı** `\\192.168.56.3\share` yoluna karşı kullanın. Zorlanan istemci ayrıcalıklıysa ve hedef adı yerelse (`localhost` veya yerel bir IP/ana bilgisayar adı), Windows **NTLM yerel kimlik doğrulaması** gerçekleştirir.

TCP bağlantısı yeniden kullanıldığından, bu ayrıcalıklı NTLM alışverişi doğrudan gerçek yerel SMB sunucusuna gitmek yerine saldırganın SMB hizmetine gider.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. Ayrıcalıklı kimlik doğrulamasını yerel SMB'ye geri aktarın

Saldırganın denetimindeki SMB hizmeti, ayrıcalıklı NTLM alışverişini `ntlmrelayx.py`'ye iletir; bu araç da alışverişi makinenin gerçek SMB dinleyicisine aktarır ve `NT AUTHORITY\SYSTEM` olarak bir oturum elde eder.<sup>[[1]](#references)</sup>

Kamuya açık yazıda kullanılan tipik araçlar:<sup>[[1]](#references)</sup>

- Yeniden kullanılan TCP bağlantısı üzerinden ayrıcalıklı kimlik doğrulamasını almak için özel bir bağlantı noktasında `smbserver.py`
- Yakalanan NTLM'yi yerel SMB'ye aktarmak için `ntlmrelayx.py`
- Ayrıcalıklı kimlik doğrulamasını zorlamak için `PetitPotam.exe` veya başka bir zorlama tekniği

## <span class="translation-source-anchor" id="operator-notes"></span>Operatör notları

- Bu, genel amaçlı bir uzak aktarım numarası değil, **yerel ayrıcalık yükseltme** tekniğidir<sup>[[1]](#references)</sup>
- Saldırganın denetimindeki SMB hizmeti, ayrıcalıklı kimlik doğrulamasını paylaşımın bağlanması için başlangıçta kullanılan **aynı TCP bağlantısı** üzerinde gerçekleştirmelidir<sup>[[1]](#references)</sup>
- Zorlanan erişim **farklı bir paylaşım yoluna** ulaşırsa Windows farklı bir bağlantı kurabilir ve zincir kopar<sup>[[1]](#references)</sup>
- SMB imzalama gereksinimleri, rastgele bağlantı noktası adımı işe yarasa bile aktarımı engelleyebilir<sup>[[1]](#references)</sup>
- Yalnızca Kerberos materyaline sahipseniz veya yerel NTLM'yi zorlayamıyorsanız bu varyant tek başına yeterli değildir<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Tespit ve güçlendirme

- **Mart 2026 Yama Salısı** kapsamında **CVE-2026-24294** için yamayı uygulayın<sup>[[4]](#references)</sup>
- `net use` veya `New-SmbMapping` komutlarının **varsayılan olmayan SMB bağlantı noktalarını** kullandığını izleyin<sup>[[1]](#references)</sup>
- İş istasyonlarından veya sunuculardan **yüksek TCP bağlantı noktalarına** giden olağandışı SMB trafiği için uyarı oluşturun<sup>[[1]](#references)</sup>
- **EFSRPC / PetitPotam tarzı** tetikleyiciler gibi kimlik doğrulamayı zorlamaya yönelik fırsatları gözden geçirin<sup>[[1]](#references)</sup>
- Mümkün olduğunda SMB imzalamayı zorunlu kılın; Synacktiv, bunun Windows 11 24H2'de aktarımlarını özellikle engellediğini belirtiyor<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Synacktiv - SYSTEM kabukları için Windows kimlik doğrulaması yansıtma azaltımlarını aşma - 1. Bölüm](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - Windows Server 2025 için alternatif SMB bağlantı noktalarını yapılandırma](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Microsoft Learn - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
