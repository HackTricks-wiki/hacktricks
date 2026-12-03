# <span class="translation-source-anchor" id="access-tokens"></span>Erişim Belirteçleri

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-tokens-1"></span>Erişim Belirteçleri

Her sürecin güvenlik bağlamını tanımlayan bir **birincil erişim belirteci** vardır. Bir iş parçacığı normalde bu belirteci kullanır, ancak geçici olarak bir **kimliğe bürünme belirtecine** de sahip olabilir. Belirteçler kullanıcı SID'sini, grup SID'lerini, ayrıcalıkları, bütünlük bilgilerini ve oturum açma oturumu için bir oturum açma SID'sini içerir. Süreçler genellikle üst sürecin birincil belirtecine yönelik bir başvuruyu devralır; belirtecin içeriğinin bağımsız bir kopyasını almazlar.<sup>[[4]](#references)</sup>

Bu bilgileri `whoami /all` komutunu çalıştırarak görebilirsiniz.

```
whoami /all

USER INFORMATION
----------------

User Name             SID
===================== ============================================
desktop-rgfrdxl\cpolo S-1-5-21-3359511372-53430657-2078432294-1001


GROUP INFORMATION
-----------------

Group Name                                                    Type             SID                                                                                                           Attributes
============================================================= ================ ============================================================================================================= ==================================================
Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
Everyone                                                      Well-known group S-1-1-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114                                                                                                     Group used for deny only
BUILTIN\Administrators                                        Alias            S-1-5-32-544                                                                                                  Group used for deny only
BUILTIN\Users                                                 Alias            S-1-5-32-545                                                                                                  Mandatory group, Enabled by default, Enabled group
BUILTIN\Performance Log Users                                 Alias            S-1-5-32-559                                                                                                  Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                                      Well-known group S-1-5-4                                                                                                       Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                                 Well-known group S-1-2-1                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                                Well-known group S-1-5-15                                                                                                      Mandatory group, Enabled by default, Enabled group
MicrosoftAccount\cpolop@outlook.com                           User             S-1-11-96-3623454863-58364-18864-2661722203-1597581903-3158937479-2778085403-3651782251-2842230462-2314292098 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                                    Well-known group S-1-5-113                                                                                                     Mandatory group, Enabled by default, Enabled group
LOCAL                                                         Well-known group S-1-2-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication                     Well-known group S-1-5-64-36                                                                                                   Mandatory group, Enabled by default, Enabled group


PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                          State
============================= ==================================== ========
SeShutdownPrivilege           Shut down the system                 Disabled
SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
SeUndockPrivilege             Remove computer from docking station Disabled
SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
SeTimeZonePrivilege           Change the time zone                 Disabled
```

veya Sysinternals'ın _Process Explorer_ aracını kullanarak (süreci seçin ve "Security" sekmesine gidin):

![Erişim Belirteçleri - Erişim Belirteçleri: veya Sysinternals'ın Process Explorer aracını kullanarak (süreci seçin ve "Security" sekmesine gidin)](<../../images/image (772).png>)

### <span class="translation-source-anchor" id="local-administrator"></span>Yerel yönetici

Bir yönetici için **UAC Yönetici Onay Modu** geçerli olduğunda, etkileşimli oturum açma tam yönetici belirteci ve filtrelenmiş bir belirteç oluşturur. Explorer ve sıradan alt süreçler varsayılan olarak filtrelenmiş belirteci kullanır. **Yönetici olarak çalıştır** gibi bir yükseltme isteği, UAC'den programı tam belirteçle başlatmasını ister. Yerleşik Yönetici hesabı ve Yönetici Onay Modu devre dışı olduğunda davranış farklılık gösterir.<sup>[[5]](#references)</sup>

Atlatma yöntemleri ve ilke ayrıntıları için özel [**UAC sayfasını**](../authentication-credentials-uac-and-efs/uac-user-account-control.md) okuyun.

Uygulamada bu, **yükseltilmemiş bir yönetici kabuğunun genellikle filtrelenmiş bir belirteçle çalıştığı** anlamına gelir. Bu nedenle süreç yükseltilene kadar `whoami /groups` komutu genellikle **`BUILTIN\Administrators` grubunu `Deny only`** olarak gösterir. Windows, dahili olarak bir **bağlantılı yükseltilmiş belirteci** (`TokenLinkedToken`) tutar ve durumu `TokenElevationType` gibi alanlarla izler.

### <span class="translation-source-anchor" id="credentials-user-impersonation"></span>Kimlik bilgileriyle kullanıcı kimliğine bürünme

Başka herhangi bir kullanıcının **geçerli kimlik bilgilerine** sahipseniz, bu kimlik bilgileriyle **yeni bir oturum açma oturumu** **oluşturabilirsiniz** :

```
runas /user:domain\username cmd.exe
```

**Erişim belirteci** , **LSASS** içindeki oturum açma oturumlarına yönelik bir **başvuru** da içerir; bu, sürecin ağdaki bazı nesnelere erişmesi gerektiğinde kullanışlıdır.\
Şunu kullanarak **ağ hizmetlerine erişirken farklı kimlik bilgileri kullanan** bir süreç başlatabilirsiniz:

```
runas /user:domain\username /netonly cmd.exe
```

Bu, ağdaki nesnelere erişmek için geçerli kimlik bilgileriniz varsa ancak bu kimlik bilgileri yalnızca ağda kullanılacağından geçerli ana bilgisayarda geçerli değilse kullanışlıdır (geçerli ana bilgisayarda mevcut kullanıcı ayrıcalıklarınız kullanılır).

#### <span class="translation-source-anchor" id="runas-netonly-details"></span>`runas /netonly` ayrıntıları

`runas /netonly` (ve `make_token` gibi C2 yardımcıları) bir **`LOGON32_LOGON_NEW_CREDENTIALS`** belirteci oluşturur. Yatay hareket sırasında bunu anlamak çok yararlıdır çünkü:<sup>[[3]](#references)</sup>

- **Yerel olarak**, yeni işlem **aynı yerel kimliği**, grupları, bütünlük düzeyini ve geçerli belirteçle aynı erişim kararlarının çoğunu korur.
- **Uzaktan** giden kimlik doğrulaması, SMB / WinRM / LDAP / HTTP / Kerberos / NTLM için **sağlanan kimlik bilgilerini** kullanabilir.
- Bu nedenle `whoami`, ağ erişimi **alternatif hesap** olarak gerçekleşirken bile **ilk yerel kullanıcıyı** göstermeye devam edebilir.

Bu, kimlik bilgilerinin etki alanında veya başka bir ana bilgisayarda geçerli olduğu ancak kullanıcının mevcut makinede yerel olarak oturum **açamaması veya açmaması gerektiği** durumlarda harika bir seçenektir.

### <span class="translation-source-anchor" id="types-of-tokens"></span>Belirteç türleri

Kullanılabilen iki belirteç türü vardır:<sup>[[4]](#references)[[6]](#references)</sup>

- **Birincil belirteç**: Bir işlemin güvenlik bağlamını temsil eder. Alt işlem normalde üst işlemin birincil belirtecini devralırken, açık belirteç kullanan işlem oluşturma API'leri kendi belirteç erişimi ve çağıran ayrıcalığı gereksinimlerini uygular.
- **Kimliğe bürünme belirteci**: Bir sunucu iş parçacığının, erişim denetimleri için geçici olarak istemcinin güvenlik bağlamını kullanmasına olanak tanır. Dört düzeyi vardır:
  - **Anonim**: Sunucuya, kimliği belirlenemeyen bir kullanıcınınkine benzer erişim sağlar.
  - **Tanımlama**: Sunucunun, istemci kimliğini nesne erişimi için kullanmadan doğrulamasına olanak tanır.
  - **Kimliğe bürünme**: Sunucunun istemci kimliği altında çalışmasını sağlar.
  - **Yetki devri**: Kimlik doğrulama mekanizması ve hesap yapılandırması yetki devrini desteklediğinde, sunucunun uzak sistemlerde istemcinin kimliğine bürünmesini sağlar.

#### <span class="translation-source-anchor" id="triage-a-captured-token-before-using-it"></span>Yakalanan bir belirteci kullanmadan önce değerlendirin

Bir belirteci yalnızca kullanıcı adına göre seçmeyin. Aynı hesapta farklı oturum açma oturumları, hizmet SID'leri, ayrıcalıklar, bütünlük düzeyleri, kısıtlamalar ve ağ kimlik bilgileri olan birden fazla belirteç bulunabilir.<sup>[[9]](#references)</sup> En azından **`TokenType`**, **`TokenImpersonationLevel`**, **`TokenElevationType`**, **`TokenLinkedToken`**, **`TokenIntegrityLevel`**, **`TokenSessionId`**, **`TokenIsRestricted`** / **`TokenHasRestrictions`**, ve **`TokenStatistics.AuthenticationId`** değerini `GetTokenInformation` ile sorgulayın.<sup>[[7]](#references)</sup>

Kısıtlanmış bir belirteç; yalnızca reddetme amaçlı SID'ler, kaldırılmış ayrıcalıklar ve kısıtlayıcı SID'ler içerebilir. Kısıtlayıcı SID'ler varsa Windows, etkin SID'lerle bir erişim denetimi ve kısıtlayıcı SID'lerle bir başka erişim denetimi gerçekleştirir; **her iki denetimin de erişime izin vermesi gerekir**. Bu nedenle, çıktıda cazip görünen bir kullanıcı SID'si veya etkin bir grup tek başına belirtecin hedef nesneye erişebileceğini kanıtlamaz.<sup>[[8]](#references)</sup>

Belgelendirilmiş belirteç ve işlem oluşturma gereksinimleri için bu karar akışını kullanın:<sup>[[6]](#references)[[9]](#references)[[10]](#references)</sup>

1. Bir **birincil belirtecin** `CreateProcessWithTokenW` veya `CreateProcessAsUserW` işlevine verilebilmesi için `TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY` erişim haklarına sahip bir tanıtıcısı olmalıdır.
2. Bir **kimliğe bürünme belirtecini** `DuplicateTokenEx(..., SecurityImpersonation, TokenPrimary, ...)` ile dönüştürün. Tanımlama düzeyindeki belirteçler kimlik verilerini açığa çıkarabilir, ancak bu istemci adına erişim denetimi gerçekleştiremez.
3. `CreateProcessWithTokenW`, `SeImpersonatePrivilege` gerektirir ve alt işlemi çağıranın oturumunda başlatır. `CreateProcessAsUserW` ise belirtecin oturumunu kullanır; ancak normalde `SeIncreaseQuotaPrivilege` gerektirir ve `SeAssignPrimaryTokenPrivilege` gerektirebilir. Kimlik bilgileri mevcutsa ve bu ayrıcalıklar eksikse, belgelenmiş alternatif `CreateProcessWithLogonW` işlevini kullanmaktır.

#### <span class="translation-source-anchor" id="hunt-token-handles-not-only-process-owners"></span>Yalnızca süreç sahiplerini değil, belirteç tanıtıcılarını da araştırın

Her sürecin birincil belirtecini açmak, hizmetlerin ve aracı süreçlerin içinde **normal tanıtıcılar olarak tutulan kimliğe bürünme belirteçlerini** gözden kaçırabilir. Yeniden kullanılabilir bir tanıtıcı tablosu iş akışı; sistem tanıtıcılarını numaralandırmak, belirteç nesnelerini filtrelemek, her sahibin sürecini `PROCESS_DUP_HANDLE` ile açmak, aday tanıtıcıyı geçerli sürece çoğaltmak ve ardından yukarıdaki alanları sorgulamaktır. Çoğaltılan tanıtıcının `TOKEN_QUERY` ve `TOKEN_DUPLICATE` içerdiğini doğrulayın; bir belirteç tanıtıcısının görülmesi, onun kullanılabilir bir birincil belirtece çoğaltılabileceği anlamına gelmez. Korumalı süreçler ve süreç DACL'leri, sahip sürecin tanıtıcısına erişimi yine de engelleyebilir.<sup>[[11]](#references)[[12]](#references)</sup>

`SharpToken`, hem süreç birincil belirteçlerinin hem de tutulan belirteç tanıtıcılarının numaralandırılmasını otomatikleştirir. `list_token`, kullanıcı adı başına tercih edilen bir adayı tutarken `list_all_token` tüm adayları yazdırır. PID, numaralandırmayı tek bir sahip süreciyle sınırlar.<sup>[[12]](#references)</sup>

```cmd
SharpToken.exe list_token
SharpToken.exe list_all_token
SharpToken.exe list_all_token 1234
SharpToken.exe execute "DOMAIN\User" "cmd /c whoami /all"
```

Elle inceleme ve erişim denetimi için **TokenUniverse** , süreç/iş parçacığı belirteçlerini açabilir, mevcut belirteç tanıtıcılarını arayabilir, kısıtlamaları ve oturum açma oturumlarını inceleyebilir, belirteçleri çoğaltabilir ve çeşitli süreç oluşturma yöntemlerini sınayabilir.<sup>[[13]](#references)</sup> Süreçler arası tanıtıcı işleminin temelleri için bkz.:

{{#ref}}
leaked-handle-exploitation.md
{{#endref}}

### <span class="translation-source-anchor" id="hunt-live-thread-impersonation-tokens"></span>Etkin iş parçacığı kimliğine bürünme belirteçlerini araştırın

Bir hizmet iş parçacığı, **sürecin birincil belirteci** hizmet hesabına ait olsa bile geçici olarak bir istemcinin kimliğine bürünebilir; bu nedenle süreç sahiplerini taramak, istemcinin bağlamını gözden kaçırabilir.<sup>[[4]](#references)</sup> TokenUniverse erişilebilir süreç/iş parçacığı belirteçlerini listeleyebilir; aday iş parçacıklarını bulmak için System Informer'da bir sürecin **İş Parçacıkları** sekmesini ve **Kimliğe Bürünme** sütununu inceleyin.<sup>[[13]](#references)[[14]](#references)</sup>

Hedefli bir API denetimi için `TH32CS_SNAPTHREAD` anlık görüntüsü alın ve `THREADENTRY32.th32OwnerProcessID` değerini hizmet PID'sine göre filtreleyin, ardından erişilebilir her iş parçacığı için `OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid)` ve `OpenThreadToken(thread, TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &token)` çağrılarını yapın.<sup>[[15]](#references)[[16]](#references)</sup> `TRUE` belirteç açma erişim denetiminin çağıranın **süreç** bağlamını kullanmasını sağlar; bu, tarayıcının kendisi tanımlama düzeyinde kimliğe bürünüyorsa önemlidir.<sup>[[17]](#references)</sup> Belirtecin kullanıcısını, türünü, kimliğe bürünme düzeyini ve oturum açma kimliğini, yukarıdaki çoğaltma/süreç oluşturma akışını denemeden önce sorgulayın.<sup>[[7]](#references)</sup> Numaralandırma ile açma arasında bir iş parçacığı kimliğe bürünmeyi durdurabilir; belirtecin olmaması, anonim belirteçler, korumalı iş parçacıkları, iş parçacığı DACL'leri ve belirteç DACL'leri toplama işlemini engelleyebilir.<sup>[[16]](#references)[[17]](#references)</sup> Bir hizmetin tuttuğu belirteç tanıtıcılarını taramaktan farklı olarak bu yöntem, **iş parçacığına şu anda atanmış belirteci** sınar.

Mevcut iş parçacıklarını taramak yerine ayrıcalıklı bir istemcinin kanalınıza bağlanmasını sağlayarak iş parçacığı belirteci elde eden bir saldırı yolu için [adlandırılmış kanal istemcisinin kimliğine bürünme](named-pipe-client-impersonation.md) konusuna bakın.

#### <span class="translation-source-anchor" id="impersonate-tokens"></span>Belirteklere Kimliğe Bürünme

Yeterli ayrıcalığınız varsa, metasploit'in _**incognito**_ modülünü kullanarak diğer **belirteçleri** kolayca **listeleyebilir** ve **kimliklerine bürünebilirsiniz** . Bu, **diğer kullanıcıymışsınız gibi eylemler gerçekleştirmek** için yararlı olabilir. Bu teknikle **ayrıcalıkları yükseltebilirsiniz** .

Çalışma sırasında kolayca unutulabilecek bazı pratik notlar:<sup>[[1]](#references)</sup>

- **`CreateProcessWithTokenW`** , çağıran tarafta **`SeImpersonatePrivilege`** gerektirir ve yeni süreç **çağıranın oturumunda** çalışır.
- **`CreateProcessAsUserW`** , `CreateProcessWithTokenW` yalnızca `1314` hatasıyla başarısız olduğunda ve çağıran taraf gerekli ayrıcalıklara sahipse olası bir geri dönüş yöntemidir. Alt sürecin **belirtecin işaret ettiği oturumda** çalışması gerektiğinde de doğru seçim budur.<sup>[[9]](#references)[[10]](#references)</sup>
- **`LogonUser(LOGON32_LOGON_NETWORK)`** , bir **kimliğe bürünme belirteci** döndürür. İşlem oluşturmadan önce **`DuplicateTokenEx(..., TokenPrimary, ...)`** ile dönüştürün. Dönüştürme işleminden sonra bile ortaya çıkan süreç, kimliği doğrulanmış uzak paylaşımlara veya yazıcılara erişmek için bu ağ oturum açma bilgisini kullanamaz: bu oturum açma türü kimlik bilgilerini önbelleğe almaz. Kimlik bilgileriniz varsa ve sonraki ağ erişimine ihtiyacınız varsa etkileşimli veya ağ düz metin oturum açma türünü kullanın; bunu, yerel kimliği korurken giden kimlik bilgilerini sağlayan `LOGON32_LOGON_NEW_CREDENTIALS` (`runas /netonly`) ile karıştırmayın.<sup>[[18]](#references)</sup>
- Her kimliğe bürünme belirteci aynı ölçüde kullanışlı değildir: **`SecurityIdentification`** kullanıcıyı incelemenize olanak tanır, ancak **onun gibi davranmanıza** izin vermez. Bir zorlama ilkeli veya pipe/RPC istemcisi size yalnızca tanımlama düzeyinde bir belirteç veriyorsa **`TokenImpersonationLevel`** değerini kontrol edin ve **`SecurityImpersonation`** veya daha üst düzeyde belirteç sağlayan bir ilkeye geçin.

#### <span class="translation-source-anchor" id="token-theft-without-touching-lsass"></span>LSASS'e dokunmadan belirteç hırsızlığı

Zaten bir **hizmet** veya **SYSTEM** bağlamına sahipseniz ve **oturum açmış ayrıcalıklı bir kullanıcı** varsa, o kullanıcının belirtecini çalmak veya çoğaltmak genellikle **LSASS** dökümünü almaktan daha az dikkat çeker. Gerçek hayattaki pek çok saldırıda bu, şunlar için yeterlidir:<sup>[[2]](#references)</sup>

- yerel eylemleri söz konusu kullanıcı olarak gerçekleştirmek
- uzak kaynaklara söz konusu kullanıcı olarak erişmek
- önce yeniden kullanılabilir kimlik bilgilerini çıkarmadan AD işlemlerini gerçekleştirmek

Ayrıcalıklı bir bağlamdan **oturum/kullanıcı belirteci ele geçirme** örnekleri için [**WTS Impersonator**](../stealing-credentials/wts-impersonator.md) sayfasına bakın. **`WTSQueryUserToken`** gibi API'lerin **yüksek düzeyde güvenilen hizmetlere** yönelik olduğunu ve normalde **`LocalSystem` + `SeTcbPrivilege`** gerektirdiğini unutmayın; dolayısıyla bunlar, esas olarak hizmet düzeyinde bir bağlamı zaten denetlediğinizde kullanışlıdır. Önce **SYSTEM** elde etmenin ayrıcalığa özgü yolları için aşağıdaki sayfalara bakın.

### <span class="translation-source-anchor" id="token-privileges"></span>Belirteç Ayrıcalıkları

**Ayrıcalıkları yükseltmek için hangi belirteç ayrıcalıklarının kötüye kullanılabileceğini öğrenin:**


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

[**Olası tüm belirteç ayrıcalıklarına ve bazı tanımlarına bu harici sayfadan**](https://github.com/gtworek/Priv2Admin) göz atın.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Erişim Belirteçlerini Anlama ve Kötüye Kullanma — Bölüm II](https://medium.com/@seemant.bisht24/understanding-and-abusing-access-tokens-part-ii-b9069f432962)
- [2] [LSASS'e dokunmadan Active Directory'yi tehlikeye atmak için Windows belirteçlerini kötüye kullanma](https://sensepost.com/blog/2022/abusing-windows-tokens-to-compromise-active-directory-without-touching-lsass/)
- [3] [Cobalt Strike'ın "make_token" Komutuna Açıklık Getirme](https://www.fox-it.com/nl-en/demystifying-cobalt-strike-s-make_token-command/)
- [4] [Erişim Belirteçleri - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [5] [Kullanıcı Hesabı Denetimi nasıl çalışır? - Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- [6] [Kimliğe Bürünme Düzeyleri - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)
- [7] [TOKEN_INFORMATION_CLASS numaralandırması - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class)
- [8] [Kısıtlı Belirteçler - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [9] [CreateProcessWithTokenW işlevi - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw)
- [10] [CreateProcessAsUserW işlevi - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [11] [DuplicateHandle işlevi - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [12] [BeichenDream/SharpToken](https://github.com/BeichenDream/SharpToken)
- [13] [diversenok/TokenUniverse](https://github.com/diversenok/TokenUniverse)
- [14] [System Informer iş parçacığı belirteci özellik isteği](https://github.com/winsiderss/systeminformer/issues/1275)
- [15] [İş parçacığı listesini dolaşma - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/toolhelp/traversing-the-thread-list)
- [16] [NtOpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken)
- [17] [OpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthreadtoken)
- [18] [LogonUserA - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera)
{{#include ../../banners/hacktricks-training.md}}
