# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Uingizaji wa Thread kwenye macOS kupitia mlango wa Task

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>Msimbo

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. Utekaji wa Thread

Mwanzoni, kitendakazi cha `task_threads()` huitwa kwenye mlango wa task ili kupata orodha ya thread kutoka kwenye task ya mbali. Thread huchaguliwa ili kutekwa. Mbinu hii hutofautiana na njia za kawaida za kuingiza msimbo, kwa kuwa kuunda thread mpya ya mbali kumepigwa marufuku kutokana na hatua ya kinga inayozuia `thread_create_running()`.<sup>[[1]](#references)</sup>

Ili kuidhibiti thread, `thread_suspend()` huitwa na kusimamisha utekelezaji wake.<sup>[[1]](#references)</sup>

Shughuli pekee zinazoruhusiwa kwenye thread ya mbali ni **kuisimamisha** na **kuianzisha** , pamoja na **kusoma**/**kubadilisha** thamani zake za rejista. Miito ya vitendakazi vya mbali huanzishwa kwa kuweka rejista `x0` hadi `x7` ziwe **vigezo**, kusanidi `pc` ilenge kitendakazi kinachotakiwa, kisha kuendelea na utekelezaji wa thread. Ili kuhakikisha thread haivurugiki baada ya kurudi, ni lazima utambuzi wa kurejea ufanyike.<sup>[[1]](#references)</sup>

Mkakati mmoja ni kusajili **kidhibiti cha vighairi** kwa thread ya mbali kwa kutumia `thread_set_exception_ports()`, kisha kuweka rejista ya `lr` kwenye anwani batili kabla ya kuita kitendakazi. Hili husababisha kighairi baada ya utekelezaji wa kitendakazi, na kutuma ujumbe kwenye mlango wa vighairi, hivyo kuruhusu hali ya thread kukaguliwa ili kurejesha thamani ya matokeo. Vinginevyo, kama ilivyotumika katika matumizi mabaya ya *triple_fetch* ya Ian Beer, `lr` huwekwa ili kuzunguka bila kikomo; kisha rejista za thread hufuatiliwa mfululizo hadi `pc` ielekeze kwenye agizo hilo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Milango ya Mach kwa mawasiliano

Hatua inayofuata inahusisha kuanzisha milango ya Mach ili kuwezesha mawasiliano na thread ya mbali. Milango hii ni muhimu kwa kuhamisha haki za kutuma/kupokea za kiholela kati ya tasks.<sup>[[1]](#references)</sup>

Kwa mawasiliano ya pande mbili, haki mbili za kupokea za Mach huundwa: moja kwenye task ya ndani na nyingine kwenye task ya mbali. Kisha, haki ya kutuma ya kila mlango huhamishiwa kwenye task ya upande mwingine, na hivyo kuwezesha ubadilishanaji wa ujumbe.<sup>[[1]](#references)</sup>

Tukizingatia mlango wa ndani, haki ya kupokea inashikiliwa na task ya ndani. Mlango huundwa kwa `mach_port_allocate()`. Changamoto ni kuhamisha haki ya kutuma ya mlango huu hadi kwenye task ya mbali.<sup>[[1]](#references)</sup>

Mkakati mmoja ni kutumia `thread_set_special_port()` kuweka haki ya kutuma ya mlango wa ndani kwenye `THREAD_KERNEL_PORT` ya thread ya mbali. Kisha thread ya mbali huagizwa kuita `mach_thread_self()` ili kupata haki hiyo ya kutuma.<sup>[[1]](#references)</sup>

Kwa mlango wa mbali, mchakato kimsingi hufanywa kinyume. Thread ya mbali huagizwa kuunda mlango wa Mach kupitia `mach_reply_port()` (kwa kuwa `mach_port_allocate()` haifai kwa sababu ya utaratibu wake wa kurejesha matokeo). Baada ya mlango kuundwa, `mach_port_insert_right()` huitwa kwenye thread ya mbali ili kuanzisha haki ya kutuma. Haki hii kisha huhifadhiwa kwenye kernel kwa kutumia `thread_set_special_port()`. Tukirejea kwenye task ya ndani, `thread_get_special_port()` hutumika kwenye thread ya mbali kupata haki ya kutuma ya mlango mpya wa Mach uliotengewa kwenye task ya mbali.<sup>[[1]](#references)</sup>

Kukamilisha hatua hizi huanzisha milango ya Mach na kuweka msingi wa mawasiliano ya pande mbili.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Mbinu za msingi za kusoma/kuandika kumbukumbu

Katika sehemu hii, lengo ni kutumia mbinu ya utekelezaji ili kuanzisha mbinu za msingi za kusoma/kuandika kumbukumbu. Hatua hizi za awali ni muhimu ili kupata udhibiti zaidi wa mchakato wa mbali, ingawa primitive katika hatua hii hazitakuwa na matumizi mengi. Hivi karibuni, zitaboreshwa na kuwa matoleo ya hali ya juu zaidi.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Kusoma na kuandika kumbukumbu kwa kutumia primitive ya execute

Lengo ni kusoma na kuandika kumbukumbu kwa kutumia vitendaji maalum. Kwa **kusoma kumbukumbu**:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Kwa **kuandika kumbukumbu**:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Vitendaji hivi vinalingana na assembly ifuatayo:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Kutambua vitendaji vinavyofaa

Uchanganuzi wa maktaba za kawaida ulibaini wagombea wanaofaa kwa shughuli hizi:<sup>[[1]](#references)</sup>

1. **Kusoma kumbukumbu — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Kuandika kumbukumbu — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

Ili kufanya uandishi wa biti 64 kwenye anwani yoyote:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Kwa kuwa primitive hizi zimewekwa, sasa tunaweza kuunda kumbukumbu ya pamoja, hatua muhimu katika kuimarisha udhibiti wa mchakato wa mbali.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Kuweka Kumbukumbu ya Pamoja

Lengo ni kuanzisha kumbukumbu ya pamoja kati ya kazi za ndani na za mbali, kurahisisha uhamishaji wa data na kuwezesha kuita vitendaji vyenye hoja nyingi. Mbinu hii hutumia `libxpc` na aina yake ya kitu ya `OS_xpc_shmem`, iliyojengwa juu ya viingilio vya kumbukumbu vya Mach.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Muhtasari wa mchakato

1. **Kugawa kumbukumbu**
   * Gawa kumbukumbu ya kushiriki kwa kutumia `mach_vm_allocate()`.  
   * Tumia `xpc_shmem_create()` kuunda kitu cha `OS_xpc_shmem` kwa eneo lililogawiwa.
2. **Kuunda kumbukumbu ya pamoja katika mchakato wa mbali**
   * Gawa kumbukumbu kwa ajili ya kitu cha `OS_xpc_shmem` katika mchakato wa mbali (`remote_malloc`).  
   * Nakili kitu cha kiolezo cha ndani; bado inahitajika kurekebisha haki ya kutuma ya Mach iliyopachikwa kwenye nafasi ya `0x18`.
3. **Kurekebisha ingizo la kumbukumbu la Mach**
   * Weka haki ya kutuma kwa kutumia `thread_set_special_port()` na ubadilishe sehemu ya `0x18` kwa jina la ingizo la mbali.
4. **Kukamilisha**
   * Thibitisha kitu cha mbali na ukipange kwa simu ya mbali ya `xpc_shmem_remote()`.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Kupata Udhibiti Kamili

Baada ya kupata uwezo wa kutekeleza msimbo wowote na njia ya mawasiliano ya nyuma kupitia kumbukumbu inayoshirikiwa, unakuwa na udhibiti kamili wa mchakato lengwa:<sup>[[1]](#references)</sup>

* **Kusoma/kuandika kumbukumbu yoyote** — tumia `memcpy()` kati ya maeneo ya ndani na yanayoshirikiwa.  
* **Miito ya kazi yenye zaidi ya hoja 8** — weka hoja za ziada kwenye stack kulingana na kanuni ya kuita ya arm64.  
* **Uhamishaji wa bandari za Mach** — pitisha haki katika ujumbe wa Mach kupitia bandari zilizowekwa.  
* **Uhamishaji wa vifafanuzi vya faili** — tumia fileports (tazama *triple_fetch*).

Yote haya yamefungwa katika maktaba ya [`threadexec`](https://github.com/bazad/threadexec) ili kurahisisha matumizi tena.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Maelezo ya Apple Silicon (arm64e)

Kwenye vifaa vya Apple Silicon (arm64e), **Misimbo ya Uthibitishaji wa Viashiria (PAC)** hulinda anwani zote za kurejea na viashiria vingi vya kazi. Mbinu za kuteka nyara nyuzi zinazotumia *msimbo uliopo tena* zinaendelea kufanya kazi kwa sababu thamani asili katika `lr`/`pc` tayari zina sahihi halali za PAC. Matatizo hutokea unapojaribu kurukia kumbukumbu inayodhibitiwa na mshambulizi:

1. Tenga kumbukumbu inayoweza kutekelezeka ndani ya lengwa (ya mbali `mach_vm_allocate` + `mprotect(PROT_EXEC)`).
2. Nakili payload yako.
3. Ndani ya mchakato *wa mbali* , tia sahihi kwenye kiashiria:

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Weka `pc = ptr` katika hali ya nyuzi iliyotekwa nyara.

Vinginevyo, zingatia masharti ya PAC kwa kuunganisha vifaa/kazi zilizopo (ROP ya jadi).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Ugunduzi na Uimarishaji wa Usalama kwa EndpointSecurity

Mfumo wa **EndpointSecurity (ES)** hutoa matukio ya kernel yanayowawezesha watetezi kuona au kuzuia majaribio ya kudunga nyuzi:

* `ES_EVENT_TYPE_AUTH_GET_TASK` – hutokea mchakato unapoomba bandari ya kazi ya mchakato mwingine (kwa mfano `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – hutolewa kila nyuzi inapoundwa katika kazi *tofauti* .<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (iliongezwa katika macOS 14 Sonoma) – huashiria udanganyifu wa rejista za nyuzi iliyopo.

Kiteja cha Swift cha msingi kinachochapisha matukio ya nyuzi za mbali:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Kuuliza kwa kutumia **osquery** ≥ 5.8:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Mazingatio ya mazingira magumu ya utekelezaji

Kusambaza programu yako **bila** haki ya `com.apple.security.get-task-allow` huzuia washambuliaji wasio na ruhusa ya msimamizi kupata lango la kazi la programu hiyo. Ulinzi wa Uadilifu wa Mfumo (SIP) bado huzuia ufikiaji wa faili nyingi za jozi za Apple, lakini programu za wahusika wengine lazima zijiondoe waziwazi.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Zana za Hivi Karibuni Zinazopatikana kwa Umma (2023-2025)

| Zana | Mwaka | Maelezo |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Uthibitisho mfupi wa dhana unaoonyesha utekaji wa uzi unaozingatia PAC kwenye Ventura/Sonoma<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | Kisaidizi cha EndpointSecurity kinachotumiwa na wachuuzi kadhaa wa EDR ili kuonyesha matukio ya `REMOTE_THREAD_CREATE` |

> Kusoma msimbo chanzo wa miradi hii husaidia kuelewa mabadiliko ya API yaliyoletwa katika macOS 13/14 na kudumisha uoanifu kati ya Intel na Apple Silicon.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kukwepa vizuizi vya jozi za mfumo kwa kutumia task_threads() - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine kwenye GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Nyaraka za Wasanidi Programu wa Apple](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
