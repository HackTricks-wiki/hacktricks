# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Mtiririko wa Udhibiti wa Windows Unaotokana na Vighairi na Kukwepa Utatuzi

{{#include ../banners/hacktricks-training.md}}

Programu ya Windows iliyolindwa inaweza kutumia kighairi cha makusudi kama tawi: amri inayosababisha hitilafu ni lango tu la kuingia kwenye kidhibiti kinachochagua anwani inayofuata ya msimbo wa mtumiaji. Hii huficha viunganishi kwenye uchanganuzi wa mstari na kuhamishia hatua inayofuata kwenye usambazaji wa vighairi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>Usambazaji ni muhimu

Kitatuzi kilichounganishwa na mchakato hupokea kighairi cha **nafasi ya kwanza** kabla ya vidhibiti vya programu. Kikikipitisha tukio kama lisiloshughulikiwa, Windows hutafuta vidhibiti vya mchakato; kighairi kisicho na kidhibiti hurudishwa kwa kitatuzi kama kighairi cha **nafasi ya mwisho**. Kwa hiyo, kitatuzi kinachotumia tukio la kituo cha kuvunja au hatua moja kinaweza kubadilisha iwapo kidhibiti cha programu kitaendeshwa.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` husajili VEH ya mchakato mzima mwanzoni mwa orodha ya vighairi vilivyoelekezwa. Huendeshwa kabla ya SEH inayotegemea fremu, lakini usajili mwingine wa baadaye wenye kipaumbele cha kwanza unaweza kuweka kidhibiti kingine mbele yake. Kurejesha `EXCEPTION_CONTINUE_SEARCH` huacha kighairi kishughulikiwe na vidhibiti vingine; `EXCEPTION_CONTINUE_EXECUTION` huendeleza utekelezaji kutoka kwenye `CONTEXT` iliyohifadhiwa, pamoja na mabadiliko yoyote ya rejista yaliyofanywa na kidhibiti.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

SEH ya kawaida ya x86 hutumia usajili uliounganishwa kwenye rafu, ambao unaweza kukaguliwa kwa `!exchain`. x64 asilia hutumia maingizo ya `RUNTIME_FUNCTION` kwenye `.pdata` pamoja na data ya kurejesha hali kwenye `.xdata`, si mnyororo huo wa x86. Usitumie [utaratibu wa kubatilisha SEH wa x86](../binary-exploitation/stack-overflow/windows-seh-overflow.md) kwenye mchakato asilia wa x64.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Geuza hitilafu kuwa kiunganishi cha mtiririko wa udhibiti

Kwa mfano, kigawanyaji sifuri kinaweza kusababisha kimakusudi `EXCEPTION_INT_DIVIDE_BY_ZERO` badala ya kuwa hitilafu ya programu. Kidhibiti lazima kitambue kighairi na anwani ya hitilafu, kisha kiweke `ContextRecord->Rip` (au `Eip` kwenye x86) kwenye mwendelezo halali kabla ya kurejesha `EXCEPTION_CONTINUE_EXECUTION`.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Kiini cha kidhibiti hapa chini kinachukulia kuwa `fault_site` na `continuation` ni anwani zinazojulikana katika muktadha uleule wa mtiririko wa udhibiti. Utekelezaji halisi lazima uhifadhi rafu na rejista zinazotarajiwa, na usiendelee kutoka kwenye amri ileile iliyosababisha hitilafu, la sivyo hitilafu itatokea tena.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

Utaratibu huohuo unaweza kushughulikia `INT3`/`__debugbreak()` ya makusudi (`EXCEPTION_BREAKPOINT`) na kuelekeza upya utekelezaji. **Usi** ongeze tu `Rip` bila kufikiri ili “kuruka kituo cha kuvunja”: anwani iliyohifadhiwa na marekebisho yanayohitajika hutegemea mtego, usimbaji wa amri na tabia ya kitatuzi. Linganisha `ExceptionRecord->ExceptionAddress` na kielekezi cha amri kilichohifadhiwa, kisha changanua biti kabla ya kuchagua mwendelezo.<sup>[[8]](#references)</sup> Kipakiaji cha [kupakia kupita kiasi kwa njia ya vectored](../binary-exploitation/windows-vectored-overloading.md) ni mfano tofauti wa kituo cha kuvunja cha maunzi unaobadilisha hali ya urejeshaji ya mwito wa mfumo wa kipakiaji.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Uundaji wa kurasa unaoendeshwa na hitilafu

VEH inaweza kugeuza hitilafu ya ukurasa kuwa **kipakiaji cha kuahirishwa**, si kuruka tu. Hifadhi masafa ya picha ya faragha yenye kurasa ambazo hazijawekewa kumbukumbu, au tumia kurasa zilizopangwa zenye ulinzi wa ziada pale panapoungwa mkono. Kabla ya kuendesha picha, orodhesha maeneo ya uhamishaji na vijisehemu vya IAT kulingana na ukurasa vinakoelekezwa. Hitilafu inapotokea ndani ya masafa hayo, kidhibiti hukabidhi au kufanya ukurasa ulioathiriwa uweze kuandikwa, hunakili baiti za sehemu yake, hutumia uhamishaji na uagizaji wa ukurasa huo, huweka ulinzi wake wa mwisho, na kurudisha `EXCEPTION_CONTINUE_EXECUTION`. Maelekezo ya awali hujaribiwa tena; **usi** isogeze `Rip` kama unavyofanya kwenye kidhibiti kinachoruka hitilafu. Si lazima kurasa ambazo hazijaguswa ziwe na data ya payload kwenye kumbukumbu.<sup>[[11]](#references)</sup>

Katika hitilafu ya ufikiaji, `ExceptionRecord->ExceptionAddress` hutambua **maelekezo** yaliyosababisha hitilafu, huku `ExceptionInformation[1]` ikitambua anwani iliyofikiwa.<sup>[[10]](#references)</sup> Angalia msimbo wa hitilafu, idadi ya vigezo na masafa ya anwani iliyofikiwa kabla ya kuleta ukurasa kwenye kumbukumbu; la sivyo, hitilafu isiyohusiana inaweza kudhaniwa kuwa ombi la kipakiaji.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` huleta `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) wakati wa ufikiaji wa kwanza, na Windows huondoa kiotomatiki biti ya ulinzi, hivyo kuweka tena ulinzi ni hatua tofauti, si ndoano endelevu.<sup>[[12]](#references)</sup> Weka VEH na metadata yoyote inayohitaji ipatikane wakati wa ushughulikiaji wa tukio.<sup>[[11]](#references)</sup> Kwenye x64, huenda data ya urejeshaji wa steki ikahitaji kupatikana kabla ya hitilafu ya kwanza; kipakiaji kilichotajwa huleta kurasa kwenye kumbukumbu mapema kabla ya kuita `DllMain` ili kuepuka migongano ya uanzishaji.<sup>[[11]](#references)</sup> Safisha akiba ya maelekezo baada ya kuandika msimbo na kabla ya kuutekeleza.<sup>[[13]](#references)</sup>

Ili kufuatilia mtiririko huu unapofanya uhandisi wa kinyume, weka kikomo cha kusimama kwenye ukiukaji wa ukurasa wa ulinzi na ukiukaji wa ufikiaji wa mara ya kwanza, kagua rekodi ya hitilafu, kisha peleka tukio kwa kidhibiti cha programu kwa kutumia `gn`.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Tumia `!vprot` kwenye anwani iliyofikiwa ili kukagua ulinzi wa sasa wa ukurasa wake.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Baada ya kidhibiti kuleta ukurasa kwenye kumbukumbu, tupa baiti zake na uzilinganishe na picha ya faili.<sup>[[11]](#references)</sup> `!vprot` ya baada ya hitilafu haiwezi kuthibitisha kuwa ukurasa ulikuwa na ulinzi hapo awali kwa sababu hali ya ulinzi ni ya matumizi ya mara moja tu.<sup>[[11]](#references)[[12]](#references)</sup> Punguza vichujio vya hitilafu au sehemu za kusimama za kidhibiti mara tu masafa husika ya picha yanapojulikana, ili kuepuka hitilafu zisizohusiana.<sup>[[16]](#references)</sup> Tazama [Uendeshaji wa kiotomatiki wa hitilafu katika WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) kwa usanidi wa vichujio.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Bendera ya Trap kama kizuizi kinachotegemea kitatuzi

Biti `0x100` katika `EFLAGS`/`RFLAGS` ni Bendera ya Trap (TF). Kuiweka husababisha mpaka wa maelekezo yanayofuata kuleta `STATUS_SINGLE_STEP` (`0x80000004`). Tawi la VEH au SEH linaweza kutofautisha tukio la hatua moja lililopitishwa kwa programu na lile lililoshughulikiwa na kitatuzi, lakini hii ni **heuristiki inayodhibitiwa na sera ya hitilafu ya kitatuzi**, si uthibitisho wa kuaminika kwamba kitatuzi kipo.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Ikiwa kidhibiti kinahitaji hatua moja tu, futa `0x100` katika `EFlags` ya muktadha unaorejeshwa kabla ya kuendelea. Pia tofautisha hatua zinazoendeshwa na TF na matukio ya sehemu za kuvunja za maunzi kwa kuangalia anwani iliyochochea tukio na hali ya utatuzi; yote mawili yanaweza kuonekana kama `EXCEPTION_SINGLE_STEP`.<sup>[[8]](#references)[[9]](#references)</sup> Kuhusu mipangilio ya WinDbg ya `sxe`, `sxd`, na `sxi` ya hatua ya kwanza/ya pili, tazama [Uendeshaji wa kiotomatiki wa hitilafu katika WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Check Point Research - Kupinga Utatuzi: Hitilafu](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - Ushughulikiaji wa Hitilafu za Kitatuzi](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Jifunze - AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - Kushughulikia Vighairi kwa Vekta](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - Kushughulikia vighairi vya x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Jifunze kutoka Microsoft - !exchain](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - Kutumia Kishughulikia Vighairi kwa Vekta](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - Kupinga Utatuzi wa Hitilafu: Maagizo ya Assembly](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - Usanifu wa x86](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Mafunzo ya Microsoft - EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - Upakiaji wa picha unaoendeshwa na hitilafu](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - Kuunda Kurasa za Ulinzi](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Mafunzo ya Microsoft - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (Kuonyesha Rekodi ya Kighairi)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft Jifunze - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - Vichujio vya vighairi vya sx](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (Endelea bila Kushughulikia Kighairi)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
