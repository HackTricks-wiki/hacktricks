# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Kontrolni tok u Windows-u zasnovan na izuzecima i zaštita od debagovanja

{{#include ../banners/hacktricks-training.md}}

Zaštićeni Windows program može da koristi namerni izuzetak kao grananje: instrukcija koja izaziva grešku samo je ulazna tačka u rukovalac koji bira sledeću adresu korisničkog koda. Time se skrivaju grane od linearne disasemblacije, a sledeći korak prepušta obradi izuzetaka.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>Obrada izuzetaka je važna

Debager prikačen na proces prima izuzetak **prvog prolaza** pre rukovalaca aplikacije. Ako prosledi događaj kao neobrađen, Windows pretražuje rukovaoce procesa; izuzetak bez rukovaoca vraća se debageru kao izuzetak **poslednjeg prolaza**. Zato debager koji obradi događaj prekidne tačke ili pojedinačnog koraka može da promeni to da li će se pokrenuti rukovalac programa.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` registruje VEH za ceo proces na početku liste vektorskih rukovalaca. Pokreće se pre SEH-a zasnovanog na okviru steka, ali kasnija registracija sa prvim prioritetom može da postavi drugi rukovalac ispred njega. Vraćanje vrednosti `EXCEPTION_CONTINUE_SEARCH` prepušta izuzetak drugim rukovaocima; vrednost `EXCEPTION_CONTINUE_EXECUTION` nastavlja izvršavanje iz sačuvanog `CONTEXT`, uključujući sve promene registara koje je izvršio rukovalac.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

Klasični x86 SEH koristi registracije povezane preko steka, koje se mogu pregledati komandom `!exchain`. Nativni x64 koristi stavke `RUNTIME_FUNCTION` u datoteci `.pdata`, sa podacima za odmotavanje steka u `.xdata`, a ne taj x86 lanac. Nemojte primenjivati [postupak prepisivanja x86 SEH-a](../binary-exploitation/stack-overflow/windows-seh-overflow.md) na nativni x64 proces.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Pretvorite grešku u granu kontrolnog toka

Na primer, delilac nula može namerno da izazove `EXCEPTION_INT_DIVIDE_BY_ZERO`, umesto da predstavlja grešku u programu. Rukovalac mora da prepozna izuzetak i adresu greške, a zatim da postavi `ContextRecord->Rip` (ili `Eip` na x86) na ispravnu adresu nastavka pre vraćanja vrednosti `EXCEPTION_CONTINUE_EXECUTION`.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Osnovni deo rukovaoca ispod pretpostavlja da su `fault_site` i `continuation` poznate adrese u istom kontekstu kontrolnog toka. Stvarna implementacija mora da sačuva očekivane vrednosti steka i registara i ne sme da nastavi izvršavanje na istoj instrukciji koja je izazvala grešku, inače će se greška ponoviti.<sup>[[7]](#references)</sup>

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

Isti mehanizam može da obradi namerni `INT3`/`__debugbreak()` (`EXCEPTION_BREAKPOINT`) i preusmeri izvršavanje. **Nemojte** naslepo da uvećavate `Rip` da biste „preskočili prekidnu tačku“: sačuvana adresa i potrebna korekcija zavise od zamke, kodiranja instrukcije i ponašanja debagera. Uporedite `ExceptionRecord->ExceptionAddress` sa sačuvanim pokazivačem instrukcija i disasemblirajte bajtove pre nego što izaberete adresu nastavka.<sup>[[8]](#references)</sup> Primer [učitavača Vectored Overloading](../binary-exploitation/windows-vectored-overloading.md) je zaseban primer hardverske prekidne tačke koja menja stanje povratka sistemskog poziva učitavača.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Materijalizacija stranica pokrenuta greškom

VEH može da pretvori grešku stranice u **lenji učitavač**, a ne samo u skok. Rezervišite privatni opseg slike sa stranicama koje nisu potvrđene ili, tamo gde je podržano, postavite zaštitu na mapirane stranice. Pre pokretanja slike, indeksirajte lokacije za relokaciju i IAT pomoćne funkcije prema odredišnoj stranici. При грешци унутар тог опсега, руковалац потврђује уписивање странице или је чини уписивом, копира бајтове њеног одељка, примењује релокације и увозе за ту страницу, поставља њену коначну заштиту и враћа `EXCEPTION_CONTINUE_EXECUTION`. Изворна инструкција се поново извршава; **не** померајте `Rip` као код руковаоца који прескаче инструкцију која је изазвала грешку. Странице које никад нису додирнуте не морају да садрже корисни терет у меморији.<sup>[[11]](#references)</sup>

Код кршења приступа, `ExceptionRecord->ExceptionAddress` означава **инструкцију** која је изазвала грешку, док `ExceptionInformation[1]` означава адресу којој се приступало.<sup>[[10]](#references)</sup> Проверите код изузетка, број параметара и опсег адресе којој се приступало пре материјализације странице; у супротном, неповезана грешка може бити погрешно протумачена као захтев учитавача.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` при првом приступу изазива `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`), а Windows аутоматски уклања бит заштите, па је поновно постављање заштите засебан корак, а не непрекидно пресретање.<sup>[[12]](#references)</sup> Током обраде догађаја, VEH и сви метаподаци који су му потребни морају бити доступни.<sup>[[11]](#references)</sup> На x64, подаци за одмотавање стека можда морају бити доступни пре прве грешке; наведени учитавач унапред материјализује странице пре позивања функције `DllMain` како би избегао трке током иницијализације.<sup>[[11]](#references)</sup> Испразните кеш инструкција након уписивања кода, а пре његовог извршавања.<sup>[[13]](#references)</sup>

Да бисте реконструисали овај ток приликом реверзног инжењеринга, поставите прекидне тачке на кршења заштите страница и кршења приступа која се јављају при првом проласку, прегледајте запис изузетка, а затим проследите догађај руковаоцу апликације командом `gn`.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Помоћу команде `!vprot` над адресом којој се приступало проверите тренутну заштиту њене странице.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Након што руковалац материјализује страницу, направите дамп њених бајтова и упоредите их са сликом датотеке.<sup>[[11]](#references)</sup> Накнадна провера командом `!vprot` не може да докаже да је страница претходно била заштићена заставицом guard, јер је та заштита једнократна.<sup>[[11]](#references)[[12]](#references)</sup> Када утврдите релевантни опсег слике, сузите филтере за изузетке или прекидне тачке у руковаоцу да бисте избегли неповезане грешке.<sup>[[16]](#references)</sup> Погледајте [Аутоматизација изузетака у WinDbg-у](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) за подешавање филтера.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Заставица Trap као механизам зависан од програма за отклањање грешака

Бит `0x100` у `EFLAGS`/`RFLAGS` је заставица Trap (TF). Њеним постављањем се на граници следеће инструкције изазива `STATUS_SINGLE_STEP` (`0x80000004`). Грана VEH или SEH може да разликује догађај једног корака прослеђен апликацији од оног који је обрадио програм за отклањање грешака, али то је **хеуристика којом управља политика обраде изузетака програма за отклањање грешака**, а не поуздан доказ да је програм за отклањање грешака присутан.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Ако руковалац жели само један корак, пре наставка обришите `0x100` у настављеном контексту, у пољу `EFlags`. Такође разликујте кораке изазване TF-ом од догађаја хардверске прекидне тачке тако што ћете проверити адресу која је изазвала догађај и стање за отклањање грешака; оба могу да се појаве као `EXCEPTION_SINGLE_STEP`.<sup>[[8]](#references)[[9]](#references)</sup> За WinDbg-ове поставке `sxe`, `sxd` и `sxi` за први и други пролаз, погледајте [Аутоматизација изузетака у WinDbg-у](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Check Point Research — Анти-откривање програма за отклањање грешака: изузеци](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn — Обрада изузетака у програму за отклањање грешака](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn — AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - Векторизовано руковање изузецима](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - руковање изузецима x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn - !razmena](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - Коришћење векторизованог руковаоца изузецима](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - Заштита од откривања дебагера: асемблерске инструкције](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - Архитектура x86](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn – EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - Учитавање слика покренуто грешком](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - Креирање заштитних страница](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn – VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (приказ записа о изузетку)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft učenje - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - филтери изузетака sx](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (настави са необрађеним изузетком)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
