# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Windows-uitsonderingsgedrewe beheervloei en anti-ontduiking

{{#include ../banners/hacktricks-training.md}}

’n Beskermde Windows-program kan ’n doelbewuste uitsondering as ’n vertakking gebruik: die instruksie wat die fout veroorsaak, is slegs die ingang na ’n hanteerder wat die volgende adres in gebruikerskode kies. Dit verberg rande vir lineêre disassemblage en verskuif die volgende stap na uitsonderingsversending.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>Versending is belangrik

’n Ontfouter wat aan die proses gekoppel is, ontvang ’n **eerste-kans** -uitsondering voordat toepassingshanteerders dit ontvang. As dit die gebeurtenis as ongehanteer deurgee, soek Windows deur die proses se hanteerders; ’n uitsondering sonder ’n hanteerder keer as ’n **laaste-kans**-uitsondering na die ontfouter terug. ’n Ontfouter wat ’n breekpunt- of enkelstapgebeurtenis onderskep, kan dus verander of die program se hanteerder loop.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` registreer ’n proseswye VEH vooraan die vektorgestuurde lys. Dit loop voor raamgebaseerde SEH, maar ’n latere registrasie met eerste prioriteit kan ’n ander hanteerder voor dit plaas. Deur `EXCEPTION_CONTINUE_SEARCH` terug te gee, word die uitsondering aan ander hanteerders oorgelaat; `EXCEPTION_CONTINUE_EXECUTION` hervat uitvoering vanaf die gestoorde `CONTEXT`, insluitend enige registerveranderings wat die hanteerder aangebring het.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

Klassieke x86-SEH gebruik stapelgekoppelde registrasies, wat `!exchain` kan ondersoek. Inheemse x64 gebruik `RUNTIME_FUNCTION`-inskrywings in `.pdata` met ontvouingsdata in `.xdata`, nie daardie x86-ketting nie. Moenie die [x86-SEH-oorwrywingswerkvloei](../binary-exploitation/stack-overflow/windows-seh-overflow.md) op ’n inheemse x64-proses toepas nie.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Verander ’n fout in ’n beheervloeirand

Byvoorbeeld, ’n deler wat nul is, kan doelbewus `EXCEPTION_INT_DIVIDE_BY_ZERO` veroorsaak eerder as om ’n fout te verteenwoordig. Die hanteerder moet die uitsondering en foutadres herken en dan `ContextRecord->Rip` (of `Eip` op x86) op ’n geldige voortsettingsadres stel voordat dit `EXCEPTION_CONTINUE_EXECUTION` teruggee.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Die kern van die hanteerder hieronder neem aan dat `fault_site` en `continuation` bekende adresse binne dieselfde beheervloeikonteks is. ’n Werklike implementering moet die verwagte stapel en registers behou, en mag nie by dieselfde instruksie wat die fout veroorsaak, hervat nie, anders sal die fout weer voorkom.<sup>[[7]](#references)</sup>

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

Dieselfde meganisme kan ’n doelbewuste `INT3`/`__debugbreak()` (`EXCEPTION_BREAKPOINT`) hanteer en uitvoering herlei. Moet **nie** `Rip` blindelings verhoog om “die breekpunt oor te slaan” nie: die gestoorde adres en vereiste aanpassing hang af van die lokval, instruksiekodering en ontfoutergedrag. Vergelyk `ExceptionRecord->ExceptionAddress` met die gestoorde instruksiewyser en disassembleer die grepe voordat jy die voortsettingsadres kies.<sup>[[8]](#references)</sup> Die [Vectored Overloading-laaier](../binary-exploitation/windows-vectored-overloading.md) is ’n afsonderlike voorbeeld van ’n hardewarebreekpunt wat die terugkeertoestand van ’n laaierstelseloproep verander.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Bladsyrealisering wat deur ’n fout veroorsaak word

’n VEH kan ’n bladsyfout in ’n **laailaaier** verander, nie net in ’n sprong nie. Reserveer ’n private beeldreeks met bladsye wat ongeallokeer bly, of beskermde bladsye wat gekarteer is waar dit ondersteun word. Indekseer hervestigingsplekke en IAT-stompe volgens hul bestemmingsbladsy voordat die beeld uitgevoer word. Wanneer ’n fout binne daardie reeks voorkom, plaas die hanteerder die bladsy in die geheue of maak dit skryfbaar, kopieer die grepe van die betrokke afdeling, pas die herplasings en invoere van daardie bladsy toe, stel die finale beskerming daarvan in en gee `EXCEPTION_CONTINUE_EXECUTION` terug. Die oorspronklike instruksie word weer probeer; **moenie** `Rip` verhoog soos in ’n hanteerder wat die fout oorslaan nie. Bladsye waartoe nooit toegang verkry word nie, hoef nie die loonvrag in die geheue te bevat nie.<sup>[[11]](#references)</sup>

By ’n toegangsoortreding dui `ExceptionRecord->ExceptionAddress` die **instruksie** aan wat die fout veroorsaak het, terwyl `ExceptionInformation[1]` die adres aandui waartoe toegang verkry is.<sup>[[10]](#references)</sup> Gaan die uitsonderingskode na, die aantal parameters en die reeks van die adres waartoe toegang verkry is voordat ’n bladsy in die geheue geplaas word; anders kan ’n onverwante fout verkeerdelik as ’n versoek van die laaier beskou word.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` veroorsaak `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) met die eerste toegang, en Windows verwyder die wagbiet outomaties, dus is dit ’n afsonderlike stap om die wag weer te aktiveer, nie ’n deurlopende haak nie.<sup>[[12]](#references)</sup> Hou die VEH en enige metadata wat dit benodig tydens aflewering toeganklik.<sup>[[11]](#references)</sup> Op x64 moet ontrondingsdata moontlik voor die eerste fout beskikbaar wees; die aangehaalde laaier plaas bladsye vooruit in die geheue voordat dit `DllMain` aanroep, om wedrenne tydens inisialisering te voorkom.<sup>[[11]](#references)</sup> Maak die instruksiekas skoon nadat kode geskryf is en voordat dit uitgevoer word.<sup>[[13]](#references)</sup>

Om hierdie vloei tydens omgekeerde ingenieurswese te herwin, stel breekpunte op eerste-kans-wagbladsy- en toegangsoortredings, en ondersoek die uitsonderingsrekord, gee dan die gebeurtenis met `gn` aan die toepassing se hanteerder deur.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Gebruik `!vprot` op die adres waartoe toegang verkry is om die huidige bladsybeskerming daarvan te ondersoek.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Nadat die hanteerder die bladsy in die geheue geplaas het, stort die grepe uit en vergelyk dit met die lêerbeeld.<sup>[[11]](#references)</sup> ’n `!vprot` ná die fout kan nie bewys dat die bladsy vooraf bewaak is nie, omdat die wagstatus slegs een keer geld.<sup>[[11]](#references)[[12]](#references)</sup> Beperk die uitsonderingsfilters of breekpunte in die hanteerder sodra die betrokke beeldreeks bekend is, om onverwante foute te vermy.<sup>[[16]](#references)</sup> Sien [WinDbg-uitsonderingsoutomatisering](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) vir die opstelling van filters.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Vangvlag as ’n poort wat van die ontfouter afhang

Bietjie `0x100` in `EFLAGS`/`RFLAGS` is die Vangvlag (TF). As dit gestel word, veroorsaak dit dat die grens van die volgende instruksie `STATUS_SINGLE_STEP` (`0x80000004`) laat ontstaan. ’n VEH- of SEH-tak kan onderskei tussen ’n enkelstapgebeurtenis wat aan die toepassing deurgegee word en een wat deur ’n ontfouter verbruik word, maar dit is ’n **heuristiek wat deur die ontfouter se uitsonderingsbeleid beheer word**, nie betroubare bewys dat ’n ontfouter bestaan nie.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

As die hanteerder net een stap wil uitvoer, moet `0x100` in die hervatte konteks se `EFlags` uitgevee word voordat daar voortgegaan word. Onderskei ook TF-gedrewe stappe van hardewarebreekpuntgebeurtenisse deur die snelleradres en ontfoutertoestand na te gaan; albei kan as `EXCEPTION_SINGLE_STEP` verskyn.<sup>[[8]](#references)[[9]](#references)</sup> Vir WinDbg se `sxe`, `sxd` en `sxi`-instellings vir eerste- en tweedekansuitsonderings, sien [WinDbg-uitsonderingsoutomatisering](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Check Point Research - Anti-ontfouting: Uitsonderings](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - Hantering van ontfouteruitsonderings](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn – AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - Gevektordeerde uitsonderingshantering](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - x64-uitsonderingshantering](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Leer - !exchain](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - Gebruik van ’n gevektordeerde uitsonderingshanteerder](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - Teenontfouting: samestellingsinstruksies](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - x86-argitektuur](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn - EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - Foutgedrewe beeldlaai](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - Skep van wagbladsye](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (Vertoon uitsonderingsrekord)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft Leer - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - sx-uitsonderingsfilters](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (Gaan voort wanneer uitsondering nie hanteer word nie)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
