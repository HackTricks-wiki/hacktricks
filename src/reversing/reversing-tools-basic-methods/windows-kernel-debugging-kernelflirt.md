# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>Windows-kernelfoutopsporing met KernelFlirt

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt is ’n Windows x64-foutopsporer vir beheerde laboratoriums vir omgekeerde ingenieurswese. ’n Gasheerkant-WPF-koppelvlak of `KfConsole.exe` stuur opdragte na `KfRelay.exe` in ’n Windows-VM wat met ’n toetshandtekening onderteken is. Die aflosdiens vertaal dit in `DeviceIoControl`-versoeke vir `KernelFlirt.sys`, wat bewerkings vir geheue, registers, breekpunte, uitvoeringsbeheer en kernmodules verskaf. Die drywer wysig ook die kernfoutopsporingspad met ’n `KdpStub`/`KdTrap`-inlynhaak, dus moet jy dit slegs in ’n weggooibare VM gebruik.<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

Die aflosdiens is ’n bevoorregte grens vir foutopsporing, nie ’n gewone afstanddiens nie. Hou TCP `31337` op ’n geïsoleerde gasheerslegsnetwerk en stel nooit die toetshandtekening-ondertekende drywer of aflosdiens aan ’n onbetroubare netwerk bloot nie.<sup>[[1]](#references)</sup>

Kies ’n drywernavorsingstaak in die [indeks vir Windows-kernnavorsing](../../binary-exploitation/windows-kernel-exploitation/README.md). Verwante Windows-uitbuitingstegnieke:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Laboratoriumopstelling en eerste stop

Bousessies vereis Windows 10/11 x64, Visual Studio 2022 met C++, WDK 10.0.26100.0 of later, en .NET 9. Laai die drywer en aflosdiens binne die VM, en koppel dan vanaf die gasheer. Die koppelvlak kan ’n afgeleë EXE- of SYS-lêer oopmaak, en die **Kernmodules** -aansig kan breekpunte in reeds gelaaide drywers plaas.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Gebruik `KfLoader.exe unload` wanneer die laboratoriumwerk afgehandel is. Die konsole ondersteun ’n REPL sonder verbinding, direkte toegang tot ’n plaaslike toestel en toegang via die aflosdiens; slegs aflosmodus implementeer die deterministiese `open`-werkvloei wat hieronder beskryf word.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

’n Minimale konsolewerkvloei is:<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

Adresse is uitdrukkings. Onversierde getalle is heksadesimaal, en uitdrukkings kan registers, rekenkunde, dereferensies soos `[rsp]` en simbole soos `ntdll!NtCreateFile` gebruik. Simboolbreekpunte moet eers bygevoeg word nadat `open` of `attach` modules opgespoor en hul PDB’s gelaai het.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>Deterministiese vasvang van die toegangspunt met `EB FE`

Die aflosdiens se `open` skep die teiken opgeskort, stoor die eerste grepe van sy toegangspunt, skryf `EB FE`, hervat die toegangsdraad en peil totdat die instruksiewyser daardie adres bereik. `EB FE` is ’n tweegrepe-kort sprong terug na homself, dus vang dit uitvoering vas sonder om op die aflewering van ’n gebruikersmodus-foutopsporingsuitsondering staat te maak. Die aflosdiens herstel dan die oorspronklike grepe en laat die teiken by sy toegangspunt gestop.<sup>[[2]](#references)</sup>

Hierdie patroon is ook nuttig wanneer ’n vroeë laaierpad waargeneem moet word voordat die gewone foutopsporingsopstelling voltooi is.<sup>[[2]](#references)</sup>

1. Skep die proses opgeskort en bepaal sy werklike toegangspunt nadat die beeld gekarteer is.
2. Stoor die oorspronklike grepe van die toegangspunt en vervang hulle met die tweegrepe-selflus.
3. Hervat die toegangsdraad en peil die instruksiewyser totdat dit die gelapte adres bereik.
4. Skort die teiken op en herstel die presiese oorspronklike grepe voordat die ontleding voortgaan.

Die tegniek is doelbewus indringend. As die foutopspoorder of aflosdiens voor herstel afsluit, kan die teiken bly tol. KernelFlirt se plaaslike modus bied nie toegangspuntlapwerk aan die aflosdiens nie; begin die proses handmatig en gebruik `attach <pid>` eerder.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Kies die breekpuntprimitief

KernelFlirt stel verskeie breekpuntmeganismes met verskillende newe-effekte beskikbaar. Die volgende opdragte laat ’n ontleder tussen primitiewe wissel wanneer verpakte kode homself herskryf, uitvoerbare bladsye leesalleen is, of sagtewarebreekpuntgrepe se integriteit nagegaan word.<sup>[[1]](#references)[[2]](#references)</sup>

| Primitief | Opdrag | Meganisme en gebruik |
| --- | --- | --- |
| Sagteware | `bp <expr>` | `INT3` word deur MDL ondersteun; kan RX-`.text`-bladsye instrumenteer |
| Voorwaardelike sagteware | `bp <expr> if <condition>` | Word by elke treffer geëvalueer en hervat stilweg wanneer dit onwaar is |
| Hardeware-uitvoering | `ba e1 <expr>` | Gebruik een van DR0-DR3 sonder om kodegrepe te verander |
| Hardewaredata | `ba w4 <expr>` / `ba r8 <expr>` | Hou skryf- of lees/skryf-bewerkings van 1, 2, 4 of 8 grepe dop |
| Beskermingsbladsy | `bm <expr> [size]` | Gebruik `PAGE_GUARD` vir ’n breekpunt op ’n geheuegebied |
| Tydelik | `g <expr>`, `p` of `o` | Hulpbreekpunt vir hardloop-na-adres, stap-oor en stap-uit |

Gebruik `bl` om sagteware-, hardeware-, geheue- en tydelike inskrywings te onderskei, en `bc <address|handle|all>` om hulle te verwyder. Hardewaregleuwe is skaars en werk via die toestand van die ontfoutingsregisters, terwyl beskermingsbladsye ’n groter gebied dek, maar deur onverwante toegange tot dieselfde bladsy geaktiveer word.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Enkelstap vir oorspronklike x64 teenoor WoW64

Oorspronklike x64-enkelstap stel die verwerker se lokvlag via `IOCTL_KF_SINGLE_STEP`. Stap-oor dekodeer die huidige instruksie en plaas tydelike breekpunte by die moontlike volgende adresse. Stap-uit lees die terugkeeradres vanaf die bokant van die huidige stapel. By ’n funksieproloog kan dié stapelaanname verkeerd wees; verkies dus ’n bekende interne breekpunt.<sup>[[2]](#references)</sup>

Die `KdTrap`-haak vang nie 32-bis-uitsonderings op dieselfde manier op nie. Vir WoW64-teikens dekodeer die ontfouter die instruksie met Iced, skryf `EB FE` by die berekende volgende `EIP` en peil die instruksiewysers van die drade. Gevolglik is `g <address>` nie vir WoW64 beskikbaar nie, en ’n gewone `g` blokkeer die konsole totdat ’n breekpunt bereik word. Stel eers ’n bereikbare breekpunt en vermy ’n onbeperkte lopie, want `Ctrl+C` beëindig die konsole eerder as om die peiling te kanselleer.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Geheue-, register- en simboolondersteunde ontleding

Die konsole kan ’n simboliese stop kombineer met geheue-inspeksie en ’n beheerde pleister. Soekoproepe aanvaar grepe-wildcards, ASCII of UTF-16 en is beperk tot 4 MB, met hoogstens 256 gerapporteerde treffers. Toekennings- en beskermingsopdragte word aan die bestuurder se allocate-, free- en protect-IOCTL’s gekoppel.<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

PDB-laai lees elke afgeleë module se PE-ontfoutingsgids, onttrek sy RSDS-identifiseerder, vind die ooreenstemmende PDB via DbgHelp/SymSrv en bevestig dat dit as ’n PDB gelaai is. Plaas private PDB’s langs die teiken op die aflosmasjien of voeg hul gids by `_NT_SYMBOL_PATH` op die gasheer.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Veranderinge aan kerngesteunde anti-ontfoutingstoestand

Kerntoegang stel die ontfouter in staat om aanduiders te verwyder wat ’n gebruikersmodusontfouter nie betroubaar kan verberg nie. Pas een verandering op ’n slag toe, bevestig die teikentoets en herstel die ooreenstemmende hook voordat jy die sessie beëindig.<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port` maak `EPROCESS.DebugPort` skoon.
- `clr_thread_hide` verwyder `HideFromDebugger` uit teikendrade.
- `ntqsi on` vervals klas `0x23` (`SystemKernelDebuggerInformation`) van `NtQuerySystemInformation`.
- `spoof on` laat gebruikersmodusskanderings van `KUSER_SHARED_DATA.KdDebuggerEnabled` as vals voorkom, terwyl die kerntoestand wat vir die trapmeganisme nodig is, behoue bly.
- `stats` kontroleer hook-tellers en die aangetekende toestand van `KiDebugRoutine`, `KdpStub` en `KdTrap`.

Hierdie bewerkings verander proses- en kerntoestand. ’n Ineenstorting, verouderde inline-hook, verkeerde struktuurverskuiwing of onvoltooide herstel van ’n pleister kan die VM destabiliseer; daarom is momentopnames en ’n geïsoleerde toetsondertekeningsomgewing verpligtend.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [KernelFlirt-bewaarplek en hoofdokumentasie](https://github.com/AkaTorich/KernelFlirt)
- [2] [KernelFlirt-konsoleverwysing](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
