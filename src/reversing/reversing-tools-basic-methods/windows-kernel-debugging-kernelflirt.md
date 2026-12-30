# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>Utatuzi wa kernel ya Windows kwa kutumia KernelFlirt

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt ni kitatuzi cha Windows x64 kwa maabara za uhandisi wa kinyume zinazodhibitiwa. Kiolesura cha WPF cha upande wa seva pangishi au `KfConsole.exe` hutuma amri kwa `KfRelay.exe` ndani ya VM ya Windows iliyosainiwa kwa majaribio. Relay huzitafsiri kuwa maombi ya `DeviceIoControl` kwa `KernelFlirt.sys`, ambayo hutoa shughuli za kumbukumbu, rejista, sehemu za kukatiza, udhibiti wa utekelezaji na moduli za kernel. Kiendeshi pia hurekebisha njia ya utatuzi wa kernel kwa kutumia ndoano ya ndani ya mstari ya `KdpStub`/`KdTrap`, kwa hivyo kitumie tu katika VM inayoweza kutupwa.<sup>[[1]](#references)</sup>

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

Relay ni mpaka wa utatuzi wenye mapendeleo ya juu, si huduma ya kawaida ya mbali. Weka TCP `31337` kwenye mtandao uliotengwa wa host-only na usiwahi kufichua kiendeshi au relay iliyosainiwa kwa majaribio kwenye mtandao usioaminika.<sup>[[1]](#references)</sup>

Chagua kazi ya utafiti wa viendeshi katika [orodha ya faharasa ya utafiti wa kernel ya Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Mbinu zinazohusiana za unyonyaji wa Windows:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Usanidi wa maabara na kituo cha kwanza

Ujenzi unahitaji Windows 10/11 x64, Visual Studio 2022 yenye C++, WDK 10.0.26100.0 au toleo jipya zaidi, na .NET 9. Pakia kiendeshi na relay ndani ya VM, kisha uunganishe kutoka kwa seva pangishi. Kiolesura kinaweza kufungua EXE au SYS ya mbali, na mwonekano wa **Kernel Modules** unaweza kuweka sehemu za kukatiza katika viendeshi ambavyo tayari vimepakiwa.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Tumia `KfLoader.exe unload` maabara inapokamilika. Dashibodi inasaidia REPL isiyounganishwa, ufikiaji wa moja kwa moja wa kifaa cha ndani na ufikiaji wa relay; ni hali ya relay pekee inayotekeleza mtiririko wa kazi bainifu wa `open` ulioelezwa hapa chini.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

Mtiririko wa chini kabisa wa kazi wa dashibodi ni:<sup>[[2]](#references)</sup>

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

Anwani ni vielezi. Nambari zisizo na kiambishi ni za heksadesimali, na vielezi vinaweza kutumia rejista, hesabu, urejeleaji kama vile `[rsp]`, na alama kama vile `ntdll!NtCreateFile`. Sehemu za kukatiza za alama zinapaswa kuongezwa tu baada ya `open` au `attach` kuorodhesha moduli na kupakia PDB zake.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>Kukamata kwa uhakika katika sehemu ya kuingilia kwa kutumia `EB FE`

`open` ya upande wa relay huunda lengo likiwa limesimamishwa, huhifadhi baiti za kwanza za sehemu yake ya kuingilia, huandika `EB FE`, huendeleza uzi wa kuingilia na kupiga kura hadi kielekezi chake cha maagizo kifike kwenye anwani hiyo. `EB FE` ni mruko mfupi wa baiti mbili unaorudi yenyewe, hivyo hukamata utekelezaji bila kutegemea kuwasilishwa kwa hitilafu ya utatuzi ya hali ya mtumiaji. Kisha relay hurejesha baiti asili na kuacha lengo limesimamishwa kwenye sehemu yake ya kuingilia.<sup>[[2]](#references)</sup>

Mbinu hii pia ni muhimu wakati njia ya mapema ya kipakiaji inahitaji kuchunguzwa kabla usanidi wa kawaida wa kitatuzi haujakamilika.<sup>[[2]](#references)</sup>

1. Unda mchakato ukiwa umesimamishwa na utatue sehemu yake halisi ya kuingilia baada ya ramani ya picha.
2. Hifadhi baiti asili za sehemu ya kuingilia na uzibadilishe kwa mzunguko wa kujirudia wa baiti mbili.
3. Endeleza uzi wa kuingilia na upige kura kwenye kielekezi chake cha maagizo hadi kifike kwenye anwani iliyorekebishwa.
4. Simamisha lengo na urejeshe baiti asili halisi kabla ya uchanganuzi kuendelea.

Mbinu hii imekusudiwa kuingilia kwa makusudi. Kitatuzi au relay ikifungwa kabla ya urejeshaji, lengo linaweza kuendelea kujizungusha. Hali ya ndani ya KernelFlirt haitoi urekebishaji wa sehemu ya kuingilia wa upande wa relay; anza mchakato mwenyewe na utumie `attach <pid>` badala yake.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Chagua mbinu ya sehemu ya kukatiza

KernelFlirt hutoa mbinu kadhaa za sehemu za kukatiza zenye athari tofauti. Amri zifuatazo humwezesha mchambuzi kubadilisha mbinu wakati msimbo uliobanwa unajirekebisha, kurasa zinazotekelezeka zinasomeka tu, au baiti za sehemu ya kukatiza ya programu hukaguliwa kwa uadilifu.<sup>[[1]](#references)[[2]](#references)</sup>

| Mbinu ya msingi | Amri | Mbinu na matumizi |
| --- | --- | --- |
| Programu | `bp <expr>` | `INT3` inayotumia MDL; inaweza kuweka ala kwenye kurasa za RX `.text` |
| Programu ya masharti | `bp <expr> if <condition>` | Hutathmini kila inapogongwa na huendelea kimyakimya ikiwa si kweli |
| Utekelezaji wa maunzi | `ba e1 <expr>` | Hutumia mojawapo ya DR0-DR3 bila kubadilisha baiti za msimbo |
| Data ya maunzi | `ba w4 <expr>` / `ba r8 <expr>` | Hufuatilia uandishi au usomaji/uandishi wa baiti 1, 2, 4 au 8 |
| Ukurasa wa ulinzi | `bm <expr> [size]` | Hutumia `PAGE_GUARD` kwa kikatizaji cha masafa ya kumbukumbu |
| Ya muda | `g <expr>`, `p`, au `o` | Kikatizaji saidizi cha kufikia anwani, kuruka juu ya hatua, na kutoka nje ya hatua |

Tumia `bl` kutofautisha maingizo ya programu, maunzi, kumbukumbu na ya muda, na `bc <address|handle|all>` kuyaondoa. Nafasi za maunzi ni chache na hutumika kupitia hali ya rejista za utatuzi, ilhali kurasa za ulinzi hufunika masafa makubwa zaidi lakini huanzishwa na ufikiaji mwingine usiohusiana kwenye ukurasa huo huo.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Upitishaji hatua katika x64 asilia dhidi ya WoW64

Upitishaji hatua mmoja wa x64 asilia huwasha alama ya mtego ya kichakataji kupitia `IOCTL_KF_SINGLE_STEP`. Kuruka Juu ya Hatua husimbua maagizo ya sasa na kuweka vikatikizaji vya muda kwenye anwani zake zinazowezekana zinazofuata. Kutoka Nje ya Hatua husoma anwani ya kurejea kutoka juu ya rundo la sasa. Kwenye mwanzo wa chaguo za kukokotoa, dhana hiyo kuhusu rundo inaweza kuwa si sahihi, kwa hivyo pendelea kikatizaji cha ndani kinachojulikana.<sup>[[2]](#references)</sup>

Kiunganishi cha `KdTrap` hakinasi vighairi vya biti 32 kwa namna ileile. Kwa malengo ya WoW64, kitatuzi husimbua maagizo kwa kutumia Iced, huandika `EB FE` kwenye `EIP` inayofuata iliyokokotolewa, na hukagua mara kwa mara viashiria vya maagizo vya nyuzi za utekelezaji. Kwa hiyo, `g <address>` haipatikani kwa WoW64, na `g` ya kawaida huzuia dashibodi hadi breakpoint ifikiwe. Weka breakpoint inayoweza kufikiwa kwanza na uepuke kuendesha bila kikomo, kwa sababu `Ctrl+C` humaliza dashibodi badala ya kughairi upigaji kura.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Uchanganuzi kwa kutumia kumbukumbu, rejista na alama za urekebishaji

Dashibodi inaweza kuchanganya kusimama kwa alama ya urekebishaji na ukaguzi wa kumbukumbu pamoja na kiraka kinachodhibitiwa. Miito ya utafutaji inakubali vibambo vya wildcard vya baiti, ASCII au UTF-16 na imewekewa kikomo cha MB 4 na matokeo yasiyozidi 256. Amri za kutenga na kuweka ulinzi hutumia IOCTL za kiendeshi za kutenga, kuachilia na kulinda.<sup>[[2]](#references)</sup>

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

Upakiaji wa PDB husoma saraka ya utatuzi ya PE ya kila moduli ya mbali, hutoa kitambulisho chake cha RSDS, hutafuta PDB inayolingana kupitia DbgHelp/SymSrv, na kuthibitisha kuwa ilipakiwa kama PDB. Weka PDB za faragha karibu na lengwa kwenye mashine ya relay au ongeza saraka yake kwenye `_NT_SYMBOL_PATH` kwenye seva pangishi.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Mabadiliko ya hali ya kuzuia utatuzi yanayoungwa mkono na kernel

Ufikiaji wa kernel huruhusu kitatuzi kuondoa viashiria ambavyo kitatuzi cha hali ya mtumiaji hakiwezi kuficha kwa uhakika. Tekeleza mabadiliko moja kwa wakati, thibitisha ukaguzi wa lengo, na urejeshe ndoano inayohusika kabla ya kumaliza kipindi.<sup>[[2]](#references)</sup>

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

- `clr_debug_port` hufuta `EPROCESS.DebugPort`.
- `clr_thread_hide` huondoa `HideFromDebugger` kwenye nyuzi za lengo.
- `ntqsi on` huhadaa `NtQuerySystemInformation` darasa `0x23` (`SystemKernelDebuggerInformation`).
- `spoof on` hufanya usomaji wa hali ya mtumiaji wa `KUSER_SHARED_DATA.KdDebuggerEnabled` uone false, huku ukihifadhi hali ya kernel inayohitajika na utaratibu wa trap.
- `stats` hukagua vihesabio vya ndoano na hali zilizorekodiwa za `KiDebugRoutine`, `KdpStub` na `KdTrap`.

Shughuli hizi hubadilisha hali ya mchakato na kernel. Ajali, ndoano ya ndani ya mstari iliyopitwa na wakati, nafasi isiyo sahihi ya muundo, au urejeshaji wa kiraka usiokamilika vinaweza kufanya VM isiwe thabiti; ndiyo maana nakala za snapshot na mazingira ya majaribio yaliyotengwa yenye utiaji saini wa majaribio ni lazima.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Hazina ya KernelFlirt na nyaraka kuu](https://github.com/AkaTorich/KernelFlirt)
- [2] [Marejeleo ya dashibodi ya KernelFlirt](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
