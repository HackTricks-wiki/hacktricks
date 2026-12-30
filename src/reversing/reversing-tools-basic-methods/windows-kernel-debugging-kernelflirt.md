# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>Otklanjanje grešaka u Windows kernelu pomoću KernelFlirt-a

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt je Windows x64 alat za otklanjanje grešaka u kontrolisanim laboratorijama za reverzno inženjerstvo. WPF korisnički interfejs na hostu ili `KfConsole.exe` šalje komande programu `KfRelay.exe` u Windows virtuelnoj mašini sa testno potpisanim drajverima. Relay ih prevodi u zahteve `DeviceIoControl` za `KernelFlirt.sys`, koji omogućava operacije nad memorijom, registrima, tačkama prekida, kontrolom izvršavanja i modulima kernela. Drajver takođe menja putanju za otklanjanje grešaka u kernelu pomoću inline kuke `KdpStub`/`KdTrap`, zato ga koristite samo u privremenoj virtuelnoj mašini.<sup>[[1]](#references)</sup>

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

Relay je privilegovana granica za otklanjanje grešaka, a ne uobičajena udaljena usluga. Držite TCP `31337` na izolovanoj mreži dostupnoj samo hostu i nikada ne izlažite testno potpisani drajver ili relay nepouzdanoj mreži.<sup>[[1]](#references)</sup>

Izaberite zadatak istraživanja drajvera u [indeksu istraživanja Windows kernela](../../binary-exploitation/windows-kernel-exploitation/README.md). Povezane tehnike eksploatacije Windowsa:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Podešavanje laboratorije i prvo zaustavljanje

Za izgradnju su potrebni Windows 10/11 x64, Visual Studio 2022 sa C++, WDK 10.0.26100.0 ili noviji i .NET 9. Učitajte drajver i relay u virtuelnu mašinu, a zatim se povežite sa hosta. Korisnički interfejs može da otvori udaljeni EXE ili SYS, a u prikazu **Kernel Modules** možete postaviti tačke prekida u već učitane drajvere.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Po završetku laboratorijskog rada upotrebite `KfLoader.exe unload`. Konzola podržava REPL bez veze, direktan pristup lokalnom uređaju i pristup preko relay-a; samo relay režim podržava deterministički tok rada `open` opisan u nastavku.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

Minimalni tok rada u konzoli:<sup>[[2]](#references)</sup>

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

Adrese su izrazi. Goli brojevi su heksadecimalni, a izrazi mogu da koriste registre, aritmetičke operacije, dereferenciranja kao što je `[rsp]` i simbole kao što je `ntdll!NtCreateFile`. Tačke prekida na simbolima treba dodavati tek nakon što `open` ili `attach` izlista module i učita njihove PDB datoteke.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>Determinističko hvatanje ulazne tačke pomoću `EB FE`

Komanda `open` na relay strani kreira suspendovani ciljni proces, čuva bajtove sa početka njegove ulazne tačke, upisuje `EB FE`, nastavlja nit ulazne tačke i proverava stanje sve dok njen pokazivač instrukcija ne stigne na tu adresu. `EB FE` je kratki dvobajtni skok unazad na samog sebe, pa hvata izvršavanje bez oslanjanja na isporuku izuzetka za otklanjanje grešaka u korisničkom režimu. Relay zatim vraća izvorne bajtove i ostavlja ciljni proces zaustavljen na ulaznoj tački.<sup>[[2]](#references)</sup>

Ovaj obrazac je koristan i kada treba posmatrati ranu putanju učitavanja pre nego što se dovrši uobičajeno podešavanje alata za otklanjanje grešaka.<sup>[[2]](#references)</sup>

1. Kreirajte proces u suspendovanom stanju i nakon mapiranja slike odredite njegovu stvarnu ulaznu tačku.
2. Sačuvajte izvorne bajtove ulazne tačke i zamenite ih dvobajtnom petljom koja skače sama na sebe.
3. Nastavite nit ulazne tačke i proveravajte njen pokazivač instrukcija dok ne stigne na zakrpljenu adresu.
4. Suspendujte ciljni proces i vratite tačno izvorne bajtove pre nego što nastavite analizu.

Ova tehnika je namerno nametljiva. Ako se alat za otklanjanje grešaka ili relay zatvori pre vraćanja bajtova, ciljni proces može ostati zaglavljen u petlji. Lokalni režim KernelFlirt-a ne podržava zakrpljivanje ulazne tačke sa strane relay-a; pokrenite proces ručno i upotrebite `attach <pid>` umesto toga.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Izaberite primitiv za tačku prekida

KernelFlirt nudi nekoliko mehanizama za tačke prekida sa različitim sporednim efektima. Sledeće komande omogućavaju analitičaru da promeni primitiv kada se zapakovani kod sam prepisuje, kada su izvršne stranice samo za čitanje ili kada se proverava integritet bajtova softverske tačke prekida.<sup>[[1]](#references)[[2]](#references)</sup>

| Primitiv | Komanda | Mehanizam i upotreba |
| --- | --- | --- |
| Softverski | `bp <expr>` | MDL podržan `INT3`; može da postavi instrumentaciju na RX `.text` stranice |
| Uslovni softverski | `bp <expr> if <condition>` | Proverava uslov pri svakom pogotku i neprimetno nastavlja kada je uslov netačan |
| Hardversko izvršavanje | `ba e1 <expr>` | Koristi jedan od DR0–DR3 bez menjanja bajtova koda |
| Hardverski podaci | `ba w4 <expr>` / `ba r8 <expr>` | Nadgleda upise ili čitanja/upise od 1, 2, 4 ili 8 bajtova |
| Zaštitna stranica | `bm <expr> [size]` | Koristi `PAGE_GUARD` za prekidnu tačku nad memorijskim opsegom |
| Privremeno | `g <expr>`, `p` ili `o` | Pomoćna prekidna tačka za pokretanje do adrese, preskakanje preko poziva i izlazak iz funkcije |

Koristite `bl` da biste razlikovali softverske, hardverske, memorijske i privremene unose, a `bc <address|handle|all>` da biste ih uklonili. Hardverskih slotova ima malo i primenjuju se preko stanja registara za otklanjanje grešaka, dok zaštitne stranice pokrivaju veći opseg, ali se aktiviraju i pri nepovezanim pristupima istoj stranici.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Jednokoračno izvršavanje u izvornom x64 okruženju i WoW64 okruženju

Jednokoračno izvršavanje u izvornom x64 okruženju postavlja zastavicu zamke procesora preko `IOCTL_KF_SINGLE_STEP`. Preskakanje preko poziva dekodira trenutnu instrukciju i postavlja privremene prekidne tačke na moguće naredne adrese. Izlazak iz funkcije čita povratnu adresu sa vrha trenutnog steka. Na početnom delu funkcije ova pretpostavka o steku može biti pogrešna, zato prednost dajte poznatoj internoj prekidnoj tački.<sup>[[2]](#references)</sup>

Presretanje `KdTrap` ne hvata 32-bitne izuzetke na isti način. Za ciljeve WoW64, program za otklanjanje grešaka dekodira instrukciju pomoću biblioteke Iced, upisuje `EB FE` na izračunati naredni `EIP` i proverava pokazivače instrukcija niti. Zato `g <address>` nije dostupan za WoW64, a običan `g` blokira konzolu dok se ne dostigne tačka prekida. Prvo postavite dostupnu tačku prekida i izbegavajte neograničeno izvršavanje, jer `Ctrl+C` prekida konzolu umesto da otkaže anketiranje.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Analiza memorije, registara i simbola

Konzola može da kombinuje simboličko zaustavljanje sa pregledom memorije i kontrolisanom zakrpom. Pozivi za pretragu prihvataju zamenske znakove za bajtove, ASCII ili UTF-16, a ograničeni su na 4 MB i najviše 256 prijavljenih podudaranja. Komande za alokaciju i zaštitu mapiraju se na upravljačke IOCTL-ove drajvera za alokaciju, oslobađanje i zaštitu.<sup>[[2]](#references)</sup>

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

Učitavanje PDB-a čita PE direktorijum za otklanjanje grešaka svakog udaljenog modula, izdvaja njegov RSDS identifikator, pronalazi odgovarajući PDB pomoću DbgHelp/SymSrv i proverava da li je učitan kao PDB. Privatne PDB datoteke smestite pored ciljnog programa na relejnom računaru ili dodajte njihov direktorijum u `_NT_SYMBOL_PATH` na hostu.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Promene stanja protiv otklanjanja grešaka podržane jezgrom

Pristup jezgru omogućava programu za otklanjanje grešaka da ukloni indikatore koje program u korisničkom režimu ne može pouzdano da sakrije. Primenujte jednu promenu odjednom, potvrdite proveru ciljnog programa i vratite odgovarajuću kuku pre završetka sesije.<sup>[[2]](#references)</sup>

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

- `clr_debug_port` briše `EPROCESS.DebugPort`.
- `clr_thread_hide` uklanja `HideFromDebugger` iz niti ciljnog programa.
- `ntqsi on` lažira klasu `0x23` (`SystemKernelDebuggerInformation`) funkcije `NtQuerySystemInformation`.
- `spoof on` čini da čitanja `KUSER_SHARED_DATA.KdDebuggerEnabled` iz korisničkog režima prikazuju vrednost false, uz očuvanje stanja jezgra potrebnog za mehanizam zamke.
- `stats` proverava brojače kuka i zabeleženo stanje za `KiDebugRoutine`, `KdpStub` i `KdTrap`.

Ove operacije menjaju stanje procesa i jezgra. Pad sistema, zastarela inline kuka, netačan pomak strukture ili nedovršeno vraćanje zakrpe mogu destabilizovati virtuelnu mašinu, zbog čega su snimci stanja i izolovano okruženje za testno potpisivanje obavezni.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [KernelFlirt: repozitorijum i glavna dokumentacija](https://github.com/AkaTorich/KernelFlirt)
- [2] [Referenca za konzolu KernelFlirt](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
