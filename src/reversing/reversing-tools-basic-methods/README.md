# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Alati za reverzni inženjering i osnovne metode

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>Alati za reverzni inženjering zasnovani na ImGui-ju

Software:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>Automatizacija korisničkog režima u WinDbg-u

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Analiza makroa u Office dokumentima

Kod sumnjivih Office dokumenata pregledajte [beskorisni VBA kod makroa i skrivene kontrole UserForm](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Kontrolni tok u Windows-u zasnovan na izuzecima

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Otklanjanje grešaka u Windows jezgru

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Wasm dekompajler / Wat kompajler

Online:

- Koristite [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) za **dekompajliranje** iz wasm-a (binarnog formata) u wat (čitljiv tekst)
- Koristite [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) za **kompajliranje** iz wat-a u wasm
- Za dekompilaciju možete isprobati i [web-wasmdec](https://wwwg.github.io/web-wasmdec/).

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Keširani bajtkod za Node.js / V8

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Virtuelizovani korisni sadržaji i prilagođene virtuelne mašine

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>.NET dekompajler

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek je dekompajler koji **dekompajlira i analizira više formata**, uključujući **biblioteke** (.dll), **datoteke Windows metapodataka** (.winmd) i **izvršne datoteke** (.exe). Nakon dekompilacije, sklop se može sačuvati kao Visual Studio projekat (.csproj).

Prednost ovog alata je u tome što štedi vreme kada je potrebno obnoviti izgubljeni izvorni kod iz zastarelog sklopa. Pored toga, dotPeek omogućava jednostavno kretanje kroz dekompilirani kod, što ga čini jednim od idealnih alata za **analizu Xamarin algoritama.**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Zahvaljujući sveobuhvatnom modelu dodataka i API-ju koji omogućava prilagođavanje alata vašim tačnim potrebama, .NET Reflector štedi vreme i pojednostavljuje razvoj. Pogledajmo mnoštvo usluga za reverzni inženjering koje ovaj alat pruža:

- Pruža uvid u tok podataka kroz biblioteku ili komponentu
- Pruža uvid u implementaciju i upotrebu .NET jezika i okvira
- Otkriva nedokumentirane i neizložene funkcionalnosti kako biste bolje iskoristili korišćene API-je i tehnologije.
- Pronalaženje zavisnosti i različitih sklopova
- Pronalazi tačnu lokaciju grešaka u vašem kodu, komponentama trećih strana i bibliotekama.
- Omogućava otklanjanje grešaka u izvornom kodu celokupnog .NET koda sa kojim radite.

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) i [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[ILSpy dodatak za Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode): Možete ga koristiti na bilo kom operativnom sistemu (možete ga instalirati direktno iz VSCode-a, nema potrebe da preuzimate git. Kliknite na **Extensions** i **potražite ILSpy**).\
Ako treba ponovo da **dekompilirate**, **izmenite** i **ponovo kompajlirate** , možete da koristite [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) ili njegovu aktivno održavanu izvedenu verziju, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (**Desni klik -> Izmeni metodu** da biste promenili nešto unutar funkcije).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Pregledanje upravljanog koda bez izvršavanja pomoću REA

**REA** može da pregleda PE/CLI metapodatke i CIL bez učitavanja sklopa. Započnite identitetom artefakta, a zatim pregledajte članove i deklarisane granice izvornog koda; ovo je korisno pri proveri sumnjivih poziva pre upotrebe dekompilatora ili pokretanja programa.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Za poređenje verzija, `compare_managed_members` koristi identitet sirovog CIL-a/potpisa i otiske dekodiranih instrukcija, umesto da tretira tokene metapodataka kao stabilne između izdanja. Deklaracija P/Invoke-a nije dokaz da je izvorni kod izvršen; `verify_managed_native_boundaries` zahteva odgovarajući izvorni izvoz ili dokaz o funkciji da bi proverio tu granicu. Uz rezultat sačuvajte sažetak artefakta, MVID i nerazrešena mapiranja.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>DNSpy beleženje

Da biste podesili da **DNSpy beleži neke informacije u datoteku**, možete da upotrebite ovaj isečak koda:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>Otklanjanje grešaka pomoću DNSpy-a

Da biste otklanjali greške u kodu pomoću DNSpy-a, potrebno je da:

Najpre promenite **atribute sklopa** koji se odnose na **otklanjanje grešaka**:

![DNSpy beleženje - otklanjanje grešaka pomoću DNSpy-a: Najpre promenite atribute sklopa koji se odnose na otklanjanje grešaka](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Zatim kliknite na **Compile**:

![DNSpy beleženje - otklanjanje grešaka pomoću DNSpy-a: Zatim kliknite na Compile](<../../images/image (314) (1).png>)

Zatim sačuvajte novu datoteku preko opcije _**File >> Save module...**_:

![DNSpy beleženje - otklanjanje grešaka pomoću DNSpy-a: Zatim sačuvajte novu datoteku preko opcije File Save module](<../../images/image (602).png>)

Ovo je neophodno zato što će, ako to ne uradite, tokom **izvršavanja** na kod biti primenjeno nekoliko **optimizacija** , pa može da se desi da se tokom otklanjanja grešaka **tačka prekida nikada ne aktivira** ili da neke **promenljive ne postoje**.

Zatim, ako se vaša .NET aplikacija **pokreće** pomoću **IIS-a** , možete da je **restartujete** pomoću:

```
iisreset /noforce
```

Zatim, da biste započeli otklanjanje grešaka, zatvorite sve otvorene datoteke, pa na kartici **Debug** izaberite **Attach to Process...**:

![DNSpy Logging - DNSpy Debugging: Zatim, da biste započeli otklanjanje grešaka, zatvorite sve otvorene datoteke i na kartici Debug izaberite Attach to Process](<../../images/image (318).png>)

Zatim izaberite **w3wp.exe** da biste se povezali sa **IIS serverom** i kliknite na **attach**:

![DNSpy Logging - DNSpy Debugging: Zatim izaberite w3wp.exe da biste se povezali sa IIS serverom i kliknite na attach](<../../images/image (113).png>)

Sada kada otklanjamo greške u procesu, vreme je da ga zaustavimo i učitamo sve module. Najpre kliknite na _Debug >> Break All_ , a zatim na _**Debug >> Windows >> Modules**_:

![DNSpy Logging - DNSpy Debugging: Sada kada otklanjamo greške u procesu, vreme je da ga zaustavimo i učitamo sve module. Najpre kliknite na Debug Break All, a zatim na Debug Windows Modules](<../../images/image (132).png>)

![DNSpy Logging - DNSpy Debugging: Sada kada otklanjamo greške u procesu, vreme je da ga zaustavimo i učitamo sve module. Najpre kliknite na Debug Break All, a zatim na Debug Windows Modules](<../../images/image (834).png>)

Kliknite na bilo koji modul u odeljku **Modules** i izaberite **Open All Modules**:

![DNSpy Logging - DNSpy Debugging: Kliknite na bilo koji modul u odeljku Modules i izaberite Open All Modules](<../../images/image (922).png>)

Kliknite desnim tasterom miša na bilo koji modul u odeljku **Assembly Explorer** i kliknite na **Sort Assemblies**:

![DNSpy Logging - DNSpy Debugging: Kliknite desnim tasterom miša na bilo koji modul u odeljku Assembly Explorer i kliknite na Sort Assemblies](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Dekompajler za Javu

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>Otklanjanje grešaka u DLL-ovima

### <span class="translation-source-anchor" id="using-ida"></span>Korišćenje IDA-e

- **Učitajte rundll32** (64-bitnu verziju u C:\Windows\System32\rundll32.exe i 32-bitnu u C:\Windows\SysWOW64\rundll32.exe)
- Izaberite program za otklanjanje grešaka **Windbg**
- Izaberite „**Suspend on library load/unload**“

![Otklanjanje grešaka u DLL-ovima - Korišćenje IDA-e: Izaberite „Suspend on library load/unload“](<../../images/image (868).png>)

- Podesite **parametre** izvršavanja tako što ćete uneti **putanju do DLL-a** i funkciju koju želite da pozovete:

![Otklanjanje grešaka u DLL-ovima - Korišćenje IDA-e: Podesite parametre izvršavanja tako što ćete uneti putanju do DLL-a i funkciju koju želite da pozovete](<../../images/image (704).png>)

Zatim, kada započnete otklanjanje grešaka, **izvršavanje će biti zaustavljeno pri učitavanju svakog DLL-a**; kada rundll32 učita vaš DLL, izvršavanje će se zaustaviti.

Ovaj metod zaustavlja izvršavanje pri događajima učitavanja modula, ali je dolazak do ulazne tačke učitanog DLL-a manje neposredan nego u postupku rada sa x64dbg-om u nastavku.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>Korišćenje x64dbg/x32dbg

- **Učitajte rundll32** (64-bitnu verziju u C:\Windows\System32\rundll32.exe i 32-bitnu u C:\Windows\SysWOW64\rundll32.exe)
- **Promenite komandnu liniju** ( _File --> Change Command Line_ ) i unesite putanju do DLL-a i funkciju koju želite da pozovete, na primer: „C:\Windows\SysWOW64\rundll32.exe“ „Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll“,DLLMain
- Promenite _Options --> Settings_ i izaberite „**DLL Entry**“.
- Zatim **pokrenite izvršavanje**; program za otklanjanje grešaka će se zaustaviti na svakoj funkciji dll main, a u nekom trenutku ćete **se zaustaviti u funkciji DLL Entry vaše DLL biblioteke**. Odatle samo potražite mesta na koja želite da postavite tačku prekida.

Imajte na umu da, kada se izvršavanje iz bilo kog razloga zaustavi u programu win64dbg, na **vrhu prozora programa win64dbg** možete videti **u kom kodu se nalazite** :

![Korišćenje IDA-e – Korišćenje x64dbg/x32dbg: Imajte na umu da, kada se izvršavanje iz bilo kog razloga zaustavi u programu win64dbg, na vrhu prozora programa win64dbg možete videti u kom kodu se nalazite](<../../images/image (842).png>)

Ovaj indikator potvrđuje da se izvršavanje zaustavilo unutar DLL biblioteke koju želite da otklanjate.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>GUI aplikacije / video-igre

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) je koristan program za pronalaženje važnih vrednosti koje se čuvaju u memoriji pokrenute igre i njihovu izmenu. Više informacija:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) je alatka za grafički interfejs i obrnuti inženjering za GNU Project Debugger (GDB), namenjena igrama. Međutim, može se koristiti za sve što je povezano sa obrnutim inženjeringom.

[**Decompiler Explorer**](https://dogbolt.org/) je veb-interfejs za više dekompilatora. Ova veb-usluga omogućava poređenje rezultata različitih dekompilatora na malim izvršnim datotekama.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Dešifrovanje Godot PCK datoteke i oporavak projekta

Za distribuiranu igru napravljenu u Godot-u, pronađite njenu PCK datoteku kao samostalnu datoteku `.pck`, dodatak izvršnoj datoteci ili ugrađeni paket izvršne datoteke, odnosno u direktorijumu `assets` APK datoteke. Alatka [gore](https://github.com/figurophobia/gore) može da pregleda i izdvoji paket, dok je za potpunu rekonstrukciju skripti i resursa potreban GDRE Tools (instalira se pomoću `gore setup` ili upotrebom opcije `--gdre`). Alatka u ovom postupku podržava Godot 4.x PCK formate v2–v4; može da prepozna zaglavlja v1, ali je za v1 neophodno navesti ključ.<sup>[[25]](#references)</sup>

Za automatski oporavak ključa potrebna je šifrovana tabela datoteka; ako je šifrovan samo sadržaj datoteka, unesite poznati ključ. Neuspešan oporavak ne znači da paket nije šifrovan.<sup>[[28]](#references)</sup>

Pretraga ključa **nije** napad na prostor ključeva AES-256. Šifrovana tabela datoteka otkriva MD5 svog otvorenog teksta, dužinu otvorenog teksta, IV i AES-256-CFB šifrat.<sup>[[27]](#references)</sup> Alatka `gore` proverava nizove od 32 bajta u izvršnoj datoteci igre ili susednim datotekama kao potencijalne ključeve. Ona odbacuje kandidate na osnovu verovatne dužine i prefiksa dešifrovane putanje, a zatim potvrđuje pogotke pronađene pretragom binarne datoteke tako što dešifruje celu tabelu i proverava njen MD5.<sup>[[26]](#references)[[28]](#references)</sup> Najpre pretražuje inicijalizovane odeljke podataka PE/ELF datoteke, a ako tu ne pronađe rezultat, prelazi na pretragu cele datoteke; opcija `--scan` dodaje druge potencijalne datoteke.<sup>[[28]](#references)</sup>

Ako se ne pronađe ugrađeni ključ, isprobava se mala ugrađena lista lozinki; opcija `--wordlist` omogućava zadavanje drugih kandidata. Svaka lozinka se proverava u obliku ključa izvedenog iz lozinke koji koristi engine, kao niz sa nulama do potrebne dužine ili kao ključ od 64 heksadecimalna znaka. Za razliku od pogodaka pronađenih pretragom binarne datoteke, pogoci iz liste reči u ovoj implementaciji prolaze samo proveru strukture putanje. Potvrdite ih otvaranjem paketa i proverom izdvojenih resursa.<sup>[[26]](#references)[[28]](#references)</sup>

Kada je datoteka igre dostupna lokalno, izaberite fazu potrebnu za analizu. Komanda `recover` poziva GDRE radi rekonstrukcije projekta koji se može otvoriti, dok `extract` samo raspakuje izvorne datoteke. Komanda `key` prikazuje potencijalni ključ koji se može koristiti u drugoj alatki.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Istraga nativnog koda potkrepljena dokazima uz REA

**REA** omogućava analizu u Hopperu, Ghidri i IDA-i putem CLI-ja i MCP-a. Zahteva Node.js 22.x (najmanje 22.19), 24.x (najmanje 24.11) ili 26+, kao i npm. Najpre podesite postojećeg nativnog pružaoca; proverite `rea providers --json` i izričito izaberite pružaoca ako ih više podržava cilj. U nastavku umesto `0x1000` upotrebite naziv funkcije ili adresu zabeleženu u inventaru.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Počnite od niza znakova ili simbola koji predstavlja funkcionalnost, pratite reference i pozivaoce, a zatim pomoću `rea decompile` pregledajte dosije izabrane funkcije i pseudokod. REA vezuje sesiju za izabranog pružaoca, umesto da ga neprimetno zameni nakon greške. Za ponovljive upite, `--snapshot PATH` ponovo koristi samo one bajtove artefakta, pružaoca, podešavanja, operaciju i parametre koji se podudaraju; snimak je lokalna keš-memorija, a ne sačuvana baza podataka pružaoca. Sačuvajte vraćene Dokaze i izričito navedene nepoznanice, umesto da izvedene putanje ili tekst dekompilatora smatrate izvornim kodom.<sup>[[16]](#references)[[18]](#references)</sup>

Za ulazne tačke JavaScript/Electrona koje vode do nativnih dodataka, pogledajte [Electron aplikacije za računare](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea).

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Skriptovana analiza u IDA-i i Ghidri putem lokalnog TCP mosta

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) radi unutar **već otvorene** IDA baze podataka ili programa u Ghidrinom CodeBrowseru i omogućava zasebnoj skripti da ispituje i menja tu bazu analize. Pokrenite `ID_Server.py` iz IDA-inog Python CLI-ja (`import ID_Server`) ili `Ghidra_Server.py` iz Ghidrinog Script Managera. IDA se vezuje za `127.0.0.1`, počevši od porta `5073`, i pretražuje više portove. Trenutna Ghidra skripta počinje od porta `5093` i pokušava deset portova, sve do `5102`; njen Java soket se vezuje za adresu džoker, a ne samo za lokalnu petlju. Pre povezivanja proverite port koji je ispisala instanca. Za razliku od analizatora bez grafičkog interfejsa, ovaj most radi nad programom koji je trenutno otvoren u toj instanci grafičkog interfejsa.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Šaljite **po jednu komandu završenu znakom novog reda za svaku vezu** i čitajte odgovor završen znakom novog reda. Rezultat je obično JSON. Na primer, nakon pronalaženja uvezene funkcije API-ja relevantne za ulaznu putanju, `IMPORTXREF` pronalazi mesta na kojima se ona poziva; `DECOMP_XREF` zatim grupno dekompajlira pozivaoce izabrane adrese. `FUNC` ispituje funkciju, dok `PCODE` vraća međureprezentaciju dekompilatora. Koristite adresu iz aktivne baze podataka, a ne adresu prekopiranu iz binarne datoteke čija je baza pomerena na drugačiji način. Primer u nastavku koristi podrazumevani port za IDA-u; za Ghidru upotrebite port koji ispiše njena skripta.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

Isti kanal može da **menja bazu podataka analize**: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` i `PATCH` menjaju nazive, tipove, definicije struktura, granice funkcija ili sačuvane bajtove. `PATCH` je izmena baze podataka, **a ne** dokaz o izmeni pokrenutog procesa. Nijedan od ova dva slušaoca ne dokumentuje autentifikaciju. IDA je dostupna samo preko lokalne petlje, ali Ghidra može biti dostupna preko mrežnih interfejsa; ograničite pristup Ghidra slušaocu kada ga koristite. `QUIT` zaustavlja bilo kog slušaoca, a IDA nudi i `ida_bridge_stop()`.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM i MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Шелкодови

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Otklanjanje grešaka u šel-kodu pomoću BlobRunner-a

[**BlobRunner**](https://github.com/OALabs/BlobRunner) alocira **šel-kod**, ispisuje njegovu **memorijsku adresu** i pauzira izvršavanje.\
Prikačite program za otklanjanje grešaka, kao što su IDA ili x64dbg, postavite tačku prekida na ispisanu adresu i nastavite izvršavanje da biste otklonili greške u šel-kodu.

Na GitHub stranici sa izdanjima nalaze se ZIP arhive sa kompajliranim izdanjima: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Blago izmenjenu verziju BlobRunner-a možete pronaći na sledećoj vezi. Da biste je kompajlirali, samo **napravite C/C++ projekat u Visual Studio Code-u, kopirajte i nalepite kod i izgradite ga**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Otklanjanje grešaka u šel-kodu pomoću jmp2it

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) je sličan alatu BlobRunner. Alocira šel-kod i ulazi u beskonačnu petlju. Prikačite program za otklanjanje grešaka, nastavite izvršavanje na **2–5 sekundi**, pauzirajte unutar te petlje i pređite na sledeći poziv koji prenosi izvršavanje na alocirani šel-kod.

![Program za otklanjanje grešaka pauziran je u beskonačnoj petlji alata jmp2it, neposredno pre poziva alociranog šel-koda](<../../images/image (509).png>)

Kompajliranu verziju alata [jmp2it možete preuzeti na stranici sa izdanjima](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Otklanjanje grešaka u šel-kodu pomoću alata Cutter

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) je grafički interfejs alata radare. Pomoću alata Cutter možete emulirati šel-kod i dinamički ga pregledati.

Imajte na umu da Cutter omogućava opcije „Open File“ i „Open Shellcode“. U mom slučaju, kada sam otvorio šel-kod kao datoteku, ispravno ga je dekompajlirao, ali kada sam ga otvorio kao šel-kod, nije:

![Cutter prikazuje različite rezultate analize kada se isti bajtovi otvore kao datoteka ili kao šel-kod](<../../images/image (562).png>)

Da biste pokrenuli emulaciju na željenom mestu, postavite tu tačku prekida i, izgleda, Cutter će automatski pokrenuti emulaciju odatle:

![Postavljanje tačke prekida na željeni početak šel-koda pre pokretanja emulacije u alatu Cutter](<../../images/image (589).png>)

![Emulator alata Cutter pauziran je na izabranoj tački prekida šel-koda](<../../images/image (387).png>)

Na primer, stek možete videti u heksadecimalnom ispisu:

![Prikaz steka emuliranog šel-koda u heksadecimalnom ispisu alata Cutter](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Deobfuskacija šel-koda i pronalaženje izvršenih funkcija

Trebalo bi da isprobate [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152).\
Reći će vam, na primer, **koje funkcije** šel-kod koristi i da li se šel-kod **dekodira** u memoriji.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg takođe ima grafički pokretač koji vam omogućava da izaberete željene opcije i izvršite shellcode

![Grafički pokretač scDbg-a za izbor opcija emulacije i praćenja shellcode-a](<../../images/image (258).png>)

Opcija **Create Dump** sačuvaće završni shellcode ako se on dinamički izmeni u memoriji (korisno za preuzimanje dekodiranog shellcode-a). Opcija **start offset** može biti korisna za pokretanje shellcode-a sa određenog pomeraja. Opcija **Debug Shell** korisna je za otklanjanje grešaka u shellcode-u pomoću terminala scDbg-a (ipak, smatram da su za to bolje bilo koje od prethodno objašnjenih opcija, jer ćete moći da koristite Ida ili x64dbg).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Disasembliranje pomoću CyberChef-a

Otpremite datoteku shellcode-a kao ulaz i upotrebite sledeći recept da biste ga dekompilirali: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>Uklanjanje MBA zamagljivanja

Zamagljivanje **mešovitom Bulovom aritmetikom (MBA)** skriva jednostavne izraze kao što je `x + y` iza formula koje kombinuju aritmetičke operatore (`+`, `-`, `*`) i bitovske operatore (`&`, `|`, `^`, `~`, pomeranja). Važno je da su ovi identiteti obično tačni samo u okviru **modularne aritmetike fiksne širine**, pa su prenosi i prekoračenja bitni:

```c
(x ^ y) + 2 * (x & y) == x + y
```

Ako ovakvu vrstu izraza pojednostavite pomoću generičkih alata za algebru, lako možete dobiti pogrešan rezultat jer semantika širine bitova nije uzeta u obzir.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Praktični postupak

1. **Zadržite izvornu širinu u bitovima** iz izlaza podignutog koda/IR-a/dekompilatora (`8/16/32/64` bita).
2. **Klasifikujte izraz** pre nego što pokušate da ga pojednostavite:
   - **Linearni**: ponderisani zbirovi bitovskih elemenata
   - **Semilinearni**: linearni izrazi sa konstantnim maskama, kao što je `x & 0xFF`
   - **Polinomski**: javljaju se proizvodi
   - **Mešoviti**: proizvodi i bitovska logika su isprepletani, često uz ponavljanje podizraza
3. **Proverite svaku predloženu transformaciju** nasumičnim testiranjem ili SMT dokazom. Ako se ekvivalentnost ne može dokazati, zadržite izvorni izraz umesto da nagađate.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Zaobiđite spljošteni tok kontrole uskim isečkom izvršavanja

Često nije potrebno rekonstruisati kompletan graf toka kontrole. Kod spljoštavanja toka kontrole, neprozirnih predikata, velikih dispečera ili koda sa mnogo MBA zamagljivanja, pratite reference od šifrovanih blokova i izlaznih bafera do najmanje rutine koja ih transformiše. Zatim reprodukujte samo taj isečak toka podataka ili ga izvršite nezavisno; dispečer nije deo neophodnog rešenja ako se relevantno stanje može direktno inicijalizovati.<sup>[[7]](#references)</sup>

Praktičan tok rada je:<sup>[[7]](#references)</sup>

1. Popišite izvršne i podatkovne sekcije, relokacije i unakrsne reference. Izdvojite moguće tabele iz `.rodata`, uz očuvanje redosleda bajtova i širine elemenata.
2. Pronađite poslednju rutinu koja upisuje otvoreni tekst ili izlazni bafer. Zabeležite njene ulaze, referencirane tabele, uvezene pozive i potrebno globalno stanje.
3. Prenesite samo te operacije u Python model fiksne širine. Ako isečak i dalje zavisi od previše stanja, pozovite rutinu pomoću alata Unicorn, QEMU ili debagera i zakačite nebitne uvezene funkcije umesto da emuliрате ceo program.
4. Proverite da ekstraktor zaista izvodi svoj izlaz iz dostavljenog binarnog fajla: uklonite tihe rezervne opcije, pretražite ga u potrazi za ugrađenim odgovorima i pokrenite ga na neviđenim verzijama sa izmenjenim stringovima, ključevima, identifikatorima, rasporedima i semenkama za obfuskaciju.

Korisne početne komande su:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Otkrijte MBA izraze koji su prikriveni konstanti

Izraz za bajt koji naizgled zavisi od ulaza može u potpunosti da poništi taj ulaz. Nakon izdvajanja tabela, izračunajte izraz za ceo 8-bitni domen; skup izlaza koji sadrži samo jednu vrednost dokazuje da je taj bajt konstanta, bez potrebe da se rekonstruiše okolna mašina stanja.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Zadržite završnu masku jer se pri originalnom sabiranju vrednost prelama na širinu bajta. Za širi domen, pitajte SMT rešavač da li je `f(x1) != f(x2)` zadovoljivo za dva simbolička ulaza iste širine: `unsat` dokazuje nepromenljivost, dok `sat` daje kontraprimer i znači da se ulaz ne može odbaciti.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Prepoznajte dekodiranje vezano za okruženje

Provere protiv analize ne moraju da izazovu grananje ili pad programa. Dekoder može da umeša rezultat senzora u bit ključa, konstantu neprozirnog predikata ili stanje spljoštenog dispečera, da nastavi normalno i u emulatoru proizvede uverljiv, ali netačan otvoreni tekst. Zato nije dovoljno zakrpiti samo vidljive grane koje dovode do greške; pratite zavisnosti podataka od sondi okruženja do stanja dekodera, uporedite isti isečak na autentičnom uređaju i emulatoru, i ispitajte kako forsiranje svakog rezultata senzora menja završni bafer.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) je praktičan alat za pojednostavljivanje MBA izraza pri analizi malvera i reverznom inženjerstvu zaštićenih binarnih fajlova. Klasifikuje izraz i prosleđuje ga specijalizovanim tokovima obrade, umesto da na sve primeni jedan generički prolaz za prepisivanje.<sup>[[2]](#references)</sup>

Brza upotreba:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Korisni slučajevi:

- **Linearni MBA**: CoBRA izračunava izraz na Bulovim ulazima, izvodi potpis i istovremeno isprobava nekoliko metoda rekonstrukcije, kao što su podudaranje obrazaca, konverzija u ANF i interpolacija koeficijenata.
- **Semilinearni MBA**: atomi sa konstantnom maskom ponovo se sastavljaju rekonstrukcijom po particijama bitova, kako bi maskirani regioni ostali ispravni.
- **Polinomski/mešoviti MBA**: proizvodi se razlažu na jezgra, a ponovljeni podizrazi mogu da se izdvoje u privremene promenljive pre pojednostavljivanja spoljne relacije.

Primer mešovitog identiteta koji često vredi pokušati rekonstruisati:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Ovo može da se svede na:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Beleške o reverznom inženjerstvu

- Prednost dajte pokretanju alata CoBRA nad **izrazima podignutog IR-a** ili izlazom dekompilatora, nakon što izdvojite tačan proračun.
- Izričito koristite `--bitwidth` kada izraz potiče iz maskirane aritmetike ili registara male širine.
- Ako vam je potreban snažniji korak dokazivanja, pogledajte lokalne Z3 beleške ovde:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA se isporučuje i kao **LLVM dodatak za prolaze** (`libCobraPass.so`), što je korisno kada želite da normalizujete LLVM IR sa mnogo MBA izraza pre kasnijih prolaza analize.
- Nepodržane reziduale mešovitih domena osetljive na prenos treba smatrati signalom da zadržite originalni izraz i ručno razmotrite putanju prenosa.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>Oporavak XOR kontrolnog toka sa spljoštavanjem

Spljoštivač nalik OLLVM-u može da čuva stanje trenutnog osnovnog bloka u dva 64-bitna registra i da ga rekonstruiše pomoću XOR-a u dispečeru. Svaki izvorni blok upisuje par vrednosti za sledeće stanje i skače nazad u dispečer. Uslovni blok može da koristi `CMOVcc` da zameni jednu polovinu para u skladu sa zastavicama procesora, pa praćenje samo vidljivih instrukcija grananja propušta dva naslednika. Za razliku od dispečera sa indirektnim skokom, ova struktura može svuda da koristi direktne povratne grane.<sup>[[19]](#references)[[20]](#references)</sup>

Da biste oporavili graf, pronađite stablo poređenja dispečera i dva registra stanja, povežite svako poređeno XOR stanje sa ciljnim blokom, a zatim pratite upise u par registara koji dosežu svaki izvorni blok. Kod uslovnih upisa obuhvatite instrukciju koja postavlja zastavice i oba ishoda instrukcije `CMOVcc`. Prepišite izlaz svakog bloka ka dispečeru u razrešenog direktnog naslednika ili uslovno grananje; dispečer tada postaje nedostižan, bez izmena binarne datoteke. Ovo je pristup koji obuhvata ceo CFG; ako je bitan samo jedan dekoder, možda će brži biti prethodno opisani [tok rada sa uskim izvršnim isečkom](#bypass-flattened-control-flow-with-a-narrow-execution-slice).<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) automatizuje ovu strukturu u Binary Ninja-i. Kopirajte `plugins/DispatchThis` u direktorijum korisničkih dodataka za Binary Ninja i ponovo pokrenite program. Za pogođenu funkciju otvorite **Podešavanja funkcije** i izaberite `OLLVM_XOR_64`; ako analiza ne počne, izaberite **Analiza → Ponovo analiziraj sve funkcije**. Ovaj režim prepisuje ivice kontrolnog toka MLIL-a, a ne bajtove datoteke, i ne zahteva Z3 ni razrešavač indirektnih skokova. Proveren je na verziji Binary Ninja 5.3.9757 i novijim; ne uklanja mrtve upise stanja po blokovima, zato ih nemojte pomešati sa preostalim živim prelazima.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Ovaj obfuskator zamenjuje operacije programa nizovima instrukcija zasnovanim na `mov` i koristi rukovanje signalima/izuzecima za izmenu kontrolnog toka. Detalji:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Za podržane binarne datoteke, [demovfuscator](https://github.com/kirschju/demovfuscator) može da ukloni obfuskaciju. Ima nekoliko zavisnosti.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

I [instalirajte keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Ako učestvujete u **CTF takmičenju, ovo zaobilazno rešenje za pronalaženje zastavice** može biti veoma korisno: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Da biste pronašli **ulaznu tačku** , potražite funkcije po `::main`, kao u:

![Pronalaženje Rust ulazne tačke u Ghidri pretragom naziva funkcija za dvotačku-dvotačku main](<../../images/image (1080).png>)

U ovom slučaju binarna datoteka se zvala authenticator, pa je prilično očigledno da je ovo glavna funkcija od interesa.\
Kada saznate **nazive** **funkcija** koje se pozivaju, potražite ih na **Internetu** da biste saznali više o njihovim **ulazima** i **izlazima**.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Oporavak Rust stringova iz ELF firmvera

U **Rust ELF** binarnim datotekama mnogi statički stringovi nisu referencirani pokazivačima koji se završavaju nulom, kao u C-u. Čest `rustc` raspored je **torka pokazivača i dužine** unutar **`.data.rel.ro`** , koja pokazuje na stvarni blok stringova smešten u **`.rodata`**:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

To znači da `strings` ili podrazumevana Ghidra analiza mogu spojiti susedne stringove ili potpuno propustiti unakrsne reference.<sup>[[3]](#references)</sup>

Брзи поступак:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Preuzmite virtuelnu adresu i veličinu odeljka **`.rodata`**.
2. Prođite kroz **`.data.rel.ro`** reč po reč.
3. Smatrajte svaku vrednost unutar adresnog opsega `.rodata` potencijalnim pokazivačem na string.
4. Smatrajte sledeću reč potencijalnom dužinom.
5. Primеnite provere ispravnosti (na primer, zadržite dužine između **4** i **100** bajtova).
6. Pročitajte tačno `length` bajtova iz `.rodata`, umesto da tražite dok ne naiđete na `0x00`.

Minimalna logika ekstraktora:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Ovo je naročito korisno pri reverznom inženjeringu firmvera, jer oporavljeni Rust stringovi često otkrivaju **HTTP rute, RPC nazive, poruke dnevnika, tvrdnje, nazive datoteka, konfiguracione ključeve, rukovaoce komandama i logiku povezanu sa autentifikacijom**.

Ako Ghidra propusti te stringove, pokrenite prilagođenu skriptu/dodatak koji primenjuje istu heuristiku i kreira string podatke na referenciranim pomerajima u `.rodata`. Objavljeni alati `rust-strings` i `RustStrings.py` kompanije Pen Test Partners dobri su primeri za prilagođavanje ove ideje drugim **veličinama reči, redosledu bajtova i rasporedima odeljaka**.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Za Delphi binarne datoteke možete koristiti [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)

Ako treba da izvršite reverzni inženjering Delphi binarne datoteke, predlažem da koristite IDA dodatak [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

Pritisnite **Alt+F7** u IDA-i da biste učitali Python dodatak, a zatim izaberite datoteku dodatka.

Ovaj dodatak će izvršiti binarnu datoteku i dinamički razrešiti nazive funkcija na početku otklanjanja grešaka. Nakon što pokrenete otklanjanje grešaka, ponovo pritisnite dugme Start (zeleno dugme ili f9) i zaustaviće se na tački prekida na početku pravog koda.

Ako pritisnete dugme u grafičkoj aplikaciji, debager može da se zaustavi u funkciji koju je to dugme pozvalo.

## <span class="translation-source-anchor" id="golang"></span>Go језик

Za obične Go binarne datoteke, [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) može da povrati strukture izvršnog okruženja i poboljša nazive funkcija u IDA-i. Učitajte njegov Python dodatak pomoću **Alt+F7**.

Ako morate da radite reverzni inženjering Go binarne datoteke, preporučujem da koristite IDA dodatak [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)

Pritisnite **Alt+F7** u IDA-i da učitate Python dodatak, a zatim izaberite datoteku dodatka.

Time će se razrešiti nazivi funkcija.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Povrat metapodataka bez tabele simbola

I dalje su potrebni metapodaci izvršnog okruženja da bi ogoljena Go izvršna datoteka povezala programske brojače sa funkcijama. [GoReSym](https://github.com/mandiant/GoReSym) pronalazi i analizira strukture kao što su `pclntab` i `moduledata`, koristeći kôd izveden iz Go izvršnog okruženja. Tako se mogu povratiti granice funkcija, nazivi, putanje do izvornog kôda, tipovi i detalji o izgradnji, bez oslanjanja na uobičajenu tabelu simbola.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Alat za zamagljivanje može ostaviti te strukture upotrebljivim, a zameniti povraćene nazive. Na primer, Garble hešira identifikatore i putanje paketa i uklanja informacije o izgradnji, modulima i otklanjanju grešaka.<sup>[[12]](#references)</sup> Zamagljeni token paketa mora da bude isti u svim funkcijama iz tog paketa. Grupišite funkcije prema tokenu koji se ponavlja, zaključite o jednom paketu na osnovu funkcija koje poziva, stringova i API-ja, a zatim dodelite tu oznaku paketa celoj grupi.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Povrat naziva koje je zamaglio Garble pomoću GoResolver-a

[GoResolver](https://github.com/volexity/GoResolver) objedinjuje izdvajanje simbola iz izvršnog okruženja, generisanje čistih referenci i uparivanje grafova toka upravljanja (CFG). Koristite sledeći redosled:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Utvrdite verziju kompajlera.** Najpre proverite `BuildInfo` i ugrađene nizove verzija. Ako ih je alat za zamagljivanje uklonio, uporedite delove ugrađenog Go izvršnog okruženja sa referentnim izvršnim okruženjima za određene verzije. U Volexity-jevim testovima, oko `2%` izvršnog okruženja bilo je dovoljno da se razlikuju glavne verzije Go-a. Smatrajte ovo empirijskom optimizacijom, a ne univerzalnim pragom.<sup>[[13]](#references)</sup>
2. **Napravite reference za uparivanje.** Generišite čiste binarne datoteke za utvrđenu verziju Go-a, ciljnu arhitekturu i verovatne biblioteke. Usklađivanje lanca alata smanjuje razlike u CFG-u koje stvara kompajler.<sup>[[10]](#references)[[13]](#references)</sup>
3. **Uporedite funkcije.** GoGrapher uparuje CFG-ove funkcija i daje normalizovane ocene od `0.0` do `1.0`. Uparivanje osnovnih blokova zasniva se na ponderisanom poređenju sličnih instrukcija. Uparivanja sa visokim stepenom pouzdanosti povezuju nasumično preimenovane funkcije sa čistom implementacijom. Uparivanja sa nižim stepenom pouzdanosti i dalje mogu da otkriju paket ili modul.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Proverite i uvezite.** Potvrdite predložene nazive na osnovu odnosa pozivanja, konstanti, stringova i sporednih efekata, a zatim uvezite JSON izveštaj pomoću dodatka GoResolver za IDA ili Ghidra.<sup>[[10]](#references)[[13]](#references)</sup>

Инсталирајте ланац алата и покрените комбиновани екстрактор и упаривач графова:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

Подразумевани праг значајног подударања је `0.9`. Прекидачи `--extract` и `--graph` могу да издвоје било коју од фаза, док подразумевано покретање обухвата обе, јер се опорављени метаподаци извршног окружења и докази из CFG-а међусобно допуњују.<sup>[[10]](#references)</sup> Оцене CFG-а су хеуристичке: инлајновање, заставице за изградњу, архитектура и разлике у верзијама библиотека могу да промене облик графа, зато задржите функције које нису разрешене уместо да им додељујете имена са малим степеном поузданости.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Опоравак табеле Go ниски

Go бинарне датотеке смештају бајтове ниски из свих повезаних пакета у једну непрекидну табелу. Уноси нису завршени NUL бајтом, а структуре извршног окружења не откривају ни почетну адресу ни величину табеле. Међутим, компајлер распоређује уносе прво по дужини, а затим по абецедном реду, независно од оперативног система и архитектуре. Када пронађе један унос, аналитичар зато може да прегледа суседне уносе и да помоћу унакрсних референци података повеже ниске са кодом.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) аутоматизује овај поступак у IDA Pro-у и Ghidra-и. Прво сачекајте да се заврши аутоматска анализа, јер додатак користи унакрсне референце сегмента података. Подразумевана сидрена ниска је ниска из извршног окружења `entersyscall`, након чега алат може да претражује у оба смера, дефинише опорављене ниске у бази података и извезе JSON мапирање ниски на функције које их референцирају.<sup>[[14]](#references)</sup>

Филтрирајте извештај према пакету функције која референцира ниску да бисте раздвојили код апликације или злонамерног софтвера од шума повезаних библиотека. Овом техником није могуће опоравити литерале уништене обфускацијом, као што је трансформација `-literals` алата Garble. Ипак, може да организује ниске извршног окружења које су остале необфусковане.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Опоравак типова Go извршног окружења

Go уграђује информације о типовима извршног окружења које користе функције као што је прикупљање отпада. Када су информације о изградњи уклоњене или растављач не анализира ове метаподатке, може изгледати да инструкције учитавају произвољне адресе података, а циљни регион остаје без типа. Опоравак метаподатака претвара те адресе у читљиве референце на типове и олакшава разумевање могућности пакета.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) може да издвоји симболе и анализира типове извршног окружења у JSON извештај. Тренутни CLI користи подкоманду `resolve`:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

Опција `-y`/`--types` омогућава анализу типова. Увезите извештај помоћу додатка GoResolver за IDA Pro или Ghidra да бисте дефинисали опорављене типове и применили њихове референце у бази података анализе. У формату извештаја уведеном уз ову функцију, ако изоставите `-y`, поља за адресу RTTI-ја и опорављене типове остају null.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver подржава узорке формата PE, ELF и Mach-O за x86, AMD64, ARM и ARM64, па се исти поступак може применити на Go бинарне датотеке за Windows, Linux и macOS.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Компајлирани Python

На овој страници можете сазнати како да добијете Python код из ELF/EXE бинарне датотеке компајлиране из Python-а:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA – Напредни Game Boy

Ako nabavite **binarni fajl** GBA igre, možete da koristite različite alate da biste je **emulirali** i **otklanjali greške** u njoj:

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Preuzmite verziju za otklanjanje grešaka_) - Sadrži program za otklanjanje grešaka sa grafičkim interfejsom
- [**mgba** ](https://mgba.io)- Sadrži program za otklanjanje grešaka u komandnoj liniji
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Dodatak za Ghidru
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Dodatak za Ghidru

U [**no$gba**](https://problemkaputt.de/gba.htm), u meniju _**Options --> Emulation Setup --> Controls**_ možete da vidite kako se pritiskaju **dugmad** na Game Boy Advance konzoli

![podešavanje kontrola u no$gba emulatoru sa prikazom mapiranja dugmadi za Game Boy Advance](<../../images/image (581).png>)

Kada se pritisne, svaki **taster ima vrednost** pomoću koje se prepoznaje:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

Dakle, u ovakvom programu je važno **kako program obrađuje korisnički unos**. Na adresi **0x4000130** pronaći ćete funkciju koja se često sreće: **KEYINPUT**.

![prikaz u Ghidri binarnog fajla za GBA koji upućuje na KEYINPUT na adresi 0x4000130](<../../images/image (447).png>)

Na prethodnoj slici možete videti da se funkcija poziva iz **FUN_080015a8** (adrese: _0x080015fa_ i _0x080017ac_).

U toj funkciji, nakon nekoliko inicijalizacijskih operacija (koje nisu važne):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

Pronađen je ovaj kôd:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

Poslednji if proverava da li se **`uVar4`** nalazi među **prethodnim tasterima** , a ne među trenutnim; to se dešava i kada se otpusti dugme (trenutni taster je sačuvan u **`uVar1`**).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

U prethodnom kôdu možete videti da poredimo **uVar1** (mesto gde se nalazi **vrednost pritisnutog dugmeta** ) sa nekoliko vrednosti:

- Prvo se poredi sa **vrednošću 4** (dugme **SELECT** ): u ovom izazovu ovo dugme briše ekran
- Zatim se vrednost poredi sa **8** (dugme **START** ); u ovom izazovu se ovom granom proverava da li je uneti kôd ispravan.
  - U ovom slučaju se promenljiva **`DAT_030000d8`** poredi sa 0xf3 i ako je vrednost ista, izvršava se određeni kôd.
- U svim ostalim slučajevima proverava se brojač (`DAT_030000d4`) i uvećava.\
 Dok je brojač manji od 8, vrednosti pritisnutih tastera se sabiraju u `DAT_030000d8`.

Dakle, u ovom izazovu, znajući vrednosti dugmadi, trebalo je da **pritisnete kombinaciju kraću od 8 tastera čiji zbir iznosi 0xf3.**

**Izvor za ovaj vodič:** [arhivirani opis rešenja izazova Nostalgia](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Kursevi

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Бинарна деобфускација)

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Поједностављивање MBA обфускације помоћу CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Репозиторијум Trail of Bits CoBRA](https://github.com/trailofbits/CoBRA)
- [3] [Декодирање Rust стрингова - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/obrnuti-inženjering - rust-strings](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - упутство за GBA реверс инжењеринг (архивирано)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Побеђивање реверсног инжењеринга уз помоћ вештачке интелигенције — или барем покушај](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Приступ поређењу графова тока контроле на основу упаривања основних блокова](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Репозиторијум Volexity GoResolver](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Механизам обфускације Garble](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: коришћење сличности графова тока контроле за аутоматску деобфускацију Golang бинарних датотека](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Репозиторијум Volexity GoStringExtractor](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: ажурирања алата Volexity за Golang](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: реверсно инжењерство било чега](https://github.com/morluto/rea)
- [17] [Анализа управљаног кода у REA](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [Водич за REA CLI и доказе](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: радни ток за уклањање спљошћивања тока контроле у Binary Ninja](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: упад преко zero-day рањивости PaperCut MF, Java учитавач, веб-шкољка и AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [Упутство за IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Имплементација серверског моста за IDA](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Имплементација серверског моста за Ghidra](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) се повезује на џокер адресу](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: алат за обрнути инжењеринг Godot-а](https://github.com/figurophobia/gore)
- [26] [имплементација gore-а за опоравак кључа](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [формат шифрованог објекта gore-а](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [имплементација команди и опоравка у gore-у](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
