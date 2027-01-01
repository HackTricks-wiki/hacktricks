# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Izdvajanje memorije u macOS-u

{{#include ../../../banners/hacktricks-training.md}}

Za pribavljene slike sistemske memorije ili male ispise rušenja koristite [indeks za analizu memorije na više platformi](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Ova stranica objedinjuje prikupljanje podataka na macOS-u i pregled procesa/hipa.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Artefakti memorije

### <span class="translation-source-anchor" id="swap-files"></span>Swap datoteke

Swap datoteke, kao što je `/private/var/vm/swapfile0`, služe kao **keš kada je fizička memorija puna**. Kada ponestane prostora u fizičkoj memoriji, njeni podaci se premeštaju u swap datoteku, a zatim se po potrebi vraćaju u fizičku memoriju. Može biti prisutno više swap datoteka, sa nazivima poput swapfile0, swapfile1 i tako dalje.

### <span class="translation-source-anchor" id="hibernate-image"></span>Slika hibernacije

Datoteka na lokaciji `/private/var/vm/sleepimage` od ključnog je značaja tokom **režima hibernacije**. **Podaci iz memorije čuvaju se u ovoj datoteci kada OS X pređe u hibernaciju**. Kada se računar probudi, sistem preuzima podatke o memoriji iz ove datoteke, omogućavajući korisniku da nastavi tamo gde je stao.

Na savremenim sistemima macOS-a ova datoteka je obično šifrovana, što otežava oporavak.

- Da biste proverili da li je šifrovanje omogućeno za datoteku sleepimage, možete pokrenuti komandu `sysctl vm.swapusage`. Ona će pokazati da li je datoteka šifrovana.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Evidencije o pritisku memorije

Još jedan artefakt u vezi sa memorijom u macOS-u je **evidencija pritiska memorije**. Ove evidencije sadrže informacije o korišćenju memorije i događajima pritiska memorije i mogu pomoći da se objasni kako je sistem upravljao memorijom tokom vremena. Starije verzije mogu čuvati relevantne datoteke u direktorijumu `/var/log`; aktuelne verzije takođe pružaju informacije o pritisku memorije putem objedinjene evidencije i dijagnostičkih izveštaja.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Izdvajanje memorije pomoću alata osxpmem

Za izdvajanje fizičke memorije u podržanim starijim verzijama macOS-a možete koristiti [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Napomena**: Ovo je sada uglavnom **zastareo postupak** . `osxpmem` zavisi od učitavanja ekstenzije jezgra, a projekat [Rekall](https://github.com/google/rekall) je arhiviran, najnovije izdanje je iz **2017.**, a objavljena binarna datoteka namenjena je računarima **Mac sa Intel procesorima**. U aktuelnim izdanjima macOS-a, naročito na uređajima sa **Apple Silicon** čipovima, ograničenja savremenih ekstenzija jezgra, SIP i zahtevi za potpisivanje platforme obično sprečavaju potpuno preuzimanje RAM-a zasnovano na kext-u. U praksi ćete na savremenim sistemima češće izdvojiti **memorijski sadržaj pojedinačnog procesa** nego napraviti sliku celokupnog RAM-a.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Ako naiđete na ovu grešku: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Možete je otkloniti ovako:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Druge greške** mogu se otkloniti tako što ćete **dozvoliti učitavanje kext-a** u odeljku „Bezbednost i privatnost --> Opšte“, jednostavno kliknite na **Dozvoli** .

Možete upotrebiti i ovu **jednolinijsku komandu** za preuzimanje aplikacije, učitavanje kext-a i izdvajanje memorije:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Izdvajanje memorije aktivnog procesa pomoću LLDB-a

Za **novije verzije macOS-a**, najpraktičniji pristup je obično da se izdumpira memorija **određenog procesa** , umesto pokušaja da se napravi slika celokupne fizičke memorije.

LLDB može da sačuva Mach-O core datoteku iz aktivnog ciljnog procesa:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Ovo obično podrazumevano pravi **skinny core**. Da biste primorali LLDB da uključi svu mapiranu memoriju procesa:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Korisne naredbe koje možete pokrenuti pre izrade dump-a:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Ovo je obično dovoljno kada je cilj da se povrate:

- Dešifrovani konfiguracioni blobovi
- Tokeni, kolačići ili akreditivi u memoriji
- Tajne u otvorenom tekstu koje su zaštićene samo dok miruju
- Dešifrovane Mach-O stranice nakon raspakivanja / JIT-a / zakrpa tokom izvršavanja

Ako je ciljni proces zaštićen **pojačanom zaštitom tokom izvršavanja** ili ako `taskgated` odbije povezivanje, obično vam je potreban jedan od sledećih uslova:

- Ciljni proces ima **`get-task-allow`**
- Vaš program za otklanjanje grešaka potpisan je odgovarajućim **entitlement-om za otklanjanje grešaka**
- Imate **root** privilegije, a ciljni proces nije proces treće strane sa pojačanom zaštitom

Više informacija o pribavljanju porta zadatka i o tome šta se pomoću njega može uraditi:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Brze provere pre povezivanja

Pre nego što utrošite vreme na LLDB/Frida, brzo proverite da li je cilj zaista moguće **dumpovati**:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

U praksi to obično znači:

- Aplikaciju treće strane isporučenu sa **`get-task-allow`** često je moguće direktno dumpovati pomoću LLDB-a, a dobijeni dump može da otkrije podatke zaštićene mehanizmom TCC kojima je aplikacija već pristupila.<sup>[[1]](#references)</sup>
- **Pojačano zaštićen** ciljni proces bez `get-task-allow` obično će odbiti povezivanje, čak i uz `root` privilegije, osim ako ne kontrolišete odgovarajuća entitlement ovlašćenja za program za otklanjanje grešaka i putanju pravila.
- Procesi trećih strana bez pojačane zaštite i dalje su najlakše mesto za korišćenje alata `lldb`, `vmmap`, Frida ili prilagođenih čitača `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Potražite dumpabilne ugnježdene pomoćne programe

Novija istraživanja notarizovanih macOS aplikacija često pronalaze **`get-task-allow` u ugnježdenim pomoćnim programima** , a ne u glavnoj GUI binarnoj datoteci. Kada aplikacija najvišeg nivoa deluje kao da je pojačano zaštićena, pre nego što odustanete nabrojte njene **XPC servise**, **stavke za prijavljivanje**, **pomoćne alate** i priložene CLI programe:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Ugnježdeni izvršni fajl sa `get-task-allow` često je najlakše mesto za povezivanje pomoću alata `lldb`, izradu core dump-a ili izvlačenje memorije prilagođenim klijentom `task_for_pid`, čak i kada je glavna aplikacija bolje zaštićena.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Selektivni dumpovi pomoću Frida-e ili korisničkih alata za čitanje

Kada je kompletan core previše bučan, često je brže izbaciti samo **zanimljive čitljive opsege** . Frida je naročito korisna jer dobro funkcioniše za **ciljano izdvajanje** kada možete da se zakačite za proces.

Primer pristupa:

1. Nabrojte čitljive/pisljive opsege
2. Filtrirajte po modulu, hipu, steku ili anonimnoj memoriji
3. Izbacite samo oblasti koje sadrže potencijalno zanimljive stringove, ključeve, protobuf podatke, plist/XML blokove ili dešifrovani kod/podatke

Minimalni Frida primer za izbacivanje svih čitljivih anonimnih opsega:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Ovo je korisno kada želite da izbegnete ogromne core datoteke i prikupite samo:

- Delove hipa aplikacije koji sadrže tajne
- Anonimne oblasti koje su napravili prilagođeni pakeri ili učitavači
- JIT / raspakovane stranice koda nakon promene zaštite

Kada cilj ne prestaje da **alocira / oslobađa memoriju** dok pravite dump, za nestabilne opsege prednost dajte primitivu Frida-e **`readVolatile()`** umesto `readByteArray()`. Sporija je, ali sprečava gašenje ciljnog procesa ako stranica postane nečitljiva usred čitanja. Za veća prikupljanja može biti čistije i da šaljete blokove u toku pomoću `send(..., data)` i komprimujete ih na strani kontrolera, umesto da pravite hiljade malih datoteka unutar ciljnog procesa.

Postoje i stariji korisnički alati, kao što je [`readmem`](https://github.com/gdbinit/readmem), ali oni su uglavnom korisni kao **reference za izvorni kod** za direktno dumpovanje u stilu `task_for_pid`/`vm_read` i nisu dobro održavani za savremene radne tokove na Apple Silicon uređajima.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Snimci hipa / VM-a pomoću `.memgraph`

Ako vas prvenstveno zanimaju **objekti hipa**, **poreklo alokacija** ili snimak koji može da se prenese na drugu mašinu, `.memgraph` je često praktičniji od ogromnog Mach-O core-a. Alat `leaks` može da ga napravi iz živog procesa:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Zatim ga analizirajte van mreže pomoću standardnih Apple alata:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` je glavni razlog da sačuvate snimak `-fullContent`, jer su oznake koje opisuju sadržaj memorije izostavljene iz minimalnog `.memgraph`.

Ovo je naročito korisno kada:

- Želite **manji snimak koji se lako deli** umesto kompletnog core-a
- Opcija `MallocStackLogging` je bila uključena, a želite **povratne tragove alokacija**
- Već znate **zanimljivu adresu u hipu** i želite da nastavite analizu pomoću `malloc_history`
- Potreban vam je brz **pregled VM-a/hipa** pre nego što odlučite da li je vredno praviti kompletan dump uz svu prateću buku

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Тријажа меморијског снимка помоћу разлика

Ако контролишете начин покретања циљног процеса, пре покретања омогућите **историјско евидентирање алокација** како би каснији снимци сачували корисне повратне трагове алокација и ослобађања:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Затим направите снимке пре и после занимљиве радње и упоредите их ван мреже:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

Ово је практичан начин да издвојите **објекте настале после аутентификације**, **велике бафере `CFData`** или **анонимне VM регионе** који се појављују тек након дешифровања, распакивања или преузимања тајне.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Циљеви који интензивно користе Swift: `swift-inspect`

За апликације које чувају податке високе вредности унутар **објеката Swift окружења за извршавање**, `swift-inspect` може бити добра допуна алатима LLDB или Frida. Уместо да прво испишете све, можете да упитате одређене структуре Swift окружења за извршавање у живом процесу:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Ово је корисно за проналажење:

- Великих Swift низова који привремено чувају занимљиве податке
- Алокација метаподатака које откривају типове учитане током извршавања
- Стања Swift конкурентности (`Task`, односи између актера и нити) пре циљаног исписа

За детаљнију тријажу објеката у окружењу за извршавање, када већ можете да прегледате процес, погледајте [наменску страницу о објектима у меморији](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Напомене за брзу тријажу

- `sysctl vm.swapusage` је и даље брз начин да проверите **употребу простора за размену** и да ли је он **шифрован**.
- `sleepimage` је и даље углавном релевантан за случајеве **хибернације/безбедног спавања** , али га модерни системи обично штите, па га треба сматрати **извором артефаката који треба проверити**, а не поузданим начином прибављања података.
- У новијим издањима macOS-а, **исписи на нивоу процеса** углавном су реалнија опција од **потпуног снимања физичке меморије** , осим ако контролишете смернице покретања, стање SIP-а и учитавање kext-ова.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Дозволити или не дозволити get-task-allow: анализа безбедности macOS-а](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [man страница за leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
