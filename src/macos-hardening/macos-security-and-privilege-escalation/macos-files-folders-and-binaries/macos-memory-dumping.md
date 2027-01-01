# <span class="translation-source-anchor" id="macos-memory-dumping"></span>macOS-geheuestorting

{{#include ../../../banners/hacktricks-training.md}}

Gebruik die [kruisplatformindeks vir geheue-analise](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task) vir verkrygde stelselgeheuebeelde of klein ongelukstortings. Hierdie bladsy hou macOS-verkryging en proses-/hoopinspeksie bymekaar.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Geheue-artefakte

### <span class="translation-source-anchor" id="swap-files"></span>Ruilêers

Ruilêers, soos `/private/var/vm/swapfile0`, dien as **kasgeheues wanneer die fisiese geheue vol is**. Wanneer daar nie meer plek in die fisiese geheue is nie, word die data daarvan na ’n ruilêer oorgedra en dan, soos nodig, na die fisiese geheue teruggebring. Daar kan verskeie ruilêers wees, met name soos swapfile0, swapfile1, ensovoorts.

### <span class="translation-source-anchor" id="hibernate-image"></span>Sluimerbeeld

Die lêer by `/private/var/vm/sleepimage` is noodsaaklik tydens **sluimermodus**. **Data uit die geheue word in hierdie lêer gestoor wanneer OS X sluimer**. Wanneer die rekenaar weer wakker word, haal die stelsel geheuedata uit hierdie lêer, sodat die gebruiker kan voortgaan waar hulle opgehou het.

Op moderne macOS-stelsels is hierdie lêer gewoonlik geënkripteer, wat herstel moeilik maak.

- Om te kyk of enkripsie vir die sleepimage geaktiveer is, kan die opdrag `sysctl vm.swapusage` uitgevoer word. Dit sal wys of die lêer geënkripteer is.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Geheuedruklogboeke

Nog ’n geheueverwante artefak op macOS is die **geheuedruklogboek**. Hierdie logboeke bevat inligting oor geheuegebruik en geheuedrukgebeurtenisse en kan help verduidelik hoe die stelsel geheue met verloop van tyd bestuur het. Ouer uitgawes kan relevante lêers onder `/var/log` stoor; huidige uitgawes stel ook geheuedrukinligting deur die verenigde logboek en diagnostiese verslae beskikbaar.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Geheue stort met osxpmem

Om fisiese geheue op ondersteunde ouer macOS-weergawes te stort, kan jy [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip) gebruik.

**Let wel**: Dit is nou meestal ’n **ouer werkswyse** . `osxpmem` vereis dat ’n kernuitbreiding gelaai word, die [Rekall](https://github.com/google/rekall)-projek is geargiveer, die jongste uitgawe is van **2017**, en die gepubliseerde binêre lêer is vir **Intel-Macs** bedoel. Op huidige macOS-weergawes, veral op **Apple Silicon**, word volledige RAM-verkryging wat op kernuitbreidings berus, gewoonlik deur moderne beperkings op kernuitbreidings, SIP en platformondertekeningsvereistes geblokkeer. In die praktyk sal jy op moderne stelsels meer dikwels ’n **prosesomvangstorting** doen in plaas van ’n beeld van die hele RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

As jy hierdie fout kry: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` kan jy dit soos volg regstel:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Ander foute** kan moontlik reggestel word deur **die laai van die kernuitbreiding toe te laat** in “Sekuriteit en privaatheid --> Algemeen”; klik bloot **Laat toe** .

Jy kan ook hierdie **eenreël-opdrag** gebruik om die toepassing af te laai, die kernuitbreiding te laai en die geheue te stort:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Regstreekse prosesstorting met LLDB

Vir **onlangse macOS-weergawes** is die mees praktiese benadering gewoonlik om die geheue van ’n **spesifieke proses** te stort, eerder as om die hele fisiese geheue te probeer afbeeld.

LLDB kan ’n Mach-O-kernlêer vanaf ’n lewendige teiken stoor:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Dit skep gewoonlik by verstek ’n **skraal kernlêer**. Om LLDB te dwing om al die geheue van die proses wat gekarteer is, in te sluit:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Nuttige opvolgopdragte voordat jy stort:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Dit is gewoonlik genoeg wanneer die doel is om die volgende te herwin:

- Ontsleutelde konfigurasieblobs
- Tekens, koekies of aanmeldbewyse in die geheue
- Geheime in gewone teks wat slegs in rus beskerm word
- Ontsleutelde Mach-O-bladsye ná uitpak / JIT / looptydregstelling

As die teiken deur die **verharde looptyd** beskerm word, of as `taskgated` die aanhegting weier, het jy gewoonlik een van hierdie voorwaardes nodig:

- Die teiken dra **`get-task-allow`**
- Jou ontfouter is met die toepaslike **ontfouterregte** onderteken
- Jy is **root** en die teiken is ’n derdepartyproses wat nie verhard is nie

Vir meer agtergrond oor hoe om ’n taakpoort te verkry en wat jy daarmee kan doen:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Vinnige kontroles voor aanhegting

Voordat jy tyd aan LLDB/Frida bestee, kyk vinnig of die teiken realisties gesproke **stortbaar** is:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

In die praktyk beteken dit gewoonlik:

- ’n Derdepartytoep wat met **`get-task-allow`** verskeep word, kan dikwels direk met LLDB gestort word, en die resulterende storting kan TCC-beskermde data blootlê waartoe die toep reeds toegang verkry het.<sup>[[1]](#references)</sup>
- ’n **Verharde** teiken sonder `get-task-allow` sal aanhegtings dikwels weier, selfs as `root`, tensy jy beheer het oor die toepaslike ontfouterregte-/beleidsroete.
- Prosesse van derde partye wat nie verhard is nie, is steeds die maklikste plek om `lldb`, `vmmap`, Frida of pasgemaakte `task_for_pid`/`vm_read`-lesers te gebruik.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Soek na stortbare geneste hulptoepassings

Onlangse navorsing oor genotariseerde macOS-toepassings vind steeds **`get-task-allow` in geneste hulptoepassings** , eerder as in die hoof-GUI-binêre lêer. Wanneer ’n topvlaktoepassing verhard lyk, lys sy **XPC-dienste**, **aanmelditems**, **hulpmiddelprogramme** en gebundelde CLI’s voordat jy tou opgooi:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

’n Geneste uitvoerbare lêer met `get-task-allow` is dikwels die maklikste plek om met `lldb` aan te heg, ’n kernlêer te stort of geheue met ’n pasgemaakte `task_for_pid`-kliënt te onttrek, selfs wanneer die hoofprogram beter verhard is.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Selektiewe stortings met Frida of gebruikersruimte-lesers

Wanneer ’n volledige kerndump te veel geraas oplewer, is dit dikwels vinniger om slegs **interessante leesbare reekse** te stort. Frida is besonder nuttig omdat dit goed werk vir **gerigte onttrekking** sodra jy aan die proses kan koppel.

Voorbeeldbenadering:

1. Tel leesbare/skryfbare reekse op
2. Filter volgens module, hoop, stapel of anonieme geheue
3. Stort slegs die areas wat kandidaatstringe, sleutels, protobufs, plist/XML-bloeisels of gedekripteerde kode/data bevat

Minimale Frida-voorbeeld om alle leesbare anonieme reekse te stort:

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

Dit is nuttig wanneer jy groot kerndump-lêers wil vermy en slegs die volgende wil versamel:

- Brokkies uit die toepassing se hoop wat geheime bevat
- Anonieme areas wat deur pasgemaakte verpakkers of laaiers geskep is
- JIT-/uitgepakte kodebladsye nadat beskermings verander is

Wanneer die teiken aanhou **toewys/vrymaak** terwyl jy stort, verkies Frida se **`readVolatile()`** -primitief bo `readByteArray()` vir onstabiele reekse. Dit is stadiger, maar voorkom dat die teiken afgesluit word as ’n bladsy halfpad deur die leesaksie onleesbaar raak. Vir groter verkrygings kan dit ook netjieser wees om brokkies terug te stroom met `send(..., data)` en dit aan die beheerkant saam te pers, eerder as om duisende klein lêers binne die teiken te skep.

Ouer gebruikersruimte-nutsgoed soos [`readmem`](https://github.com/gdbinit/readmem) bestaan ook, maar is hoofsaaklik nuttig as **bronverwysings** vir direkte `task_for_pid`/`vm_read`-agtige storting en word nie goed onderhou vir moderne Apple Silicon-werkvloeie nie.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Hoop-/VM-kiekies met `.memgraph`

As jy hoofsaaklik omgee vir **hoopobjekte**, **toewysingsoorsprong** of ’n kiekie wat na ’n ander masjien verskuif kan word, is ’n `.memgraph` dikwels praktieser as ’n reuse Mach-O-kerndump. Die `leaks`-nutsgoed kan een uit ’n lewendige proses genereer:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Triageer dit dan vanlyn met standaard Apple-nutsgoed:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` is die hoofrede om ’n `-fullContent`-vaslegging te bewaar, omdat die byskrifte wat die geheue-inhoud beskryf, in ’n minimale `.memgraph` weggelaat word.

Dit is veral nuttig wanneer:

- Jy ’n **kleiner, deelbare kiekie** in plaas van ’n volledige kerndump wil hê
- `MallocStackLogging` geaktiveer was en jy **toewysing-terugspore** wil hê
- Jy reeds ’n **interessante hoopadres** ken en met `malloc_history` daarop wil voortbou
- Jy ’n vinnige **VM-/hoop-ontleding** nodig het voordat jy besluit of ’n volledige dump die geraas werd is

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Differensiële memgrafie-triage

As jy beheer het oor hoe die teiken begin, aktiveer **historiese allokasielogging** voor die bekendstelling, sodat latere momentopnames nuttige alloc/free-opsporings kan behou:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Neem dan momentopnames rondom die interessante handeling en vergelyk hulle vanlyn:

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

Dit is ’n praktiese manier om **voorwerpe ná verifikasie**, **groot `CFData`-buffers** of **anonieme VM-streke** te isoleer wat eers ná ’n dekripsie-, uitpak- of geheimherwinningstadium verskyn.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Teikens wat sterk op Swift steun: `swift-inspect`

Vir toepassings wat waardevolle data binne **Swift-looptydobjekte** hou, kan `swift-inspect` ’n goeie aanvulling tot LLDB of Frida wees. In plaas daarvan om eers alles te stort, kan jy spesifieke Swift-looptydstrukture uit ’n lewende proses navraag:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Dit is nuttig om die volgende te identifiseer:

- Groot Swift-skikkings wat interessante data buffer
- Metadata-allokasies wat tipes onthul wat tydens looptyd gelaai is
- Swift-gelyktydigheidstoestand (`Task`, akteur- en draadverhoudings) voordat jy ’n meer doelgerigte storting doen

Vir verdere looptyd-triage op objekvlak sodra jy die proses kan inspekteer, kyk na [die toegewyde bladsy oor objekte in geheue](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Vinnige triage-aantekeninge

- `sysctl vm.swapusage` is steeds ’n vinnige manier om **ruilgebruik** na te gaan en te bepaal of die ruilruimte **geënkripteer** is.
- `sleepimage` is steeds hoofsaaklik relevant vir **hiberneer-/veilige slaap** -scenario’s, maar moderne stelsels beskerm dit gewoonlik; daarom moet dit beskou word as ’n **artefakbron om na te gaan**, nie as ’n betroubare verkrygingsmetode nie.
- Op onlangse macOS-weergawes is **storting op prosesvlak** oor die algemeen meer realisties as **volledige fisiese geheuebeelding** , tensy jy beheer het oor die opstartbeleid, SIP-toestand en kext-laai.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Om get-task-allow toe te laat of nie: macOS-sekuriteitsontleding](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [leaks(1)-handleidingbladsy](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
