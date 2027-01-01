# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Utupaji wa Kumbukumbu ya macOS

{{#include ../../../banners/hacktricks-training.md}}

Kwa picha za kumbukumbu ya mfumo zilizopatikana au dampu ndogo za hitilafu, tumia [orodha ya uchanganuzi wa kumbukumbu inayotumika kwenye mifumo mbalimbali](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Ukurasa huu unaweka pamoja upatikanaji wa macOS na ukaguzi wa michakato/lundo.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Mabaki ya Kumbukumbu

### <span class="translation-source-anchor" id="swap-files"></span>Faili za Kubadilishana

Faili za kubadilishana, kama vile `/private/var/vm/swapfile0`, hutumika kama **akiba wakati kumbukumbu halisi imejaa**. Nafasi inapoisha kwenye kumbukumbu halisi, data yake huhamishiwa kwenye faili ya kubadilishana kisha hurudishwa kwenye kumbukumbu halisi inapohitajika. Huenda kukawa na faili nyingi za kubadilishana, zenye majina kama swapfile0, swapfile1, na kuendelea.

### <span class="translation-source-anchor" id="hibernate-image"></span>Picha ya Hibernation

Faili iliyoko `/private/var/vm/sleepimage` ni muhimu wakati wa **hali ya hibernation**. **Data kutoka kwenye kumbukumbu huhifadhiwa katika faili hii OS X inapowekwa kwenye hibernation**. Kompyuta inapoamshwa, mfumo hurejesha data ya kumbukumbu kutoka kwenye faili hii, na kumwezesha mtumiaji kuendelea pale alipoishia.

Kwenye mifumo ya kisasa ya macOS, faili hii kwa kawaida husimbwa kwa njia fiche, hivyo kufanya urejeshaji kuwa mgumu.

- Ili kuangalia ikiwa usimbaji fiche umewezeshwa kwa sleepimage, unaweza kutekeleza amri ya `sysctl vm.swapusage`. Hii itaonyesha ikiwa faili imesimbwa kwa njia fiche.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Kumbukumbu za Shinikizo la Kumbukumbu

Mabaki mengine yanayohusiana na kumbukumbu kwenye macOS ni **kumbukumbu ya shinikizo la kumbukumbu**. Kumbukumbu hizi zina maelezo kuhusu matumizi ya kumbukumbu na matukio ya shinikizo, na zinaweza kusaidia kueleza jinsi mfumo ulivyosimamia kumbukumbu kwa muda. Matoleo ya zamani yanaweza kuhifadhi faili husika chini ya `/var/log`; matoleo ya sasa pia hutoa maelezo kuhusu shinikizo la kumbukumbu kupitia kumbukumbu iliyounganishwa na ripoti za uchunguzi.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Kutupa kumbukumbu kwa kutumia osxpmem

Ili kutupa kumbukumbu halisi kwenye matoleo ya zamani ya macOS yanayotumika, unaweza kutumia [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Angalizo**: Kwa sasa, hii kwa kiasi kikubwa ni **utaratibu wa zamani** . `osxpmem` hutegemea kupakia kiendelezi cha kernel, mradi wa [Rekall](https://github.com/google/rekall) umehifadhiwa kwenye kumbukumbu, toleo jipya zaidi ni la **2017**, na programu ya mfumo iliyochapishwa inalenga **Mac za Intel**. Kwenye matoleo ya sasa ya macOS, hasa kwenye **Apple Silicon**, upataji wa RAM yote kwa kutumia kext kwa kawaida huzuiwa na vikwazo vya kisasa vya viendelezi vya kernel, SIP, na masharti ya kusaini ya mfumo. Kwa vitendo, kwenye mifumo ya kisasa mara nyingi zaidi utaishia kutupa **kumbukumbu ya mchakato mahususi** badala ya kuunda taswira ya RAM yote.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Ukikumbana na hitilafu hii: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Unaweza kuirekebisha kwa kufanya hivi:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Hitilafu nyingine** zinaweza kurekebishwa kwa **kuruhusu upakiaji wa kext** katika "Security & Privacy --> General"; ibofye tu **ruhusu** .

Unaweza pia kutumia **amri fupi ya mstari mmoja** kupakua programu, kupakia kext na kutupa kumbukumbu:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Kutupa kumbukumbu ya mchakato unaoendelea kwa kutumia LLDB

Kwa **matoleo ya hivi karibuni ya macOS**, kwa kawaida njia inayofaa zaidi ni kutupa maudhui ya kumbukumbu ya **mchakato mahususi** badala ya kujaribu kunakili kumbukumbu yote halisi.

LLDB inaweza kuhifadhi faili ya msingi ya Mach-O kutoka kwa lengwa linaloendelea kufanya kazi:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Kwa chaguomsingi, kwa kawaida hii hutengeneza **core ndogo**. Ili kulazimisha LLDB kujumuisha kumbukumbu yote ya mchakato iliyopangwa kwenye ramani:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Amri muhimu za kufuatilia kabla ya kutupa maudhui:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Kwa kawaida hii inatosha wakati lengo ni kurejesha:

- Blobu za usanidi zilizofichuliwa
- Tokeni, vidakuzi au vitambulisho vilivyo kwenye kumbukumbu
- Siri za maandishi yasiyosimbwa kwa njia fiche ambazo zinalindwa tu zinapohifadhiwa
- Kurasa za Mach-O zilizofichuliwa baada ya kufungua, JIT au kuweka viraka wakati wa utekelezaji

Ikiwa lengwa limelindwa na **mazingira ya utekelezaji yaliyoimarishwa**, au `taskgated` inakataa ruhusa ya kuambatisha, kwa kawaida unahitaji mojawapo ya masharti haya:

- Lengwa lina **`get-task-allow`**
- Kitatuzi chako kimetiwa saini kwa **haki ya kitatuzi** inayofaa
- Wewe ni **root** na lengwa ni mchakato wa mtu mwingine ambao haujaimarishwa

Kwa maelezo zaidi kuhusu kupata lango la kazi na kile kinachoweza kufanywa nalo:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Ukaguzi wa haraka kabla ya kuambatisha

Kabla ya kutumia muda kwenye LLDB/Frida, hakikisha haraka kama lengwa linaweza **kutupwa** kwa uhalisia:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

Kwa vitendo, kwa kawaida hii inamaanisha:

- Programu ya mtu mwingine iliyosambazwa ikiwa na **`get-task-allow`** mara nyingi inaweza kutupwa moja kwa moja kwa LLDB, na utupaji unaotokana na hilo unaweza kufichua data inayolindwa na TCC ambayo programu tayari ilifikia.<sup>[[1]](#references)</sup>
- Lengwa **lililoimarishwa** lisilo na `get-task-allow` kwa kawaida hukataa majaribio ya kuambatisha, hata ukiwa `root`, isipokuwa uwe na udhibiti wa haki zinazohusika za kitatuzi/njia ya sera.
- Michakato ya mtu mwingine ambayo haijaimarishwa bado ndiyo rahisi zaidi kutumia `lldb`, `vmmap`, Frida au visomaji maalum vya `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Tafuta visaidizi vilivyopachikwa vinavyoweza kutupwa

Utafiti wa hivi karibuni kuhusu programu za macOS zilizothibitishwa na notarization unaendelea kugundua **`get-task-allow` kwenye visaidizi vilivyopachikwa** badala ya kwenye programu kuu ya GUI. Programu ya ngazi ya juu inapoonekana kuwa imeimarishwa, orodhesha **huduma za XPC**, **vipengee vya kuingia**, **zana saidizi** na CLI zilizounganishwa nayo kabla ya kukata tamaa:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Faili-tekelezi iliyopachikwa yenye `get-task-allow` mara nyingi ndiyo mahali rahisi zaidi pa kuambatisha kwa `lldb`, kutupa core au kuchota kumbukumbu kwa mteja maalum wa `task_for_pid`, hata wakati programu kuu imelindwa zaidi.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Dampo teule na Frida au visomaji vya userland

Wakati core dump nzima ina kelele nyingi, kudump tu **maeneo yanayosomeka na ya kuvutia** mara nyingi huwa haraka zaidi. Frida ni muhimu hasa kwa sababu inafaa sana kwa **uchimbaji lengwa** pindi unapoweza kuambatisha kwenye mchakato.

Mbinu ya mfano:

1. Orodhesha maeneo yanayosomeka/yanayoweza kuandikika
2. Chuja kwa moduli, heap, stack, au kumbukumbu isiyohusishwa na jina
3. Dumpo tu maeneo yenye mifuatano ya herufi, funguo, protobuf, data za plist/XML, au msimbo/data iliyofichuliwa inayoweza kuwa muhimu

Mfano mdogo wa Frida wa kudump maeneo yote ya kumbukumbu yasiyohusishwa na jina yanayosomeka:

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

Hii ni muhimu unapotaka kuepuka core files kubwa mno na kukusanya tu:

- Vipande vya heap ya programu vilivyo na siri
- Maeneo yasiyohusishwa na jina yaliyoundwa na vifungashio au vipakiaji maalum
- Kurasa za msimbo za JIT / zilizofunguliwa baada ya kubadilisha ruhusa

Lengo likiendelea **kutenga / kuachilia kumbukumbu** unapodump, pendelea primitivi ya Frida **`readVolatile()`** badala ya `readByteArray()` kwa maeneo yasiyotulia. Ni ya polepole zaidi, lakini huzuia lengo kusitishwa ikiwa ukurasa utashindwa kusomeka katikati ya usomaji. Kwa upataji mkubwa zaidi, inaweza pia kuwa safi zaidi kutuma vipande kwa mtiririko kwa kutumia `send(..., data)` na kuvibana upande wa kidhibiti badala ya kuunda maelfu ya faili ndogo ndani ya lengo.

Zana za zamani za userland kama vile [`readmem`](https://github.com/gdbinit/readmem) pia zipo, lakini zinafaa zaidi kama **marejeleo ya chanzo** kwa udumpaji wa moja kwa moja wa mtindo wa `task_for_pid`/`vm_read`, na hazitunzwa vizuri kwa utiririshaji wa kisasa wa Apple Silicon.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Picha za heap / VM kwa kutumia `.memgraph`

Ikiwa unajali hasa **vitu vya heap**, **chanzo cha ugawaji wa kumbukumbu**, au picha inayoweza kuhamishiwa kwenye mashine nyingine, `.memgraph` mara nyingi ni ya vitendo zaidi kuliko core kubwa ya Mach-O. Zana ya `leaks` inaweza kuiunda kutoka kwa mchakato unaoendelea:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Kisha ichunguze nje ya mtandao kwa kutumia zana za kawaida za Apple:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` ndiyo sababu kuu ya kuweka nakala ya `-fullContent`, kwa kuwa lebo zinazoeleza yaliyomo kwenye kumbukumbu hazijumuishwi kwenye `.memgraph` ya chini kabisa.

Hii ni muhimu hasa wakati:

- Unapotaka **picha ndogo inayoweza kushirikiwa** badala ya core dump nzima
- `MallocStackLogging` ilikuwa imewashwa na unataka **mfuatano wa miito ya ugawaji wa kumbukumbu**
- Tayari unajua **anwani ya heap inayovutia** na unataka kufuatilia zaidi kwa kutumia `malloc_history`
- Unahitaji **muhtasari wa haraka wa VM/heap** kabla ya kuamua ikiwa kelele za dump nzima zinafaa

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Uchunguzi wa haraka wa memgraph kwa kulinganisha

Ikiwa unadhibiti jinsi lengwa linavyoanza, washa **uhifadhi wa kumbukumbu za mgao wa kihistoria** kabla ya kulizindua ili picha za baadaye zihifadhi backtrace muhimu za alloc/free:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Kisha nasa picha kabla na baada ya kitendo kinachokuvutia na uzilinganishe nje ya mtandao:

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

Hii ni njia ya vitendo ya kutenga **vitu vya baada ya uthibitishaji**, **vihifadhi vikubwa vya `CFData`**, au **maeneo ya VM yasiyo na jina** yanayoonekana tu baada ya hatua ya kusimbua, kufungua kifurushi, au kupata siri.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Malengo yanayotumia sana Swift: `swift-inspect`

Kwa programu zinazohifadhi data muhimu ndani ya **vitu vya wakati wa utekelezaji vya Swift**, `swift-inspect` inaweza kuwa nyongeza nzuri kwa LLDB au Frida. Badala ya kutupa kila kitu kwanza, unaweza kuuliza kuhusu miundo mahususi ya wakati wa utekelezaji ya Swift kutoka kwenye mchakato unaoendelea:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Hii husaidia kutambua:

- Safu kubwa za Swift zinazohifadhi data ya kuvutia
- Mgao wa metadata unaofichua aina zilizopakiwa wakati wa utekelezaji
- Hali ya concurrency ya Swift (`Task`, uhusiano wa actor na thread) kabla ya kufanya utupaji unaolengwa zaidi

Kwa uchunguzi wa haraka zaidi wa vitu wakati wa utekelezaji mara tu unapoweza kukagua mchakato, angalia [ukurasa maalumu kuhusu vitu vilivyo kwenye kumbukumbu](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Vidokezo vya uchunguzi wa haraka

- `sysctl vm.swapusage` bado ni njia ya haraka ya kuangalia **matumizi ya swap** na kama swap **imesimbwa kwa njia fiche**.
- `sleepimage` bado inahusika hasa katika hali za **hibernation/sleep salama** , lakini mifumo ya kisasa huilinda kwa kawaida, kwa hiyo inapaswa kuchukuliwa kama **chanzo cha vizalia vya programu cha kukagua**, si njia ya upataji inayotegemeka.
- Katika matoleo ya hivi karibuni ya macOS, **kutupa data katika kiwango cha mchakato** kwa ujumla kunawezekana zaidi kuliko **kutengeneza taswira kamili ya kumbukumbu halisi** , isipokuwa udhibiti sera ya kuwasha, hali ya SIP na upakiaji wa kext.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kuruhusu au kutoruhusu get-task-allow: Uchambuzi wa Usalama wa macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [Ukurasa wa mwongozo wa leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
