# <span class="translation-source-anchor" id="macos-apple-scripts"></span>AppleScript za macOS

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>AppleScript

AppleScript ni lugha ya kuendesha shughuli kiotomatiki inayoweza kutuma Apple Events kwa programu zinazoweza kuendeshwa kwa hati. Ikiwa programu hasidi imepewa ruhusa husika, inaweza kuingiza JavaScript kwenye kichupo cha kivinjari kinachoweza kuendeshwa kwa hati au kutumia System Events/Accessibility kubofya kisanduku cha mazungumzo cha ruhusa. Apple Events na Accessibility ni huduma tofauti za TCC na kwa kawaida huhitaji idhini za watumiaji kwa kila huduma husika.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

Hazina ya `abbeycode/AppleScripts` ina mifano ya uendeshaji wa kiotomatiki.<sup>[[7]](#references)</sup>\
Pata maelezo zaidi kuhusu programu hasidi zinazotumia applescripts [**hapa**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Uendeshaji kiotomatiki / mambo ya ajabu ya TCC

Idhini za Apple Events ni za **mwelekeo maalum**: kidokezo kinahusu jozi ya **mchakato chanzo -> mchakato lengwa** . Mtumiaji anapobofya **Ruhusu**, maombi yajayo kutoka chanzo kilekile kwenda lengwa lilelile yanaruhusiwa hadi ingizo hilo litakapowekwa upya. Wakati wa majaribio, kutoa ruhusa kwa `Terminal -> Finder` au `Terminal -> System Events` mara moja kunatosha kuitumia tena baadaye bila dirisha ibukizi jingine.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Hili ni muhimu hasa wakati **lengwa** ni **Finder**, kwa sababu Finder ina **Ufikiaji Kamili wa Diski** kila wakati hata ikiwa haionekani kwenye kiolesura cha FDA. Kwa hiyo, seva pangishi yoyote ambayo tayari ina ruhusa ya Automation kwa Finder inaweza kutumiwa kama proksi ya AppleScript/JXA kufikia faili zinazolindwa na TCC.<sup>[[1]](#references)</sup> Mizigo ya jumla ya Finder na System Events tayari imeandikwa katika [ukurasa mkuu wa TCC](../README.md) na katika [ukurasa wa Apple Events](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Mbinu za kisasa za mashambulizi

`/usr/bin/osascript` ndiyo sehemu ya kuanzia inayoonekana zaidi tu. AppleScript na JXA zinaweza pia kutekelezwa kutoka kwa **jozi za Mach-O** kupitia **`NSAppleScript`** / **`OSAScript`**, jambo linalofaa kwa kukwepa ulinzi na pia kuendesha ndani ya seva pangishi ambayo tayari ina ruhusa muhimu za TCC.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Ukitengeneza programu saidizi maalum inayotuma Apple Events moja kwa moja, kuipa **utambulisho halisi wa programu** hufanya majaribio na utendaji wa kawaida kuwa wa kutegemewa zaidi. Kwa vitendo, hii inamaanisha kupachika `Info.plist` yenye `CFBundleIdentifier` na `NSAppleEventsUsageDescription`, kusaini jozi hiyo, na kuipa ruhusa ya `com.apple.security.automation.apple-events`. Vinginevyo, kidokezo cha Apple Events mara nyingi huhusishwa na **seva pangishi mzazi** (kwa mfano `Terminal`), au utekelezaji wa `NSAppleScript` hushindwa tu na hitilafu za kutatanisha za `-1750` / `errOSASystemError`.<sup>[[2]](#references)</sup>

AppleScripts zinaweza kuhifadhiwa katika umbo lililokusanywa na kwa kawaida kutenganishwa ili kurejesha chanzo kwa kutumia `osadecompile`.

Hata hivyo, hati hizi pia zinaweza **kusafirishwa kama "Read only"** (kupitia chaguo la "Export..."):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

Katika hali hiyo, `osadecompile` hukataa kurejesha chanzo cha kawaida, lakini msimbo wa baiti na istilahi za Apple Event bado zinaweza kuchanganuliwa.

Utafiti wa SentinelOne kuhusu hati zinazoweza kuendeshwa tu unaeleza jinsi ya kurejesha muundo licha ya kizuizi hicho. `applescript-disassembler` na `aevt_decompile` husaidia kukagua hati iliyokusanywa na data ya Apple Event.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kukwepa kwa Bahati Mbaya na kwa Makusudi Ulinzi wa Faragha ya Mtumiaji wa TCC katika macOS](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [Kufanya AppleScript Ifanye Kazi katika Zana za CLI za macOS: Vipengele Visivyoandikwa](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Jinsi Wahusika Wenye Nia Mbaya Wanavyotumia AppleScript Kushambulia macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Matukio ya Kuchunguza AppleScript Hasidi za Run-Only kwa Reverse Engineering](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [Mifano ya abbeycode/AppleScripts](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
