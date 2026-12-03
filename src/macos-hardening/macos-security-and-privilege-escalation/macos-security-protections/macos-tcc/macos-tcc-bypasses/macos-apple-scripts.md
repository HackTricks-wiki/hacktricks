# <span class="translation-source-anchor" id="macos-apple-scripts"></span>macOS Apple-skrifte

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Apple-skrifte

AppleScript is ’n outomatiseringstaal wat Apple Events na skripteerbare toepassings kan stuur. Met die toepaslike toestemmings kan wanware JavaScript in ’n skripteerbare blaaieroortjie inspuit of System Events/Accessibility gebruik om op ’n toestemmingsdialoog te klik. Apple Events en Accessibility is afsonderlike TCC-dienste en vereis gewoonlik elk hul eie gebruikergoedkeuring.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

Die `abbeycode/AppleScripts`-bewaarplek bevat outomatiseringsvoorbeelde.<sup>[[7]](#references)</sup>\
Vind [**hier**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/) meer inligting oor wanware wat Apple-skrifte gebruik.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Outomatisering / TCC-eienaardighede

Apple Events-goedkeurings is **rigtinggebonde**: die versoek geld vir ’n paar van **bronproses -> teikenproses** . Sodra die gebruiker **Laat toe** klik, word toekomstige versoeke van dieselfde bron na dieselfde teiken toegelaat totdat die inskrywing teruggestel word. Tydens toetsing is dit genoeg om `Terminal -> Finder` of `Terminal -> System Events` een keer toe te laat om die toestemming later weer te gebruik sonder nog ’n opspringvenster.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Dit is veral relevant wanneer die **teiken** **Finder** is, omdat Finder altyd **Volledige skyftoegang** het, selfs al verskyn dit nie in die FDA-koppelvlak nie. Daarom kan enige gasheer wat reeds Outomatisering oor Finder het, as ’n AppleScript/JXA-instaanbediener gebruik word om toegang tot TCC-beskermde lêers te verkry.<sup>[[1]](#references)</sup> Die generiese Finder- en System Events-loonvragte is reeds gedokumenteer op [die hoof-TCC-bladsy](../README.md) en op [die Apple Events-bladsy](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Moderne aanvallende tegnieke

`/usr/bin/osascript` is net die mees sigbare toegangspunt. AppleScript en JXA kan ook vanuit **Mach-O-binêre lêers** uitgevoer word via **`NSAppleScript`** / **`OSAScript`**, wat nuttig is vir sowel ontduiking as om binne ’n gasheer te werk wat reeds interessante TCC-toestemmings het.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

As jy ’n pasgemaakte helper bou wat Apple Events direk stuur, maak ’n **werklike programidentiteit** toetsing en werking baie betroubaarder. In die praktyk beteken dit dat ’n `Info.plist` met `CFBundleIdentifier` en `NSAppleEventsUsageDescription` ingebed word, die binêre lêer onderteken word en die `com.apple.security.automation.apple-events`-regte verleen word. Anders word die Apple Events-versoek dikwels aan die **ouer-gasheer** toegeskryf (byvoorbeeld `Terminal`), of misluk die `NSAppleScript`-uitvoering bloot met verwarrende `-1750`- / `errOSASystemError`-foute.<sup>[[2]](#references)</sup>

Apple-skrifte kan in saamgestelde vorm gestoor word en word gewoonlik met `osadecompile` terug na bronkode omgeskakel.

Hierdie skripte kan egter ook as **“Slegs leesbaar” uitgevoer word** (via die opsie “Voer uit... ”):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

In daardie geval weier `osadecompile` om gewone bronkode te herwin, maar die greepkode en Apple Event-terminologie kan steeds ontleed word.

SentinelOne se navorsing oor skripte wat slegs uitgevoer kan word, beskryf hoe die struktuur ondanks dié beperking herwin kan word. `applescript-disassembler` en `aevt_decompile` help om die saamgestelde skrip en Apple Event-data te ondersoek.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Omseiling van macOS TCC-gebruikersprivaatheidsbeskerming per ongeluk en met opset](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [AppleScript laat werk in macOS-CLI-nutsgoed: die ongedokumenteerde dele](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Hoe aanvallers AppleScript gebruik om macOS aan te val](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Avonture met die omgekeerde ontleding van kwaadwillige AppleScripts wat slegs uitgevoer kan word](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/AppleScripts-voorbeelde](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
