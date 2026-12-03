# <span class="translation-source-anchor" id="macos-apple-scripts"></span>Apple skripte za macOS

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Apple skripte

AppleScript je jezik za automatizaciju koji može da šalje Apple događaje aplikacijama koje podržavaju skriptovanje. Uz odgovarajuće dozvole, zlonamerni softver može da ubaci JavaScript u karticu pregledača koja podržava skriptovanje ili da pomoću System Events/Accessibility klikne na dijalog za dozvole. Apple događaji i Accessibility su zasebne TCC usluge i uglavnom zahtevaju odgovarajuće odobrenje korisnika.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

Repozitorijum `abbeycode/AppleScripts` sadrži primere automatizacije.<sup>[[7]](#references)</sup>\
Više informacija o zlonamernom softveru koji koristi Apple skripte potražite [**ovde**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Čudnosti automatizacije / TCC-a

Odobrenja za Apple događaje su **usmerena**: dijalog se odnosi na par **izvorni proces -> ciljni proces** . Kada korisnik klikne na **Dozvoli**, budući zahtevi istog izvora ka istom cilju biće dozvoljeni sve dok se stavka ne resetuje. Tokom testiranja, dovoljno je jednom odobriti `Terminal -> Finder` ili `Terminal -> System Events` da biste kasnije ponovo koristili dozvolu bez novog iskačućeg prozora.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Ovo je naročito važno kada je **cilj** **Finder**, jer Finder uvek ima **Potpun pristup disku** , čak i ako se ne pojavljuje u korisničkom interfejsu FDA. Zato se svaki host koji već ima automatizaciju nad Finderom može koristiti kao AppleScript/JXA posrednik za pristup datotekama zaštićenim TCC-om.<sup>[[1]](#references)</sup> Generički sadržaji za Finder i System Events već su dokumentovani na [glavnoj stranici o TCC-u](../README.md) i na [stranici o Apple događajima](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Savremene ofanzivne tehnike

`/usr/bin/osascript` je samo najuočljivija ulazna tačka. AppleScript i JXA mogu da se izvršavaju i iz **Mach-O binarnih datoteka** pomoću **`NSAppleScript`** / **`OSAScript`**, što je korisno i za izbegavanje detekcije i za izvršavanje unutar hosta koji već ima zanimljive TCC dozvole.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Ako pravite prilagođeni pomoćni program koji direktno šalje Apple događaje, dodeljivanje **pravog identiteta aplikacije** znatno će olakšati testiranje i rad. U praksi to znači da treba ugraditi `Info.plist` sa stavkama `CFBundleIdentifier` i `NSAppleEventsUsageDescription`, potpisati binarnu datoteku i dodeliti pravo `com.apple.security.automation.apple-events`. U suprotnom se zahtev za Apple događaje često pripisuje **nadređenom hostu** (na primer `Terminal`), ili se izvršavanje `NSAppleScript` jednostavno ne uspeva uz zbunjujuće greške `-1750` / `errOSASystemError`.<sup>[[2]](#references)</sup>

Apple skripte mogu da se sačuvaju u kompajliranom obliku i obično dekompajliraju pomoću `osadecompile`.

Međutim, ove skripte mogu i da se **izvezu kao „Samo za čitanje“** (putem opcije „Izvezi...“):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

U tom slučaju `osadecompile` odbija da povrati uobičajeni izvorni kod, ali se bajtkod i terminologija Apple događaja i dalje mogu analizirati.

Istraživanje kompanije SentinelOne o skriptama koje se mogu samo izvršavati opisuje kako da se povrati struktura uprkos tom ograničenju. Alatke `applescript-disassembler` i `aevt_decompile` pomažu u pregledu kompajlirane skripte i podataka Apple događaja.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Zaobilaženje zaštite privatnosti korisnika macOS-a kroz TCC, slučajno i namerno](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [Како покренути AppleScript у алатима командне линије за macOS: недокументовани делови](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Како злонамерни актери користе AppleScript за нападе на macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Авантуре у обрнутом инжењерингу злонамерних AppleScript скрипти које се могу покренути само једном](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/примери AppleScript скрипти](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
