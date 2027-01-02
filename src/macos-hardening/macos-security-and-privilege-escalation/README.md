# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>macOS-sekuriteit en voorregte-eskalasie

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Basiese macOS

As jy nie vertroud is met macOS nie, begin met die basiese beginsels en die verwysings hieronder oor insidentreaksie, wanware-ontleding en opdragte.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- Spesiale macOS **lêers en toestemmings:**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- Algemene macOS-**gebruikers**


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- Die **argitektuur** van die **kern**


{{#ref}}
mac-os-architecture/
{{#endref}}

- Algemene macOS-**netwerkdienste en -protokolle**


{{#ref}}
macos-protocols.md
{{#endref}}

- **Oopbron-macOS:** [Apple Open Source](https://opensource.apple.com/) skakel na gepubliseerde bedryfstelselkomponente via sy [vrystellingskatalogus](https://opensource.apple.com/releases/). Gebruik die katalogus se GitHub-skakels om deur die bronkode te blaai, eerder as die ou `/source/...`-URL’s.<sup>[[6]](#references)</sup>
  - Kies die macOS-vrystellingmerker in [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) en volg die komponent se vasgepende submodule om die gepubliseerde bronkode vir daardie vrystelling te ondersoek, eerder as om aan te neem dat die komponent se `main`-tak daarmee ooreenstem.<sup>[[7]](#references)</sup>
  - Vir individuele komponente soos [dyld](https://github.com/apple-oss-distributions/dyld), gebruik **Merkers** om ’n weergawe te kies en laai die **tar.gz** - of **zip** -momentopname daarvan af (byvoorbeeld, die [dyld-852.2-bronargief](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Sien ook die [XNU-kernargitektuur](mac-os-architecture/).

### macOS-MDM

In korporatiewe omgewings word macOS-stelsels dikwels met mobieletoestelbestuur (MDM) bestuur. Vanuit ’n aanvaller se perspektief is dit dus nuttig om te verstaan hoe MDM werk:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS – inspeksie, ontfouting en fuzzing


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>macOS-sekuriteitsbeskermings


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Aanvalsoppervlak

### <span class="translation-source-anchor" id="file-permissions"></span>Lêertoestemmings

As ’n **proses wat as root loop, ’n lêer skryf** wat deur ’n gebruiker beheer kan word, kan die gebruiker dit misbruik om **voorregte te eskaleer**.\
Dit kan in die volgende situasies gebeur:

- Die lêer wat gebruik word, is reeds deur ’n gebruiker geskep (die gebruiker is die eienaar)
- Die lêer wat gebruik word, is vir die gebruiker skryfbaar weens ’n groep
- Die lêer wat gebruik word, is in ’n gids wat deur die gebruiker besit word (die gebruiker kon die lêer skep)
- Die lêer wat gebruik word, is in ’n gids wat deur root besit word, maar die gebruiker het skryftoegang daartoe weens ’n groep (die gebruiker kon die lêer skep)

As ’n gebruiker **’n lêer kan skep** wat deur **root gebruik gaan word**, kan die gebruiker **die inhoud daarvan uitbuit** of selfs **simboliese/harde skakels** skep om dit na ’n ander plek te laat wys.

Vir hierdie soort kwesbaarhede, moenie vergeet om **kwesbare `.pkg`-installeerders na te gaan** nie:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Lêeruitbreiding en URL-skema-toepassingshanteerders

Onverwagte toepassings wat vir lêeruitbreidings of URL-skemas geregistreer is, kan nuttige aanvalsvlakke of geleenthede vir die kaap van hanteerders blootlê.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>macOS TCC / SIP-voorregte-eskalasie

In macOS kan **toepassings en binêre lêers toestemmings hê** om toegang te verkry tot vouers of instellings wat hulle meer voorregte as ander gee.

Daarom sal ’n aanvaller wat ’n macOS-masjien suksesvol wil kompromitteer, sy **TCC-voorregte moet eskaleer** (of selfs **SIP moet omseil**, na gelang van sy behoeftes).

Hierdie voorregte word gewoonlik toegeken deur middel van kode-ondertekening se **entitlements** of deur toegang wat deur die gebruiker goedgekeur is en in die **TCC-databasisse** aangeteken is. Sommige voorregte kan ook van ’n ouerproses geërf word, na gelang van die beskerming en uitvoeringsketting.<sup>[[5]](#references)</sup>

Volg hierdie skakels vir maniere om [**TCC-voorregte te eskaleer**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**TCC te omseil**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), en te verstaan hoe [**SIP in die verlede omseil is**](macos-security-protections/macos-sip.md#sip-bypasses).

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Tradisionele voorregte-eskalasie in macOS

Vanuit ’n rooispanperspektief is eskalasie na root nog ’n belangrike doelwit. Die volgende bladsy dek algemene benaderings:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>macOS-nakoming

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [OS X-voorvalreaksie: Skriptering en ontleding](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Die kuns van Mac-wanware, Vol. 1 - Ontleding](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - macOS/Linux/Windows-opdragte en sekuriteitsnutsmiddels](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - macOS-sekuriteitsbron](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - plaaslike sekuriteit in macOS: ontsnapping uit die sandbox en omseiling van TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple Open Source - Vrystellings](https://opensource.apple.com/releases/)
- [7] [Apple Open Source - macOS-verspreiding](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Apple se oopbron – dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [GitHub-dokumentasie - Laai bronkode-argiewe af](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
