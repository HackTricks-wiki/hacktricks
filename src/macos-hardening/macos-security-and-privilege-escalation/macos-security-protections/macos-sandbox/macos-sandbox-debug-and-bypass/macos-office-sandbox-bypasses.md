# <span class="translation-source-anchor" id="macos-office-sandbox-bypasses"></span>macOS Office-sandkasomseilings

{{#include ../../../../../banners/hacktricks-training.md}}

Die volgende is **historiese Microsoft Office vir Mac-sandkasontsnappings**. Hulle dokumenteer herbruikbare foute by vertrouensgrense, maar daar moet nie aanvaar word dat gelapte Office/macOS-kombinasies kwesbaar is sonder om die presiese weergawe en beleid te reproduseer nie.

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-launchagents"></span>Word-sandkasomseiling via LaunchAgents

Die betrokke toepassing het ’n pasgemaakte sandkasreël via `com.apple.security.temporary-exception.sbpl` gebruik. Dit het gewone lêers toegelaat waarvan die basisnaam met `~$` begin het: `(require-any (require-all (vnode-type REGULAR-FILE) (regex #"(^|/)~$[^/]+$")))`.<sup>[[1]](#references)</sup>

Om dus te ontsnap, was so maklik soos om ’n LaunchAgent-**`plist`** in `~/Library/LaunchAgents/~$escape.plist` te skryf.

Lees die [**oorspronklike verslag hier**](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zip"></span>Word-sandkasomseiling via Login Items en zip

Onthou dat Word sedert die eerste ontsnapping willekeurige lêers kan skryf waarvan die naam met `~$` begin, hoewel dit ná die regstelling van die vorige kwesbaarheid nie moontlik was om in `/Library/Application Scripts` of `/Library/LaunchAgents` te skryf nie.

Die betrokke sandkas het die skep van ’n **Login Item** toegelaat, wat begin wanneer die gebruiker aanmeld. Die gedemonstreerde metode het ’n aanvaarbaar ondertekende/genotarieerde toepassing vereis en het nie willekeurige argumente toegelaat nie; daarom was dit nie genoeg om `bash` met ’n omgekeerde-dop-argument by te voeg nie.<sup>[[2]](#references)</sup>

Ná die vorige sandkasomseiling het Microsoft die opsie om lêers in `~/Library/LaunchAgents` te skryf, gedeaktiveer. Daar is egter ontdek dat as jy ’n **zip-lêer as ’n Login Item** byvoeg, `Archive Utility` dit bloot op sy huidige plek sal **uitpak** . Omdat die `LaunchAgents`-lêergids binne `~/Library` by verstek nie geskep word nie, was dit dus moontlik om ’n plist in **`LaunchAgents/~$escape.plist` te zip** en die zip-lêer in **`~/Library`** te **plaas** , sodat dit by uitpak die plek vir volharding sou bereik.

Lees die [**oorspronklike verslag hier**](https://objective-see.org/blog/blog_0x4B.html).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zshenv"></span>Word-sandkasomseiling via Login Items en .zshenv

(Onthou dat Word sedert die eerste ontsnapping willekeurige lêers kan skryf waarvan die naam met `~$` begin.)

Die vorige tegniek het egter ’n beperking gehad: as die **`~/Library/LaunchAgents`** -lêergids reeds bestaan omdat ander sagteware dit geskep het, sou dit misluk. Daarom is ’n ander ketting met Login Items hiervoor ontdek.

’n Aanvaller kon **`.bash_profile`** en **`.zshenv`** met die loonvrag daarin skep, dit argiveer, en die ZIP na die **slagoffer se** tuisgids skryf as **`~/~$escape.zip`**.

Voeg dan die ZIP en **Terminal** as Login Items by. By die volgende aanmelding pak Archive Utility die dotlêers in die gebruiker se tuisgids uit, en Terminal se dop evalueer die toepaslike opstartlêer (`.bash_profile` vir die gedemonstreerde Bash-metode of `.zshenv` vir Zsh).<sup>[[3]](#references)</sup>

Lees die [**oorspronklike verslag hier**](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-env-variables"></span>Word-sandkasomseiling met Open en omgewingsveranderlikes

Sandkasprosesse kon steeds versoek dat toepassings via **`open`** begin word. Die toepassing wat begin is, het in sy eie sekuriteitskonteks geloop eerder as om Word se presiese sandkasprofiel te erf.<sup>[[4]](#references)</sup>

Die betrokke `open`-hulpmiddel het ’n **`--env`** -opsie gehad om omgewingsveranderlikes te verskaf. Die uitbuiting het `.zshenv` binne die sandkas geskep, `HOME` op daardie gids gestel en Terminal begin sodat Zsh dit kon evalueer. Die gerapporteerde ketting het ook die verkeerd gespelde private veranderlike `__OSINSTALL_ENVIROMENT` gestel; behou daardie presiese spelling wanneer jy die historiese PoC weergee.<sup>[[4]](#references)</sup>

Kyk na die [**oorspronklike verslag hier**](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/).<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-stdin"></span>Word-sandboksomseiling met Open en stdin

Die **`open`** -hulpprogram het ook die **`--stdin`** -parameter ondersteun (en ná die vorige omseiling was dit nie meer moontlik om `--env` te gebruik nie).

Hoewel Apple se Python-toepassing ’n scriptlêer in kwarantyn sou verwerp, kon die kwesbare werkvloei dieselfde script via standaardinvoer verskaf en so die lêergebaseerde kwarantynkontrole omseil:<sup>[[5]](#references)</sup>

1. Plaas ’n **`~$exploit.py`** -lêer met arbitrêre Python-opdragte.
2. Voer `open --stdin='~$exploit.py' -a Python` uit. Die Python-toepassing wat begin word, ontvang die geplaasde kode via standaardinvoer en, in die kwesbare weergawes, loop dit buite Word se sandboks omdat LaunchServices dit onder `launchd` skep.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Die sandboks ontsnap – Microsoft Office op macOS](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)
- [2] [Office-drama op macOS](https://objective-see.org/blog/blog_0x4B.html)
- [3] [Office365 macOS-sandboksontsnapping](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [4] [Tegniese ontleding van CVE-2021-30864](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)
- [5] [Onthulling van ’n kwesbaarheid waarmee ’n macOS-toepassingsandboks omseil kan word: ’n Diepgaande kyk na CVE-2022-26706 - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2022/07/13/uncovering-a-macos-app-sandbox-escape-vulnerability-a-deep-dive-into-cve-2022-26706/)

{{#include ../../../../../banners/hacktricks-training.md}}
