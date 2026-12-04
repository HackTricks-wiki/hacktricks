# <span class="translation-source-anchor" id="macos-office-sandbox-bypasses"></span>Mianya ya Sandbox ya Office kwenye macOS

{{#include ../../../../../banners/hacktricks-training.md}}

Yafuatayo ni **njia za kihistoria za kukwepa sandbox ya Microsoft Office for Mac**. Yanaonyesha makosa ya mipaka ya uaminifu yanayoweza kutumika tena, lakini usidhani kwamba matoleo ya Office/macOS ambayo yamewekewa viraka yako hatarini bila kuthibitisha tena toleo na sera husika.

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-launchagents"></span>Kukwepa sandbox ya Word kupitia LaunchAgents

Programu iliyoathiriwa ilitumia kanuni maalum ya sandbox kupitia `com.apple.security.temporary-exception.sbpl`. Iliruhusu faili za kawaida ambazo jina la msingi lilianza na `~$`: `(require-any (require-all (vnode-type REGULAR-FILE) (regex #"(^|/)~$[^/]+$")))`.<sup>[[1]](#references)</sup>

Kwa hiyo, ilikuwa rahisi kukwepa ulinzi kwa **kuandika `plist`** ya LaunchAgent katika `~/Library/LaunchAgents/~$escape.plist`.

Angalia [**ripoti ya awali hapa**](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zip"></span>Kukwepa sandbox ya Word kupitia Vipengee vya Kuingia na zip

Kumbuka kwamba tangu njia ya kwanza ya kukwepa ulinzi, Word inaweza kuandika faili holela zenye jina linaloanza na `~$`, ingawa baada ya kuwekwa kiraka kwa udhaifu uliotangulia haikuwezekana kuandika katika `/Library/Application Scripts` au `/Library/LaunchAgents`.

Sandbox iliyoathiriwa iliruhusu kuunda **Kipengee cha Kuingia**, kinachozinduliwa mtumiaji anapoingia. Njia iliyoonyeshwa ilihitaji programu iliyosainiwa na kuthibitishwa ipasavyo, na haikuruhusu hoja holela; kwa hiyo, kuongeza `bash` pamoja na hoja ya reverse shell hakukutosha.<sup>[[2]](#references)</sup>

Baada ya kukwepa sandbox kulikotajwa awali, Microsoft ilizima chaguo la kuandika faili katika `~/Library/LaunchAgents`. Hata hivyo, iligunduliwa kwamba ukiweka **faili ya zip kama Kipengee cha Kuingia** , `Archive Utility` ita**ifungua** tu katika eneo lake la sasa. Kwa hiyo, kwa kuwa kwa chaguo-msingi folda ya `LaunchAgents` ndani ya `~/Library` haikuwepo, iliwezekana **kubana plist katika `LaunchAgents/~$escape.plist`** na **kuweka** faili ya zip katika **`~/Library`** ili ilipotolewa ifike kwenye eneo lengwa la kudumisha ufikiaji.

Angalia [**ripoti ya awali hapa**](https://objective-see.org/blog/blog_0x4B.html).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zshenv"></span>Kukwepa sandbox ya Word kupitia Vipengee vya Kuingia na .zshenv

(Kumbuka kwamba tangu njia ya kwanza ya kukwepa ulinzi, Word inaweza kuandika faili holela zenye jina linaloanza na `~$`).

Hata hivyo, mbinu iliyotangulia ilikuwa na kizuizi: ikiwa folda ya **`~/Library/LaunchAgents`** ilikuwepo kwa sababu programu nyingine ilikuwa imeiunda, mbinu hiyo ingeshindwa. Kwa hiyo, iligunduliwa mlolongo tofauti wa Vipengee vya Kuingia kwa hali hii.

Mshambulizi angeweza kuunda **`.bash_profile`** na **`.zshenv`** zenye mzigo wa mashambulizi, na kuziweka kwenye jalada, kisha aandike faili ya ZIP kwenye folda ya nyumbani ya **mwathiriwa** kama **`~/~$escape.zip`**.

Kisha ongeza ZIP na **Terminal** kama Vipengee vya Kuingia. Mtumiaji atakapoingia tena, Archive Utility hutoa faili zilizofichwa kwenye folda ya nyumbani ya mtumiaji, na shell ya Terminal hutathmini faili inayofaa ya kuanzisha (`.bash_profile` kwa njia ya Bash iliyoonyeshwa au `.zshenv` kwa Zsh).<sup>[[3]](#references)</sup>

Angalia [**ripoti ya awali hapa**](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-env-variables"></span>Kukwepa Sandbox ya Word kwa kutumia Open na vigezo vya env

Michakato iliyo kwenye sandbox bado ingeweza kuomba uzinduzi wa programu kupitia **`open`**. Programu iliyozinduliwa iliendeshwa katika muktadha wake wa usalama badala ya kurithi wasifu halisi wa sandbox ya Word.<sup>[[4]](#references)</sup>

Huduma ya `open` iliyoathiriwa ilikuwa na chaguo la **`--env`** la kuweka vigezo vya mazingira. Unyonyaji wa udhaifu uliunda `.zshenv` ndani ya sandbox, ukaweka `HOME` kuwa folda hiyo, kisha ukazindua Terminal ili Zsh iitathmini. Msururu ulioripotiwa pia uliweka kigezo binafsi kilichoandikwa vibaya `__OSINSTALL_ENVIROMENT`; hifadhi tahajia hiyo hiyo unapozalisha tena PoC ya kihistoria.<sup>[[4]](#references)</sup>

Angalia [**ripoti ya awali hapa**](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/).<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-stdin"></span>Kukwepa Word Sandbox kwa Open na stdin

Huduma ya **`open`** pia iliauni kigezo cha **`--stdin`** (na baada ya kukwepa hapo awali, haikuwezekana tena kutumia `--env`).

Ingawa programu ya Python ya Apple ingekataa faili ya hati iliyo chini ya karantini, mtiririko wa kazi ulio hatarini ungeweza kupitisha hati hiyo hiyo kupitia ingizo sanifu, na hivyo kuepuka ukaguzi wa karantini unaotegemea faili:<sup>[[5]](#references)</sup>

1. Weka faili ya **`~$exploit.py`** yenye amri zozote za Python.
2. Endesha `open --stdin='~$exploit.py' -a Python`. Programu ya Python iliyozinduliwa hupokea msimbo uliowekwa kupitia ingizo sanifu na, katika matoleo yaliyo hatarini, huendeshwa nje ya sandbox ya Word kwa sababu LaunchServices huiunda chini ya `launchd`.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kutoroka kwenye Sandbox – Microsoft Office kwenye macOS](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)
- [2] [Drama ya Office kwenye macOS](https://objective-see.org/blog/blog_0x4B.html)
- [3] [Kutoroka kwenye Sandbox ya Office365 MacOS](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [4] [Uchambuzi wa Kiufundi wa CVE-2021-30864](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)
- [5] [Kugundua athari ya kiusalama ya kutoroka kwenye Sandbox ya programu ya macOS: Uchambuzi wa kina wa CVE-2022-26706 - Blogu ya Usalama ya Microsoft](https://www.microsoft.com/en-us/security/blog/2022/07/13/uncovering-a-macos-app-sandbox-escape-vulnerability-a-deep-dive-into-cve-2022-26706/)

{{#include ../../../../../banners/hacktricks-training.md}}
