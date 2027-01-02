# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Usalama wa macOS na Kupandisha Marupurupu

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Misingi ya macOS

Ikiwa huifahamu macOS, anza na misingi na marejeleo ya kukabiliana na matukio, kuchanganua programu hasidi na amri yaliyoorodheshwa hapa chini.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- **Faili na ruhusa** maalum za macOS:


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- **Watumiaji** wa kawaida wa macOS


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **Muundo** wa **kernel**


{{#ref}}
mac-os-architecture/
{{#endref}}

- **Huduma na itifaki za mtandao** za kawaida za macOS


{{#ref}}
macos-protocols.md
{{#endref}}

- **macOS ya chanzo huria:** [Apple Open Source](https://opensource.apple.com/) inaunganisha vipengele vya mfumo wa uendeshaji vilivyochapishwa kupitia [katalogi ya Matoleo](https://opensource.apple.com/releases/). Tumia viungo vya GitHub vya katalogi kutazama msimbo chanzo badala ya URL za zamani za `/source/...`.<sup>[[6]](#references)</sup>
  - Chagua lebo ya toleo la macOS katika [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) na ufuate moduli ndogo iliyobandikwa ya kipengele hicho ili kukagua msimbo chanzo uliochapishwa wa toleo hilo, badala ya kudhani kuwa tawi la `main` la kipengele hicho linalingana nalo.<sup>[[7]](#references)</sup>
  - Kwa vipengele mahususi kama vile [dyld](https://github.com/apple-oss-distributions/dyld), tumia **Lebo** kuchagua toleo na kupakua nakala yake ya **tar.gz** au **zip** (kwa mfano, [kumbukumbu ya msimbo chanzo ya dyld-852.2](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Tazama pia [usanifu wa kernel ya XNU](mac-os-architecture/).

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM ya macOS

Katika mazingira ya makampuni, mifumo ya macOS mara nyingi hudhibitiwa kwa kutumia usimamizi wa vifaa vya mkononi (MDM). Kwa mtazamo wa mshambuliaji, kwa hiyo ni muhimu kuelewa jinsi MDM inavyofanya kazi:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS - Kukagua, Kutatua Hitilafu na Kufanya Fuzzing


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Ulinzi wa Usalama wa macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Eneo la Mashambulizi

### <span class="translation-source-anchor" id="file-permissions"></span>Ruhusa za Faili

Ikiwa **mchakato unaoendeshwa kama root utaandika** faili inayoweza kudhibitiwa na mtumiaji, mtumiaji anaweza kutumia fursa hiyo **kupandisha marupurupu**.\
Hili linaweza kutokea katika hali zifuatazo:

- Faili inayotumika tayari iliundwa na mtumiaji (inamilikiwa na mtumiaji)
- Faili inayotumika inaweza kuandikwa na mtumiaji kwa sababu ya kikundi
- Faili inayotumika iko ndani ya saraka inayomilikiwa na mtumiaji (mtumiaji anaweza kuunda faili)
- Faili inayotumika iko ndani ya saraka inayomilikiwa na root, lakini mtumiaji ana ruhusa ya kuiandikia kupitia kikundi (mtumiaji anaweza kuunda faili)

Kuweza **kuunda faili** ambayo **itatumiwa na root** humwezesha mtumiaji **kunufaika na yaliyomo ndani yake** au hata kuunda **viungo vya mfano/viungo vigumu** vinavyoelekeza mahali pengine.

Kwa aina hii ya udhaifu, usisahau **kukagua visakinishi vya `.pkg` vilivyo hatarini**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Viendelezi vya Faili na Vishughulikiaji vya Programu vya Mipango ya URL

Programu zisizotarajiwa zilizosajiliwa kwa viendelezi vya faili au mifumo ya URL zinaweza kufichua maeneo yanayoweza kutumiwa kushambulia au fursa za kuteka nyara vidhibiti.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Kupandisha Haki za TCC / SIP katika macOS

Katika macOS, **programu na faili za mfumo zinaweza kuwa na ruhusa** za kufikia folda au mipangilio inayozifanya ziwe na haki zaidi kuliko nyingine.

Kwa hivyo, mshambuliaji anayetaka kufanikiwa kuhujumu kompyuta ya macOS atahitaji **kupandisha haki zake za TCC** (au hata **kukwepa SIP**, kulingana na mahitaji yake).

Haki hizi kwa kawaida hutolewa kupitia **entitlements** za kusaini msimbo au kupitia ufikiaji ulioidhinishwa na mtumiaji na kurekodiwa katika **hifadhidata za TCC**. Baadhi ya haki zinaweza pia kurithiwa kutoka kwa mchakato mzazi, kutegemea ulinzi na mnyororo wa utekelezaji.<sup>[[5]](#references)</sup>

Fuata viungo hivi ili kujifunza jinsi ya [**kupandisha haki za TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**kukwepa TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), na kuelewa jinsi [**SIP ilivyokwepwa**](macos-security-protections/macos-sip.md#sip-bypasses) hapo awali.

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Kupandisha Haki za Kawaida katika macOS

Kwa mtazamo wa timu nyekundu, kupandisha haki hadi root ni lengo jingine muhimu. Ukurasa unaofuata unaeleza mbinu za kawaida:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Uzingatiaji wa Viwango katika macOS

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Majibu ya Tukio la OS X: Uandishi wa Hati na Uchambuzi](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Sanaa ya Programu hasidi za Mac, Juz. 1 - Uchambuzi](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - Amri na zana za usalama za macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - Rasilimali za Usalama wa macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - Usalama wa ndani wa macOS: kujinasua kwenye sandbox na kukwepa TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple Open Source - Matoleo](https://opensource.apple.com/releases/)
- [7] [Apple Open Source - usambazaji wa macOS](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Chanzo Huria cha Apple - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [Hati za GitHub - Kupakua kumbukumbu za msimbo chanzo](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
