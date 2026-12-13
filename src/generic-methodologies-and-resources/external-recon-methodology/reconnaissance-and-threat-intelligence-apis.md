# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>API za Upelelezi na Taarifa za Vitisho

{{#include ../../banners/hacktricks-training.md}}

Huduma hizi husaidia katika michakato ya upelelezi, tathmini ya sifa, ukiukaji wa data au uboreshaji wa taarifa. API, viwango vya matumizi, bei na matumizi yanayoruhusiwa hubadilika mara kwa mara; hakikisha unakagua nyaraka za sasa za mtoa huduma na idhini ya kazi kabla ya kutuma vitambulishi vya wateja au data nyeti. Kwa mfuatano wa ugunduzi wa vipengee, tazama [Mbinu ya Upelelezi wa Nje](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Mradi wa Honey Pot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Uliza ikiwa anwani ya IP imehusishwa na shughuli zinazotiliwa shaka au hasidi. Huenda ukahitaji akaunti au ufunguo wa API ili kupata ufikiaji.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Angalia ikiwa anwani ya IP, jina la mtumiaji au anwani ya barua pepe imehusishwa na usajili wa akaunti kiotomatiki au shughuli nyingine za roboti zilizoripotiwa.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Tafuta na uthibitishe anwani za barua pepe za kikazi na mifumo ya mawasiliano inayohusiana na vikoa. Angalia mpango wa sasa kuhusu vikomo vya maombi na matumizi yanayoruhusiwa.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Tafuta viashiria vya taarifa za vitisho na shughuli zinazohusishwa na anwani za IP na vikoa.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Boresha anwani ya barua pepe, kikoa au kampuni kwa kutumia data ya biashara/wasifu inayopatikana. Wigo wa data, ufikiaji na masharti ya faragha hutegemea bidhaa na mpango wa sasa.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Tambua teknolojia zinazoonekana kwenye tovuti na upate data ya kihistoria au ya uhusiano pale ambapo mpango uliochaguliwa unaruhusu.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Angalia ikiwa anwani ya IP inahusishwa na shughuli zinazotiliwa shaka au hasidi. Thibitisha mipango na vikomo vya sasa vya API.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Tafuta uainishaji wa FortiGuard na taarifa za vitisho kuhusu vikoa, URL au anwani za IP. Upatikanaji hutofautiana kulingana na huduma.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Angalia ikiwa anwani ya IP imeorodheshwa kwa shughuli za barua taka zilizoripotiwa.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Pata sifa ya kikoa kulingana na jumuiya ya huduma na ishara nyingine.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Pata taarifa za eneo la kijiografia, ASN, shirika na metadata nyingine zinazohusiana na anwani ya IP. Angalia mpango wa sasa ili kujua vikomo vya matumizi.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Jukwaa hili hutoa taarifa za DNS na miundombinu, kama vile marekebisho ya kihistoria, vikoa vinavyohusishwa na IP au seva za majina, na rekodi zinazohusiana. DNS ya kihistoria inaweza kufichua anwani ya awali ya chanzo, lakini haipitishi CDN kwa uhakika na lazima ithibitishwe.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Boresha anwani ya barua pepe, kikoa au jina la kampuni kwa kutumia sifa zinazopatikana za utambulisho na biashara. Shughulikia data binafsi kwa kuzingatia mahitaji ya idhini na faragha.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (uhamishaji wa zamani) <sup>[[14]](#references)</sup>

Uwezo wa RiskIQ wa PassiveTotal ulihamishiwa kwenye Microsoft Defender Threat Intelligence. Ufikiaji wa bidhaa, API na utendaji uliobaki umebadilika, kwa hivyo tumia nyaraka za sasa za Microsoft badala ya kutegemea dhana za zamani kuhusu PassiveTotal.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Tafuta vikoa, anwani za IP, anwani za barua pepe na data ya kihistoria au iliyovuja iliyoorodheshwa, kwa kuzingatia vidhibiti vya ufikiaji vya huduma.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[Mabadilishano ya IBM X-Force](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Tafuta anwani za IP na viashiria vingine ili kupata taarifa za kijasusi kuhusu vitisho na sifa za kuaminika.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Tafuta anwani au safu za IP ili kuona uchunguzi wa uchanganuzi wa intaneti na shughuli za kawaida za huduma. Angalia masharti ya sasa ya majaribio na ufikiaji wa jamii.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Pata taarifa za uchanganuzi wa intaneti na huduma kuhusu anwani ya IP, seva pangishi au hoja ya utafutaji. Ufikiaji wa API hutegemea mpango wa akaunti.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Tafuta hifadhidata za seva pangishi, vyeti, vikoa na huduma za intaneti; muundo na wigo wa data yake hutofautiana na wa Shodan.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Utafutaji wa ndoo za GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Tafuta kwa neno muhimu katika faharasa ya mtoa huduma ya vitu na ndoo za hifadhi ya wingu zilizoonekana hadharani.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Tafuta data za uvujaji zilizoorodheshwa kwa anwani za barua pepe, majina ya watumiaji, vikoa na rekodi zinazohusiana. Tumia tu kwa idhini na uepuke kufichua data ya uvujaji bila sababu.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Tafuta maudhui ya paste yaliyoorodheshwa ili kubaini kutokea kwa anwani ya barua pepe au neno jingine. Thibitisha kwamba huduma bado inapatikana kabla ya kuiunganisha.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Pata sifa ya uaminifu na viashiria vya hatari vya anwani ya barua pepe.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (ya kihistoria) <sup>[[24]](#references)</sup>

Kihistoria ilitangaza utafutaji wa data za barua pepe/nywila zilizovuja. Ichukulie huduma hii kama ushughulikiaji wa data wa wahusika wengine wenye hatari kubwa, na uthibitishe upatikanaji wake, uhalali wake na idhini kabla ya kuitumia.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (imekomeshwa) <sup>[[25]](#references)</sup>

Ilitoa data za uchanganuzi wa intaneti, udhihirisho wa mali na taarifa za vitisho kwa anwani za IP na mali zinazohusiana. Tovuti yake sasa inaelekeza kwenye notisi ya mpito ya Coalition na API inakataa maombi, kwa hivyo ichukulie kuwa haipatikani.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Je, Nimewahi Kuvamiwa](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Angalia ikiwa anwani ya barua pepe au kikoa kilichothibitishwa kinaonekana kwenye uvujaji wa data unaojulikana. Huduma tofauti ya Pwned Passwords hukagua heshi za nywila kwa kutumia kiambishi awali; **haifichui** nywila zilizo katika maandishi wazi.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Je, Nimenyang’anywa Data?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Angalia kama anwani ya barua pepe, nambari ya simu, jina la mtumiaji au kikoa kinaonekana katika data ya uvujaji wa programu hasidi za ukombozi, kumbukumbu za programu za wizi wa taarifa au ukiukaji wa data. API inahitaji tokeni ya kibinafsi inayokuja na mpango unaolipiwa, itumwe kama `Authorization: Bearer <token>`.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Tafuta machapisho kuhusu programu hasidi za ukombozi na ukiukaji wa data yaliyokusanywa kutoka tovuti za uvujaji, pamoja na chanzo na tarehe ya kugunduliwa kwa kila chapisho. Ufikiaji wa API unajumuishwa katika mpango wa Professional; tokeni huwekwa kwenye `Authorization: Bearer <token>` au kwenye kichwa cha `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Pata data za eneo la kijiografia la IP, kituo cha data, ASN, proksi/VPN na sehemu nyingine zinazohusiana za uboreshaji wa data. Viwango vya matumizi hutegemea mpango wa sasa.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Uboreshaji wa data unaolenga eneo la kijiografia la IP na OSINT, wenye sehemu fulani za data. Angalia masharti ya sasa kuhusu matumizi ya kibiashara.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Tafuta kikoa (msajili, tarehe za usajili na kuisha muda, seva za majina, IP ya seva pangishi na nchi) au anwani ya IP (vikoa vingine vinavyopangishwa humo), na uangalie ikiwa kikoa au IP iko kwenye orodha zake za bure za vilivyoathiriwa: vikoa vya ulaghai wa hadaa na programu hasidi zilizoelekezwa kwenye mashimo ya sinkhole, na anwani zilizoshambulia vihisishi vyake vya honeypot katika saa 48 zilizopita. Utafutaji wa wavuti na API ya kukagua vilivyoathiriwa havihitaji akaunti; ufikiaji wa API kwa utafutaji unahitaji mpango unaolipiwa.


[DNSDumpster](https://dnsdumpster.com/) hutoa matokeo ya upelelezi wa DNS.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) hutoa taarifa za tovuti, upangishaji na miundombinu ya intaneti.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) hutoa kiolesura cha mtandaoni cha kugundua vikoa vidogo.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mradi Honey Pot](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [API ya AlienVault OTX](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Mtandao wa Uaminifu](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Ujasusi wa Vitisho wa Microsoft Defender](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [Ubadilishanaji wa IBM X-Force](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Utafiti wa Cornell — Itifaki za Kukagua Sifa za Kuingia Zilizoathiriwa (inajumuisha GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [API ya Have I Been Pwned](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [Kipataji cha Vikoa Vidogo cha NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [Hati za API ya NetAPI](https://netapi.com/help/api/)
- [33] [Je, Nimetekwa Nyara? API](https://haveibeenransom.com/howapi)
- [34] [Hati za API ya Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
