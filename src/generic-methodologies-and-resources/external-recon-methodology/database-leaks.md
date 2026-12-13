# <span class="translation-source-anchor" id="database-leaks"></span>Uvujaji wa hifadhidata

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Injini za Kutafuta Uvunjaji wa Data

Kwa ufikiaji wa API na tahadhari mahususi za huduma unapotafuta data za uvunjaji au sifa, angalia [orodha ya API za Upelelezi na Taarifa za Vitisho](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) - Tafuta IP na CIDR, na uliza kuhusu shughuli za vichanganuzi kwa kutumia lebo, CVE na metadata.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Tafuta data iliyowekwa wazi kwa kutumia majina ya watumiaji, anwani za barua pepe, anwani za IP na vigezo vingine; ufuatiliaji na API pia zinapatikana.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Angalia ikiwa anwani ya barua pepe inaonekana katika uvunjaji wa data au rekodi za machapisho yaliyowekwa mtandaoni zinazojulikana; arifa na API pia zinapatikana.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Tafuta rekodi za walaghai walioripotiwa kwa kutumia picha ya wasifu, barua pepe, jina la mtumiaji, nambari ya simu, anwani ya crypto au tovuti.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - Tafuta kwa kutumia vigezo kama anwani za barua pepe, vikoa, URL, IP na CIDR kwenye vyanzo vilivyoorodheshwa.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Angalia ikiwa barua pepe au kikoa cha biashara kina vitambulisho vilivyowekwa wazi, utambulisho ulioambukizwa na programu za wizi wa taarifa, na vidakuzi vya vipindi vilivyoibwa.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Tafuta hifadhidata zilizovuja kwa kutumia vikoa, majina, barua pepe, vitambulisho, simu, IP, URL au hash.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - Angalia ikiwa barua pepe au jina lako la mtumiaji limeathiriwa.
- [LeakCheck](https://leakcheck.io/) - Tafuta data ya barua pepe, jina la mtumiaji, simu, hash au kikoa iliyowekwa wazi na ufuatilie maingizo mapya.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Tafuta anwani za barua pepe za kampuni fulani.
- [Library of Leaks](https://search.libraryofleaks.org/) - Tafuta hati za umma, kampuni na watu, ikiwemo seti za data zilizovuja.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Tafuta vitambulisho vilivyovuja kwa kutumia barua pepe, kikoa au mfuatano ghafi na ufuatilie uvujaji mpya.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Tafuta kumbukumbu za programu za wizi wa taarifa kutoka kwenye vifaa vilivyoambukizwa na ufuatilie data mpya.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Tafuta katika uvunjaji wa data na ufuatilie kufichuliwa kwa vitambulisho.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Injini ya kutafuta uvunjaji wa hifadhidata inayoendeshwa na jumuiya.
- [Leaked.domains](https://leaked.domains/) - Tafuta vitambulisho vilivyovuja na rekodi zinazohusiana kwa kutumia kikoa, barua pepe, jina la mtumiaji, nenosiri, IP na vigezo vingine.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Fuatilia shughuli za wavuti ya giza, uvujaji wa vitambulisho, data za programu za wizi wa taarifa na kutajwa kwa chapa.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Jukwaa la kutafuta na kufuatilia machapisho yaliyomwagwa kutoka Pastebin.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - Angalia ikiwa anwani ya barua pepe, nambari ya simu, jina la mtumiaji au kikoa kinaonekana kwenye data za uvujaji wa programu za ukombozi, kumbukumbu za programu za wizi wa taarifa au uvunjaji wa data; API pia inapatikana.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - Tafuta machapisho kuhusu programu za ukombozi na uvunjaji wa data yaliyokusanywa kutoka kwenye tovuti za uvujaji, pamoja na chanzo na tarehe ya kugunduliwa kwa kila chapisho; API pia inapatikana.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Zana za kuorodhesha uvujaji wa data

- [Leaker](https://github.com/vflame6/leaker) - CLI ya kugundua uvujaji kwa njia tulivu, inayotafuta vyanzo vingi vya mtandaoni kwa kutumia barua pepe, jina la mtumiaji, kikoa, neno muhimu au nambari ya simu.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kutumia Kionyeshi cha GreyNoise](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Je, Nimevujishiwa Taarifa?](https://haveibeenpwned.com/)
- [4] [Hifadhidata ya Kimataifa ya Walaghai - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Angalia Kama Taarifa Zako Ziko Hatarini - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Injini ya Kutafuta Uvujaji wa Data - LeakCheck](https://leakcheck.io/)
- [9] [Maktaba ya Uvujaji](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Injini ya Kutafuta Uvujaji wa Data](https://leak-lookup.com/)
- [13] [Leaked.Domains - Utafutaji wa Jumla](https://leaked.domains/)
- [14] [WhiteIntel - Jukwaa la Ujasusi na Ufuatiliaji wa Wavuti Giza](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Je, Nimekomolewa kwa Ukombozi? API](https://haveibeenransom.com/howapi)
- [17] [Hati za API ya Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
