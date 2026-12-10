# <span class="translation-source-anchor" id="windows-artifacts"></span>Viunzi vya Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Viunzi vya Jumla vya Windows

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Arifa za Windows 10

Hifadhidata ya arifa ya kila mtumiaji iko chini ya `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (kwa mfano, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Matoleo ya awali ya Windows 10 yalitumia `appdb.dat`; Sasisho la Maadhimisho (1607) lilianzisha `wpndatabase.db`. Hifadhidata ya SQLite ina jedwali la `Notification` lenye mizigo ya arifa na sehemu za muda, ingawa muda wa kuhifadhi na data inayopatikana hutofautiana kulingana na toleo na sera ya usafishaji.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Ratiba ya Shughuli

Windows Timeline ni kipengele cha historia ya shughuli kinachoweza kuwa na rekodi za programu zinazotumika, hati na shughuli nyingine za mtumiaji; kiwango cha ufuatiliaji hutegemea programu na toleo la Windows.<sup>[[4]](#references)</sup>

Hifadhidata iko kwenye `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Inaweza kufunguliwa kwa SQLite au kuchanganuliwa kwa [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd), na matokeo yake yakakaguliwa kwa [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Picha za Windows Recall (Kompyuta za Copilot+)

Recall ni kipengele cha hiari kwenye kompyuta zinazotumika za Windows 11 Copilot+. Matoleo ya sasa husimba kwa njia fiche picha na faharasa yake kwa kutumia funguo zinazohusishwa na Windows Hello na mazingira salama ya VBS. Usichukulie nakala ya hifadhi iliyopatikana nje ya mtandao kuwa hifadhidata ya SQLite ya maandishi wazi; toleo la majaribio la 2024 na muundo uliotolewa zina sifa tofauti za ufikiaji.<sup>[[77]](#references)</sup>

Kwa **kipindi cha Recall kinachoendelea na kilichowezeshwa**, mchakato wa uwasilishaji `AIXHost.exe` wa mtumiaji huyo huyo ni njia tofauti ya ufikiaji. Dhana ya uthibitisho ya TotalRecall Reloaded huingiza DLL kwenye mchakato huo na kuita violesura vyake vya Recall COM. Utoaji wa historia yote bado unahitaji mtumiaji kuthibitisha utambulisho wake kwa Windows Hello; huu si usimbuaji fiche wa nje ya mtandao wala njia ya kukwepa Hello. Mtafiti aliandika kuhusu zana hiyo kwenye Windows 11 ARM64, kwa hiyo hakikisha inaoana na toleo lengwa kabla ya kuitumia.<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` hutumia `GetRecentCaptureThumbnail` kuomba picha kubwa ya kunasa ya hivi punde bila kutumia Hello. Baada ya idhini, `--wait` inaweza kutoa picha za skrini, maandishi ya OCR na metadata za kila picha iliyonaswa, ikiwemo muktadha wa programu na dirisha. Matokeo huandikwa kwenye saraka ya `extraction_*` yenye muhuri wa muda. Haya ni matokeo yanayotegemea toleo kutoka kwenye dhana ya uthibitisho, si hakikisho kwamba Recall imewezeshwa au kwamba kila skrini ilinakiliwa.<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Hali ya kipindi cha Notepad ya Windows 11 (maandishi ambayo hayajahifadhiwa)

Kwenye matoleo ya Windows 11 yaliyowezeshwa kurejesha vichupo/vipindi, Notepad iliyosakinishwa kama kifurushi huhifadhi hali ya kila mtumiaji chini ya `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` inaweza kuwa na maandishi kutoka kwenye kichupo ambacho hakijahifadhiwa au mabadiliko ambayo hayajahifadhiwa kwenye kichupo chenye faili, hata kama maandishi hayo hayapo kwenye faili iliyohifadhiwa. `WindowState` hubainisha mpangilio wa vichupo vilivyo wazi na kichupo kinachotumika. Hii hufanya faili za hali kuwa chanzo muhimu baada ya kupata ufikiaji, kwa ajili ya madokezo ya muda, hati na siri zilizobandikwa kimakosa; si sawa na [uchimbaji wa kumbukumbu ya Notepad](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text) wa zamani.<sup>[[79]](#references)</sup>

Nakili saraka nzima za **zote** `TabState` na `WindowState` kabla ya kufungua, kufunga au kuhariri Notepad: vitendo hivyo vinaweza kuhifadhi au kuondoa vipande vya uhariri ambavyo havijahifadhiwa.<sup>[[79]](#references)</sup> Kisha changanua nakala hizo nje ya mtandao kwa kutumia [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), ambayo huandika CSV ya vichupo/hali ya dirisha na, katika toleo lake lisilo la chini kabisa, taswira za vipande vya uhariri.<sup>[[80]](#references)</sup> Kagua maudhui ya vichupo yaliyorejeshwa na vipande vya uhariri: maandishi yaliyofutwa yanaweza kubaki katika vipande hivyo ingawa kichupo cha sasa kinaonekana kuwa hakina madhara.<sup>[[79]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Kagua **toleo la programu na mipangilio** ya Notepad kabla ya kufasiri kutokuwepo kwa data: uhifadhi wa hali ya kipindi unaweza kuzimwa.<sup>[[79]](#references)</sup> Katika vichupo vilivyopangiliwa kwa Markdown, maudhui ya sasa huhifadhiwa bila vipande vya awali vya uhariri ambavyo havijahifadhiwa vya kila mbonyezo wa kitufe, kwa hiyo haiwezekani kurejesha mabadiliko kwa kuyacheza tena.<sup>[[82]](#references)</sup> Utafiti wa Notepad 11.2508.38.0 pia uligundua kuwa vichupo vya faili zilizohifadhiwa havionyeshi tena sehemu za awali za `file_content`, hash na muda wa kuandika mara ya mwisho; usidhani kuwa kila toleo huhifadhi faili nzima iliyohifadhiwa.<sup>[[81]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (Mitiririko Mbadala ya Data)

Faili zilizopakuliwa kutoka nje ya eneo la uaminifu la ndani zinaweza kuwa na **mtiririko mbadala wa data wa `Zone.Identifier`**, ambao huhifadhi taarifa za eneo na unaweza kujumuisha metadata ya chanzo kama vile URL. Kuwepo kwake na sehemu zake hutegemea mtayarishaji na sera ya mfumo.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Nakala za Hifadhi za Faili**

### <span class="translation-source-anchor" id="recycle-bin"></span>Pipa la Recycle Bin

Katika Vista na matoleo ya baadaye, **Recycle Bin** hupatikana katika folda ya **`$Recycle.bin`** kwenye mzizi wa hifadhi (kwa mfano, `C:\$Recycle.bin`).\
Faili mbili mahususi huundwa faili inapofutwa katika folda hii:

- `$I{id}`: Taarifa za faili, ikiwa ni pamoja na muda wa kufutwa na njia ya awali
- `$R{id}`: Maudhui ya faili

![Nakala za Hifadhi za Faili - Recycle Bin: $R{id}: Maudhui ya faili](<../../../images/image (1029).png>)

Ukiwa na faili hizi, unaweza kutumia [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) kutoa njia ya awali na muda wa kufutwa (tumia toleo linalofaa kwa toleo lengwa la Windows).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Nakala za Hifadhi za Faili - Recycle Bin: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Nakala Fiche za Volumu

Huduma ya Nakala Fiche ya Volumu (VSS) inaweza kuunda nakala fiche za volumu za wakati mahususi faili zinapotumika; nakala fiche si mbadala wa picha ya uchunguzi wa kidijitali.<sup>[[8]](#references)</sup>

Metadata ya nakala kwa kawaida huhusishwa na `\System Volume Information` kwenye mzizi wa volumu, huku vitambulishi vikibadilika kulingana na mfumo:

![Recycle Bin - Nakala Fiche za Volumu: Nakala hizi za hifadhi kwa kawaida ziko katika System Volume Information kwenye mzizi wa mfumo wa faili, na jina lake linajumuisha UID zinazoonyeshwa katika...](<../../../images/image (94).png>)

Baada ya kupachika picha kwa kutumia kifaa kinachofaa cha kupachika picha za uchunguzi wa kidijitali, [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) inaweza kuorodhesha picha fiche za VSS zilizopo na kuvinjari au kunakili faili kutoka kwazo.<sup>[[9]](#references)</sup>

![Recycle Bin - Nakala Fiche za Volumu: Baada ya kupachika picha ya uchunguzi wa kidijitali kwa kutumia ArsenalImageMounter, zana ya ShadowCopyView inaweza kutumika kukagua nakala fiche na hata kutoa faili...](<../../../images/image (576).png>)

Usanidi wa mwandishi wa sajili wa VSS unajumuisha `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, ambayo inaweza kubainisha faili na funguo zisizojumuishwa kwenye hifadhi rudufu:<sup>[[10]](#references)[[11]](#references)</sup>

![Recycle Bin - Volume Shadow Copies: Ingizo la sajili HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore lina faili na funguo ambazo hazipaswi kuhifadhiwa kwenye nakala rudufu](<../../../images/image (254).png>)

Funguo ya `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` pia ina usanidi wa huduma ya VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Faili Zilizohifadhiwa Kiotomatiki za Office

Maeneo ya AutoRecover hutofautiana kulingana na programu ya Office, toleo na usanidi. Kwa Word, Microsoft inaandika `%APPDATA%\Microsoft\Word` kuwa eneo chaguomsingi; angalia mipangilio ya programu ili kupata njia inayotumika.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Vipengee vya Shell

Kipengee cha shell ni kipengee kilicho na maelezo kuhusu jinsi ya kufikia faili nyingine.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Nyaraka za Hivi Karibuni (LNK)

Windows kwa kawaida huunda njia za mkato za vipengee vya hivi karibuni mtumiaji anapofungua au kufikia kipengee kwa njia nyingine:

- Win7-Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

Kufikia folda kunaweza pia kuunda viungo vya folda hiyo na folda zake kuu zinazohusiana.

Faili hizi za viungo zinaweza kuwa na aina ya lengwa, nyakati za MAC za lengwa, maelezo ya ujazo na njia ya lengwa. Metadata hiyo inaweza kusaidia kutambua lengwa lililoondolewa, lakini kifaa hiki pekee si uthibitisho kwamba lengwa lilifunguliwa na mtumiaji fulani.<sup>[[13]](#references)[[14]](#references)</sup>

Mihuri ya muda ya mfumo wa faili ya LNK yenyewe na mihuri ya muda ya lengwa iliyopachikwa ndani yake ni vitu tofauti. Usitafsiri uundaji wa kiungo kuwa matumizi ya kwanza au urekebishaji wa kiungo kuwa matumizi ya mwisho bila vielelezo vingine vinavyothibitisha; umbizo hili huhifadhi mihuri ya muda ya lengwa kando na mihuri ya muda ya faili ya kiungo.<sup>[[13]](#references)[[14]](#references)</sup>

Kiungo kilichopo cha [**LinkParser**](http://4discovery.com/our-tools/) kimehifadhiwa kama chaguo la kihistoria, lakini nyaraka zake hazikupatikana wakati wa ukaguzi. Kwa kichanganuzi cha mstari wa amri chenye nyaraka, tumia [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Zana hizi kwa kawaida huonyesha seti mbili za mihuri ya muda:

- **Mihuri ya muda ya lengwa:**
  1. Tarehe ya kurekebishwa kwa faili
  2. Tarehe ya kufikiwa kwa faili
  3. Tarehe ya kuundwa kwa faili
- **Mihuri ya muda ya faili ya kiungo:**
  1. Tarehe ya kurekebishwa kwa kiungo
  2. Tarehe ya Ufikiaji wa Kiungo
  3. LinkCreationDate.

Seti ya kwanza inarejelea lengwa; seti ya pili inarejelea faili ya LNK yenyewe. Fasiri zote mbili kwa kutumia nyaraka za kichanganuzi na muktadha wa mfumo wa faili.<sup>[[14]](#references)[[15]](#references)</sup>

Unaweza kupata taarifa hiyo hiyo kwa kutumia zana ya CLI ya Windows: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

Katika hali hii, taarifa itahifadhiwa ndani ya faili ya CSV.

### <span class="translation-source-anchor" id="jumplists"></span>Orodha za Jump

Orodha za Jump ni orodha za vipengee vya hivi majuzi au vinavyohusiana na kazi maalum kwa kila programu, na zinaweza kuwa za kiotomatiki au maalum.<sup>[[13]](#references)</sup>

Orodha za Jump za kiotomatiki huhifadhiwa katika `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` na hutumia majina kama `{id}.automaticDestinations-ms`, ambapo ID hutambulisha programu.

Orodha za Jump maalum huhifadhiwa katika `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`; programu hudhibiti ni maingizo yapi ya kazi au vipengee inayounda.

Nyakati za kuundwa na kurekebishwa za mfumo wa faili huelezea faili ya Orodha ya Jump, si lazima ufikiaji wa kwanza na wa mwisho wa kila lengwa lililoorodheshwa. Linganisha maingizo yaliyotolewa na kichanganuzi na mihuri ya muda ya faili pamoja na vizalia vingine.<sup>[[13]](#references)</sup>

Unaweza kukagua Orodha za Jump ukitumia [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Hati za Hivi Karibuni (LNK) - Orodha za Jump: Unaweza kukagua orodha za jump ukitumia JumplistExplorer](<../../../images/image (168).png>)

(_Kumbuka kwamba mihuri ya muda inayotolewa na JumplistExplorer inahusiana na faili ya orodha ya jump yenyewe_)

### Shellbags

[**Fuata kiungo hiki ili kujifunza kuhusu shellbags.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Matumizi ya USB katika Windows

Matumizi ya USB wakati mwingine yanaweza kuthibitishwa kwa kulinganisha na vizalia vinavyoundwa faili zinapofikiwa kutoka kwenye midia inayoweza kutolewa, ikiwemo:

- Folda ya Hivi Karibuni ya Windows
- Folda ya Hivi Karibuni ya Microsoft Office
- Orodha za Jump

Zana kama [**USBDetective**](https://usbdetective.com) hulinganisha vizalia hivi na rekodi za vifaa vya USB, lakini upatikanaji wa vizalia hutegemea toleo la Windows na programu.<sup>[[18]](#references)</sup>

Katika majaribio yaliyoandikwa kwa mtiririko wa kazi wa MTP wa Windows XP na Windows 7, baadhi ya faili za LNK zilielekeza kwenye folda ya `WPDNSE` badala ya njia ya awali.<sup>[[16]](#references)</sup>

![Shellbags - Matumizi ya USB katika Windows: Kumbuka kwamba baadhi ya faili za LNK badala ya kuelekeza kwenye njia ya awali, huelekeza kwenye folda ya WPDNSE](<../../../images/image (218).png>)

Utafiti huo ulibaini nakala katika `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`; maudhui ya muda hayakudumu baada ya kuwasha upya katika majaribio yake, na GUID iliweza kuhusishwa na data ya shellbag. Chukulia hili kama tabia inayotegemea mfumo wa uendeshaji, kifaa na programu, wala si kanuni ya jumla.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Taarifa za Usajili

[Angalia ukurasa huu ili kujifunza](interesting-windows-registry-keys.md#usb-information) ni funguo zipi za usajili zilizo na taarifa za kuvutia kuhusu vifaa vilivyounganishwa kupitia USB.

### setupapi

Kwenye Vista na matoleo ya baadaye, kagua `C:\Windows\inf\setupapi.dev.log` ili kuona shughuli za usakinishaji wa vifaa. Vichwa vya sehemu vinajumuisha mihuri ya muda ya `Section start`; vinaandika mchakato wa usanidi na vinapaswa kulinganishwa na ushahidi mwingine wa muunganisho badala ya kuchukuliwa kuwa muda sahihi wa kifaa kuunganishwa kimwili.<sup>[[17]](#references)</sup>

![Maelezo ya Usajili - setupapi: Kagua faili C: Windows inf setupapi.dev.log ili kupata mihuri ya muda inayoonyesha muunganisho wa USB ulitokea lini (tafuta Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) inaweza kutumika kupata maelezo kuhusu vifaa vya USB ambavyo vimeunganishwa kwenye picha ya diski.<sup>[[18]](#references)</sup>

![setupapi - USB Detective: USBDetective inaweza kutumika kupata maelezo kuhusu vifaa vya USB ambavyo vimeunganishwa kwenye picha ya diski](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Usafishaji wa Plug and Play

Kazi iliyoratibiwa inayojulikana kama `Plug and Play Cleanup` huondoa matoleo ya zamani ya viendeshi. Ufafanuzi wa kazi ya Windows 10 uliorekodiwa na Adam Harrison pia hulenga viendeshi ambavyo havijatumika kwa siku 30; kwa hiyo ushahidi wa viendeshi vya vifaa vinavyoweza kuondolewa unaweza kufutwa. Thibitisha ufafanuzi wa kazi wa kompyuta husika na toleo la Windows kabla ya kujumlisha tabia hii.<sup>[[1]](#references)</sup>

Kazi hii iko kwenye njia ifuatayo: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Ufafanuzi wa XML wa kazi iliyoratibiwa ya Windows ya Plug and Play Cleanup](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Vipengele Muhimu na Mipangilio ya Kazi:**

- **pnpclean.dll**: DLL hii inawajibika kwa mchakato halisi wa usafishaji.
- **UseUnifiedSchedulingEngine**: Imewekwa kuwa `TRUE`, ikionyesha matumizi ya injini ya jumla ya kuratibu kazi.
- **Mipangilio ya Matengenezo**:
  - **Period ('P1M')**: Huelekeza Kipangaji Kazi kuanzisha kazi ya usafishaji kila mwezi wakati wa matengenezo ya kawaida ya Kiotomatiki.
  - **Deadline ('P2M')**: Huagiza Kipangaji Kazi, kazi ikishindwa kwa miezi miwili mfululizo, kutekeleza kazi hiyo wakati wa matengenezo ya dharura ya Kiotomatiki.

Mipangilio hii huratibu matengenezo ya kawaida na majaribio mengine baada ya kushindwa mfululizo; XML na tabia halisi hutegemea toleo.<sup>[[1]](#references)</sup>

**Kwa maelezo zaidi angalia:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>Barua pepe

Barua pepe zina **sehemu 2 za kuvutia: vichwa na maudhui** ya barua pepe. Katika **vichwa** unaweza kupata maelezo kama:

- **Nani** alituma barua pepe (anwani ya barua pepe, IP, seva za barua zilizopitisha barua pepe)
- **Lini** ilitumwa lini

Pia, vichwa vya `References` na `In-Reply-To` vinaweza kuwa na vitambulisho vya ujumbe vinavyotumiwa kuhusisha majibu na mazungumzo.<sup>[[76]](#references)</sup>

![Usafishaji wa Plug and Play - Barua pepe: Barua pepe ilitumwa lini](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Programu ya Windows Mail

Programu hii huhifadhi maudhui ya barua pepe katika faili saidizi za maandishi au HTML kwenye njia kama vile `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; mpangilio halisi wa folda na faili zenye nambari unaweza kutofautiana kulingana na kifaa kilichopatikana.<sup>[[75]](#references)</sup>

**Metadata** ya barua pepe na **anwani** zinaweza kupatikana ndani ya **hifadhidata ya ESE** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[75]](#references)</sup>

`store.vol` hutumia umbizo la Extensible Storage Engine (ESE). Fanyia kazi nakala na utumie kichanganuaji cha ESE kama vile [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); ikiwa zana inahitaji kiambishi tamati cha `.edb`, badilisha jina la nakala pekee, na uhakiki muundo wa jedwali kabla ya kutegemea jedwali la `Message`.<sup>[[19]](#references)[[75]](#references)</sup>

### Microsoft Outlook

Unapokagua sifa za Outlook MAPI, sifa za kawaida ni pamoja na:

- `PidTagClientSubmitTime`: muda wa UTC ambapo mteja alituma ujumbe.
- `PidTagConversationIndex`: nafasi ya ujumbe ikilinganishwa na mingine katika mazungumzo.
- `PidTagEntryId`: kitambulisho cha kipengee cha ujumbe.
- `PidTagMessageFlags`: alama za hali kama vile umetumwa, umesomwa, haujasomwa, au una viambatisho.
- `PidTagLastVerbExecuted`: operesheni ya mwisho iliyorekodiwa kwa ujumbe, kama vile kufungua, kujibu, au kusambaza.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Mahali faili za data za Outlook zinapohifadhiwa hutofautiana kulingana na toleo na aina ya akaunti. Microsoft imeandika maeneo haya ya kawaida ya faili za PST/OST:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Njia ya sajili `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` inaweza kubainisha wasifu wa Outlook na usanidi wa faili za data zinazohusiana nao.

Faili za PST zinaweza kuwa na ujumbe, anwani, data ya kalenda na vipengee vingine vya Outlook. Unaweza kukagua nakala kwa kutumia [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[67]](#references)</sup>

![Programu ya Windows Mail - Microsoft Outlook: Unaweza kufungua faili ya PST kwa kutumia zana ya Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Faili za OST za Microsoft Outlook

**Faili ya OST** ni akiba ya ndani kwa akaunti za Exchange au Microsoft 365; Hali ya Exchange Iliyohifadhiwa kwenye Akiba haitumiki kwa akaunti za POP au IMAP. Kipindi cha kutumia data nje ya mtandao kinaweza kusanidiwa na mara nyingi huwa miezi 12 kwa chaguomsingi, huku vikomo vya ukubwa wa PST/OST vikiwa mipangilio tofauti inayoweza kusanidiwa. Ili kutazama faili la OST, [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html) inaweza kutumika.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Kurejesha Viambatisho

Viambatisho vilivyopotea huenda vikaweza kurejeshwa kutoka:

- Kwa usanidi wa zamani wa Outlook/IE: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Kwa usanidi mpya zaidi wa Outlook/IE11: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Faili za Thunderbird MBOX

**Thunderbird** huhifadhi data ya wasifu katika `%APPDATA%\Thunderbird\Profiles`; folda za barua pepe kwa kawaida hutumia faili za mbox zisizo na kiendelezi katika saraka za `Mail` au `ImapMail` mahususi kwa akaunti.<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>Vijipicha vya Picha

- **Windows XP**: Muhtasari wa vijipicha kwa kawaida ulihifadhiwa katika faili za `thumbs.db` za kila folda.
- **Folda za mtandao**: Faili ya `thumbs.db` bado inaweza kuundwa kwa folda ya UNC ikiwa tabia husika ya vijipicha imewashwa; usidhani kwamba kila toleo au sera ya Windows huunda faili hiyo.
- **Windows Vista na matoleo mapya zaidi**: Akiba ya vijipicha ya mfumo huwekwa pamoja katika `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` ikiwa na faili kama **thumbcache_xxx.db**. [**Thumbsviewer**](https://thumbsviewer.github.io) inaweza kuchanganua faili za zamani za `Thumbs.db`, ilhali [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) inaweza kuchanganua hifadhidata za kisasa za akiba ya vijipicha.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Taarifa za Sajili ya Windows

Sajili ya Windows, ambayo huhifadhi data ya usanidi wa mfumo na mtumiaji, imo ndani ya faili za hive katika:

- `%WINDIR%\System32\Config` kwa hive za mashine zinazohifadhi vifungu mbalimbali vya `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` kwa hive ya mtumiaji ya `HKEY_CURRENT_USER`.
- Baadhi ya usakinishaji wa zamani wa Windows huwa na nakala katika `%WINDIR%\System32\Config\RegBack\`; Windows 10 toleo la 1803 na matoleo ya baadaye hayajazi saraka hii kiotomatiki isipokuwa chelezo za mara kwa mara ziwe zimewashwa.<sup>[[34]](#references)[[35]](#references)</sup>
- Data ya ganda na usajili wa madarasa kwa kila mtumiaji pia kwa kawaida huhifadhiwa katika `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` kwenye Windows za kisasa.<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Zana

Baadhi ya zana zinafaa kwa kuchanganua hive za sajili; thibitisha miundo ya hive na matoleo yanayotumika na kila zana kabla ya kutegemea matokeo:

- **Registry Editor**: Imejumuishwa kwenye Windows. Ni kiolesura cha picha kinachokuwezesha kuvinjari sajili ya Windows ya kipindi cha sasa.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Inakuruhusu kupakia faili ya sajili na kuvinjari yaliyomo kupitia kiolesura cha picha. Pia ina alamisho zinazoangazia funguo zenye taarifa za kuvutia.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): Pia ina kiolesura cha picha kinachokuwezesha kuvinjari sajili iliyopakiwa, na pia ina programu-jalizi zinazoangazia taarifa za kuvutia ndani ya sajili iliyopakiwa.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Programu nyingine ya kiolesura cha picha inayoweza kutoa taarifa kutoka kwenye hive ya sajili iliyopakiwa.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Kurejesha Kipengee Kilichofutwa

Seli za hive zilizofutwa zinaweza kubaki hadi nafasi yake itakapotumiwa tena, lakini urejeshaji hutegemea hali ya hive na kichanganuzi; zichukulie funguo zilizofutwa zilizorejeshwa kama ushahidi unaohitaji kuthibitishwa, wala si rekodi za uhakika.

### <span class="translation-source-anchor" id="last-write-time"></span>Muda wa Kuandikwa Mara ya Mwisho

Funguo za sajili zina muhuri wa muda wa kuandikwa mara ya mwisho; Windows huufichua kwa ufunguo au ingizo lolote kati ya thamani zake, kwa hivyo thamani si lazima iwe na muhuri wake huru wa muda wa kurekebishwa.<sup>[[69]](#references)</sup>

### SAM

Hive ya **SAM** ina data ya akaunti za watumiaji na vikundi vya ndani, ikijumuisha heshi za nywila zinazolindwa na nyenzo za ufunguo wa kuwashia mfumo.<sup>[[38]](#references)[[39]](#references)</sup>

Katika `SAM\Domains\Account\Users` unaweza kupata vitambulisho vya akaunti na baadhi ya sehemu za kuingia na sera. Kutoa heshi nje ya mtandao pia kunahitaji hive ya `SYSTEM` ili kurejesha nyenzo husika za ufunguo wa kuwashia.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Maingizo ya Kuvutia katika Sajili ya Windows


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Programu Zilizotekelezwa

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Michakato ya Msingi ya Windows

[Chapisho kuhusu michakato ya kawaida ya Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) limehifadhiwa kama usomaji wa ziada; thibitisha madai yoyote kuhusu tabia ya michakato kwa kutumia nyaraka za sasa za Windows na ushahidi wa ndani.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Programu za Hivi Karibuni za Windows

Katika matoleo ya Windows 10 yanayoionyesha, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` ina vifunguo vidogo vya kila programu vyenye sehemu kama muda wa matumizi ya mwisho na idadi ya uanzishaji; kifaa hiki cha ushahidi kiliondolewa katika matoleo ya baadaye, kwa hivyo thibitisha toleo lengwa.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Kidhibiti cha Shughuli za Chinichini)

Kwenye mifumo inayoonyesha Kidhibiti cha Shughuli za Chinichini, kagua `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` au njia mpya zaidi ya `...\bam\State\UserSettings\{SID}`. Thamani hupangwa kwa SID ya mtumiaji na zinaweza kuwa na njia za programu tekelezi zinazofuatiliwa pamoja na data ya utekelezaji inayofanana na FILETIME; kifaa hiki cha ushahidi hutegemea toleo na kinapaswa kuthibitishwa kwa ushahidi mwingine.<sup>[[63]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Uchoteshaji wa awali wa Windows

Prefetch huhifadhi akiba ya rasilimali na metadata ya uanzishaji ili programu zianze kwa haraka zaidi.

Faili za Prefetch huhifadhiwa kama faili za `.pf` katika `C:\Windows\Prefetch`; muundo, muda wa kuhifadhi na vikomo vya idadi ya faili hutofautiana kulingana na toleo la Windows. Microsoft inaeleza kwamba Windows 8 na matoleo ya baadaye huhifadhi nyakati nane za mwisho za utekelezaji na hadi faili 1024, kwa hivyo muhtasari wa zamani wa vikomo vilivyowekwa haupaswi kutumika kwa ujumla.<sup>[[13]](#references)</sup>

Jina la faili kwa kawaida hutumia `{program_name}-{hash}.pf`, ambapo heshi hutokana na muktadha wa utekelezaji kama vile njia na hoja; Windows 10 na matoleo ya baadaye yanaweza kubana faili. Kuwepo kwake ni ushahidi muhimu wa utekelezaji, lakini pekee yake hakuthibitishi kuwa mtumiaji aliitekeleza na kunapaswa kulinganishwa na vifaa vingine vya ushahidi.<sup>[[13]](#references)</sup>

Ili kukagua faili hizi unaweza kutumia [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), ambayo inaeleza uchanganuzi wa saraka, matokeo ya CSV/HTML na usaidizi wa kufungua faili za Prefetch za Windows 10 zinazotumika.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Kidhibiti cha Shughuli za Chinichini) - Windows Prefetch: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

**Superfetch/SysMain** hukamilisha Prefetch kwa kutumia mifumo ya matumizi ya awali ili kuboresha upakiaji. Kwenye mifumo inayozizalisha, faili zake za hifadhidata hupatikana kwa kawaida kama `C:\Windows\Prefetch\Ag*.db`; umbizo na upatikanaji wake hutegemea toleo.<sup>[[41]](#references)</sup>

Hifadhidata hizi zinaweza kuwa na majina ya programu, idadi ya matumizi, faili au majuzuu yaliyofikiwa, njia, na vipindi vya muda, lakini hazipaswi kuchukuliwa kama kumbukumbu sahihi ya utekelezaji.<sup>[[41]](#references)</sup>

Kiungo kilichopo cha [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) kimeachwa kama kichanganua kinachowezekana; kabla ya kukitumia, thibitisha upatikanaji wake wa sasa na matokeo kinachoauni kwa kurejelea nyaraka za zana.

### SRUM

**System Resource Usage Monitor** (SRUM) hurekodi matumizi ya rasilimali kwa programu na watumiaji. Ilianzishwa katika Windows 8 na huhifadhi data katika hifadhidata ya ESE `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Hutoa taarifa zifuatazo:

- AppID na njia
- Mtumiaji/SID inayohusishwa na rekodi
- Baiti zilizotumwa
- Baiti zilizopokelewa
- Kiolesura cha mtandao
- Muda wa muunganisho
- Muda wa mchakato

Mzunguko wa ukusanyaji na muda wa kuhifadhi hutegemea utekelezaji; usidhani kwamba kila rekodi inawakilisha kipindi halisi cha utekelezaji cha dakika 60.<sup>[[13]](#references)</sup>

Unaweza kutoa na kukagua data kwa kutumia [**srum_dump**](https://github.com/MarkBaggett/srum-dump), ukitumia chaguo zilizoelezwa katika toleo la sasa la zana.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### <span class="translation-source-anchor" id="appcompatcache-shimcache"></span>Akiba ya AppCompat (ShimCache)

**AppCompatCache**, inayojulikana pia kama **ShimCache**, ni sehemu ya miundombinu ya uoanifu wa programu za Windows na hurekodi metadata ya faili kwa ajili ya maamuzi ya uoanifu. Njia ya hive, umbizo la rekodi, uwezo wa kuhifadhi, na sehemu za data hutofautiana kulingana na toleo la Windows; katika Windows za kisasa, ShimCache pekee haiwezi kuthibitisha kwamba mtumiaji alitekeleza faili. Changanua hive husika ya `SYSTEM` kwa kutumia zana ya [**AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) na uthibitishe matokeo yake kwa kulinganisha na vielelezo vya utekelezaji.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): Ili kuchanganua taarifa zilizohifadhiwa, inapendekezwa kutumia zana ya AppCompatCacheParser](<../../../images/image (75).png>)

### <span class="translation-source-anchor" id="amcache"></span>Akiba ya Am

Faili ya **Amcache.hve** ni hive ya sajili inayoorodhesha programu na faili zilizobainika na Windows. Kwa kawaida hupatikana kwenye `C:\Windows\AppCompat\Programs\Amcache.hve`.

Inaweza kuwa na maingizo ya faili yanayohusishwa na yasiyohusishwa, njia, na thamani za SHA1, lakini uwepo wake ni ushahidi wa orodha ya mali na peke yake hauthibitishi kwamba mchakato ulitekelezwa.<sup>[[13]](#references)[[44]](#references)</sup>

Ili kutoa na kuchanganua **Amcache.hve**, tumia zana ya [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Amri hii huchanganua hive na kuandika matokeo ya CSV.<sup>[[44]](#references)</sup>

Kwa mfano:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Miongoni mwa faili za CSV zilizozalishwa, `Amcache_Unassociated file entries` inaweza kuwa muhimu unapochunguza faili zisizohusishwa na programu inayotambulika.<sup>[[44]](#references)</sup>

### RecentFileCache

Kwenye mifumo ya Windows 7, `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` inaweza kuwa na maelezo kuhusu programu-tendaji za hivi karibuni zilizotambuliwa; upatikanaji na maana hutegemea toleo.

Unaweza kutumia [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) kuchanganua faili hiyo.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Kazi zilizoratibiwa

Ushahidi wa kazi zilizoratibiwa unaweza kupatikana kwenye `C:\Windows\System32\Tasks` kwa kazi za kisasa na `C:\Windows\Tasks` pamoja na faili za `.job` kwa kazi za zamani; kagua umbizo la ufafanuzi wa kazi linalofaa kwa mfumo wa uendeshaji.<sup>[[73]](#references)[[74]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Huduma

Hifadhidata ya Service Control Manager iko chini ya `SYSTEM\CurrentControlSet\Services` (kwa hive ya SYSTEM iliyo nje ya mtandao, kagua ufunguo unaolingana wa seti ya udhibiti); ina usanidi wa huduma na viendeshi kama vile njia za faili zinazotekelezeka na aina za uanzishaji.<sup>[[72]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Duka la Windows**

Programu za Duka la Windows zilizosakinishwa zinaweza kuwakilishwa chini ya `\ProgramData\Microsoft\Windows\AppRepository\`, ikijumuisha hifadhidata ya **`StateRepository-Machine.srd`**. Muundo wa data na njia hutofautiana kulingana na toleo la Windows.<sup>[[71]](#references)</sup>

Hifadhidata inaweza kuwa na vitambulishi vya programu, nambari za vifurushi na majina ya kuonyesha. Mapengo katika vitambulishi si uthibitisho wa moja kwa moja kwamba programu iliondolewa; thibitisha kwa kulinganisha hali ya kifurushi na sajili.

Usajili wa vifurushi unaweza pia kuonekana chini ya `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. Microsoft huandika kuhusu ufunguo mdogo wa `Deprovisioned` unaotegemea toleo kwa programu zilizotolewa awali na kuondolewa; usidhani kuwa ufunguo mdogo wa `Deleted` upo katika kila toleo la mfumo.<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Matukio ya Windows

Kulingana na mtoa huduma, matukio ya Windows yanaweza kuwa na:

- Kilichotokea
- Muhuri wa muda wa `TimeCreated` ambao lazima utafsiriwe kwa kuzingatia muundo wa tukio na muktadha wa muda wa seva pangishi
- Watumiaji waliohusika
- Seva pangishi zilizohusika (jina la seva pangishi, IP)
- Vipengee vilivyofikiwa (faili, folda, printa au huduma).<sup>[[49]](#references)</sup>

Kabla ya Windows Vista, kumbukumbu za matukio kwa kawaida zilitumia umbizo la zamani la mfumo wa jozi chini ya `C:\Windows\System32\config`; Vista na matoleo ya baadaye hutumia umbizo la Windows Event Log, kwa kawaida chini ya `C:\Windows\System32\winevt\Logs`, huku faili za `.evtx` zikiwa na data ya matukio iliyowasilishwa katika XML.<sup>[[46]](#references)[[47]](#references)</sup>

Sajili ya SYSTEM huhifadhi usanidi wa chaneli chini ya **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, ikijumuisha njia ya faili iliyosanidiwa na mipangilio ya uhifadhi.<sup>[[47]](#references)</sup>

Zinaweza kutazamwa kwa kutumia Windows Event Viewer (**`eventvwr.msc`**) au zana kama vile [**Event Log Explorer**](https://eventlogxp.com) na [**Kichunguzi cha Evtx/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Kuelewa Uwekaji wa Kumbukumbu za Matukio ya Usalama wa Windows

Katika Vista na matoleo ya baadaye, chaneli ya Usalama huhifadhiwa kwa kawaida kwenye `C:\Windows\System32\winevt\Logs\Security.evtx`. Ukubwa wake wa juu na sera ya kuhifadhi zinaweza kusanidiwa; kwa uwekaji wa kumbukumbu wa mzunguko, rekodi za zamani zinaweza kufutwa faili inapofikia kikomo chake. Chaneli inaweza kurekodi matukio ya uthibitishaji, kuondoka, mapendeleo, sera za ukaguzi na ufikiaji wa vipengee wakati ukaguzi husika umewashwa.<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Vitambulisho Muhimu vya Matukio kwa Uthibitishaji wa Mtumiaji:

- **Kitambulisho cha Tukio 4624**: Kuingia kwa akaunti kulikofaulu.<sup>[[50]](#references)</sup>
- **Kitambulisho cha Tukio 4625**: Kuingia kwa akaunti kulikoshindikana.<sup>[[51]](#references)</sup>
- **Kitambulisho cha Tukio 4634**: Kipindi cha kuingia kilikatishwa.<sup>[[52]](#references)</sup>
- **Kitambulisho cha Tukio 4647**: Mtumiaji alianzisha kuondoka.<sup>[[53]](#references)</sup>
- **Kitambulisho cha Tukio 4672**: Mapendeleo maalum yalipewa kipindi kipya cha kuingia; hili ni jambo la kawaida kwa akaunti za mfumo na msimamizi, kwa hivyo si ushahidi wa shughuli hasidi lenyewe.<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Aina za kuingia zinazorekodiwa kwa kawaida katika 4624, 4625, 4634 na 4647:

- **Shirikishi (2)**: Kuingia shirikishi kwenye kompyuta ya karibu.
- **Mtandao (3)**: Ufikiaji wa rasilimali iliyoshirikiwa.
- **Kundi (4)**: Kuingia kwa mchakato wa kundi.
- **Huduma (5)**: Kuingia kwa huduma.
- **Kufungua (7)**: Kufungua kituo cha kazi.
- **NetworkCleartext (8)**: Kuingia kupitia mtandao kunakowasilisha vitambulisho kwa maandishi ya kawaida kwenye kifurushi cha uthibitishaji.
- **NewCredentials (9)**: Kuingia kunakotumia vitambulisho mbadala vilivyotolewa kwa miunganisho ya nje.
- **RemoteInteractive (10)**: Kuingia kwa Kompyuta ya Mbali au Huduma za Kituo.
- **CachedInteractive (11)**: Kuingia shirikishi kwa kutumia vitambulisho vya kikoa vilivyohifadhiwa kwenye akiba.
- **CachedRemoteInteractive (12)**: Kuingia kwa mbali shirikishi kwa kutumia taarifa zilizohifadhiwa kwenye akiba.
- **CachedUnlock (13)**: Kufungua kwa kutumia vitambulisho vilivyohifadhiwa kwenye akiba.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Misimbo ya Hali na Hali Ndogo kwa EventID 4625:

- **0xC0000064**: Hakuna mtumiaji wa aina hiyo.
- **0xC000006A**: Jina la mtumiaji ni sahihi lakini nenosiri si sahihi.
- **0xC0000234**: Akaunti imefungwa.
- **0xC0000072**: Akaunti imezimwa.
- **0xC000006F**: Kuingia nje ya saa zinazoruhusiwa.
- **0xC0000070**: Ukiukaji wa kizuizi cha kituo cha kazi.
- **0xC0000193**: Muda wa akaunti umeisha.
- **0xC0000071**: Muda wa nenosiri umeisha.
- **0xC0000133**: Tofauti ya saa kati ya mteja na seva ni kubwa mno.
- **0xC0000224**: Akaunti lazima ibadilishe nenosiri lake.
- **0xC0000225**: `STATUS_NOT_FOUND`; msimbo huu pekee hauonyeshi hitilafu ya mfumo wala shambulio.
- **0xC000015B**: Aina ya kuingia iliyoombwa haijakubaliwa kwa akaunti hii.<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Kitambulisho cha Tukio 4616:

- **Mabadiliko ya Saa**: Saa ya mfumo ilibadilishwa. Matukio mengi huakisi marekebisho ya kawaida ya huduma ya saa, kwa hiyo linganisha mhusika na chanzo cha saa kabla ya kuyachukulia kama hujuma.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Vitambulisho vya matukio 12, 13, 1074, 6005, 6006, 6008 na 6009:

- **Muktadha wa nishati na huduma**: Tukio la 12 hurekodi kuwashwa kwa mfumo endeshi, la 13 hurekodi kuzimwa kwake, la 1074 hurekodi kuzimwa au kuwashwa upya kulikopangwa, la 6008 huonyesha kuzimwa kusikotarajiwa, na la 6009 hurekodi toleo la Windows wakati wa kuwasha. Matukio ya 6005 na 6006 huonyesha kuwa huduma ya Rekodi ya Matukio ilianza na kusimama, mtawalia; yenyewe hayathibitishi kuwashwa na kuzimwa kwa mfumo endeshi.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Kitambulisho cha Tukio 1102:

- **Kufutwa kwa Rekodi**: Tukio la 1102 hurekodi kuwa rekodi ya ukaguzi wa Usalama ilifutwa; chunguza mhusika na matukio yanayohusiana badala ya kudhani nia kutokana na tukio hili pekee.<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>Vitambulisho vya matukio vya ufuatiliaji wa vifaa vya USB:

- **20001 / 20003**: Matukio ya usakinishaji wa kifaa ya `UserPnp`, yanayoweza kusaidia kubaini matumizi au usakinishaji wa kwanza.
- **10000 / 10100**: Matukio ya `DriverFrameworks-UserMode` yanayoweza kutokea pamoja na shughuli za kifaa.
- **Kitambulisho cha Tukio 112**: Shughuli ya `DeviceSetupManager/Admin` inayoweza kutoa mihuri ya muda inayohusiana na uingizaji wa kifaa.
- Mtoa huduma, chaneli na maana ya matukio hutofautiana kulingana na toleo la Windows; kagua jina la mtoa huduma na data ya tukio kabla ya kulipa maana.<sup>[[59]](#references)</sup>

Kwa mifano ya vitendo kuhusu aina za kuingia na nyenzo za kitambulisho zinazohusiana nazo, tazama [mwongozo wa kina wa Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[60]](#references)</sup>

Maelezo ya tukio, yakiwemo aina ya kuingia, hali, hali ndogo, anwani chanzo na sehemu za mchakato, hutoa muktadha wa Kitambulisho cha Tukio 4625; msimbo wa hali au muundo wa kushindwa unaojirudia ni kidokezo cha uchunguzi, si hitimisho.<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Kurejesha Matukio ya Windows

Kwa kuwa kumbukumbu za matukio mara nyingi huandikwa kwa mzunguko, rekodi zilizofutwa kwa kuandikwa upya na kinasa kumbukumbu huenda zisiweze kurejeshwa. Hifadhi nakala ya kiuchunguzi au nakala ya kazi kabla ya kuingiliana na mfumo unaotumika; tumia kichanganuzi au kichimbaji kilichothibitishwa, kama vile **Bulk_extractor** , baada tu ya kuthibitisha kuwa toleo la zana linaunga mkono data lengwa ya `.evtx`, na usichomoe mfumo unaotumika kwa madhumuni ya kujaribu tu kurejesha matukio.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Kutambua Mashambulizi ya Kawaida kupitia Matukio ya Windows

Kwa marejeleo ya vitambulisho vya matukio kwa matumizi ya vitendo, tazama kiungo kilichopo cha [Red Team Recipe](https://redteamrecipe.com/event-codes/) na uthibitishe mifano yake kwa kutumia nyaraka za mtoa huduma zilizo hapo juu.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Mashambulizi ya Kunyakua Nenosiri kwa Nguvu

Linganisha kushindwa kwa kuingia kwa Kitambulisho cha Tukio 4625 kunakojirudia na mafanikio ya baadaye ya 4624, aina ya kuingia, hali, chanzo na muktadha wa akaunti; mfuatano huo ni ishara ya kuchunguza, si uthibitisho wa shambulio.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Mabadiliko ya Muda

Kitambulisho cha Tukio 4616 hurekodi mabadiliko ya muda wa mfumo, yanayoweza kutatiza uchanganuzi wa mfuatano wa matukio; linganisha na ushahidi wa huduma ya muda na wa mashine.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Ufuatiliaji wa Vifaa vya USB

Vitambulisho vya matukio ya USB hutegemea mtoa huduma; linganisha `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100, na `DeviceSetupManager/Admin` 112 na mabaki ya SetupAPI na sajili.<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Matukio ya Nishati ya Mfumo

Tumia 12/13/1074/6008/6009 kwa muktadha wa kuwasha OS, kuzima, kuanzisha upya na kukatika kwa nishati kusikotarajiwa; 6005/6006 huashiria kuanza/kusimama kwa huduma ya Kumbukumbu ya Matukio.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Kufuta Kumbukumbu

Kitambulisho cha Tukio 1102 cha Usalama hurekodi kuwa kumbukumbu ya ukaguzi wa Usalama imefutwa; kinapaswa kulinganishwa na akaunti na mchakato uliohusika.<sup>[[62]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Usafishaji wa Windows Plug and Play](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Kuchunguza Michakato ya Kawaida ya Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Mtazamo wa Kiuchunguzi wa Kidijitali kuhusu Arifa za Windows 10](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Zana za kiuchunguzi za Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier na Mitiririko Mbadala ya Data](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Huduma ya Nakala Kivuli ya Kiasi](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Operesheni za kuhifadhi nakala na kurejesha sajili kupitia VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Vifunguo vya sajili vya kuhifadhi nakala na kurejesha](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Tatizo la utendaji wa Word kwenye eneo la AutoRecover](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Kitabu cha Mwongozo wa Kukabiliana na Matukio](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: Muundo wa Faili Binate ya Kiungo cha Shell](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [Uchunguzi wa USB MTP: Kutambua Mabaki ya Utoaji Data Nje](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Maingizo ya kumbukumbu ya usakinishaji wa kifaa cha SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID na Aina Zinazohusiana](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Tafuta na uhamishe faili za data za Outlook](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Washa Hali ya Exchange Iliyohifadhiwa Kwenye Akiba](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Ni sehemu ndogo tu ya vipengee inayosawazishwa](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Sanidi vikomo vya ukubwa wa faili za data za Outlook](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Wasifu - Mahali Thunderbird huhifadhi data ya mtumiaji](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Mipangilio ya akaunti za Thunderbird na saraka za mbox](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Kiolesura cha IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Kitazamaji cha Vijipicha](https://thumbsviewer.github.io)
- [33] [Kitazamaji cha Akiba ya Vijipicha](https://thumbcacheviewer.github.io)
- [34] [Hifadhi za Usajili](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Usajili wa mfumo haujahifadhiwa kwenye RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Urejeshaji wa Usajili wa Windows](https://www.mitec.cz/wrr.html)
- [38] [Hariri usajili ukiwa mbali](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Muhtasari wa kiufundi wa nywila](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Ushahidi wa Superfetch](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Muundo wa Faili ya Kumbukumbu ya Matukio](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Ufunguo wa usajili wa kumbukumbu ya matukio](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [Sifa ya tukio la TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [Tukio la 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [Tukio la 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [Tukio la 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [Tukio la 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [Tukio la 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF: Thamani za NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [Tukio 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [Tatua kuwasha upya kusikotarajiwa kwa kutumia kumbukumbu za matukio ya mfumo](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [Tatua kuzimwa kunakoendelea](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Uchunguzi wa kiforensiki wa kifaa cha hifadhi ya USB kwa Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [Aina bora za kuingia kwenye Windows](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [Kichunguzi cha Kumbukumbu ya Matukio](https://eventlogxp.com)
- [62] [Tukio 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [Kisimamizi cha shughuli za chinichini](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [Usajili - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [65] [Uchapishaji wa Haraka huacha kuchapisha viambatisho vya PDF katika Outlook ya Kompyuta](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [Faili za Usajili wa Windows](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Kitazamaji cha Kernel PST](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Kitazamaji cha Kernel OST](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [Zuia programu zilizoondolewa zisirudi wakati wa sasisho](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT: Matokeo ya Majaribio ya FTK na Kitazamaji cha Usajili](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [Hifadhidata ya Huduma Zilizosakinishwa](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [Majukumu](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [Majukumu Yaliyopangwa Hushindwa kwa Hitilafu ya Huduma ya Kipanga Majukumu Haipatikani](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [Kupitia hifadhidata ya Windows Mail](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322: Muundo wa Ujumbe wa Intaneti](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [Dhibiti Recall kwa wateja wa Windows](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall Iliyopakiwa Upya](https://github.com/xaitax/TotalRecall)
- [79] [Je, dirisha hilo la Notepad ya Windows ni tupu kweli?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [80] [Maktaba ya Jimbo la Notepad na WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [81] [Kuchunguza Mabaki ya Windows: Faili za Notepad](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [82] [Msaada wa Markdown katika Windows Notepad](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
