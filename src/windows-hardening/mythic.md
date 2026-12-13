# Mythic

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Mythic ni nini?

Mythic ni mfumo huria, wa moduli na shirikishi wa amri na udhibiti (C2) ulioundwa kwa ajili ya majaribio ya timu nyekundu. Unawawezesha waendeshaji kudhibiti na kusambaza mawakala (payloads) kwenye mifumo mbalimbali ya uendeshaji, ikiwemo Windows, Linux na macOS. Mythic hutoa kiolesura cha kivinjari kwa ajili ya kutoa kazi kwa waendeshaji wengi, kushughulikia faili, kudhibiti SOCKS/rpfwd na kutengeneza payloads.

Tofauti na mifumo ya monolithic, hazina ya Mythic yenyewe **haisambazi** aina za payload au profaili za C2. Kwa kawaida mawakala, wrappers na profaili za C2 husakinishwa kama vipengele vya nje na vinaweza kusasishwa kivyake bila kutegemea kiini cha Mythic.

### <span class="translation-source-anchor" id="installation"></span>Usakinishaji

Ili kusakinisha Mythic, fuata maagizo kwenye **[hazina rasmi ya Mythic](https://github.com/its-a-feature/Mythic)**. Njia ya kawaida ya kuanzisha kutoka kwenye saraka ya Mythic ni:

```bash
sudo make
sudo ./mythic-cli start
```

Ikiwa Mythic tayari inaendeshwa, kwa kawaida unaweza kuongeza wakala au profaili mpya kwa kutumia `./mythic-cli install github ...`, kisha uwashe upya Mythic au uanzishe tu kipengele kipya moja kwa moja.

### <span class="translation-source-anchor" id="agents"></span>Mawakala

Mythic hutumia mawakala wengi, ambao ni **payloads zinazotekeleza kazi kwenye mifumo iliyoathiriwa**. Kila wakala anaweza kurekebishwa kulingana na mahitaji mahususi na anaweza kuendeshwa kwenye mifumo tofauti ya uendeshaji.

Kwa chaguomsingi, hakuna mawakala waliosakinishwa kwenye Mythic. Mawakala huria wa jumuiya wanapatikana kwenye [**https://github.com/MythicAgents**](https://github.com/MythicAgents), na [**jedwali la vipengele vya jumuiya**](https://mythicmeta.github.io/overview/agent_matrix.html) linafaa kwa kuangalia haraka mifumo ya uendeshaji inayotumika, miundo ya payload, wrappers na profaili za C2.<sup>[[1]](#references)</sup>

Ili kusakinisha wakala kutoka kwenye shirika hilo, unaweza kutekeleza:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

Umbo la `sudo -E` linafaa unaposakinisha kutoka kwenye mazingira yasiyo ya root. Unaweza kuongeza mawakala wapya kwa kutumia amri iliyotangulia hata kama Mythic tayari inaendeshwa.

### <span class="translation-source-anchor" id="c2-profiles"></span>Profaili za C2

Profaili za C2 katika Mythic hufafanua **jinsi mawakala wanavyowasiliana na seva ya Mythic**. Hubainisha itifaki ya mawasiliano, mbinu za usimbaji fiche na mipangilio mingine. Unaweza kuunda na kudhibiti profaili za C2 kupitia kiolesura cha wavuti cha Mythic.

Kwa chaguomsingi Mythic husakinishwa bila profaili, hata hivyo, inawezekana kupakua baadhi ya profaili kutoka kwenye hazina [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles) kwa kutekeleza:

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Profaili za sasa zinazohusika na waendeshaji za kuzingatia:

- [`http`](https://github.com/MythicC2Profiles/http): trafiki ya msingi ya GET/POST isiyosawazishwa.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): trafiki ya HTTP inayoweza kubadilishwa zaidi, yenye vikoa vingi vya callback, mzunguko wa fail-over/round-robin, vichwa/vigezo maalum vya query na mabadiliko ya ujumbe (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) yanayowekwa kwenye cookies, vichwa, vigezo vya query au mwili wa ujumbe.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): uundaji wa muundo wa ujumbe wa HTTP unaoendeshwa na JSON/TOML wakati profaili tuli ya `http` inapotambulika kwa urahisi mno.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Maelezo ya sasa kuhusu mifumo ya majukwaa

- Sasa mawakala na profaili nyingi za umma husakinishwa kwa kutumia picha za kontena za mbali zilizoundwa mapema.
  Ukinakili sehemu kwa kutumia fork au kuibadilisha ndani ya kifaa chako, na Mythic ikaendelea kutumia
  tabia ya zamani, kagua maingizo ya `.env` yaliyotengenezwa kwa `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT`, na `*_USE_VOLUME`; kuwezesha
  `*_USE_BUILD_CONTEXT="true"` kwa kawaida ndiko kunakoifanya Mythic ijenge upya kutoka
  muktadha wa Docker wa ndani badala ya kutumia tena picha ya mbali kimyakimya.
- Hati za kivinjari ni mojawapo ya vipengele vyenye manufaa makubwa zaidi vya Mythic kwa
  waendeshaji: zinaweza kubadilisha matokeo ghafi ya amri kuwa majedwali, vitazamaji vya
  picha za skrini, viungo vya kupakua, viungo vya utafutaji na vitufe vinavyoanzisha
  majukumu ya ufuatiliaji moja kwa moja kutoka kwenye kiolesura. Matoleo ya sasa ya Mythic humruhusu kila mwendeshaji kuhifadhi
  hati zake mwenyewe, kuziwezesha au kuzizima kwa ujumla au kwa kila kazi, na kupata matokeo bora zaidi
  wakati mawakala wanaporejesha JSON yenye muundo badala ya maandishi ya kawaida. Hili ni muhimu hasa
  kwa utiririshaji wa kazi unaojirudia wa `ls`, `ps`, uchunguzi wa awali na kivinjari cha faili.<sup>[[4]](#references)[[6]](#references)</sup>
- Matoleo mapya zaidi ya Mythic pia yanaunga mkono ugawaji kazi shirikishi na mifumo ya Push C2
  inayopunguza hitaji la kupiga kura kwa `sleep 0` wakati wa shughuli zinazotumia sana
  PTY/SOCKS/rpfwd. Wakati wakala/profaili inapounga mkono kipengele hiki, kwa kawaida hutumia rasilimali chache
  kuliko kuipiga seva maombi ya mara kwa mara ili tu kuweka
  chaneli shirikishi katika hali ya kutumika.<sup>[[3]](#references)</sup>
- Wajenzi wa Mythic wa kipindi cha 3.4 wana ufahamu zaidi wa muktadha kuliko inavyoashiria
  maelezo ya zamani: vigezo vya ujenzi sasa vinaweza kuwekwa katika makundi au kufichwa kulingana na mfumo wa uendeshaji uliochaguliwa
  au chaguo nyingine za ujenzi; aina za mzigo zinaweza kutangaza kama zinaunga mkono
  profaili nyingi za C2 au matukio mengi ya C2 ileile katika ujenzi mmoja, na
  mkengeuko wa vigezo vya C2 humwezesha wakala kuficha sehemu ambazo kwa kweli
  hajatekeleza. Hili ni muhimu unapobadilishana kati ya `http`, `httpx`, `smb`,
  `tcp` na `websocket`, kwa sababu sasa sehemu salama/halali ya ujenzi si tena fomu tuli
  isiyobadilika.<sup>[[5]](#references)</sup>
- Ikiwa unaunda jozi maalum ya wakala/profaili na hutaki kutumia
  muundo wa ujumbe wa JSON wa Mythic au usimbaji fiche wake chaguomsingi kwenye waya, tumia
  `translation_container`: Mythic huondoa UUID, kisha hutuma blob iliyosimbwa kwa njia fiche na
  nyenzo muhimu za usimbaji fiche kwa mtafsiri kupitia gRPC, na kutarajia bytes za asili za wakala
  zirudishwe. Hii ndiyo njia safi ya kusaidia itifaki za mfumo jozi, uundaji maalum wa fremu au
  usimbaji fiche upande wa wakala bila kuandika upya seva nzima.
- Kumbuka kwamba miito ya kurudi iliyounganishwa/P2P haisafirishi kazi tu. Mtiririko wa Mythic wa
  `get_tasking` unaweza pia kubeba majibu pamoja na `delegates`, `socks`,
  `rpfwd` na data ya `interactive`. Kwa vitendo, miito moja ya kurudi ya kutoka inaweza kuhudumia
  miito ya ndani ya kurudi na chaneli za kuelekeza kupitia kifaa kingine katika mzunguko huohuo wa kupiga kura; ikiwa mawakala
  watoto wanafanya ukaguzi wao wa mara kwa mara, `get_delegate_tasks=false` huzuia
  mzazi kutumia kimakosa kazi zilizopangwa kwenye foleni ya mwito wa ndani wa kurudi.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Mizigo ya wrapper

Mizigo ya wrapper hukuwezesha kuhifadhi mantiki ileile ya wakala huku ukibadilisha uwakilishi wa faili unaowasilishwa au kuhifadhiwa.

- `service_wrapper`: hubadilisha mzigo mwingine kuwa faili tekelezi ya huduma ya Windows, jambo linalofaa pale njia ya utekelezaji inapohitaji faili halali ya huduma.
- `scarecrow_wrapper`: hufunga shellcode inayooana kwa kutumia kipakiaji cha ScareCrow ili kutoa matokeo yanayotegemea kipakiaji, kama vile EXE/DLL/CPL.

## <span class="translation-source-anchor" id="apollo-agent"></span>[Wakala wa Apollo](https://github.com/MythicAgents/Apollo)

Apollo ni wakala wa Windows ulioandikwa kwa C# kwa kutumia .NET Framework 4.0, ulioundwa kwa ajili ya kutumiwa katika mafunzo yanayotolewa na SpecterOps.<sup>[[2]](#references)</sup>

Isakinishe kwa kutumia:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Maelezo ya sasa ya build/profile

- Kwa sasa Apollo inaweza kutoa payload za `WinExe`, `Shellcode`, `Service` na `Source`.
- Profaili za Apollo zinazotumiwa sana ni `http`, `httpx`, `smb`, `tcp` na `websocket`.
- `httpx` kwa kawaida ndiyo chaguo linaloweza kubadilishwa zaidi unapohitaji kubadilisha vikoa, kutumia proksi, kuweka ujumbe maalum na kubadilisha ujumbe, badala ya kutumia profaili ya zamani ya `http` isiyobadilika.
- Apollo ni mojawapo ya mawakala wa jumuiya walio na vipengele vingi zaidi, na kwa sasa hutoa miunganisho ya upande wa Mythic kama vile hati za kivinjari, mwonekano wa kuvinjari faili/michakato, picha za skrini, kunasa vitufe, SOCKS, rpfwd, Push C2 na uelekezaji wa P2P.
- Apollo hutumia payload za kifuniko kama vile `service_wrapper` na `scarecrow_wrapper`.
- Apollo hutumia upakiaji wa amri kwa nguvu, hivyo unaweza kuweka payload ya awali ikiwa ndogo na kupakia amri za ziada au moduli za Forge baadaye, badala ya kukusanya kila uwezo wa baada ya kutumia vibaya mfumo kwenye muundo wa kwanza.
- Wakati wa kutengeneza matokeo ya shellcode, kijenzi cha sasa cha Apollo pia hutoa chaguo za umbizo la Donut (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) na tabia za kukwepa za Donut (`None`, `Abort on fail`, `Continue on fail`). Hii ni muhimu ikiwa lengo la mwisho ni kufunika upya shellcode kwa kutumia `service_wrapper`, `scarecrow_wrapper` au kipakiaji maalum.
- `register_file` na `register_assembly` ni mbinu za kuweka hatua kwa ajili ya `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` na `powerpick`. Katika miundo ya sasa ya Apollo, vipengee hivyo vilivyowekwa hatua huhifadhiwa kwenye kache ya upande wa mteja kama blobs za AES256 zilizolindwa na DPAPI.
- Matokeo ya `ls` na `ps` huunganishwa vizuri hasa na hati za kivinjari na kivinjari cha faili/michakato cha Mythic, jambo linaloharakisha kwa kiasi kikubwa uchunguzi wa awali wa waendeshaji katika shughuli za ushirikiano.
- Kazi za Apollo za kugawa mchakato na kuendesha hurithi mipangilio ya michakato ya kujitolea kutoka
  `spawnto_x86` / `spawnto_x64`, hurithi uteuzi wa mzazi kutoka `ppid`, na
  kisha hutumia mbinu ya kuingiza iliyochaguliwa kwa sasa. Kwa vitendo, hii inamaanisha
  marekebisho yako ya OPSEC kwa amri moja mara nyingi huathiri `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` na `spawn` kwa
  wakati mmoja.
- Mbinu za sasa za kuingiza za Apollo zilizoandikwa ni pamoja na `CreateRemoteThread`,
  `QueueUserAPC` (mtindo wa early-bird), na `NtCreateThreadEx` kupitia syscalls. Tumia
  `get_injection_techniques` kabla ya shughuli zenye kelele za baada ya kutumia vibaya mfumo, na
  `set_injection_technique` ikiwa unahitaji kubadilisha kutoka kwa mbinu inayokinzana na
  lengo au amri unayotaka kutekeleza.
- `blockdlls` huathiri tu michakato ya kujitolea inayoundwa kwa ajili ya kazi za
  baada ya kutumia vibaya mfumo. Ikiunganishwa na lengo la `spawnto_x64` lisilotia shaka sana kuliko
  `rundll32.exe` tupu la chaguomsingi, hii ni mojawapo ya mabadiliko rahisi zaidi ya upande wa Apollo ya kufanya
  kabla ya kuendesha kazi nyingi za assembly/PowerShell.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Mchakato wa kujenga wakala wa .NET unaozingatia utambuzi

Fork ya Apollo inayozingatia utambuzi inapaswa kuchukuliwa kuwa **tatizo la mfumo mzima wa ujenzi**, si hatua ya mwisho ya `obfuscate.exe`. Uchunguzi huu kifani unakamilisha [mbinu ya jumla ya kukwepa AV](av-bypass.md) na [zana za ukaguzi wa .NET](../reversing/reversing-tools-basic-methods/README.md): mabadiliko ya vitambulishi vya waya, metadata ya IL, ufungashaji wa vitegemezi, reflection, na kazi zilizokusanywa kwa nguvu huunda mpaka mmoja wa uoanifu.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>Ubadilishaji wa itifaki unaozingatia YARA

Kagua sheria za umma za faili/kumbukumbu kabla ya kubadilisha msimbo. Kwa mfano, sheria ya Elastic ya `Multi_Trojan_Mythic_4beb7e17` hulingana ikiwa angalau **7 kati ya 11** mifuatano ya Mythic ya JSON/kitendo ipo, ikiwemo `task_id`, `post_response`, `c2_profile`, `get_tasking` na `get_delegate_tasks`. Kubadilisha majina ya sehemu za kutosha kunaweza kushinda kizingiti hicho, lakini hizi ni thamani za itifaki, si alama za mapambo: wakala na utekelezaji unaolingana wa seva/profaili lazima zibadilishwe pamoja.<sup>[[7]](#references)[[8]](#references)</sup>

Hii huondoa seti moja tu ya vipengele tuli. Marudio ya mawasiliano ya kuingia, muundo wa ujumbe, mtiririko wa kazi/jibu na uundaji upya wa mifuatano wakati wa utekelezaji vinaweza kubaki viashiria vya kitabia au vya kumbukumbu; kwa hiyo, thibitisha kipengee kilichojengwa na mwitikio wa mawasiliano uliotekelezwa, badala ya kuchukulia uchanganuzi safi wa mifuatano kuwa mafanikio.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Unganisha kabla ya kutumia mabadiliko ya jumla

Kuingiza rasilimali kwa kutumia zana kama Costura huacha makusanyiko saidizi yakiwa rasilimali zilizobanwa. Kwa hivyo, kififishaji msimbo kinachokagua moduli ya nje pekee hukosa majina ya aina na metadata zake; kufifisha kila DLL kivyake kunaweza badala yake kutoa majina yasiyooana kwa mikataba ya makusanyiko mbalimbali. Unganisha matokeo ya ujenzi kwanza katika kiwango cha IL (kwa mfano, kwa kutumia [ILRepack](https://github.com/gluck/il-repack)), kisha tumia ramani moja ya kubadilisha majina kwenye moduli iliyotokana na muunganisho huo.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Hatua maalum ya uchakataji inaweza kutumia [dnlib](https://github.com/0xd4d/dnlib) kwa mabadiliko ya IL/metadata inayodhibitiwa na [AsmResolver](https://github.com/Washi1337/AsmResolver) kwa kuweka viraka vya PE/rasilimali baada ya kuandika. Katika uchunguzi kifani, maagizo yanayostahiki ya `ldstr` yalibadilishwa kuwa miito ya tokeni kamili ya nambari/decryptor inayotumia ufunguo mpya wa XOR unaobiringika wa baiti 16, huku alama na nafasi za majina zikipewa majina yanayofanana na mitindo ya biashara badala ya vitambulishi vifupi vinavyofuatana. Hatua nyingine ziliondoa sifa fulani za kikusanyaji/kisahihishaji hitilafu, kufuta marejeleo ya muunganishaji/upachikaji, kubadilisha majina ya rasilimali na kuweka viraka kwenye maelezo ya toleo. Badilisha upya mbegu za majina, msimbo usiotumika na nyenzo za usimbaji fiche kwa kila ujenzi unaojitegemea: kubadilisha maandishi yaliyosimbwa huondoa baiti thabiti, lakini decryptor thabiti au muundo wa mabadiliko unaotambulika wenyewe ni sahihi ya kutambulisha.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Sawazisha kazi zinazobadilika na sehemu ya malipo

Apollo inaweza kukusanya msimbo chanzo wa kazi kwenye seva, kutuma baiti za DLL na kuzipakia kwa kutumia `Assembly.Load()`. Baada ya aina za umma za wakala msingi kubadilishwa majina, kazi zinazofuata zilizokusanywa dhidi ya API asilia hazitatatuliwa tena. Chukulia ramani ya majina iliyohamishwa kama kifaa cha ABI kinachohusu sehemu mahususi ya malipo:<sup>[[8]](#references)</sup>

1. Fungamanisha ramani na muktadha wa aina na kitambulisho halisi cha sehemu ya malipo/ujenzi.
2. Kwa kila ujenzi wa kazi, pata ramani hiyo na uandike upya mti wa msimbo chanzo wa muda.
3. Andika upya marejeleo yaliyotatuliwa pekee ya nafasi za majina, aina, aina zilizopachikwa/jumla, sehemu na sifa, kisha kusanya dhidi ya makusanyo yaliyounganishwa yaliyofifishwa.
4. Kataa ramani zinazokosekana au zisizolingana kabla ya kuwasilisha kazi, na fanya jaribio la uanzishaji baada ya ukusanyaji.

Kubadilisha maandishi yote bila kuchambua muktadha si salama, kwa sababu kitambulishi kinaweza pia kupatikana kwenye mfuatano wa maandishi, tamko la kigezo cha ndani, ufikiaji wa mshiriki, aina ya mfumo au nafasi ya majina isiyohusiana. Ikiwa mwandikaji upya wa maandishi/regex ataendelea kutumika, linda miktadha hiyo waziwazi na ujaribu tena kila mara muundo wa ramani au hatua ya kubadilisha majina inapobadilika.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Fanya mikataba ya uakisi isitegemee nafasi ya majina

Msimbo wa ugunduzi unaokagua `t.FullName.StartsWith("Tasks.")` hufanya nafasi ya majina kuwa ya lazima na hushindwa baada ya kubadilisha nafasi za majina. Badala yake, gundua kwa kutumia uhusiano thabiti wa aina, huku ukihifadhi majina ya madarasa ya amri ikiwa utumaji bado unatumia `t.Name`:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Dumisha orodha iliyo wazi ya majina yanayoonekana kwa uakisi, sehemu za kisanishi, sehemu za kuanzia na API za makusanyo mbalimbali ambazo hazipaswi kubadilishwa majina. Hatimaye, chambua matokeo kwa ILSpy/dnSpy, kagua uwakilishi wa faili na wa kumbukumbu, na jaribu kila njia ya amri/kisakinishi kwenye maabara ya EDR; ujenzi unaoanza kwa mafanikio bado unaweza kuwa na kazi zilizoharibika kutokana na kubadilishwa majina, au tabia inayotambuliwa baada tu ya kutekelezwa.<sup>[[8]](#references)</sup>

Wakala huyu ana amri nyingi zinazomfanya afanane sana na Beacon ya Cobalt Strike, pamoja na nyongeza kadhaa. Miongoni mwazo, anasaidia:

### <span class="translation-source-anchor" id="common-actions"></span>Vitendo vya Kawaida

- `cat`: Huchapisha yaliyomo kwenye faili
- `cd`: Hubadilisha saraka ya sasa ya kufanya kazi
- `cp`: Nakili faili kutoka eneo moja hadi jingine
- `ls`: Orodhesha faili na saraka katika saraka ya sasa au njia iliyobainishwa
- `ifconfig`: Pata adapta na violesura vya mtandao
- `netstat`: Pata maelezo kuhusu miunganisho ya TCP na UDP
- `pwd`: Chapisha njia ya saraka ya sasa ya kazi
- `ps`: Orodhesha michakato inayoendelea kwenye mfumo lengwa (pamoja na maelezo ya ziada)
- `jobs`: Orodhesha kazi zote zinazoendelea zinazohusiana na kazi zinazoendeshwa kwa muda mrefu
- `download`: Pakua faili kutoka kwenye mfumo lengwa hadi kwenye mashine ya ndani
- `upload`: Pakia faili kutoka kwenye mashine ya ndani hadi kwenye mfumo lengwa
- `reg_query`: Tafuta funguo na thamani za sajili kwenye mfumo lengwa
- `reg_write_value`: Andika thamani mpya kwenye ufunguo maalum wa sajili
- `sleep`: Badilisha muda wa kusubiri wa wakala, unaobainisha mara ngapi huwasiliana na seva ya Mythic
- Na nyingine nyingi; tumia `help` kuona orodha kamili ya amri zinazopatikana.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Kuongeza mamlaka

- `getprivs`: Washa mamlaka mengi iwezekanavyo kwenye tokeni ya uzi wa sasa
- `getsystem`: Fungua kishikio cha winlogon na uinakili tokeni, hivyo kuongeza mamlaka hadi kiwango cha SYSTEM
- `make_token`: Unda kipindi kipya cha kuingia na kukitumia kwa wakala, ili kuwezesha kujifanya mtumiaji mwingine
- `steal_token`: Iba tokeni msingi kutoka kwa mchakato mwingine, ili wakala aweze kujifanya mtumiaji wa mchakato huo
- `pth`: Shambulio la Pass-the-Hash, linalomwezesha wakala kuthibitisha utambulisho kama mtumiaji kwa kutumia heshi yake ya NTLM bila kuhitaji nenosiri la maandishi wazi
- `mimikatz`: Tekeleza amri za Mimikatz ili kutoa vitambulisho, heshi na taarifa nyingine nyeti kutoka kwenye kumbukumbu au hifadhidata ya SAM
- `rev2self`: Rejesha tokeni ya wakala kwenye tokeni yake msingi, na hivyo kupunguza mamlaka hadi kiwango cha awali
- `ppid`: Badilisha mchakato mzazi wa kazi za baada ya unyonyaji kwa kubainisha kitambulisho kipya cha mchakato mzazi, ili kudhibiti vyema zaidi muktadha wa utekelezaji wa kazi
- `printspoofer`: Tekeleza amri za PrintSpoofer ili kukwepa hatua za usalama za print spooler, na hivyo kuwezesha kuongeza mamlaka au kutekeleza msimbo
- `dcsync`: Sawazisha funguo za Kerberos za mtumiaji kwenye mashine ya ndani, ili kuruhusu kuvunja nenosiri bila mtandao au kufanya mashambulizi zaidi
- `ticket_cache_add`: Ongeza tiketi ya Kerberos kwenye kipindi cha sasa cha kuingia au kipindi maalum, ili kuruhusu kutumia tena tiketi au kujifanya mtumiaji mwingine

### <span class="translation-source-anchor" id="process-execution"></span>Utekelezaji wa mchakato

- `assembly_inject`: Huruhusu kuingiza kipakiaji cha .NET assembly kwenye mchakato wa mbali
- `blockdlls`: Zuia DLL zisizosainiwa na Microsoft kupakiwa kwenye kazi za baada ya unyonyaji
- `execute_assembly`: Hutekeleza .NET assembly katika muktadha wa wakala
- `execute_coff`: Hutekeleza faili ya COFF kwenye kumbukumbu, na kuruhusu msimbo uliokusanywa kutekelezwa humo
- `execute_pe`: Hutekeleza programu inayoweza kutekelezwa isiyodhibitiwa (PE)
- `keylog_inject`: Huongeza programu ya kunasa mibofyo ya vitufe kwenye mchakato mwingine na kutuma mibofyo hiyo kwenye mwonekano wa kumbukumbu ya vitufe wa Mythic
- `screenshot` / `screenshot_inject`: Piga picha ya skrini ya eneo-kazi la sasa moja kwa moja au
  kwa kuingiza assembly ya kupiga picha ya skrini kwenye mchakato/kipindi lengwa
- `get_injection_techniques`: Onyesha mbinu zinazopatikana za kuingiza msimbo na ile iliyochaguliwa kwa sasa
- `inline_assembly`: Hutekeleza .NET assembly katika AppDomain ya muda, na kuruhusu msimbo kutekelezwa kwa muda bila kuathiri mchakato mkuu wa wakala
- `register_assembly`: Sajili .NET assembly kwa ajili ya utekelezaji wa baadaye
- `register_file`: Sajili faili kwenye akiba ya wakala kwa ajili ya baadaye ya `execute_*` au kazi za PowerShell
- `run`: Hutekeleza programu jozi kwenye mfumo lengwa, kwa kutumia PATH ya mfumo kutafuta programu hiyo
- `set_injection_technique`: Badilisha mbinu ya msingi ya kuingiza msimbo inayotumiwa na kazi za baada ya unyonyaji
- `shinject`: Huongeza shellcode kwenye mchakato wa mbali, na kuruhusu msimbo wowote kutekelezwa ndani ya kumbukumbu
- `inject`: Huongeza shellcode ya wakala kwenye mchakato wa mbali, na kuruhusu msimbo wa wakala kutekelezwa ndani ya kumbukumbu
- `spawn`: Huanzisha kipindi kipya cha wakala katika programu inayoweza kutekelezwa iliyobainishwa, na kuruhusu shellcode kutekelezwa katika mchakato mpya
- `spawnto_x64` na `spawnto_x86`: Badilisha programu jozi chaguomsingi inayotumiwa katika kazi za baada ya unyonyaji iwe njia iliyobainishwa badala ya kutumia `rundll32.exe` bila vigezo, jambo ambalo huvutia mno.

### Mythic Forge

Hii huruhusu **kupakia faili za COFF/BOF** kutoka Mythic Forge, hazina ya mizigo na zana zilizokusanywa awali zinazoweza kutekelezwa kwenye mfumo lengwa. Kwa amri zote zinazoweza kupakiwa, itawezekana kutekeleza shughuli za kawaida kwa kuziendesha kama BOF ndani ya mchakato wa sasa wa wakala (kwa kawaida kwa OPSEC bora kuliko kuanzisha mchakato tofauti).

Anza kuzisakinisha kwa:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Kisha, tumia `forge_collections` kuonyesha moduli za COFF/BOF kutoka Mythic Forge ili uweze kuzichagua na kuzipakia kwenye kumbukumbu ya wakala kwa ajili ya utekelezaji. Kwa chaguomsingi, mikusanyo 2 ifuatayo huongezwa kwenye Apollo:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Baada ya moduli kupakiwa, itaonekana kwenye orodha kama amri nyingine, kwa mfano `forge_bof_sa-whoami` au `forge_bof_sa-netuser`.

Kwa BOF, kumbuka kuwa Forge **hai** pitishi tu mfuatano mmoja wa hoja usiogawanywa
 kwa Apollo. Hupanga vigezo vya BOF katika umbizo la safu yenye aina za Mythic na kisha
 huvipeleka kwenye mtiririko wa `execute_coff` wa Apollo. Ikiwa BOF iliyopakiwa kupitia Forge itafanya kazi
 kwa namna isiyo ya kawaida, kagua aina za hoja za BOF zinazotarajiwa / sehemu ya kuingilia badala ya kuangalia tu
 mstari wa amri uliouandika. Pia kumbuka kuwa kipakiaji kipya zaidi cha BOF cha Apollo kilibadilisha
 ushughulikiaji wa hoja ikilinganishwa na matoleo ya zamani sana ya enzi ya 2.3.1, kwa hiyo BOF zilizopitwa na wakati au
 mikusanyo ya zamani inaweza kushindwa kwa sababu tu matarajio ya uwasilishaji wa data yalibadilika.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>Utekelezaji wa PowerShell na uandishi wa hati

- `powershell_import`: Huleta hati mpya ya PowerShell (.ps1) kwenye akiba ya wakala kwa ajili ya utekelezaji wa baadaye
- `powershell`: Hutekeleza amri ya PowerShell katika muktadha wa wakala, na kuruhusu uandishi wa hati na uotomatishaji wa hali ya juu
- `powerpick`: Hudunga mkusanyiko wa kipakiaji cha PowerShell kwenye mchakato wa kutupwa na kutekeleza amri ya PowerShell (bila kuweka kumbukumbu za PowerShell).
- `psinject`: Hutekeleza PowerShell katika mchakato uliobainishwa, na kuruhusu utekelezaji lengwa wa hati katika muktadha wa mchakato mwingine
- `shell`: Hutekeleza amri ya shell katika muktadha wa wakala, sawa na kuendesha amri katika cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Uhamishaji wa pembeni

- `jump_psexec`: Hutumia mbinu ya PsExec kuhamia pembeni hadi kwenye seva pangishi mpya kwa kunakili kwanza programu inayotekelezeka ya wakala wa Apollo (apollo.exe) na kisha kuitekeleza.
- `jump_wmi`: Hutumia mbinu ya WMI kuhamia pembeni hadi kwenye seva pangishi mpya kwa kunakili kwanza programu inayotekelezeka ya wakala wa Apollo (apollo.exe) na kisha kuitekeleza.
- `link` na `unlink`: Huunda na kukatisha viungo vya P2P (kwa mfano kupitia SMB/TCP) kati ya miito ya mrejesho.
- `wmiexecute`: Hutekeleza amri kwenye mfumo wa ndani au mfumo wa mbali uliobainishwa kwa kutumia WMI, kwa kutumia kitambulisho cha hiari kwa ajili ya kuiga utambulisho.
- `net_dclist`: Hurejesha orodha ya vidhibiti vya kikoa kwa kikoa kilichobainishwa, ambayo husaidia kutambua walengwa wanaoweza kufaa kwa uhamishaji wa pembeni.
- `net_localgroup`: Huorodhesha vikundi vya ndani kwenye kompyuta iliyobainishwa; hutumia kompyuta ya ndani kama chaguomsingi ikiwa hakuna kompyuta iliyobainishwa.
- `net_localgroup_member`: Hurejesha uanachama wa kikundi cha ndani kwa kikundi kilichobainishwa kwenye kompyuta ya ndani au ya mbali, na kuruhusu kuorodhesha watumiaji katika vikundi maalum.
- `net_shares`: Huorodhesha rasilimali zilizoshirikiwa za mbali na ufikikaji wake kwenye kompyuta iliyobainishwa, jambo linalosaidia kutambua walengwa wanaoweza kufaa kwa uhamishaji wa pembeni.
- `socks`: Huwasha proksi inayooana na SOCKS 5 kwenye mtandao lengwa, na kuruhusu kuelekeza trafiki kupitia seva pangishi iliyoathiriwa. Inaoana na zana kama proxychains.
- `rpfwd`: Huanza kusikiliza kwenye kituo kilichobainishwa kwenye seva pangishi lengwa na kuelekeza trafiki kupitia Mythic hadi kwenye IP na kituo cha mbali, na kuruhusu ufikiaji wa mbali wa huduma kwenye mtandao lengwa.
- `listpipes`: Huorodhesha mabomba yote yenye majina kwenye mfumo wa ndani, ambayo yanaweza kusaidia katika uhamishaji wa pembeni au upandishaji wa ruhusa kwa kuingiliana na mifumo ya IPC.

Kwa primitives za kiwango cha chini za utekelezaji wa WMI zinazotumiwa na `jump_wmi` au `wmiexecute`, angalia [WmiExec](lateral-movement/wmiexec.md). Kwa mifumo mipana zaidi ya pivoting, angalia [Tunneling and Port Forwarding](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Amri Mbalimbali
- `help`: Huonyesha maelezo ya kina kuhusu amri mahususi au maelezo ya jumla kuhusu amri zote zinazopatikana kwenye wakala.
- `clear`: Huweka alama ya 'cleared' kwenye kazi ili mawakala wasiweze kuzichukua. Unaweza kubainisha `all` ili kufuta kazi zote au `task Num` ili kufuta kazi mahususi.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Wakala wa Poseidon](https://github.com/MythicAgents/poseidon)

Poseidon ni wakala wa Golang unaokusanywa kuwa vitekelezi vya **Linux na macOS** .

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Maelezo ya sasa ya build/profile

- Build za sasa za Poseidon hulenga Linux na macOS kwenye `x86_64` na `arm64`.
- Miundo ya matokeo inayotumika inajumuisha vitekelezi asilia pamoja na matokeo ya mtindo wa maktaba zilizoshirikiwa kama vile `dylib` na `so`.
- Poseidon inatumia `http`, `websocket`, `tcp`, na `dynamichttp`, na builders za sasa hutoa mipangilio ya egress nyingi kama vile `egress_order` na viwango vya failover.
- Metadata ya sasa ya uwezo wa Poseidon pia hutangaza hati za kivinjari, muunganisho wa kivinjari wa faili/mchakato, uendeshaji wa kazi shirikishi, kurekodi vitufe, picha za skrini, Push C2, SOCKS, rpfwd, na P2P, hivyo inaweza kutumika kama nodi halisi ya pivot ya Linux/macOS badala ya kuwa shell rahisi ya mbali tu.
- Chaguo za wakati wa build kama vile `proxy_bypass` na `garble` zinafaa kuchunguzwa unapohitaji tabia safi zaidi ya mtandao au ufichaji wa ziada wa binary ya Go.
- `pty` ni mojawapo ya amri mpya zenye manufaa zaidi kwa urahisi wa matumizi katika shughuli za Linux/macOS
  kwa sababu hufungua PTY shirikishi na inaweza kufichua mlango upande wa Mythic
  kwa mwingiliano kamili zaidi wa terminal bila kutumia njia ya zamani ya `sleep 0`
  + kuzunguka tatizo la SOCKS.
- Nyaraka za sasa za Poseidon zinavutia hasa kwa mbinu za macOS
  : `jxa` hutekeleza JavaScript for Automation kwenye kumbukumbu,
  `screencapture` hunasa eneo-kazi la mtumiaji aliyeingia, `clipboard_monitor` hutiririshamabadiliko ya pasteboard, `execute_library` hupakia dylib ya ndani na kuita
  kitendaji kutoka humo, na `libinject` hulazimisha mchakato wa mbali kupakia dylib iliyo kwenye diski
  .
- Kwa kazi zinazodumu kwa muda mrefu, kumbuka kwamba Poseidon hutekeleza shughuli za baada ya unyonyaji
  katika goroutines/threads zinazoshirikiana badala ya zile zinazoweza kusitishwa kwa lazima. Pia
  nyaraka zinabainisha wazi kwamba kwa sasa hakuna ufichaji wa wakala uliojengewa ndani
  , kwa hiyo mbinu za kiwango cha build/profile zina umuhimu zaidi kuliko kwa implant za kibiashara zilizofichwa sana
  .

Kwa mbinu za macOS zinazohusu shughuli zinazoendeshwa na Mythic, matumizi mabaya ya JAMF, au mawazo ya MDM-kama-C2, angalia [Red Teaming ya macOS](../macos-hardening/macos-red-teaming/README.md).

Inapotumiwa kwenye Linux au macOS, ina baadhi ya amri zinazovutia:

### <span class="translation-source-anchor" id="common-actions-1"></span>Vitendo vya Kawaida

- `cat`: Huchapisha yaliyomo kwenye faili
- `cd`: Hubadilisha saraka ya sasa ya kufanya kazi
- `chmod`: Hubadilisha ruhusa za faili
- `config`: Tazama usanidi wa sasa na maelezo ya mwenyeji
- `cp`: Nakili faili kutoka eneo moja hadi jingine
- `curl`: Tuma ombi moja la wavuti ukitumia vichwa na mbinu za hiari
- `upload`: Pakia faili kwenye lengwa
- `download`: Pakua faili kutoka kwenye mfumo lengwa hadi kwenye mashine ya ndani
- Na mengi zaidi

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Tafuta Taarifa Nyeti

- `triagedirectory`: Tafuta faili za kuvutia ndani ya saraka kwenye mwenyeji, kama vile faili nyeti au vitambulisho.
- `getenv`: Pata vigeu vyote vya mazingira vya sasa.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>Mbinu mahususi za macOS

- `jxa`: Tekeleza JavaScript for Automation kwenye kumbukumbu kupitia `OSAScript`, ambayo ni
  muhimu kwa shughuli za baada ya unyonyaji za macOS asilia bila kuweka faili za
  hati tofauti.
- `clipboard_monitor`: Kagua ubao wa kunakili mara kwa mara na uripoti mabadiliko kwa Mythic,
  jambo linalofaa kwa shughuli za kuiba vitambulisho/tokeni zinazotegemea kunakili na kubandika.
- `screencapture`: Piga picha ya eneo-kazi la mtumiaji kwenye macOS.
- `execute_library`: Pakia dylib kutoka kwenye diski na uite kitendakazi mahususi kilichohamishwa.
- `libinject`: Ingiza kipande cha shellcode kinacholazimisha mchakato mwingine wa macOS kupakia dylib kutoka kwenye diski.
- `persist_launchd`: Unda udumishaji wa LaunchAgent / LaunchDaemon moja kwa moja kutoka kwa wakala.

### <span class="translation-source-anchor" id="move-laterally"></span>Hamia upande mwingine

- `ssh`: Unganisha kwa SSH kwenye mwenyeji ukitumia vitambulisho vilivyoteuliwa na ufungue PTY bila kuanzisha ssh.
- `sshauth`: Unganisha kwa SSH kwenye mwenyeji/wenyeji maalum ukitumia vitambulisho vilivyoteuliwa. Unaweza pia kutumia hii kutekeleza amri mahususi kwenye wenyeji wa mbali kupitia SSH au kunakili faili kwa SCP.
- `link_tcp`: Unganisha na wakala mwingine kupitia TCP, ili kuruhusu mawasiliano ya moja kwa moja kati ya mawakala.
- `link_webshell`: Unganisha na wakala ukitumia wasifu wa P2P wa webshell, ili kuruhusu ufikiaji wa mbali wa kiolesura cha wavuti cha wakala.
- `rpfwd`: Anzisha au simamisha usambazaji wa mlango wa kurudi nyuma, ili kuruhusu ufikiaji wa mbali wa huduma kwenye mtandao lengwa.
- `socks`: Anzisha au simamisha seva mbadala ya SOCKS5 kwenye mtandao lengwa, ili kuruhusu kuelekeza trafiki kupitia mwenyeji aliyeathiriwa. Inaoana na zana kama proxychains.
- `portscan`: Changanua mwenyeji/wenyeji ili kupata milango iliyo wazi; ni muhimu kwa kutambua walengwa wanaoweza kufaa kwa uhamaji wa pembeni au mashambulizi zaidi.

### <span class="translation-source-anchor" id="process-execution-1"></span>Utekelezaji wa mchakato

- `shell`: Tekeleza amri moja ya shell kupitia /bin/sh, ili kuruhusu utekelezaji wa amri moja kwa moja kwenye mfumo lengwa.
- `run`: Tekeleza amri kutoka kwenye diski pamoja na hoja zake, ili kuruhusu utekelezaji wa faili za programu au hati kwenye mfumo lengwa.
- `pty`: Fungua PTY shirikishi, ili kuruhusu mwingiliano wa moja kwa moja na shell kwenye mfumo lengwa.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: uelekezaji wa kazi unaosimamiwa kupitia Mythic

[Sage](https://github.com/MythicAgents/sage) ni kontena la gumzo la Mythic, si implant wala zana ya kupata ufikiaji wa awali. Inahitaji Mythic v4.0.15 au toleo jipya zaidi, pamoja na vitambulisho vya mtoa huduma wa modeli au endpoint inayooana na OpenAI. Vitendo kwenye lengwa pia vinahitaji callback hai ya payload. Sakinisha Sage kutoka kwenye saraka ya Mythic, unda chaneli ya gumzo yenye modeli ya `Sage`, na usanidi modeli na vitambulisho vyake. Anza katika hali ya `conversation` ya kusoma pekee; badili hadi `supervised` tu ukiwa tayari kuidhinisha uelekezaji wa kazi.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

Kwa operesheni ya AD iliyoidhinishwa na inayoongozwa na lengo, tumia mtiririko huu wa kazi:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Thibitisha kuwa callback iliyokusudiwa iko hai. Unganisha BloodHound ikiwa Sage inahitaji kuulizia [njia za mashambulizi](active-directory-methodology/bloodhound.md); gumzo linalosimamiwa linaweza kuendeshwa bila hiyo. Uwezo wa `collect-graph` hukusanya data ya saraka kupitia callback na kuiingiza katika BloodHound, lakini ukusanyaji wa kiotomatiki unahitaji wasifu wa payload unaotumika. Wasifu uliorekodiwa ni Apollo na Merlin; ni Apollo pekee ambao umehitimu kutumika moja kwa moja.
2. Weka chaneli kwenye hali ya `supervised` na utumie `/goal <scoped objective>` ili kuhifadhi lengo katika maombi mbalimbali. Kwa kazi ya moja kwa moja, kagua callback, amri na hoja zake kwenye kadi ya idhini ya Mythic. Kadi ya uwezo inaweza kuidhinisha kazi kadhaa za msingi za Mythic, kwa hiyo kagua wigo wake kabla ya kukubali. Kukataa huruka kitendo hicho; Kujibu hutoa mwongozo kwa pendekezo jipya.
3. Kagua `/state` baada ya kila hatua. Sage hurekodi uwezo kuwa umetimizwa tu pale kihakiki kinapoweza kuuunganisha na matokeo ya kazi za Mythic, faili, vitambulisho au rekodi za callback, au data ya BloodHound iliyokusanywa na payload. Safu iliyo katika hali ya kusubiri haitimizi sharti la awali la uwezo wa baadaye. Ikiwa kazi iliyoidhinishwa itafikia muda wake wa kusubiri bila matokeo yaliyothibitishwa, kagua kitambulisho cha kazi yake ya Mythic kabla ya kuidhinisha jaribio jingine; matokeo bado hayajulikani.

Sage hugundua mawakala waliosakinishwa na miundo ya taratibu zao za amri kutoka Mythic badala ya kuhitaji payload maalum isiyobadilika kwa kazi za moja kwa moja. Hukagua amri iliyopendekezwa dhidi ya amri zilizopakiwa na callback na muundo wa vigezo vyake. Uwezo wa kiotomatiki bado hutegemea adapta mahususi za payload; kugundua amri hakuthibitishi kuwa kila uwezo unafanya kazi na wakala huyo.<sup>[[9]](#references)[[10]](#references)</sup> Mabadiliko ya muundo au uhusishaji wa faili iliyosajiliwa husimamisha kazi ya moja kwa moja ili ipate idhini mpya. Tokeni ya channel pia inahitaji scope inayolingana ya Mythic (`task.write` kwa ajili ya kutuma kazi, kwa mfano), la sivyo zana hiyo iliyolindwa huzimwa.<sup>[[9]](#references)[[11]](#references)</sup>

Safu ya uwezo ya Sage huchagua vitendo kulingana na hali iliyoonekana ya Mythic na BloodHound, na kurekodi matokeo baada ya kuyathibitisha pekee. Uwezo wake wa `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` na `dcsync-account` bado unahitaji ufikiaji husika; hauchukui nafasi ya masharti ya msingi ya [matumizi mabaya ya GPO](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md) au [DCSync](active-directory-methodology/dcsync.md).<sup>[[9]](#references)[[11]](#references)</sup>

Kwa vitendo vinavyotumia zana, weka faili ya mfumo inayoruhusiwa katika eneo la kudondoshea la Sage `Payload_Type/sage/tools/`. `/tools staged` huorodhesha faili zinazopatikana. Katika hali inayosimamiwa, Sage inaweza kuweka faili inayokosekana katika hifadhi ya faili za operesheni ya Mythic kwa kutumia `file.write` bila kadi tofauti ya idhini; hii haiipakii kwenye callback wala kuiendesha kwenye lengwa. Kazi ya baadaye ya callback inahitaji idhini.<sup>[[9]](#references)[[11]](#references)</sup>

Hali ya `auto` huondoa hitaji la idhini kwa kila kitendo na imejaribiwa tu katika maabara ya GOAD. Lengo la channel katika hali ya `supervised` **haliondoi** hitaji la idhini.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Jedwali la Vipengele vya Ajenti wa Jumuiya ya Mythic](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [FAILI YA README ya Apollo](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Mambo Muhimu ya Mythic v3.2: Uwekaji Kazi Shirikishi, Push C2 na Kivinjari cha Faili Kinachobadilika](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Hati za Kivinjari - Nyaraka za Mythic](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Masasisho ya Mythic 3.3->3.4](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Kuboresha Operesheni za Timu Nyekundu kwa Hazina Zilizofichwa za Mythic: Kuandika Hati za Kivinjari](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Vipengee vya Ulinzi vya Elastic: Kanuni za YARA za Multi_Trojan_Mythic](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Kutoka Fork hadi Mfumo: Tulichojifunza kwa Kurekebisha Apollo Kuhusu Uvamizi wa Ajenti](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [README ya Sage](https://github.com/MythicAgents/sage)
- [10] [Sage: AI ya Operesheni Zinazodhani Ukiukaji, Iliyojengwa Ndani ya Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Rejeleo la zana na uwezo wa Sage](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
