# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>Uakisi wa Ndani wa NTLM kupitia SMB kwenye Mlango Holela

{{#include ../../banners/hacktricks-training.md}}

Matoleo ya hivi karibuni ya Windows yameleta **usaidizi wa kiteja cha SMB kwa milango mbadala ya TCP**. Kipengele hiki kinaweza kutumiwa vibaya kubadilisha **uthibitishaji wa ndani wa NTLM** kuwa **upandishaji wa haki za ndani hadi SYSTEM** wakati mshambuliaji anaweza:<sup>[[1]](#references)</sup>

1. Kufungua muunganisho wa SMB kwa kisikilizaji kinachodhibitiwa na mshambuliaji kwenye **mlango usio wa 445**
2. Kudumisha muunganisho huo wa TCP ukiwa hai
3. Kushawishi **kiteja cha ndani chenye haki za juu** kufikia **njia ileile ya ushiriki wa SMB**
4. Kuelekeza upya **uthibitishaji wa ndani wa NTLM** unaotokana na hilo hadi kwenye huduma halisi ya SMB ya mashine

Huu ndio msingi wa **CVE-2026-24294**, iliyorekebishwa **Machi 2026**.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>Kwa nini inafanya kazi

Mbinu ya zamani ya uakisi ya CMTI / SPN iliyofuatana imeelezwa hapa:

{{#ref}}
../ntlm/README.md
{{#endref}}

Toleo hili jipya **halihitaji** jina la mpangishi lililosimbwa. Badala yake, linatumia vibaya tabia mbili za kiteja cha SMB:<sup>[[1]](#references)</sup>

- **Usaidizi wa milango mbadala** kwenye **Windows 11 24H2** na **Windows Server 2025**, unaopatikana kwa watumiaji kupitia `net use \\host\share /tcpport:<port>`
- **Utumiaji upya / uzidishaji wa miunganisho ya SMB**, ambapo vipindi vingi vilivyothibitishwa vinaweza kutumia muunganisho uleule wa TCP

Hii inamaanisha kuwa mtumiaji mwenye haki za chini anaweza kwanza kuunda muunganisho wa TCP kutoka kwa kiteja cha SMB hadi kwenye seva ya SMB ya mshambuliaji kwenye mlango wa juu, kisha kumshawishi huduma yenye haki za juu kufikia **njia ileile kabisa ya UNC**. Windows ikiamua kutumia tena muunganisho uliopo wa TCP, ubadilishanaji wa NTLM wenye haki za juu hutumwa kupitia usafirishaji unaodhibitiwa na mshambuliaji na unaweza kuelekezwa upya hadi kwenye seva ya SMB ya ndani.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>Masharti ya awali

- Lengo linaauni milango mbadala ya SMB:<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** au toleo la baadaye
  - **Windows Server 2025** au toleo la baadaye
- Mshambuliaji anaweza kuendesha seva ya SMB ya ndani au ya mbali kwenye mlango wa juu aliochagua
- Mshambuliaji anaweza kushawishi huduma yenye haki za juu kufikia njia ya UNC
- Uthibitishaji wenye haki za juu lazima uwe **uthibitishaji wa ndani wa NTLM**
- Lengo lazima liweze kushambuliwa kwa kuelekeza upya uthibitishaji:<sup>[[1]](#references)</sup>
  - Synacktiv iliripoti kuwa ilifanya kazi kwa mipangilio chaguomsingi kwenye **Windows Server 2025**
  - Mlolongo wao wa mashambulizi **haukufanya kazi** kwenye **Windows 11 24H2** kwa sababu utiaji sahihi wa SMB ya kutoka unatekelezwa kwa chaguomsingi hapo

## <span class="translation-source-anchor" id="userland-and-internals"></span>Userland na mambo ya ndani

Kutoka kwenye mstari wa amri, kipengele hiki kinaonekana rahisi:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Kwa njia ya kiprogramu, mteja hutumia `WNetAddConnection4W` pamoja na data ya `lpUseOptions` ambayo haijaandikwa kwenye nyaraka. Chaguo husika ni `TraP` (vigezo vya usafirishaji), ambavyo hatimaye hufika kwa mteja wa SMB wa kernel kupitia FSCTL na kuchanganuliwa na `mrxsmb`.<sup>[[1]](#references)[[3]](#references)</sup>

Mambo muhimu ya kuzingatia kiutendaji:<sup>[[1]](#references)</sup>

- **Sintaksia ya UNC bado haina sehemu ya nambari ya porti**
- **`net use` hutumika kwa kila kipindi cha kuingia**
- Njia hii ya kukwepa bado hufanya kazi kwa sababu **muunganisho wa TCP na kipindi cha SMB ni vitu tofauti**
- Kutumia tena **njia ileile ya share** ni lazima ikiwa unyonyaji unategemea mteja wa SMB kutumia tena muunganisho wa TCP ulioundwa awali

## <span class="translation-source-anchor" id="exploitation-flow"></span>Mtiririko wa unyonyaji

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. Unda usafirishaji wa SMB unaodhibitiwa na mshambuliaji

Endesha seva ya SMB kwenye porti ya juu na uifanye Windows iunganishwe nayo:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Seva inaweza kupokea jozi yoyote ya vitambulisho vya kuingia unavyodhibiti, kwa mfano `user:user`. Lengo la hatua hii bado si kupata haki za juu, bali kufanya tu mteja wa Windows SMB afungue na kuhifadhi muunganisho wa TCP unaoweza kutumiwa tena kwa msikilizaji wako.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. Shurutisha huduma yenye haki za juu iunganishwe kwenye njia ileile ya UNC

Tumia mbinu ya kulazimisha muunganisho kama **PetitPotam** dhidi ya njia **hiyo hiyo** `\\192.168.56.3\share`. Ikiwa mteja aliyelazimishwa ana haki za juu na jina lengwa ni la ndani (`localhost` au anwani ya IP/jina la mpangishaji wa ndani), Windows hutekeleza **uthibitishaji wa ndani wa NTLM**.

Kwa kuwa muunganisho wa TCP unatumiwa tena, ubadilishanaji huo wa NTLM wenye haki za juu hupitia huduma ya SMB ya mshambuliaji badala ya kwenda moja kwa moja kwa seva halisi ya SMB ya ndani.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. Peleka tena uthibitishaji wenye haki za juu kwa SMB ya ndani

Huduma ya SMB inayodhibitiwa na mshambuliaji husambaza ubadilishanaji wa NTLM wenye haki za juu kwa `ntlmrelayx.py`, ambayo huuelekeza tena kwa msikilizaji halisi wa SMB wa mashine na kupata kipindi kama `NT AUTHORITY\SYSTEM`.<sup>[[1]](#references)</sup>

Zana zinazotumika kwa kawaida katika maelezo ya umma:<sup>[[1]](#references)</sup>

- `smbserver.py` kwenye porti maalum ili kupokea uthibitishaji wenye haki za juu kupitia muunganisho wa TCP uliotumiwa tena
- `ntlmrelayx.py` ili kuelekeza tena NTLM iliyonaswa kwa SMB ya ndani
- `PetitPotam.exe` au mbinu nyingine ya kulazimisha muunganisho ili kushurutisha uthibitishaji wenye haki za juu

## <span class="translation-source-anchor" id="operator-notes"></span>Maelezo kwa mwendeshaji

- Hii ni mbinu ya **kupandisha haki za mtumiaji ndani ya mfumo** , si mbinu ya jumla ya kuelekeza tena kwa mbali<sup>[[1]](#references)</sup>
- Huduma ya SMB inayodhibitiwa na mshambuliaji lazima ishughulikie uthibitishaji wenye haki za juu kwenye **muunganisho uleule wa TCP** uliotumika awali kuunganisha share<sup>[[1]](#references)</sup>
- Ikiwa ufikiaji uliolazimishwa utaelekezwa kwenye **njia tofauti ya kushiriki**, Windows inaweza kuanzisha muunganisho tofauti na mnyororo utakatika<sup>[[1]](#references)</sup>
- Masharti ya kusaini SMB yanaweza kuzuia relay hata kama hatua ya kutumia mlango wowote inafanya kazi<sup>[[1]](#references)</sup>
- Ikiwa una nyenzo za Kerberos pekee au huwezi kulazimisha NTLM ya ndani, lahaja hii mahususi haitoshi<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Ugunduzi na uimarishaji wa usalama

- Sakinisha kiraka cha **CVE-2026-24294** kutoka **Jumanne ya Usasishaji wa Machi 2026**<sup>[[4]](#references)</sup>
- Fuatilia matumizi ya `net use` au `New-SmbMapping` yanayotumia **milango isiyo ya kawaida ya SMB**<sup>[[1]](#references)</sup>
- Toa tahadhari kuhusu trafiki isiyo ya kawaida ya SMB inayotoka kwenye vituo vya kazi au seva kuelekea **milango ya juu ya TCP**<sup>[[1]](#references)</sup>
- Kagua fursa za kulazimisha muunganisho, kama vile vichochezi vya **mtindo wa EFSRPC / PetitPotam** <sup>[[1]](#references)</sup>
- Tekeleza uwekaji sahihi wa sahihi za SMB inapowezekana; Synacktiv inabainisha hasa kwamba hali hii ilizuia relay yao kwenye Windows 11 24H2<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Synacktiv - Kukwepa vizuizi vya Windows dhidi ya uakisi wa uthibitishaji ili kupata ganda la SYSTEM - Sehemu ya 1](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - Sanidi milango mbadala ya SMB kwa Windows Server 2025](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Mafunzo ya Microsoft - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
