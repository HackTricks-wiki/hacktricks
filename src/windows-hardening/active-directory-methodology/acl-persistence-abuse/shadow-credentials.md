# <span class="translation-source-anchor" id="shadow-credentials"></span>Vitambulisho Fiche (Shadow Credentials)

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Utangulizi <a href="#3f17" id="3f17"></a>

**Angalia chapisho la awali kwa [taarifa zote kuhusu mbinu hii](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

Kwa muhtasari, kudhibiti **`msDS-KeyCredentialLink`** ya mtumiaji au kompyuta kunaweza kumwezesha mshambulizi kuongeza kitambulisho cha ufunguo, kuthibitisha utambulisho kama kitu hicho kwa kutumia PKINIT, na—wakati KDC na akaunti zinaunga mkono mifuatano inayohitajika—kutumia tiketi inayopatikana pamoja na `S4U2Self`/user-to-user ili kupata NT hash ya kitu hicho.<sup>[[1]](#references)</sup>

Katika chapisho hilo, mbinu imefafanuliwa ya kusanidi **vitambulisho vya uthibitishaji vya jozi ya ufunguo wa umma na wa faragha** ili kupata **Tiketi ya Huduma** ya kipekee inayojumuisha NTLM hash ya lengo. Mchakato huu unahusisha NTLM_SUPPLEMENTAL_CREDENTIAL iliyosimbwa kwa njia fiche ndani ya Privilege Attribute Certificate (PAC), ambayo inaweza kufumbuliwa.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Mahitaji

Ili kutumia mbinu hii, masharti fulani lazima yatimizwe:<sup>[[1]](#references)</sup>

- Angalau Domain Controller moja ya Windows Server 2016 inahitajika.
- Domain Controller lazima iwe na cheti cha kidijitali cha uthibitishaji wa seva kilichosakinishwa.
- Skima ya saraka lazima iwe na `msDS-KeyCredentialLink`; DC ya Windows Server 2016 au mpya zaidi na cheti chenye uwezo wa PKINIT kwenye KDC ndizo mahitaji ya vitendo ya mfumo yaliyofafanuliwa na utafiti. Thibitisha mchanganyiko wa schema/DC wa kikoa badala ya kudhani kuwa lebo ya kiwango cha utendaji kazi cha kikoa pekee ndiyo huamua uwezekano wa kutumia mbinu hii.
- Akaunti yenye haki zilizokabidhiwa za kurekebisha sifa ya msDS-KeyCredentialLink ya kitu lengwa inahitajika.

## <span class="translation-source-anchor" id="abuse"></span>Matumizi Mabaya

Matumizi mabaya ya Key Trust kwa vitu vya kompyuta yanajumuisha hatua zaidi ya kupata Ticket Granting Ticket (TGT) na NT hash. Chaguo zake ni pamoja na:<sup>[[1]](#references)</sup>

1. Kuunda **tiketi ya silver ya RC4** ili kutenda kama watumiaji wenye mapendeleo kwenye seva pangishi iliyokusudiwa.
2. Kutumia TGT pamoja na **S4U2Self** ili kuiga **watumiaji wenye mapendeleo**, jambo linalohitaji marekebisho ya Tiketi ya Huduma ili kuongeza darasa la huduma kwenye jina la huduma.

Faida kubwa ya matumizi mabaya ya Key Trust ni kwamba yanategemea ufunguo wa faragha uliotengenezwa na mshambulizi pekee, hivyo kuepuka kukabidhiwa kwa akaunti zinazoweza kuwa hatarishi na kuondoa hitaji la kuunda akaunti ya kompyuta, ambayo inaweza kuwa vigumu kuiondoa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Zana

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker hutumia DSInternals kuendesha `msDS-KeyCredentialLink` kutoka C#. Whisker na toleo lake la Python, **pyWhisker**, zinaunga mkono kuongeza, kuorodhesha, kuondoa na kufuta vitambulisho vya ufunguo.<sup>[[2]](#references)[[4]](#references)</sup>

Kazi za **Whisker** ni pamoja na:

- **Ongeza**: Hutengeneza jozi ya funguo na kuongeza kitambulisho cha ufunguo.
- **Orodhesha**: Huonyesha maingizo yote ya vitambulisho vya ufunguo.
- **Ondoa**: Hufuta kitambulisho maalum cha ufunguo.
- **Futa Vyote**: Hufuta vitambulisho vyote vya ufunguo, jambo linaloweza kuvuruga matumizi halali ya WHfB.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker huleta mtiririko wa kazi kwenye **mifumo inayofanana na UNIX** kwa kutumia Impacket na PyDSInternals, ikijumuisha shughuli za kuorodhesha/kuongeza/kuondoa na kuagiza/kusafirisha JSON.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray huhesabu vitu vya domain ambavyo operator ana haki juu yake, kama vile `GenericWrite`/`GenericAll`, hujaribu kuongeza key credentials kwa upana, na inajumuisha modi za usafishaji/urejezi. Kusambaza kwa upana kunasababisha usumbufu na huonekana wazi; tumia malengo mahususi na hifadhi kila DeviceID iliyoongezwa ili uweze kuiondoa kwa usahihi.<sup>[[3]](#references)</sup>

ADWS inaweza kusafirisha uandishi wa key-credential wakati LDAP ya moja kwa moja imechujwa. Angalia [mfuatano wa kazi wa SOAPy ADWS](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Shadow Credentials: Kutumia Vibaya Ramani ya Akaunti ya Key Trust ili Kutwaa Akaunti](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - Zana ya kutwaa akaunti za AD kwa kuchezea msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - Zana ya kusambaza Shadow Credentials katika domain](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Toleo la Python la zana ya Shadow Credentials](https://github.com/ShutdownRepo/pywhisker)
- [5] [Wiki ya SOAPy – Baada ya Unyonyaji](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
