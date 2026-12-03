# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>Vitu Vinavyobadilika vya AD (dynamicObject): Kupinga Uchunguzi wa Kidijitali

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Misingi ya Utendaji na Ugunduzi

- Kitu chochote kilichoundwa kwa kutumia darasa saidizi **`dynamicObject`** hupata **`entryTTL`** (hesabu ya sekunde zinazosalia) na **`msDS-Entry-Time-To-Die`** (muda kamili wa kuisha). `entryTTL` inapofika 0 **na kitu hicho hakina vizazi**, Kikusanifu Taka hukifuta bila kukihifadhi kama tombstone/kwenye kikapu cha kuchakata tena, na kufuta maelezo ya mtengenezaji na mihuri ya muda huku kikizuia urejeshaji.<sup>[[4]](#references)</sup>
- **`entryTTL` ni sifa ya kiutendaji/iliyoundwa**: iombe waziwazi katika hoja za LDAP. TTL inaweza kuhuishwa kwa kusasisha `entryTTL` kabla ya kuisha au kupitia OID ya kuhuisha TTL ya LDAP **`1.3.6.1.4.1.1466.101.119.1`**.
- Viwango vya chini/chaguomsingi vya TTL ni AVA za msitu mzima katika **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` na `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft inaandika **sekunde 86400** kuwa TTL chaguomsingi na **sekunde 900** kuwa kiwango cha chini chaguomsingi cha TTL halali; masafa ya skima ya `entryTTL` ni **sekunde 1–31557600** (sekunde moja hadi mwaka mmoja).<sup>[[3]](#references)</sup> Vitu vinavyobadilika **havitumiki katika sehemu za Configuration/Schema**.
- **Hakuna ubadilishaji wa tuli→badilika** wala awamu ya tombstone baada ya kuisha. Timu za IR haziwezi kutegemea vidhibiti vya vitu vilivyofutwa au Kikapu cha Kuchakata Tena; lazima zihifadhi kitu hai/metadata kabla ya Kikusanifu Taka kukiondoa.
- Uhuishaji **hutegemea nakala**: TTL ikihuishwa karibu mno na muda wa kuisha, nakala nyingine inayoweza kuandikwa au Kikusanifu Taka bado inaweza kufuta kitu hicho ndani yake kabla uhuishaji haujasambazwa. Kwa hiyo, TTL fupi sana hufanya kazi vizuri zaidi pale mshambuliaji anapojua DC ipi itahudumia matumizi mabaya, huku watetezi wakipaswa kuuliza **miktadha yote ya majina/nakala zote** wakati wa uchunguzi wa awali.
- Ufutaji unaweza kuchelewa kwa dakika chache kwenye DC zenye muda mfupi wa kufanya kazi (<24h), na hivyo kuacha muda mfupi wa kujibu ili kuuliza/kuhifadhi nakala ya sifa. Gundua hili kwa **kuweka arifa kwa vitu vipya vilivyo na `entryTTL`/`msDS-Entry-Time-To-Die`** na kuvihusisha na SID zisizo na mzazi/viungo vilivyovunjika.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Grafu ya kuisha na hali maalum za usafishaji wa marejeleo

- Kila kizazi chini ya kitu kinachobadilika lazima chenyewe kiwe kinachobadilika. Mzazi anayebadilika aliyeisha muda hukusanywa kama taka tu baada ya kuwa jani; ikiwa kizazi kina `msDS-Entry-Time-To-Die` ya baadaye, DC husogeza muda wa kuisha wa mzazi hadi baada ya muda wa mwisho zaidi wa kuisha wa vizazi. Kwa hiyo, mti mdogo unaobadilika na unaoweza kuandikwa unaweza **kuweka mzazi ambaye anaonekana kuwa karibu kutoweka au kuongeza muda wake**: orodhesha mti mdogo wote na usitumie `entryTTL` inayoonekana ya mzazi kama tarehe ya mwisho ya usafishaji.<sup>[[4]](#references)</sup>
- Usafishaji wa vitu vilivyoisha muda **huzingatia viungo vya skima**. Nakala huondoa thamani za sifa zilizounganishwa zinazorejelea kitu kinachobadilika kilichofutwa, lakini huhifadhi thamani zisizounganishwa. Tarajia uanachama wa kawaida wa viungo vya mbele/nyuma kusafishwa, huku marejeleo yasiyounganishwa ya nambari/SID/mfuatano wa herufi kama `primaryGroupID`, SID zilizopachikwa katika `nTSecurityDescriptor`, au maandishi ya `gPLink` yakibaki kama mabaki ya kiuchunguzi.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Uorodheshaji wa Haraka / Uchunguzi wa Hali Halisi

- Uliza **`namingContexts` zote kutoka RootDSE**, si NC ya kikoa pekee. Matumizi mabaya ya vitu vinavyobadilika yanaweza kuwa katika **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) au sehemu za programu.
- Wakati kitu bado kiko hai, hifadhi mara moja **metadata ya urudufishaji** na sifa/ACL zozote zilizounganishwa. Baada ya muda kuisha, huenda ukabaki na **thamani za `gPLink` zilizovunjika, SID zisizo na mzazi, au majibu ya DNS yaliyohifadhiwa kwenye akiba pekee**.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Kukwepa MAQ kwa Kutumia Kompyuta Zinazojifuta

- Chaguomsingi la **`ms-DS-MachineAccountQuota` = 10** huruhusu mtumiaji yeyote aliyejithibitisha kuunda kompyuta. Ongeza `dynamicObject` wakati wa uundaji ili kompyuta ijifute yenyewe na **kuachia nafasi ya mgawo** huku ikifuta ushahidi.
- Marekebisho ya Powermad ndani ya `New-MachineAccount` (orodha ya objectClass):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- Ikiwa TTL iliyoombwa iko **chini ya `DynamicObjectMinTTL`**, tarajia seva iirekebishe au ikatae kutegemea njia ya uundaji; katika vikoa vingi kiwango cha chini kinachotumika ni **sekunde 900** na thamani ya akiba/chaguomsingi hubaki **sekunde 86400**. ADUC inaweza kuficha `entryTTL`, lakini hoja za LDP/LDAP huionyesha.
- Mradi tu kifaa kipo, watetezi bado wanaweza kumtambua muundaji asiye na haki za juu kupitia **`msDS-CreatorSID`** kwenye kifaa cha kompyuta. Kompyuta inayobadilika inapoisha muda wake, uhusishaji huo hutoweka pamoja na kifaa hicho.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Uanachama Fiche wa Kundi la Msingi

- Unda **kundi la usalama linalobadilika**, kisha weka **`primaryGroupID`** ya mtumiaji iwe RID ya kundi hilo ili kupata uanachama halisi ambao **hauonekani kwenye `memberOf`** lakini huzingatiwa katika tokeni za Kerberos/ufikiaji.<sup>[[1]](#references)</sup>
- Muda wa TTL ukiisha, **kundi hufutwa licha ya ulinzi dhidi ya kufuta kundi la msingi**, na kumwacha mtumiaji na `primaryGroupID` iliyoharibika inayoelekeza kwenye RID isiyokuwepo, bila rekodi ya kufutwa ya kuchunguza jinsi upendeleo ulivyotolewa.
- Utoaji wa ripoti hutegemea zana: **`Get-ADGroupMember` / `net group`** kwa kawaida hutambua uanachama unaotokana na kundi la msingi, ilhali **`memberOf`** na **`Get-ADGroup -Properties member`** hazifanyi hivyo. Kwa mbinu zaidi za `primaryGroupID`, tazama [ukurasa huu mwingine kuhusu matumizi mabaya ya DCShadow na PGID](dcshadow.md).
- Kwa shabaha **zisizolindwa na AdminSDHolder** , washambuliaji wanaweza kuchanganya ujanja wa kundi linalobadilika na **DACL ya kukataa usomaji wa `primaryGroupID`** (au sifa ya `member` ya kundi) ili kuficha kiungo hicho kwenye mitiririko mingi ya LDAP/PowerShell hata kabla kundi halijaisha muda wake.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>Uchafuzi wa SID Zilizobaki kwenye AdminSDHolder

- Ongeza ACE za **mtumiaji/kundi linalobadilika lenye muda mfupi** kwenye **`CN=AdminSDHolder,CN=System,...`**. Baada ya TTL kuisha, SID inakuwa **isiyoweza kutatuliwa (“SID Isiyojulikana”)** kwenye ACL ya kiolezo, na **SDProp (takriban dakika 60)** husambaza SID hiyo iliyobaki kwenye vipengee vyote vilivyolindwa vya Tier-0.
- Uchunguzi wa kitaalamu hupoteza uwezo wa kumhusisha mhusika kwa sababu mkuu huyo hayupo tena (hakuna DN ya kifaa kilichofutwa). Fuatilia **wakuu wapya wanaobadilika + SID zilizobaki kutokea ghafla kwenye AdminSDHolder/ACL za upendeleo**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Utekelezaji wa GPO Inayobadilika wenye Ushahidi Unaoharibika Wenyewe

- Unda kipengee cha **`groupPolicyContainer` kinachobadilika** chenye **`gPCFileSysPath`** hasidi (k.m., kipengee cha SMB kwa mtindo wa GPODDITY) na **kiunganishe kupitia `gPLink`** na OU lengwa.
- Viteja huchakata sera na kuchukua maudhui kutoka SMB ya mshambuliaji. TTL ikiisha, kipengee cha GPO (na `gPCFileSysPath`) hutoweka; kinachobaki ni GUID ya **`gPLink` iliyovunjika** , na hivyo kuondoa ushahidi wa LDAP wa mzigo uliotekelezwa.
- Hii ni safi zaidi kiutendaji kuliko usafishaji wa kawaida wa **mtindo wa GPODDITY** : badala ya kurejesha `gPCFileSysPath` ya awali mwenyewe, AD huondoa GPC hasidi kiotomatiki muda wa kipima muda unapoisha.<sup>[[1]](#references)</sup> Tazama [matumizi mabaya ya uendelevu wa ACL](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) kwa maelezo ya itifaki na zana, badala ya kurudia maelezo hayo hapa.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Uelekezaji Upya wa Muda wa DNS Iliyounganishwa na AD

- Rekodi za DNS za AD ni vipengee vya **`dnsNode`** katika **DomainDnsZones/ForestDnsZones**. Kuziumba kama **vipengee vinavyobadilika** huruhusu uelekezaji upya wa seva pangishi kwa muda (kunasa vitambulisho vya kuingia/MITM). Viteja huhifadhi kwenye akiba jibu hasidi la A/AAAA; baadaye rekodi hujifuta ili eneo lionekane safi (huenda ikahitajika kupakia upya eneo katika DNS Manager ili kusasisha mwonekano).
- Ugunduzi: toa arifa kuhusu **rekodi yoyote ya DNS iliyo na `dynamicObject`/`entryTTL`** kupitia kumbukumbu za urudufishaji/matukio; rekodi za muda mfupi hazionekani mara nyingi kwenye kumbukumbu za kawaida za DNS.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Pengo la Usawazishaji wa Delta la Entra ID Mseto (Dokezo)

- Usawazishaji wa delta wa Entra Connect hutegemea **alama za vitu vilivyofutwa** ili kugundua ufutaji. **Mtumiaji wa ndani ya mtandao anayebadilika** anaweza kusawazishwa na Entra ID, muda wake ukaisha, na kufutwa bila alama ya kufutwa—usawazishaji wa delta hautaondoa akaunti ya wingu, na kumwacha **mtumiaji hai wa Entra aliyebaki bila uhusiano** hadi **usawazishaji wa awali/kamili** ufanywe au usafishaji wa akaunti ya wingu ufanyike kwa mkono.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Vitu Vinavyobadilika katika Active Directory: Tishio Lisiloonekana](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Matukio kuhusu Tabia ya Kikundi Msingi, Kuripoti na Unyonyaji](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Usanidi wa Vikomo vya TTL](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: Mahitaji ya DynamicObject](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
