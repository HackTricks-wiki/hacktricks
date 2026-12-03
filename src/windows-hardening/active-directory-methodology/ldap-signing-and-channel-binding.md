# <span class="translation-source-anchor" id="ldap-signing--channel-binding-hardening"></span>Kuimarisha Saini ya LDAP na Ufungamanisho wa Kituo

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-it-matters"></span>Umuhimu wake

Mashambulizi ya relay/MITM ya LDAP husambaza uthibitishaji kwa kidhibiti cha kikoa ili kupata muktadha wa LDAP uliothibitishwa. [Muhtasari wa sumu ya utatuzi wa majina na relay](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) unaeleza mtiririko mpana zaidi. Vidhibiti viwili vinavyohusiana hupunguza njia hizi:

- **Ufungamanisho wa kituo cha LDAP (CBT)** huunganisha uthibitishaji husika na cheti/kiwango cha seva ya TLS kinachotumiwa na LDAPS, na hivyo kuzuia relay kati ya vituo tofauti.
- **Saini ya LDAP** huhitaji ulinzi wa uadilifu kwa vifungo vya LDAP vya SASL. Haiongezi usiri; tumia TLS ikiwa maudhui ya LDAP pia yanahitaji kusimbwa kwa njia fiche.<sup>[[2]](#references)</sup>

**Ukaguzi wa haraka wa hali**: zana kama vile `netexec ldap <dc> -u user -p pass` huripoti sera za kusaini na kufungamanisha kituo zilizobainika. `(signing:None)` na `(channel binding:Never)` zinaonyesha vidhibiti havipo, lakini kufanikiwa kwa relay bado kunategemea aina ya uthibitishaji uliokamatwa, tabia ya EPA, ruhusa za akaunti, itifaki lengwa na ulinzi dhidi ya relay. Principal iliyopitishwa kwa relay ikiwa na haki zinazohitajika, zana kama KrbRelayUp zinaweza kuandika `msDS-AllowedToActOnBehalfOfOtherIdentity`, kusanidi ugawaji wenye vikwazo unaotegemea rasilimali (RBCD), na kutumia njia ya ugawaji inayotokana na hilo ili kujifanya principal mwenye mapendeleo.<sup>[[4]](#references)</sup>

**Vidhibiti vya kikoa vya Server 2025** huleta GPO mpya (**Utekelezaji wa mahitaji ya kusaini ya seva ya LDAP**) ambayo kwa chaguomsingi huweka **Require Signing** ikiwa imeachwa **Not Configured**. Ili kuepuka utekelezaji, lazima uweke sera hiyo wazi kuwa **Disabled**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-channel-binding-ldaps-only"></span>Ufungamanisho wa Kituo cha LDAP (LDAPS pekee)

- **Mahitaji**:
  - Kiraka cha CVE-2017-8563 (2017) huongeza usaidizi wa Extended Protection for Authentication.<sup>[[3]](#references)</sup>
  - **KB4520412** (Server 2019/2022) huongeza telemetry ya LDAPS CBT ya “what-if”.<sup>[[2]](#references)</sup>
- **GPO (vidhibiti vya kikoa)**: `Domain controller: LDAP server channel binding token requirements`
  - `Never` (chaguomsingi, hakuna CBT)
  - `When Supported` (utekelezaji wa sehemu: wateja wanaotumia CBT lazima watoe tokeni halali; wateja wasiounga mkono CBT bado wanaweza kuunganisha, na matukio ya ukaguzi hutolewa)
  - `Always` (tekeleza: hukataa miunganisho ya LDAPS bila CBT halali)<sup>[[1]](#references)</sup>
- **Ukaguzi**: weka **When Supported** ili kubaini:
  - **3074** – Uunganisho wa LDAPS ungekosa uthibitishaji wa CBT iwapo ungetekelezwa.
  - **3075** – Uunganisho wa LDAPS haukujumuisha data ya CBT na ungekataa iwapo ungetekelezwa.
  - (Tukio la **3039** bado huashiria hitilafu za CBT kwenye matoleo ya zamani.)<sup>[[1]](#references)[[2]](#references)</sup>
- **Utekelezaji**: weka **Daima** pindi wateja wa LDAPS wanapotuma CBT; hutumika tu kwa **LDAPS** (si raw 389).<sup>[[1]](#references)</sup>

`When Supported` si hali ya ukaguzi pekee: huthibitisha CBT kwa wateja wanaoiunga mkono huku ikiruhusu wateja wasio na uwezo wa kutumia CBT. [Rejeleo la sera la Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) linaeleza mipangilio yake chaguomsingi inayotegemea toleo. Uwekaji saini wa LDAP hutumika kwa miunganisho inayohusika kwenye LDAP/389; uunganishaji wa chaneli hutumika kwa uthibitishaji wa LDAP unaolindwa na TLS.


## <span class="translation-source-anchor" id="ldap-signing"></span>Uwekaji Saini wa LDAP

- **GPO ya mteja**: `Network security: LDAP client signing requirements` = `Require signing` (ikilinganishwa na chaguomsingi la `Negotiate signing` kwenye Windows za kisasa).<sup>[[1]](#references)</sup>
- **GPO ya DC**:
  - Ya zamani: `Domain controller: LDAP server signing requirements` = `Require signing` (chaguomsingi ni `None`).<sup>[[2]](#references)</sup>
  - **Server 2025**: acha sera ya zamani ikiwa `None` na uweke `LDAP server signing requirements Enforcement` = `Enabled` (Haijasanidiwa = hutekelezwa kwa chaguomsingi; weka `Disabled` ili kuizuia).<sup>[[1]](#references)</sup>
- **Upatanifu**: Orodhesha vifaa na programu zisizo za Windows zinazotumia miunganisho rahisi au miunganisho ya SASL isiyotiwa saini. Microsoft inaandika kuhusu usaidizi kwenye matoleo ya Windows yanayodumishwa; kauli kuhusu upatanifu na wateja wa zamani zinapaswa kuthibitishwa dhidi ya mfumo halisi wa mteja badala ya kufupishwa kuwa kizingiti cha toleo la XP.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="relay-paths-and-signed-sasl-reauthentication"></span>Njia za relay na uthibitishaji upya wa SASL iliyotiwa saini

Ikiwa **uwekaji saini pekee** ndio unaohitajika, relay kwenda LDAPS bado inaweza kufanya kazi pale ambapo uunganishaji wa chaneli hautekelezwi: TLS hutoa uadilifu wa usafirishaji. Ikiwa **uunganishaji wa chaneli pekee** ndio unaohitajika, LDAP ya kawaida haina chaneli ya TLS ya kuunganisha; relay inaweza kuthibitisha kupitia TCP 389 kisha kutumia StartTLS kwa shughuli zinazohitaji TLS, mradi utambulisho ulioreleishwa una ruhusa zinazohitajika. Kutekeleza yote mawili hufunga njia hizi mbadala za kawaida, lakini hakukuzuia dosari ifuatayo kwenye vidhibiti vya kikoa ambavyo havijapachikwa viraka.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="stacking-an-ldap-operation-after-a-relayed-bind"></span>Kupanga operesheni ya LDAP baada ya Bind iliyoreleishwa

Kwenye vidhibiti vya kikoa vya Windows Server 2016–2025 vilivyoathiriwa, anzisha kwanza **muunganisho wa LDAP wa NTLM SASL uliotiwa saini** kwenye TCP 389 kama utambulisho X, ukitumia vitambulisho ambavyo unaijua funguo yake ya kipindi (au muktadha wa NTLM SASL usiojulikana pale unapokubaliwa). Lazimisha utambulisho Y uthibitishe **kupitia SMB** kwa relay. Pitisha ujumbe wa NTLM NEGOTIATE wa Y na CHALLENGE ya DC kupitia maombi ya GSS-SPNEGO Bind kwenye muunganisho wa LDAP uliopo wa X. Mteja wa Windows SMB huweka `NTLMSSP_NEGOTIATE_SIGN`, kwa hiyo LDAP bind inayotokana huhitaji safu ya SASL iliyotiwa saini; ubadilishanaji unaotokana na HTTP/WebDAV kwa kawaida hauna alama hiyo na hauwezi kutumika badala yake hapa.<sup>[[5]](#references)</sup>

Y inapotuma NTLM AUTHENTICATE, weka **ujumbe mbili tofauti za LDAP katika rekodi moja ya SASL yenye urefu uliotangulizwa**: BindRequest iliyo na jibu hilo, kisha ModifyRequest. Tia saini rekodi nzima kwa kutumia ufunguo unaojulikana wa X. DC iliyo hatarini huthibitisha rekodi chini ya X, hukamilisha Bind na kubadilisha uidhinishaji wa muunganisho kuwa Y, kisha hutekeleza ModifyRequest iliyobaki kama Y bila kuthibitisha tena rekodi kwa kutumia ufunguo wa Y. Hii haifichui nenosiri la Y wala ufunguo wake wa kipindi; rekodi ya baadaye iliyotiwa saini na X itashindwa. Uandishi wa RBCD kwa `msDS-AllowedToActOnBehalfOfOtherIdentity` au uandishi wa kitambulisho kivuli kwa `msDS-KeyCredentialLink` bado unahitaji Y awe na ruhusa kwenye kitu lengwa. Angalia [RBCD](resource-based-constrained-delegation.md), [vitambulisho fiche](acl-persistence-abuse/shadow-credentials.md), na, kwa akaunti ya mashine ya DC iliyopitishwa kwa relay, [DCSync](dcsync.md).<sup>[[5]](#references)</sup>

Huu ni ukurupuko wa **LDAP isiyo na usimbaji** , si ukurupuko wa ufungamanishaji wa chaneli ya LDAPS. Kwenye LDAPS, TLS hulinda muunganisho na Windows haianzishi safu ya kutia sahihi ya NTLM SASL ya ufunguo wa X inayohitajika kwa njia hii ya kuweka rekodi mfululizo. Ikiwa TCP 389 haipatikani, mbinu hii haiwezi kuhamishiwa tu kwenye TCP 636. Masasisho ya usalama ya Oktoba 2026 huzuia operesheni ya rekodi hiyo hiyo kwa kutupa data iliyosalia baada ya Bind kubadilisha utambulisho wa muunganisho.<sup>[[5]](#references)</sup> KB5126646 ni sasisho la Windows Server 2025; matoleo mengine ya Server yaliyoathiriwa yana nambari tofauti za KB.<sup>[[7]](#references)</sup>

[LDAP Switcheroo](https://github.com/grayhatkiller/switcheroo) ya mtafiti hufunga `ntlmrelayx.py` iliyorekebishwa kwa ajili ya utiririshaji huu wa kazi. Inahitaji chanzo cha kulazimisha **SMB** , mti wa Impacket uliobainishwa unaoonyesha API za kutia sahihi za LDAP/muktadha wa usalama (Impacket 0.13.1 ya PyPI haitoshi), na akaunti inayodhibitiwa na mshambulizi kwa ajili ya bind ya awali iliyotiwa sahihi. Kwa uandishi wa RBCD, toa DN ya kitu lengwa na SID ya kompyuta inayokabidhi mamlaka unayoidhibiti; tumia `-attribute` pamoja na `-value` au `-value-hex` kwa uandishi mwingine unaoruhusiwa. Thibitisha usomaji huru wa kurudi nyuma uliotiwa sahihi wa zana badala ya kuchukulia ujumbe wa `FAILED` upande wa relay kuwa uthibitisho kwamba ModifyRequest imeshindwa.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
sudo PYTHONPATH=/path/to/pinned-impacket python3 switcheroo.py \
  'EXAMPLE/low@dc.example.com' -dc-ip <DC_IP> \
  -base-dn 'DC=example,DC=com' -listen-ip <ATTACKER_IP> \
  -victim 'EXAMPLE/VICTIM$' \
  -modify-dn 'CN=VICTIM,CN=Computers,DC=example,DC=com' \
  -rbcd-sid '<CONTROLLED_COMPUTER_SID>' \
  -ntlmrelayx /path/to/pinned-impacket/examples/ntlmrelayx.py
```

Anzisha uthibitishaji wa SMB kando; angalia [kulazimisha uthibitishaji wa NTLM wenye upendeleo](printers-spooler-service-abuse.md) kwa njia moja ya kulazimisha na [muhtasari wa relay](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) kwa njia nyingine. Amri na utekelezaji wa zana vimefafanuliwa katika hazina yake.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="audit-first-rollout-recommended-30-days"></span>Utekelezaji wa awali unaotanguliza ukaguzi (unapendekezwa kwa takriban siku 30)

1. Washa uchunguzi wa kiolesura cha LDAP kwenye kila DC ili kurekodi bind zisizotiwa sahihi (Tukio **2889**):<sup>[[1]](#references)</sup>

```bash
Reg Add HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics /v "16 LDAP Interface Events" /t REG_DWORD /d 2
```

2. Weka GPO ya DC `LDAP server channel binding token requirements` = **When Supported** kwa ajili ya utekelezaji wa CBT wa sehemu na data za ufuatiliaji; thibitisha kwanza ulinganifu na wateja wa zamani.<sup>[[1]](#references)</sup>
3. Fuatilia matukio ya Directory Service:<sup>[[1]](#references)[[2]](#references)</sup>
   - **2889** – bind zisizotiwa sahihi/zilizoruhusiwa bila sahihi (kutotii mahitaji ya kutia sahihi).
   - **3074/3075** – bind za LDAPS ambazo zingeshindwa au kuacha CBT (zinahitaji KB4520412 kwenye 2019/2022 na hatua ya 2 hapo juu).
4. Tekeleza katika mabadiliko tofauti:<sup>[[1]](#references)</sup>
   - `LDAP server channel binding token requirements` = **Always** (DC).
   - `LDAP client signing requirements` = **Require signing** (wateja).
   - `LDAP server signing requirements` = **Require signing** (DC) **au** (Server 2025) `LDAP server signing requirements Enforcement` = **Enabled**.



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [TrustedSec - Ufunga wa Chaneli ya LDAP na Kutia Sahihi kwa LDAP](https://trustedsec.com/blog/ldap-channel-binding-and-ldap-signing)
- [2] [Microsoft KB4520412 - Mahitaji ya kufunga chaneli na kusaini LDAP](https://support.microsoft.com/en-us/topic/2020-and-2023-ldap-channel-binding-and-ldap-signing-requirements-for-windows-kb4520412-ef185fb8-00f7-167d-744c-f299a66fc00a)
- [3] [Microsoft CVE-2017-8563 - Sasisho la kupunguza mashambulizi ya relay ya LDAP](https://portal.msrc.microsoft.com/en-us/security-guidance/advisory/CVE-2017-8563)
- [4] [0xdf – HTB Bruno (kusaini kwa LDAP kumezimwa → relay ya Kerberos → RBCD)](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [5] [SpecterOps – Imesainiwa, Imefungwa kwa muhuri na Kurushwa Relay, kwa Mtindo wa NTLM](https://specterops.io/blog/2026/10/23/ldap-signing-bypass-ntlm-relay/)
- [6] [Uthibitisho wa dhana ya LDAP Switcheroo](https://github.com/grayhatkiller/switcheroo)
- [7] [Microsoft – Taarifa za matoleo ya Windows Server](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info)
{{#include ../../banners/hacktricks-training.md}}
