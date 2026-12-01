# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Shambulio la Golden gMSA/dMSA (Utoaji wa Nje ya Mtandao wa Nywila za Akaunti za Huduma Zinazosimamiwa)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

Akaunti za Huduma Zinazosimamiwa za Windows ni principals za kikoa zilizokusudiwa kuendesha huduma bila msimamizi kushughulikia nywila inayotumika kwa muda mrefu:

1. **gMSA** (Akaunti ya Huduma Zinazosimamiwa ya kikundi) inaweza kutumiwa na kompyuta zilizoidhinishwa kupitia `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. **dMSA** (Akaunti ya Huduma Zinazosimamiwa Iliyokabidhiwa) ilianzishwa katika **Windows Server 2025**. Huunganisha uthibitishaji wa kawaida na utambulisho wa mashine zilizoidhinishwa na inaweza kuchukua nafasi ya akaunti ya huduma ya zamani kupitia mchakato wa uhamishaji.

Usichanganye **Golden dMSA** na **BadSuccessor**. Golden dMSA inahitaji kuathiriwa kwa nyenzo za ufunguo wa msingi wa KDS na hukokotoa funguo za akaunti zinazosimamiwa; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) badala yake hutumia vibaya udhibiti wa kitu cha dMSA na sifa zake za uhamishaji.

DC haihifadhi nywila ya maandishi wazi iliyozalishwa kivyake kwa kila gMSA. Hukokotoa nywila ya akaunti kutoka kwa **ufunguo wa msingi wa KDS**, ufunguo wa GKDI wa Group Key Distribution Protocol unaohusishwa na muda, na SID ya akaunti. Vitu vya ufunguo wa msingi ni vitu vya `msKds-ProvRootKey` vilivyo chini ya `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; thamani nyeti ni `msKds-RootKeyData`. `msDS-ManagedPasswordId` **si GUID**: ni kitambulisho cha ufunguo cha binary chenye GUID ya ufunguo wa msingi wa KDS, faharasa za GKDI `L0`/`L1`/`L2`, na metadata ya kikoa/msitu. DC hutumia KDF yenye lebo `GMSA PASSWORD` na SID ya binary kama muktadha, kisha hufichua `MSDS-MANAGEDPASSWORD_BLOB` kwa principals zilizoidhinishwa pekee ili kupata nywila ya gMSA.<sup>[[2]](#references)</sup>

Kwa kawaida, dMSA hutofautiana kiutendaji: siri yake inapaswa kubaki kwenye DC na KDC hutoa vitambulisho kwa mashine iliyoidhinishwa. Hata hivyo, dMSA hutumia tena utaratibu wa msingi wa ukokotoaji wa nywila wa KDS/GKDI. Golden dMSA huunda upya siri hiyo moja kwa moja, na hivyo kukwepa mtiririko uliokusudiwa wa kufungamanisha na mashine pamoja na Credential Guard kwenye seva ya huduma.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Shambulio la Golden gMSA / Golden dMSA

Baada ya kutoa ufunguo wa msingi wa KDS, mshambuliaji anaweza kukokotoa nywila za akaunti zilizounganishwa na ufunguo huo bila kusoma `msDS-ManagedPassword`. Hii hukwepa ACL ya urejeshaji wa nywila ya kila akaunti na hudumu hata baada ya mabadiliko ya kawaida ya nywila zinazosimamiwa, maadamu ufunguo wa msingi ulioathiriwa ungali unatumika. Kwa gMSA, `msDS-ManagedPasswordId` inayoweza kusomeka kwa kawaida hutoa kitambulisho halisi cha ufunguo. Kwa dMSA zilizowekewa vizuizi vya ACL, Golden dMSA hupunguza kitambulisho kinachokosekana hadi **wagombea 1,024** pekee.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Mahitaji ya Awali

* Kitu husika cha ufunguo wa msingi wa KDS, ambacho kwa kawaida hupatikana kwa haki za Enterprise Admin / Domain Admin ya mzizi wa msitu, `SYSTEM` kwenye DC inayoweza kuandikwa, au kutoka kwenye hifadhidata au nakala rudufu ya DC inayoweza kuandikwa iliyofichuliwa.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* SID ya akaunti lengwa, kikoa cha DNS, jina la msitu, na `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Kwa ukokotoaji wa moja kwa moja wa gMSA, `msDS-ManagedPasswordId` yake iliyosimbwa kwa base64; kwa Golden dMSA, hii inaweza kukisiwa badala yake.<sup>[[1]](#references)[[2]](#references)</sup>
* Mfumo-mwenyeji wa Windows wa x64 wenye .NET Framework 4.7.2 kwa [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Awamu ya 1 - Kutoa ufunguo wa msingi wa KDS

`GoldenDMSA` na [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) husafirisha sehemu za kitu cha ufunguo wa msingi kama blob ya base64. Bila hoja ya kikoa, zana huulizia mzizi wa msitu na huhitaji ufikiaji unaofaa wenye upendeleo kwenye saraka.<sup>[[1]](#references)[[2]](#references)</sup> Kwa hoja ya kikoa/msitu, `SYSTEM` kwenye DC inayoweza kuandikwa inaweza kuulizia nakala ya muktadha wa majina wa Configuration ya ndani ya DC hiyo.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Rekodi GUID ya root-key na blob ya root-key ya base64. Uhamishaji wa hive za registry `SECURITY`/`SYSTEM` peke yake si root key ya KDS: data chanzo inayotegemewa ipo katika partition ya AD Configuration.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Awamu ya 2 - Orodhesha vitu vya gMSA / dMSA

Kwa gMSA, pata `sAMAccountName`, `objectSid`, na `msDS-ManagedPasswordId` ya binary. Kwa kawaida, thamani hii ya mwisho inaweza kusomwa hata kama mpigaji haruhusiwi kupata `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

ACL chaguomsingi ya dMSA inaweza kuzuia uhesabuji wa LDAP kwa watumiaji wenye mapendeleo ya chini. `GoldenDMSA info` inaweza kuuliza LDAP au kuhesabu RID zinazowezekana na kutatua SID kupitia `LsaLookupSids` kwenye `\PIPE\lsarpc`, kisha kutofautisha dMSA na akaunti za kompyuta na gMSA.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Awamu ya 3 - Kujenga upya au kukisia `msDS-ManagedPasswordId`

Kitambulisho cha ufunguo kinajumuisha `L0Index`, `L1Index`, na `L2Index`, si muhuri wa muda wa kuundwa kwa akaunti unaofuatwa na biti za nasibu. Semperis iligundua kuwa njia ya kuzalisha nenosiri haitumii `L0Index` inayopendekezwa, ilhali `L1Index` na `L2Index` kila moja ina kikomo cha thamani `0..31`. Kwa hivyo, mshambulizi anayejua GUID ya root-key, kikoa, msitu, na SID anaweza kuunda vitambulisho vyote `32 * 32 = 1,024` vinavyowezekana.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Derivations hufanywa nje ya mtandao, lakini kutambua mgombea aliye hai kwa kawaida huhitaji majaribio ya uthibitishaji. Hili linaweza kusababisha mfululizo wa hitilafu za Kerberos pre-authentication au uthibitishaji wa NTLM kabla ya kupatikana kwa ufunguo sahihi. Kwa funguo za AES Kerberos, salt ya akaunti inayosimamiwa inayotumiwa na zana ni `UPPERCASE.DNS.DOMAIN` + `host` + UPN ya akaunti iliyo katika herufi ndogo bila `$` ya mwisho (kwa mfano, `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Awamu ya 4 - Kokotoa na utumie nenosiri

Ikiwa kitambulishi halisi kinajulikana, kokotoa bafa ya nenosiri ya baiti 256 na uibadilishe kuwa nyenzo za NTLM/AES. Thamani ya base64 inayochapishwa na zana hizi ni bafa ya nenosiri iliyosimbwa, **si** `MSDS-MANAGEDPASSWORD_BLOB` ya LDAP yenyewe.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

Matokeo ya NTLM yanaweza kutumika mahali ambapo NTLM inakubaliwa; ufunguo wa AES unaweza kutumika kwa maombi ya overpass-the-hash / TGT pale ambapo akaunti inayosimamiwa ni ya AES pekee. Hii hutoa ruhusa, SPN, usanidi wa delegation, na ufikiaji wa rasilimali wa akaunti ya huduma inayosimamiwa iliyoathiriwa bila kuongeza mashine ya mshambuliaji kwenye `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Utoaji wa funguo nje ya mtandao kutoka kwenye nakala rudufu ya hifadhidata ya DC

Kwa maelezo kuhusu upatikanaji wa hifadhidata, angalia [kuiba vitambulisho vya Windows](../stealing-credentials/).

Ikiwa tayari una nakala ya `ntds.dit` kutoka kwa DC **inayoweza kuandikwa**, DSInternals `Get-ADDBServiceAccount` husoma objekti za gMSA/dMSA na funguo za mizizi ya KDS kutoka kwenye nakala hiyo, na kutoa NT hash na funguo za Kerberos za akaunti zinazosimamiwa bila maswali ya LDAP au mzunguko wa mtandaoni wa uthibitishaji wa wagombeaji wa dMSA.<sup>[[6]](#references)[[7]](#references)</sup> Haihitaji hive ya `SYSTEM` au BootKey kwa sababu data hizi za ingizo hazijasimbwa kwa njia fiche kwenye hifadhidata.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` huchagua mzunguko wa ufunguo wa kukokotoa, kwa hiyo hata nakala rudufu ya zamani inaweza kutoa ufunguo wa sasa au wa baadaye **ikiwa** ina akaunti na ufunguo msingi wa KDS ambao bado unatumika.<sup>[[6]](#references)[[7]](#references)</sup> Hii si njia kupitia nakala rudufu ya RODC: `msKds-RootKeyData` iko kwenye seti ya sifa zilizochujwa za RODC, na cmdlet hii haitumii hifadhidata za RODC.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Matumizi mabaya ya sehemu ya Configuration katika vikoa mbalimbali

Vitu vya ufunguo msingi wa KDS huhifadhiwa katika muktadha wa majina wa Configuration wa forest.<sup>[[5]](#references)</sup> Data ya ufunguo wake hufika kwenye DC zinazoweza kuandikwa katika vikoa tanzu, lakini `msKds-RootKeyData` huchujwa kutoka kwa RODC.<sup>[[5]](#references)[[6]](#references)</sup> Kwa hiyo, `SYSTEM` kwenye DC inayoweza kuandikwa ya kikoa tanzu inaweza kusoma data ya KDS ya mzizi wa forest kutoka kwenye nakala ya ndani, ingawa Wasimamizi wa Kikoa tanzu hawawezi kusoma kitu hicho moja kwa moja kutoka kwenye DC ya mzizi wa forest.<sup>[[5]](#references)</sup> Ikiwa mshambuliaji anaweza pia kusoma `msDS-ManagedPasswordId` ya gMSA ya kikoa mama, GoldenGMSA inaweza kukokotoa nenosiri la akaunti hiyo ya mzazi; uchujaji wa SID hauzuii shambulio hili la kriptografia.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Ugunduzi, Udhibiti na Urejeshaji

* Sanidi SACL kwenye kontena la **Master Root Keys**, irithishwe na vitu vya `msKds-ProvRootKey`, kwa usomaji uliofanikiwa wa `msKds-RootKeyData`. Uwekaji wa ukaguzi wa Ufikiaji wa Huduma ya Saraka ukiwa umewashwa, uchimbuzi wa mtandaoni huzalisha tukio la Usalama **4662**; chunguza watendaji ambao si DC zinazotarajiwa au waendeshaji wa Tier-0. Pia kagua mabadiliko kwenye SACL hizi na ACL za vitu vya root-key.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Shambulio kutoka kwa kikoa mtoto kwenda kwa kikoa mzazi husoma kitu cha KDS kutoka kwenye nakala ya ndani ya DC ya kikoa mtoto iliyodukuliwa, kwa hiyo kikoa cha mzizi wa msitu huenda kisione usomaji huo. Katika kikoa mzazi, kagua usomaji uliofanikiwa wa `msDS-ManagedPasswordId` (schema GUID `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) kwenye vitu vya `msDS-GroupManagedServiceAccount` na uchunguze usomaji unaofanywa na principals kutoka kikoa kingine.<sup>[[5]](#references)</sup>
* Linganisha ufikiaji wa kitu cha KDS na logoni zisizo za kawaida za akaunti zinazosimamiwa, pamoja na ongezeko la ghafla la hitilafu za Kerberos/NTLM kwa akaunti za huduma zinazoishia na `$`. Ukokotoaji wa nje ya mtandao baada ya kuibwa hapo awali kwa hifadhidata/chelezo hauonekani kwa DC inayotumika.<sup>[[1]](#references)[[3]](#references)</sup>
* Kubadilisha nenosiri kwa kawaida hakutoshi baada ya root-key kufichuliwa. Utaratibu wa sasa wa urejeshaji wa Microsoft huunda root key mpya ya KDS, huwasha upya KDS kwenye DC zote husika, na kuhamishia akaunti zilizoathiriwa kwenye key hiyo. Ikiwa ukubwa/wakati wa kufichuliwa haujulikani na kusubiri mzunguko salama hakukubaliki, badilisha kila gMSA iliyotumia key iliyoathiriwa; ikiwa ukubwa unajulikana, Microsoft inaeleza mtiririko wa kazi wa urejeshaji rasmi ili kulazimisha mzunguko salama. Thibitisha GUID ya key mpya katika `msDS-ManagedPasswordId` kabla ya kufuta key ya zamani.<sup>[[4]](#references)</sup>
* Chukulia ufikiaji wa hifadhidata na chelezo za DC, urudufishaji wa sehemu ya Configuration, na usimamizi wa KDS root-key kuwa Tier-0. Kupunguza `ManagedPasswordIntervalInDays` hupunguza baadhi ya vipindi vya urejeshaji lakini hakubatilishi root key ambayo tayari imeathiriwa.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Zana

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - utohozi wa key ya akaunti inayosimamiwa nje ya mtandao kutoka kwenye chelezo ya hifadhidata ya DC inayoweza kuandikwa.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - uorodheshaji wa dMSA/gMSA, uzalishaji wa vitambulishi, uthibitishaji wa wagombeaji 1,024, ukokotoaji wa nenosiri, na ubadilishaji wa NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - uorodheshaji wa gMSA/KDS na ukokotoaji wa nenosiri mtandaoni, nje ya mtandao, na kati ya vikoa.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) na [`Impacket`](https://github.com/fortra/impacket) - tumia au thibitisha key za NTLM/AES zilizotoholewa katika majaribio yaliyoidhinishwa.



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Golden dMSA - kupitisha uthibitishaji kwa Akaunti za Huduma Zinazosimamiwa Zilizokasimiwa](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Mashambulizi ya gMSA katika Active Directory](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Hazina ya Semperis/GoldenDMSA kwenye GitHub](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Jinsi ya kurejesha mfumo baada ya shambulio la Golden gMSA](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [Kichujio cha SID kama mpaka wa usalama kati ya vikoa? Sehemu ya 5 - Shambulio la uaminifu la Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - Kukamua faili za ntds.dit hadi tone la mwisho](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - Nyaraka za Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
