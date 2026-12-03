# <span class="translation-source-anchor" id="kerberos-authentication"></span>Uthibitishaji wa Kerberos

{{#include ../../banners/hacktricks-training.md}}

Kwa maelezo ya hatua kwa hatua ya kiwango cha itifaki kuhusu ubadilishanaji uliofupishwa hapa chini, tazama makala ya Kerberos ya Tarlogic.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>Muhtasari mfupi kwa washambuliaji
- Kerberos ndiyo itifaki chaguomsingi ya uthibitishaji wa AD; misururu mingi ya kusogea baadaye itaitumia.
- Fikiria katika **awamu tatu za uendeshaji**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → nenosiri/hash/cheti ili kupata **TGT**. Hapa ndipo **uvunaji wa AS-REP**, **over-pass-the-hash / pass-the-key**, na **PKINIT** hutumika.
  - **TGS-REQ / TGS-REP** → tumia TGT kupata **tiketi za huduma**. Hapa ndipo **Kerberoasting**, **matumizi mabaya ya S4U**, **matumizi mabaya ya ukabidhi**, na mbinu nyingi za **kutengeneza tiketi ghushi** huwa muhimu.
  - **AP-REQ / AP-REP** → wasilisha tiketi kwa huduma. Hapa ndipo **pass-the-ticket** na usogezaji wa baadaye unaolenga huduma mahususi hutokea.
- Kwa laha za muhtasari za vitendo (AS-REP/Kerberoasting, kughushi tiketi, matumizi mabaya ya ukabidhi, n.k.) tazama:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Tumia ukurasa huu kama faharasa ya **muhtasari / “kilichobadilika hivi karibuni”** , kisha nenda kwenye kurasa mahususi za [Kerberoast](kerberoast.md), [Ukabidhi Wenye Vikwazo Unaotegemea Rasilimali](resource-based-constrained-delegation.md), [Vyeti vya AD / matumizi mabaya ya PKINIT](ad-certificates.md), au [matumizi mabaya ya BadSuccessor / dMSA](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Dondoo mpya za mashambulizi (2024–2026)
- **Kuimarishwa kwa RC4 kulibadilisha mipangilio chaguomsingi, si Kerberos yenyewe** – uimarishaji wa kisasa wa DC hulenga **aina za usimbaji fiche zinazochukuliwa kuwa chaguomsingi** kwa akaunti ambazo **hazijaweka** wazi `msDS-SupportedEncryptionTypes`. Baada ya usambazaji wa 2026, akaunti hizo zinazidi kutumia **AES pekee** kwa chaguomsingi kwenye DC zilizowekewa viraka, kwa hiyo dhana zisizothibitishwa za Kerberoast za `/rc4` hukosea mara nyingi zaidi. Hata hivyo, **akaunti za huduma ambazo RC4 imewashwa waziwazi bado ni malengo bora ya kuvunja nenosiri nje ya mtandao**.<sup>[[1]](#references)</sup>
- **Utekelezaji wa uthibitishaji wa PAC ni muhimu kwa tiketi ghushi** – uimarishaji wa sahihi za PAC wa 2024 unamaanisha kuwa **matumizi mabaya ya aina ya golden/diamond/sapphire/extraSID** yanahitaji data halisi zaidi ya PAC na muktadha sahihi wa kutia sahihi. Vikoa ambavyo havijawekewa viraka au vilivyoachwa katika hali za uoanifu/ukaguzi hubaki kuwa malengo rahisi zaidi.<sup>[[2]](#references)</sup>
- **Kerberos inayotegemea vyeti ilibadilika mara mbili**:
  - **Ufungamanisho thabiti wa cheti** (ratiba ya KB5014754) hufanya ulinganishaji usio makini wa cheti na akaunti usiwe wa kutegemewa katika mazingira ambako utekelezaji umekamilika.
  - **CVE-2025-26647** iliongeza safu nyingine ya uimarishaji kuhusu ulinganishaji wa `altSecurityIdentities` unaotumia Kitambulisho cha Ufunguo wa Mhusika wa cheti. Kwa hiyo, kiwango cha viraka, hali ya utekelezaji au ukaguzi, na usanidi wa wazi wa ulinganishaji ni muhimu wakati wa kutathmini pass-the-certificate na njia nyingine zinazohusiana na vyeti.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> Kwa PKINIT, KDC pia huthibitisha njia ya cheti na hukagua kwamba mtoaji anaaminika kupitia hifadhi ya NTAuth.<sup>[[8]](#references)</sup>
- **Matumizi mabaya ya ugawaji mamlaka kati ya vikoa/misitu bado yanaendelea sana** – Windows inasaidia mtiririko wa kisasa wa **S4U2Self/S4U2Proxy** kati ya realm, kwa hivyo sifa za ugawaji mamlaka zinazoweza kuandikwa katika kikoa kingine bado zina thamani. Kikwazo kwa kawaida ni uaminifu wa zana na maelezo ya uaminifu/sera, si usaidizi wa itifaki.
- **RBCD inayojirudia katika vikoa vingi ni muhimu kiutendaji** – katika misitu yenye vikoa 3 au zaidi, **S4U2Self/S4U2Proxy** inaweza kujirudia kupitia marejeo ya uaminifu, na matumizi mabaya ya **bila SPN** yanaweza kuhitaji hatua ya mwisho ya **`S4U2Self+U2U`** pamoja na ushughulikiaji wa tiketi unaotegemea RC4. Angalia [Ugawaji Mamlaka Uliozuiwa kwa Msingi wa Rasilimali](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **Windows Server 2025 ilianzisha Akaunti za Huduma Zinazosimamiwa zilizokabidhiwa (dMSA)** na mantiki yake ya uhamishaji. Ukiona haki zilizokabidhiwa kwenye OU au vipengee vya akaunti za huduma katika kikoa cha 2025, angalia [ukurasa maalum wa BadSuccessor](acl-persistence-abuse/BadSuccessor.md) badala ya kuichukulia kama “gMSA nyingine tu”.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Ukaguzi wa haraka kwa waendeshaji katika vikoa vya kisasa

Kabla ya kuchagua njia ya mashambulizi ya Kerberos, jibu haraka maswali manne:

1. **Ni akaunti zipi bado zinaweza kutumia RC4?**
2. **Ni watumiaji gani ambao hawahitaji uthibitishaji wa awali?**
3. **Ni vipengee gani vinavyowezesha matumizi mabaya ya ugawaji mamlaka?**
4. **Ni sehemu zipi za kikoa ambazo ni mpya vya kutosha kutekeleza uimarishaji wa hivi karibuni?**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

Tafsiri ya kiutendaji:
- Ikiwa **akaunti za SPN zinazovutia zimeruhusu RC4 waziwazi**, Kerberoasting hubaki kuwa nafuu na ya haraka.
- Ikiwa akaunti nyingi za huduma **hazina usanidi dhahiri wa etype**, tarajia tabia ya **AES pekee** kwenye DC za 2026 zilizosasishwa na ujipange kwa uvunjaji wa nenosiri nje ya mtandao ulio polepole zaidi au njia tofauti.
- Ikiwa **RBCD / KCD / ugawaji mamlaka usio na vizuizi** upo, mara nyingi S4U ni bora kuliko kutumia nguvu ghafi.
- Ikiwa **uthibitishaji wa cheti** unatumika, kumbuka kuwa njia ya PKINIT ikishindwa **haimaanishi** kila mara kwamba cheti hakina manufaa; katika mazingira mengi cheti hicho hicho bado hufanya kazi kwa matumizi mabaya ya **Schannel/LDAPS** (angalia [Vyeti vya AD / matumizi mabaya ya PKINIT](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Makosa ya kawaida ya Kerberos yanayobadilisha mpango wa shambulizi
- **`KDC_ERR_ETYPE_NOTSUPP`** → Akaunti lengwa / DC haitatumia aina ya usimbaji fiche uliyoomba. Acha kujaribu tena kwa RC4 pekee; toa **funguo za AES** au omba nyenzo za Kerberoasting za **AES** badala yake.
- **`KRB_AP_ERR_MODIFIED`** → Huenda una **ufunguo usio sahihi wa huduma**, **SPN isiyo sahihi**, au tiketi ghushi isiyolingana na akaunti ya huduma inayoifungua kwa usimbuaji.
- **`KRB_AP_ERR_SKEW`** → Saa yako si sahihi. Sawazisha muda na DC kabla ya kuchunguza jambo lingine lolote.
- **`KDC_ERR_BADOPTION`** wakati wa mtiririko wa S4U / ugawaji mamlaka → mara nyingi humaanisha **watumiaji nyeti/wasioruhusiwa kukabidhiwa mamlaka**, modeli isiyo sahihi ya ugawaji mamlaka, au kwamba unajaribu kutumia **KCD ya kawaida** ilhali **RBCD** pekee ndiyo inayokubali tiketi ya S4U2Self isiyoweza kuendelezwa.

## <span class="translation-source-anchor" id="references"></span>Marejeleo
- [1] [Microsoft Learn - Tambua na urekebishe matumizi ya RC4 katika Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Usaidizi wa Microsoft - Mwongozo wa hivi karibuni wa uimarishaji wa Windows na tarehe muhimu](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Kerberos hufanya kazi vipi? – Nadharia](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - Kutumia vibaya RBCD katika mazingira ya vikoa tofauti na misitu tofauti: Sehemu ya 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Usaidizi wa Microsoft - KB5014754 mabadiliko ya uthibitishaji unaotegemea cheti](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647 udhaifu wa ulinganishaji wa cheti cha Kerberos](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - Muhtasari wa akaunti za huduma zinazosimamiwa zilizokasimiwa](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - Mahitaji ya cheti cha kadi janja na uthibitishaji wa KDC](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
