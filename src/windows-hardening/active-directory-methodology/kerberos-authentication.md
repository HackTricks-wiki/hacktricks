# <span class="translation-source-anchor" id="kerberos-authentication"></span>Kerberos-verifikasie

{{#include ../../banners/hacktricks-training.md}}

Vir ’n protokolvlak-deurloop van die uitruilings wat hieronder opgesom word, sien Tarlogic se Kerberos-artikel.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>Kortliks vir aanvallers
- Kerberos is die verstekverifikasieprotokol vir AD; die meeste laterale-bewegingskettings sal daarmee te doen kry.
- Dink in **drie operateurfases**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → gebruik ’n wagwoord/hash/sertifikaat om ’n **TGT** te kry. Dit is waar **AS-REP-roasting**, **over-pass-the-hash / pass-the-key** en **PKINIT** ter sprake kom.
  - **TGS-REQ / TGS-REP** → gebruik ’n TGT om **dienskaartjies** te kry. Dit is waar **Kerberoasting**, **S4U-misbruik**, **delegasiemisbruik** en die meeste **kaartjie-smeepraktyke** ter sprake kom.
  - **AP-REQ / AP-REP** → bied die kaartjie aan die diens aan. Dit is waar **pass-the-ticket** en diensspesifieke laterale beweging plaasvind.
- Vir praktiese cheat sheets (AS-REP/Kerberoasting, kaartjie-smee, delegasiemisbruik, ens.) sien:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Gebruik hierdie bladsy as die **oorsig / “wat het onlangs verander?”** -indeks, en gaan dan na die toegewyde bladsye vir [Kerberoast](kerberoast.md), [Hulpbron-gebaseerde beperkte delegering](resource-based-constrained-delegation.md), [AD-sertifikate / PKINIT-misbruik](ad-certificates.md), of [BadSuccessor / dMSA-misbruik](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Onlangse aanvalnotas (2024–2026)
- **RC4-verharding het die verstekwaardes verander, nie Kerberos self nie** – moderne verharding van DC’s fokus op die **verstek-enkripsietipes wat aanvaar word** vir rekeninge wat **nie** `msDS-SupportedEncryptionTypes` uitdruklik stel nie. Ná die ontplooiing in 2026 gebruik daardie rekeninge toenemend **slegs AES** as verstek op gelapte DC’s, dus misluk blinde `/rc4`-Kerberoast-aannames al hoe meer. **Diensrekeninge waarop RC4 uitdruklik geaktiveer is, bly egter uitstekende teikens vir vanlyn kraking**.<sup>[[1]](#references)</sup>
- **Toepassing van PAC-validering is belangrik vir vervalste kaartjies** – PAC-handtekeningverharding in 2024 beteken dat **golden/diamond/sapphire/extraSID-tipe misbruike** meer realistiese PAC-data en die korrekte ondertekeningskonteks vereis. Domeine wat nie gelap is nie, of wat in versoenbaarheids-/ouditagtige ontplooiings agtergelaat is, bly sagter teikens.<sup>[[2]](#references)</sup>
- **Sertifikaatgebaseerde Kerberos het twee keer verander**:
  - **Sterk sertifikaatbinding** (KB5014754-tydlyn) maak slordige sertifikaat-na-rekening-karterings minder betroubaar in omgewings waar dit ten volle afgedwing word.
  - **CVE-2025-26647** het ’n verdere verhardingslaag bygevoeg vir `altSecurityIdentities`-karterings wat ’n sertifikaat se Subject Key Identifier gebruik. Pleistervlak, afdwingings- of ouditstatus en uitdruklike karteringsopstelling is dus belangrik wanneer pass-the-certificate en verwante sertifikaatgebaseerde paaie beoordeel word.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> Vir PKINIT, valideer die KDC ook die sertifikaatpad en kontroleer dat die uitreiker deur die NTAuth-winkel vertrou word.<sup>[[8]](#references)</sup>
- **Misbruik van kruisdomein-/kruiswouddelegasie is steeds baie lewendig** – Windows ondersteun moderne **S4U2Self/S4U2Proxy** -vloeie tussen realms, dus is skryfbare delegasie-eienskappe in ’n ander domein steeds waardevol. Die struikelblok is gewoonlik die getrouheid van die nutsgoed en vertrouens-/beleidsbesonderhede, nie protokolondersteuning nie.
- **Rekursiewe RBCD oor veelvuldige domeine is operasioneel belangrik** – in woude met 3 of meer domeine kan **S4U2Self/S4U2Proxy** deur vertrouensverwysings rekursief voortgaan, en **SPN-loos** misbruik kan ’n laaste **`S4U2Self+U2U`** -stap plus RC4-afhanklike kaartjiehantering vereis. Sien [Hulpbrongebaseerde beperkte delegering](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **Windows Server 2025 het gedelegeerde Managed Service Accounts (dMSA’s)** en hul migrasielogika bekendgestel. As jy gedelegeerde regte oor OU’s of diensrekeningobjekte in ’n 2025-domein sien, raadpleeg die toegewyde [BadSuccessor-bladsy](acl-persistence-abuse/BadSuccessor.md) eerder as om dit as “nog ’n gMSA” te behandel.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Vinnige operateurkontroles in moderne domeine

Beantwoord vier vrae vinnig voordat jy ’n Kerberos-aanvalsroete kies:

1. **Watter rekeninge is steeds RC4-versoenbaar?**
2. **Watter gebruikers vereis nie voorafstawing nie?**
3. **Watter objekte maak misbruik van delegering moontlik?**
4. **Watter dele van die domein is nuut genoeg om onlangse verharding af te dwing?**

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

Praktiese interpretasie:
- As **interessante SPN-rekeninge uitdruklik RC4 ondersteun**, bly Kerberoasting goedkoop en vinnig.
- As die meeste diensrekeninge **geen uitdruklike etipe-konfigurasie** het nie, verwag **slegs AES** -gedrag op bygewerkte 2026-DC’s en beplan vir stadiger vanlyn kraakwerk of ’n ander roete.
- As **RBCD / KCD / onbeperkte delegering** aanwesig is, is S4U dikwels beter as brute force.
- As **sertifikaatstawing** gebruik word, onthou dat ’n mislukte PKINIT-roete **nie** altyd beteken dat die sertifikaat nutteloos is nie; in baie omgewings werk dieselfde sertifikaat steeds vir **Schannel/LDAPS** -misbruik (sien [AD-sertifikate / PKINIT-misbruik](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Algemene Kerberos-foute wat die aanvalsplan verander
- **`KDC_ERR_ETYPE_NOTSUPP`** → Die teikenrekening / DC sal nie die enkripsietipe gebruik waarvoor jy gevra het nie. Hou op om slegs met RC4 te probeer; verskaf **AES-sleutels** of versoek eerder **AES** -roastmateriaal.
- **`KRB_AP_ERR_MODIFIED`** → Jy het waarskynlik die **verkeerde dienssleutel**, die **verkeerde SPN**, of ’n vervalste kaartjie wat nie ooreenstem met die diensrekening wat dit werklik dekripteer nie.
- **`KRB_AP_ERR_SKEW`** → Jou klok is verkeerd. Sinkroniseer met die DC voordat jy enigiets anders ontfout.
- **`KDC_ERR_BADOPTION`** tydens S4U-/delegeringsvloeie → beteken dikwels dat daar **sensitiewe/nie-delegeerbare gebruikers** is, dat die verkeerde delegeringsmodel gebruik word, of dat jy **klassieke KCD** probeer gebruik waar slegs **RBCD** ’n nie-aanstuurbare S4U2Self-kaartjie sal aanvaar.

## <span class="translation-source-anchor" id="references"></span>Verwysings
- [1] [Microsoft Learn - Bespeur en herstel RC4-gebruik in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Microsoft Support - Jongste riglyne vir Windows-verharding en belangrike datums](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Hoe werk Kerberos? – Teorie](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - Uitbuiting van RBCD in kruis-domein- en kruis-woudomgewings: Deel 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Microsoft-ondersteuning - KB5014754-veranderinge aan sertifikaatgebaseerde verifikasie](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647-kwesbaarheid in Kerberos-sertifikaatkartering](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - Oorsig van gedelegeerde bestuurde diensrekeninge](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - Vereistes vir slimkaartsertifikate en KDC-validering](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
