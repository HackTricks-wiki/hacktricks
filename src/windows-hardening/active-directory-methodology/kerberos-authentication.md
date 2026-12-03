# <span class="translation-source-anchor" id="kerberos-authentication"></span>Kerberos autentifikacija

{{#include ../../banners/hacktricks-training.md}}

Za prikaz razmene na nivou protokola, sažet u nastavku, pogledajte Tarlogicov članak o Kerberosu.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>Ukratko za napadače
- Kerberos je podrazumevani protokol za AD autentifikaciju; većina lanaca lateralnog kretanja će ga koristiti.
- Razmišljajte kroz **tri faze operatera**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → lozinka/heš/sertifikat za dobijanje **TGT-a**. Ovde se primenjuju **AS-REP roasting**, **over-pass-the-hash / pass-the-key** i **PKINIT** .
  - **TGS-REQ / TGS-REP** → korišćenje TGT-a za dobijanje **servisnih tiketa**. Ovde postaju relevantni **Kerberoasting**, **zloupotreba S4U**, **zloupotreba delegiranja** i većina **tehnika falsifikovanja tiketa** .
  - **AP-REQ / AP-REP** → predstavljanje tiketa servisu. Ovde se odvijaju **pass-the-ticket** i lateralno kretanje specifično za servis.
- Za praktične podsetnike (AS-REP/Kerberoasting, falsifikovanje tiketa, zloupotreba delegiranja itd.) pogledajte:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Koristite ovu stranicu kao indeks za **pregled / „šta se nedavno promenilo”** , a zatim posetite posebne stranice o temama [Kerberoast](kerberoast.md), [delegiranje sa ograničenim pristupom zasnovano na resursima](resource-based-constrained-delegation.md), [sertifikati AD-a / zloupotreba PKINIT-a](ad-certificates.md) ili [zloupotreba BadSuccessor-a / dMSA-a](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Najnovije beleške o napadima (2024–2026)
- **Ojačavanje zaštite RC4 promenilo je podrazumevane vrednosti, a ne sam Kerberos** – savremeno ojačavanje zaštite DC-ova usredsređeno je na **podrazumevane pretpostavljene tipove šifrovanja** za naloge koji **ne** postavljaju izričito `msDS-SupportedEncryptionTypes`. Posle uvođenja iz 2026. godine, za te naloge se na zakrpljenim DC-ovima sve češće podrazumeva **samo AES** , pa slepo oslanjanje na pretpostavke Kerberoast-a sa `/rc4` sve češće ne uspeva. Međutim, **nalozi servisa za koje je RC4 izričito omogućen i dalje su odlične mete za oflajn razbijanje**.<sup>[[1]](#references)</sup>
- **Provera PAC-a je važna za falsifikovane tikete** – ojačavanje potpisa PAC-a iz 2024. znači da **zloupotrebe tipa golden/diamond/sapphire/extraSID** zahtevaju realističnije podatke PAC-a i ispravan kontekst potpisivanja. Nezakrpljeni domeni ili domeni u kojima su zadržani režimi kompatibilnosti/provere ostaju lakše mete.<sup>[[2]](#references)</sup>
- **Kerberos zasnovan na sertifikatima promenio se dva puta**:
  - **Čvrsto vezivanje sertifikata** (vremenski okvir KB5014754) čini neprecizno mapiranje sertifikata na naloge manje pouzdanim u okruženjima sa potpuno sprovedenim pravilima.
  - **CVE-2025-26647** dodao je još jedan sloj zaštite za mapiranja `altSecurityIdentities` koja koriste identifikator ključa subjekta sertifikata. Zato su nivo zakrpa, stanje sprovođenja pravila ili provere i izričita konfiguracija mapiranja važni pri proceni pass-the-certificate i srodnih putanja zasnovanih na sertifikatima.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> Za PKINIT, KDC takođe proverava putanju sertifikata i potvrđuje da je izdavač pouzdan preko NTAuth skladišta.<sup>[[8]](#references)</sup>
- **Zloupotreba delegiranja između domena/šuma i dalje je veoma aktuelna** – Windows podržava savremene tokove **S4U2Self/S4U2Proxy** između Kerberos oblasti, tako da su atributi za delegiranje koji se mogu menjati u drugom domenu i dalje vredni. Prepreka je obično vernost alata i detalji poverenja/politika, a ne podrška protokola.
- **Rekurzivni RBCD u više domena važan je u praksi** – u šumovima sa 3 ili više domena, **S4U2Self/S4U2Proxy** može rekurzivno da prolazi kroz upućivanja poverenja, a zloupotreba **bez SPN-a** može zahtevati završni korak **`S4U2Self+U2U`** i obradu tiketa koja zavisi od RC4. Pogledajte [Delegiranje sa ograničenjima zasnovano na resursima](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **Windows Server 2025 je uveo delegirane upravljane servisne naloge (dMSA)** i njihovu logiku migracije. Ako u domenu iz 2025. uočite delegirana prava nad OU-ovima ili objektima servisnih naloga, pogledajte namensku stranicu [BadSuccessor](acl-persistence-abuse/BadSuccessor.md), umesto da to smatrate „samo još jednim gMSA-om”.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Brze provere za operatere u savremenim domenima

Pre nego što odaberete put napada na Kerberos, brzo odgovorite na četiri pitanja:

1. **Koji nalozi još podržavaju RC4?**
2. **Za koje korisnike nije potrebna prethodna autentifikacija?**
3. **Koji objekti omogućavaju zloupotrebu delegiranja?**
4. **Koji delovi domena su dovoljno novi da sprovode najnovija ojačavanja zaštite?**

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

Praktično tumačenje:
- Ako su **zanimljivi nalozi sa SPN-om izričito kompatibilni sa RC4**, Kerberoasting ostaje jeftin i brz.
- Ako većina servisnih naloga ima **nepodešenu eksplicitnu konfiguraciju tipa šifrovanja**, očekujte ponašanje **isključivo sa AES-om** na ažuriranim kontrolerima domena iz 2026. i planirajte sporije probijanje lozinki van mreže ili drugačiji put.
- Ako je prisutno **RBCD / KCD / delegiranje bez ograničenja** , S4U je često bolji izbor od napada grubom silom.
- Ako se koristi **autentifikacija sertifikatom** , imajte na umu da neuspešan PKINIT put **ne** znači uvek da je sertifikat beskoristan; u mnogim okruženjima isti sertifikat i dalje može da se koristi za zloupotrebu **Schannel/LDAPS** (pogledajte [Sertifikati AD-a / zloupotreba PKINIT-a](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Uobičajene Kerberos greške koje menjaju plan napada
- **`KDC_ERR_ETYPE_NOTSUPP`** → Ciljni nalog / DC neće koristiti tip šifrovanja koji ste zatražili. Prestanite da pokušavate samo sa RC4; navedite **AES ključeve** ili umesto toga zatražite materijal za Kerberoasting sa **AES-om** .
- **`KRB_AP_ERR_MODIFIED`** → Verovatno imate **pogrešan ključ servisa**, **pogrešan SPN** ili falsifikovani tiket koji se ne poklapa sa servisnim nalogom koji ga zapravo dešifruje.
- **`KRB_AP_ERR_SKEW`** → Vreme na vašem sistemu nije tačno. Sinhronizujte ga sa DC-om pre nego što otklanjate bilo koji drugi problem.
- **`KDC_ERR_BADOPTION`** tokom tokova S4U / delegiranja → često ukazuje na **osetljive korisnike / korisnike kojima se ne može delegirati**, pogrešan model delegiranja ili pokušaj korišćenja **klasičnog KCD-a** tamo gde bi samo **RBCD** prihvatio S4U2Self tiket koji se ne može prosleđivati.

## <span class="translation-source-anchor" id="references"></span>Literatura
- [1] [Microsoft Learn - Otkrivanje i otklanjanje upotrebe RC4 u Kerberosu](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Microsoft Support - Najnovije smernice za jačanje zaštite Windowsa i važni datumi](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Kako Kerberos funkcioniše? – Teorija](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - Искориставање RBCD-а у окружењима са више домена и шума: 2. део](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Microsoft подршка - KB5014754 промене у потврди идентитета заснованој на сертификатима](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647 рањивост мапирања Kerberos сертификата](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - Преглед делегираних управљаних налога услуге](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - Захтеви за сертификате паметних картица и KDC валидација](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
