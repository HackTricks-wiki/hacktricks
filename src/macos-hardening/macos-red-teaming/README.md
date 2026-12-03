# <span class="translation-source-anchor" id="macos-red-teaming"></span>Red timiranje na macOS-u

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="abusing-mdms"></span>Zloupotreba MDM sistema

- JAMF Pro: `jamf checkJSSConnection`
- Kandji

Ako uspete da **kompromitujete administratorske akreditive** za pristup platformi za upravljanje, **potencijalno možete kompromitovati sve računare** tako što ćete na njih distribuirati zlonamerni softver.

Za red timiranje u MacOS okruženjima, toplo se preporučuje da razumete kako MDM sistemi funkcionišu:


{{#ref}}
macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="using-mdm-as-a-c2"></span>Korišćenje MDM-a kao C2 sistema

MDM će imati dozvolu da instalira, pregleda ili uklanja profile, instalira aplikacije, kreira lokalne administratorske naloge, postavlja lozinku firmvera, menja FileVault ključ...

Da biste pokrenuli sopstveni MDM, potrebno je da **vaš CSR potpiše dobavljač**, što biste mogli da pokušate da dobijete pomoću [**https://mdmcert.download/**](https://mdmcert.download/). A za pokretanje sopstvenog MDM-a za Apple uređaje možete koristiti [**MicroMDM**](https://github.com/micromdm/micromdm).

Upis u MDM **ne** čini automatski TLS sertifikat servera za upravljanje pouzdanim CA-om niti dodeljuje identitet za potpisivanje aplikacija. Ako server koristi privatni CA, njegovi korenski i posredni sertifikati moraju biti obezbeđeni u profilu za upis ili u zasebnom profilu poverenja. Identitet klijenta koji se koristi za MDM autentifikaciju je zaseban sertifikat.<sup>[[7]](#references)</sup>

Preuzeti profil za upis u MDM (`.mobileconfig`) mora da se otvori i odobri u odeljku **System Settings → General → Device Management**. Samo smeštanje tog profila u `.pkg` instaliran kao root ili u ZIP arhivu otvorenu u Safariju neće neprimetno upisati aktuelni Mac. Pogledajte [ponašanje konfiguracionih profila](../macos-auto-start-locations.md#configuration-profiles-mobileconfig).<sup>[[8]](#references)</sup>

Automatski upis uređaja tokom Pomoćnika za podešavanje zaseban je postupak. Pogledajte [neovlašćeni upis uređaja druge organizacije](macos-mdm/enrolling-devices-in-other-organisations.md) da biste saznali više o različitim preduslovima.<sup>[[9]](#references)</sup>

**Mythic agent Orthrus** koristi ovu tehniku.

### <span class="translation-source-anchor" id="deploying-a-package-through-a-controlled-mdm"></span>Postavljanje paketa putem kontrolisanog MDM-a

Na **nadgledanom Mac računaru koji koristi macOS 26 ili noviji**, kontrola MDM usluge omogućava deklaraciju `com.apple.configuration.package` u sistemskom opsegu.<sup>[[10]](#references)</sup> Paket mora imati potpis koji uređaj može da proveri, ali za njegovu aplikaciju nije potreban zaseban Developer ID potpis: Gatekeeper ne proverava aplikacije instalirane putem upravljanja uređajima.<sup>[[11]](#references)</sup> Samo pouzdan TLS sertifikat servera ne daje operatoru privatni ključ niti pravo na potpisivanje koje je potrebno za potpisivanje tog paketa.<sup>[[11]](#references)[[12]](#references)</sup>

Napravite potpisani testni paket, izračunajte njegov sažetak i objavite i paket i plist `ManifestURL` preko HTTPS-a. Manifestu je potreban jedan resurs `software-package` sa URL-om i SHA-256 vrednošću, kao i jedinstveni `bundle-identifier` i `bundle-version`.<sup>[[11]](#references)</sup> Zatim pošaljite deklaraciju paketa sa URL-om manifesta i postavite `InstallBehavior.Install` na `Required`; proverite stavku statusa `package.list` da biste videli da li je instalacija uspela ili je došlo do greške.<sup>[[10]](#references)[[11]](#references)</sup>

```bash
pkgbuild --component ./Test.app --install-location /Applications --sign "Package Signing Certificate" ./Test.pkg
shasum -a 256 ./Test.pkg
```

Minimalna deklaracija obavezne instalacije, poslata preko MDM usluge, izgleda ovako (zamenite URL i oba UUID-a).<sup>[[10]](#references)</sup>

```json
{
  "Type": "com.apple.configuration.package",
  "Identifier": "11111111-1111-4111-8111-111111111111",
  "ServerToken": "22222222-2222-4222-8222-222222222222",
  "Payload": {
    "ManifestURL": "https://mdm.example.org/TestPackage.plist",
    "InstallBehavior": {"Install": "Required"}
  }
}
```

### <span class="translation-source-anchor" id="abusing-jamf-pro"></span>Zloupotreba JAMF PRO-a

JAMF može da pokreće **prilagođene skripte** (skripte koje je razvio administrator sistema), **izvorne korisne sadržaje** (kreiranje lokalnog naloga, postavljanje EFI lozinke, nadgledanje datoteka/procesa...) i **MDM** (konfiguracije uređaja, sertifikati uređaja...).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="jamf-self-enrolment"></span>Samostalno registrovanje u JAMF-u

Posetite stranicu kao što je `https://<company-name>.jamfcloud.com/enroll/` da biste proverili da li je **omogućeno samostalno registrovanje**. Ako jeste, možda će **zatražiti pristupne podatke**.

Možete da upotrebite skriptu [**JamfSniper.py**](https://github.com/WithSecureLabs/Jamf-Attack-Toolkit/blob/master/JamfSniper.py) za izvođenje napada isprobavanjem lozinki.

Pored toga, nakon pronalaženja ispravnih pristupnih podataka možda ćete moći da isprobate sve moguće lozinke za druga korisnička imena pomoću sledećeg obrasca:

![Zloupotreba JAMF PRO-a – samostalno registrovanje u JAMF-u: Pored toga, nakon pronalaženja ispravnih pristupnih podataka možda ćete moći da isprobate sve moguće lozinke za druga korisnička imena pomoću sledećeg obrasca](<../../images/image (107).png>)

#### <span class="translation-source-anchor" id="jamf-device-authentication"></span>Autentifikacija JAMF uređaja

<figure><img src="../../images/image (167).png" alt=""><figcaption></figcaption></figure>

Binarna datoteka **`jamf`** sadržala je tajnu za otključavanje priveska za ključeve, koja je u trenutku otkrića bila **zajednička** svima i glasila je: **`jk23ucnq91jfu9aj`**.<sup>[[5]](#references)</sup>\
jamf **ostaje postojan** kao **LaunchDaemon** u datoteci **`/Library/LaunchAgents/com.jamf.management.agent.plist`**

#### <span class="translation-source-anchor" id="jamf-device-takeover"></span>Preuzimanje kontrole nad JAMF uređajem

**URL** adresa **JSS-a** (Jamf Software Server) koju će koristiti **`jamf`** nalazi se u **`/Library/Preferences/com.jamfsoftware.jamf.plist`**.\
Ova datoteka u suštini sadrži URL adresu:

```bash
plutil -convert xml1 -o - /Library/Preferences/com.jamfsoftware.jamf.plist

[...]
	<key>is_virtual_machine</key>
	<false/>
	<key>jss_url</key>
	<string>https://subdomain-company.jamfcloud.com/</string>
	<key>last_management_framework_change_id</key>
	<integer>4</integer>
[...]
```

Dakle, napadač bi mogao da postavi zlonamerni paket (`pkg`) koji **prepisuje ovu datoteku** prilikom instalacije i postavlja **URL adresu Mythic C2 prijemnika Typhon agenta** , čime bi mogao da zloupotrebi JAMF kao C2.

```bash
# After changing the URL you could wait for it to be reloaded or execute:
sudo jamf policy -id 0

# TODO: There is an ID, maybe it's possible to have the real jamf connection and another one to the C2
```

#### <span class="translation-source-anchor" id="jamf-impersonation"></span>Lažno predstavljanje u JAMF-u

Da biste **lažno predstavili komunikaciju** između uređaja i JMF-a, potrebno vam je:

- **UUID** uređaja: `ioreg -d2 -c IOPlatformExpertDevice | awk -F" '/IOPlatformUUID/{print $(NF-1)}'`
- **JAMF privesak za ključeve** iz datoteke `/Library/Application\ Support/Jamf/JAMF.keychain`, koja sadrži sertifikat uređaja

Na osnovu ovih informacija, **napravite virtuelnu mašinu** sa **ukradenim** hardverskim **UUID-om** i sa **isključenim SIP-om**, postavite **JAMF privesak za ključeve** , **ubacite kukicu** u Jamf **agenta** i ukradite njegove podatke.

#### <span class="translation-source-anchor" id="secrets-stealing"></span>Krađa tajni

<figure><img src="../../images/image (1025).png" alt=""><figcaption><p>a</p></figcaption></figure>

Možete i da nadgledate lokaciju `/Library/Application Support/Jamf/tmp/` u potrazi za **prilagođenim skriptama** koje administratori možda žele da izvrše preko Jamf-a, pošto se one **ovde postavljaju, izvršavaju i uklanjaju**. Ove skripte **mogu sadržati pristupne podatke**.

Међутим, **акредитиви** могу бити прослеђени овим скриптама као **параметри**, па би требало да надгледате `ps aux | grep -i jamf` (чак и ако нисте root).

Скрипта [**JamfExplorer.py**](https://github.com/WithSecureLabs/Jamf-Attack-Toolkit/blob/master/JamfExplorer.py) може да ослушкује додавање нових датотека и нове аргументе процеса.

### <span class="translation-source-anchor" id="macos-remote-access"></span>Даљински приступ у macOS-у

Такође и о „посебним“ **мрежним** **протоколима** за **macOS** :


{{#ref}}
../macos-security-and-privilege-escalation/macos-protocols.md
{{#endref}}

## Active Directory

Ponekad ćete naići na to da je **MacOS računar povezan sa AD-om**. U tom slučaju pokušajte da **enumerišete** Active Directory kao što ste navikli. Potražite **pomoć** na sledećim stranicama:


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}


{{#ref}}
../../windows-hardening/active-directory-methodology/
{{#endref}}


{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/
{{#endref}}

Можда ће вам помоћи и неки **локални алат за MacOS** , као што је `dscl`:

```bash
dscl "/Active Directory/[Domain]/All Domains" ls /
```

Постоје и алати за MacOS који аутоматски пописују објекте у AD-у и омогућавају рад са Kerberos-ом:

- [**Machound**](https://github.com/XMCyber/MacHound): MacHound је проширење алата Bloodhound за ревизију, које омогућава прикупљање и унос података о односима у Active Directory-ју на MacOS хостовима.<sup>[[2]](#references)</sup>
- [**Bifrost**](https://github.com/its-a-feature/bifrost): Bifrost је Objective-C пројекат осмишљен за рад са Heimdal krb5 API-јима у macOS-у. Циљ пројекта је да омогући темељније безбедносно тестирање Kerberos-а на macOS уређајима помоћу изворних API-ја, без потребе за другим оквирима или пакетима на циљном систему.
- [**Orchard**](https://github.com/its-a-feature/Orchard): алат JavaScript for Automation (JXA) за пописивање објеката у Active Directory-ју.

### <span class="translation-source-anchor" id="domain-information"></span>Информације о домену

```bash
echo show com.apple.opendirectoryd.ActiveDirectory | scutil
```

### <span class="translation-source-anchor" id="users"></span>Корисници

Три врсте корисника у MacOS-у су:

- **Локални корисници** — њима управља локална OpenDirectory услуга и ни на који начин нису повезани са Active Directory-јем.
- **Мрежни корисници** — привремени корисници Active Directory-ја којима је за аутентификацију потребна веза са DC сервером.
- **Мобилни корисници** — корисници Active Directory-ја са локалном резервном копијом акредитива и датотека.

Локални подаци о корисницима и групама чувају се у фасцикли _/var/db/dslocal/nodes/Default._\
На пример, подаци о кориснику _mark_ чувају се у _/var/db/dslocal/nodes/Default/users/mark.plist_ , а подаци о групи _admin_ у _/var/db/dslocal/nodes/Default/groups/admin.plist_.

Поред веза HasSession и AdminTo, **MacHound додаје три нове везе** у базу података Bloodhound-а:<sup>[[2]](#references)</sup>

- **CanSSH** — ентитет коме је дозвољен SSH приступ хосту
- **CanVNC** — ентитет коме је дозвољен VNC приступ хосту
- **CanAE** — ентитет коме је дозвољено извршавање AppleEvent скрипти на хосту

```bash
#User enumeration
dscl . ls /Users
dscl . read /Users/[username]
dscl "/Active Directory/TEST/All Domains" ls /Users
dscl "/Active Directory/TEST/All Domains" read /Users/[username]
dscacheutil -q user

#Computer enumeration
dscl "/Active Directory/TEST/All Domains" ls /Computers
dscl "/Active Directory/TEST/All Domains" read "/Computers/[compname]$"

#Group enumeration
dscl . ls /Groups
dscl . read "/Groups/[groupname]"
dscl "/Active Directory/TEST/All Domains" ls /Groups
dscl "/Active Directory/TEST/All Domains" read "/Groups/[groupname]"

#Domain Information
dsconfigad -show
```

Više informacija u [https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/](https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/)<sup>[[3]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="computer-password"></span>Lozinka za Computer$

Preuzmite lozinke pomoću:

```bash
bifrost --action askhash --username [name] --password [password] --domain [domain]
```

Lozinki za **`Computer$`** moguće je pristupiti u sistemskom privesku ključeva.

### <span class="translation-source-anchor" id="over-pass-the-hash"></span>Prosleđivanje heša (Over-Pass-The-Hash)

Preuzmite TGT za određenog korisnika i uslugu:

```bash
bifrost --action asktgt --username [user] --domain [domain.com] \
       --hash [hash] --enctype [enctype] --keytab [/path/to/keytab]
```

Kada se preuzme TGT, moguće ga je ubrizgati u trenutnu sesiju pomoću:

```bash
bifrost --action asktgt --username test_lab_admin \
       --hash CF59D3256B62EE655F6430B0F80701EE05A0885B8B52E9C2480154AFA62E78 \
       --enctype aes256 --domain test.lab.local
```

### Kerberoasting

```bash
bifrost --action asktgs --spn [service] --domain [domain.com] \
       --username [user] --hash [hash] --enctype [enctype]
```

Pomoću pribavljenih servisnih tiketa moguće je pokušati pristup deljenim resursima na drugim računarima:

```bash
smbutil view //computer.fqdn
mount -t smbfs //server/folder /local/mount/point
```

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Pristup privesku ključeva

Privezak ključeva verovatno sadrži osetljive informacije koje bi, ako im se pristupi bez prikazivanja upita, mogle pomoći u napredovanju vežbe crvenog tima:


{{#ref}}
macos-keychain.md
{{#endref}}

## <span class="translation-source-anchor" id="external-services"></span>Spoljne usluge

Red teaming na MacOS-u razlikuje se od uobičajenog red teaminga na Windows-u jer je **MacOS obično direktno integrisan sa nekoliko spoljnih platformi**. Uobičajena konfiguracija MacOS-a omogućava pristup računaru pomoću **sinhronizovanih OneLogin akreditiva i pristup nekoliko spoljnih usluga** (kao što su GitHub, AWS...) putem OneLogin-a.

## <span class="translation-source-anchor" id="misc-red-team-techniques"></span>Razne tehnike crvenog tima

### Safari

Kada se datoteka preuzme u Safariju, ako je „bezbedna“, biće **automatski otvorena**. Na primer, ako **preuzmete ZIP arhivu**, ona će automatski biti raspakovana:<sup>[[1]](#references)</sup>

<figure><img src="../../images/image (226).png" alt=""><figcaption></figcaption></figure>



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Gone Apple Pickin': Red Teaming MacOS Environments in 2021 — Cedric Owens (DEF CON 29)](https://www.youtube.com/watch?v=IiMladUbL6E)
- [2] [Predstavljamo MacHound: rešenje za napade zasnovane na macOS Active Directory-ju](https://medium.com/xm-cyber/introducing-machound-a-solution-to-macos-active-directory-based-attacks-2a425f0a22b6)
- [3] [its-a-feature — komande za enumeraciju domena (ekvivalenti za dscl / net / ldapsearch)](https://gist.github.com/its-a-feature/1a34f597fb30985a2742bb16116e74e0)
- [4] [Pređite na tamnu stranu, imamo jabuke: kako upravljanje macOS-om pretvoriti u zlonamerno](https://www.youtube.com/watch?v=pOQOh07eMxY)
- [5] [OBTS v3.0: „Perspektiva napadača o Jamf konfiguracijama“ — Luke Roberts / Calum Hall](https://www.youtube.com/watch?v=ju1IYWUv4ZA)
- [6] [Otkrivanje Active Directory-ja pomoću Mac računara — its-a-feature](https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/)
- [7] [Apple — Upravljanje sertifikatima za usluge upravljanja uređajima i uređaje](https://developer.apple.com/documentation/devicemanagement/managing-certificates-for-device-management-services-and-devices)
- [8] [Apple — Korišćenje konfiguracionih profila na Mac računaru](https://support.apple.com/en-gb/guide/mac-help/mh35561/mac)
- [9] [Apple — Primena profila za upis u upravljanje uređajima](https://developer.apple.com/documentation/devicemanagement/deploying-device-management-enrollment-profiles)
- [10] [Apple — Deklaracija paketa](https://developer.apple.com/documentation/devicemanagement/package)
- [11] [Apple — Instaliranje paketa](https://developer.apple.com/documentation/devicemanagement/installing-packages)
- [12] [Apple — Identiteti](https://developer.apple.com/documentation/security/identities)
{{#include ../../banners/hacktricks-training.md}}
