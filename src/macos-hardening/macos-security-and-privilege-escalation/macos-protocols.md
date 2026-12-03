# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Huduma na Itifaki za Mtandao za macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Huduma za Ufikiaji wa Mbali

Hizi ni huduma za kawaida za kufikia mifumo ya macOS ukiwa mbali.<sup>[[11]](#references)</sup>\
Unaweza kuwezesha/kuzima huduma hizi katika `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, inayojulikana kama “Kushiriki Skrini” (tcp:5900)
- **SSH**, inayoitwa “Kuingia kwa Mbali” (tcp:22)
- **Apple Remote Desktop** (ARD), au “Usimamizi wa Mbali” (tcp:3283, tcp:5900)
- **AppleEvent**, inayojulikana kama “Tukio la Apple la Mbali” (tcp:3031)

Angalia kama huduma yoyote imewezeshwa kwa kuendesha:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Kuhesabu usanidi wa kushiriki ulio kwenye kifaa

Unapokuwa tayari na uwezo wa kutekeleza msimbo kwenye Mac, **angalia hali iliyosanidiwa**, si soketi zinazosikiliza pekee. Kwa kawaida, `systemsetup` na `launchctl` hukueleza kama huduma imewezeshwa kiutawala, huku `kickstart` na `system_profiler` zikisaidia kuthibitisha usanidi halisi wa ARD/Kushiriki:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Kujaribu ARD kwa njia ya pentest

Apple Remote Desktop (ARD) ni toleo lililoboreshwa la [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing) lililoundwa mahususi kwa macOS, lenye vipengele vya ziada. Athari moja kubwa ya kiusalama katika ARD ni mbinu yake ya kuthibitisha nenosiri la skrini ya udhibiti, ambayo hutumia herufi 8 za kwanza pekee za nenosiri, jambo linaloifanya iwe rahisi kushambuliwa kwa [mashambulizi ya kubahatisha nenosiri](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) kwa kutumia zana kama Hydra au [GoRedShell](https://github.com/ahhh/GoRedShell/), kwa kuwa hakuna vikomo vya kasi vilivyowekwa kwa chaguomsingi.<sup>[[2]](#references)</sup>

Matukio yaliyo hatarini yanaweza kutambuliwa kwa kutumia hati ya `vnc-info` ya **nmap**. Huduma zinazotumia `VNC Authentication (2)` ziko hatarini hasa kushambuliwa kwa kubahatisha nenosiri kwa sababu nenosiri hukatwa na kubaki na herufi 8.

Ili kuwezesha ARD kwa kazi mbalimbali za usimamizi kama vile kupandisha viwango vya ruhusa, kufikia GUI, au kufuatilia watumiaji, tumia amri ifuatayo:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD hutoa viwango mbalimbali vya udhibiti, ikiwemo kutazama, udhibiti wa pamoja, na udhibiti kamili, huku vipindi vikiendelea hata baada ya kubadilisha nenosiri la mtumiaji. Huruhusu kutuma amri za Unix moja kwa moja na kuzitekeleza kama root kwa watumiaji wa usimamizi. Vipengele muhimu ni pamoja na kuratibu kazi na kutafuta kwa Remote Spotlight, vinavyorahisisha utafutaji wa mbali wenye athari ndogo wa faili nyeti kwenye mashine nyingi.

Kwa mtazamo wa mwendeshaji, **Monterey 12.1+ ilibadilisha taratibu za kuwezesha ufikiaji wa mbali** katika makundi ya vifaa yanayosimamiwa. Ikiwa tayari unadhibiti MDM ya kifaa lengwa, amri ya Apple ya `EnableRemoteDesktop` mara nyingi ndiyo njia rahisi na safi zaidi ya kuwezesha utendakazi wa eneo-kazi la mbali kwenye mifumo mipya. Ikiwa tayari umepata ufikiaji wa awali kwenye seva pangishi, `kickstart` bado ni muhimu kwa kukagua au kusanidi upya ruhusa za ARD kupitia mstari wa amri.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Matumizi mabaya ya kunakili faili kabla ya uthibitishaji katika Apple Screen Sharing (RFB 003.889 / aina ya usalama 36)

Utafiti wa hivi karibuni kuhusu `screensharingd` umeonyesha kuwa Apple Screen Sharing haitumii uthibitishaji wa kawaida wa VNC pekee kila wakati: matoleo mapya huzungumza **RFB `003.889`** na kutangaza **aina ya usalama `36`**, ambapo **SRP** huthibitisha kwanza na **ChaCha20-Poly1305** huwekwa tu baada ya `ccsrp_server_verify_session` kufanikiwa. Ripoti ya umma inasema hitilafu ilirekebishwa katika **macOS Tahoe 26.6** (**Julai 27, 2026**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Mfumo muhimu wa kukumbuka ni **kupita kwa kichanganuzi cha hali iliyopitwa na wakati**: baada ya usomaji uliofaulu wa urefu wa baiti 4, kila tawi la hitilafu/ukubwa uliozidi lazima lirudishe hitilafu mpya. Katika matoleo yaliyoathiriwa, urefu wa fremu ya SRP wa mpangilio wa big-endian **`>= 32768`** husababisha njia ya kukataa kutumia tena mafanikio ya awali ya `NetBufferRead` (`0`), kwa hiyo mpigaji huweka kipindi kama kimethibitishwa ingawa hakuna uthibitisho wa nenosiri uliofanyika na hakuna usimbaji fiche wa usafirishaji uliosakinishwa. Kwa kuwa baiti ambazo hazijasomwa hubaki kwenye bafa ya soketi iliyoshirikiwa, mshambuliaji anaweza **kuweka pamoja data batili ya SRP na ujumbe wa RFB wa baada ya uthibitishaji ndani ya mlipuko mmoja wa TCP** na kusababisha zitafsiriwe kama **trafiki iliyo wazi iliyothibitishwa**.<sup>[[8]](#references)</sup>

Baada ya kupita huku, ujumbe wa Apple wa umiliki wa **kunakili faili** **`0x22`** huwa **njia ya kusoma/kuandika faili kama root** kwa sababu `screensharingd` huendeshwa kama root:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: kusoma faili yoyote
- `kind=2` / `StartFileReceive`: kuandika faili yoyote
- Thamani tofauti za `sid` hukuwezesha kuweka miamala kadhaa kwenye muunganisho mmoja
- Katika `kind=101` (`NewItem`), weka baiti `14` / `arg[0]` kuwa `0x01` kwa faili ya kawaida, nafasi ya data `+42` iwe ukubwa wa faili wa big-endian **usio sifuri** , na nafasi ya data `+0x5a` iwe modi ya Unix unayotaka (`0600` ikiwa unalenga crontab)

Njia za kuvutia za kutumia vibaya baada ya kuandika kwenye njia zinazoweza kuandikwa ni pamoja na **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`**, na **`/var/root/.ssh/authorized_keys`**. **SIP haizuii kupita kwa uthibitishaji wala kusoma faili kama root**, lakini huzuia baadhi ya lengwa za uandishi kama vile **`/var/at`**, kwa hiyo utekelezaji unaotegemea cron hufanya kazi tu SIP ikiwa imezimwa. Kwenye mifumo ambayo SIP imewashwa kwa chaguo-msingi, fikiria kuhusu **"kuandika faili kama root kwenye faili zinazotumiwa kiotomatiki zenye mapendeleo"** badala ya utekelezaji wa msimbo wa papo hapo.<sup>[[8]](#references)</sup>

Mtego mwingine wa SRP uliotajwa katika utafiti huo: seva lazima zithibitishe **`A mod N != 0`** (kulingana na RFC 5054), si tu `A > 0`. Kukubali **`A = N`** kunaweza kulazimisha siri ya pamoja kuwa sifuri na kudhoofisha uthibitishaji wa nenosiri.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Mawazo ya utambuzi**

- Vipindi vya aina ya usalama `36` ambapo urefu wa fremu ya kwanza ya SRP ni **`>= 32768`**
- Vipindi vinavyoanza kuchakata trafiki ya kunakili faili ya maandishi wazi **`0x22`** kabla ya uthibitisho wowote wa SRP kufanikiwa / usimbaji fiche kusakinishwa
- Majaribio ya kurudia ya muda mfupi dhidi ya **TCP/5900** pamoja na thamani nyingi za `sid` za kunakili faili ndani ya mlipuko mmoja
- Kuundwa kusikotarajiwa kwa **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, au **`/var/root/.ssh/authorized_keys`** baada ya kuweka wazi Kipengele cha Kushiriki Skrini

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Kujaribu usalama wa Apple Events za Mbali (RAE / EPPC)

Apple hukiita kipengele hiki **Uandishi wa Programu za Mbali** katika Mipangilio ya Mfumo ya kisasa. Chini ya pazia, hufichua **Kidhibiti cha Apple Event** kwa mbali kupitia **EPPC** kwenye **TCP/3031** kupitia huduma ya `com.apple.AEServer`. Palo Alto Unit 42 ilikiangazia tena kama njia ya vitendo ya **kusonga baadaye ndani ya macOS** , kwa sababu vitambulisho halali pamoja na huduma ya RAE iliyowashwa humwezesha mwendeshaji kuendesha programu zinazoweza kuandikiwa hati kwenye Mac ya mbali.<sup>[[6]](#references)</sup>

Ukaguzi muhimu:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Ikiwa tayari una ufikiaji wa msimamizi/root kwenye lengwa na unataka kuiwasha:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Jaribio la msingi la muunganisho kutoka kwa Mac nyingine:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

Kwa vitendo, hali ya matumizi mabaya haiishii kwenye Finder. **Programu yoyote inayoweza kuandikiwa hati** na inayokubali matukio ya Apple yanayohitajika huwa eneo linaloweza kushambuliwa kwa mbali, jambo linaloifanya RAE ivutie hasa baada ya kuibiwa kwa vitambulisho kwenye mitandao ya ndani ya macOS.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Athari za hivi karibuni za Kushiriki Skrini / ARD (2023-2025)

| Mwaka | CVE | Kipengele | Athari | Imerekebishwa katika |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Kushiriki Skrini|Uwasilishaji usio sahihi wa kipindi ungeweza kusababisha kompyuta ya mezani au dirisha *lisilo sahihi* kutumwa, na kusababisha kufichuliwa kwa taarifa nyeti|macOS Sonoma 14.2.1 (Des 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Seva ya Kushiriki Skrini|Mtumiaji mwenye ufikiaji wa kushiriki skrini anaweza kuona **skrini ya mtumiaji mwingine** kutokana na tatizo la usimamizi wa hali|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (Okt-Des 2024) <sup>[[7]](#references)</sup>|

**Vidokezo vya kuimarisha usalama**

* Zima *Kushiriki Skrini*/*Usimamizi wa Mbali* wakati hazihitajiki kabisa.
* Sasisha macOS kikamilifu (kwa kawaida Apple hutoa marekebisho ya usalama kwa matoleo matatu makuu ya hivi karibuni).
* Tumia **Nenosiri Imara** *na* inapowezekana, hakikisha chaguo la *“Watazamaji wa VNC wanaweza kudhibiti skrini kwa kutumia nenosiri”* **limezimwa** .
* Weka huduma hiyo nyuma ya VPN badala ya kuweka TCP 5900/3283 wazi kwa Intaneti.
* Ongeza sheria ya Ngome ya Programu ili kuwekea `ARDAgent` kikomo cha mtandao mdogo wa ndani:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Itifaki ya Bonjour

Bonjour, teknolojia iliyoundwa na Apple, huwezesha **vifaa vilivyo kwenye mtandao mmoja kutambua huduma zinazotolewa na vifaa vingine**. Pia hujulikana kama Rendezvous, **Zero Configuration**, au Zeroconf; huwezesha kifaa kujiunga na mtandao wa TCP/IP, **kuchagua anwani ya IP kiotomatiki**, na kutangaza huduma zake kwa vifaa vingine vya mtandao.

Mitandao ya Usanidi Sifuri, inayotolewa na Bonjour, huhakikisha kuwa vifaa vinaweza:

- **kupata anwani ya IP kiotomatiki** hata kama hakuna seva ya DHCP.
- Kutekeleza **tafsiri ya jina kwenda anwani** bila kuhitaji seva ya DNS.
- **Kugundua huduma** zinazopatikana kwenye mtandao.

Vifaa vinavyotumia Bonjour hujipangia **anwani ya IP kutoka kwenye masafa ya 169.254/16** na kuthibitisha kuwa ni ya kipekee kwenye mtandao. Mac huhifadhi ingizo la jedwali la uelekezaji kwa subnet hii, ambalo linaweza kuthibitishwa kupitia `netstat -rn | grep 169`.

Kwa DNS, Bonjour hutumia **itifaki ya Multicast DNS (mDNS)**. mDNS hufanya kazi kupitia **mlango 5353/UDP**, kwa kutumia **maswali ya kawaida ya DNS** lakini yakielekezwa kwenye **anwani ya multicast 224.0.0.251**. Mbinu hii huhakikisha kuwa vifaa vyote vinavyosikiliza kwenye mtandao vinaweza kupokea na kujibu maswali, na hivyo kuwezesha kusasisha rekodi zake.

Kila kifaa kinapojiunga na mtandao, hujichagulia jina, ambalo kwa kawaida huishia kwa **.local** na linaweza kutokana na jina la mpangishaji au kuzalishwa kwa nasibu.

Ugunduzi wa huduma ndani ya mtandao huwezeshwa na **DNS Service Discovery (DNS-SD)**. Kwa kutumia muundo wa rekodi za DNS SRV, DNS-SD hutumia **rekodi za DNS PTR** kuwezesha kuorodhesha huduma nyingi. Mteja anayetafuta huduma mahususi ataomba rekodi ya PTR ya `<Service>.<Domain>`, na kupokea orodha ya rekodi za PTR zilizoumbizwa kama `<Instance>.<Service>.<Domain>` ikiwa huduma hiyo inapatikana kutoka kwa wapangishaji wengi.

Huduma ya `dns-sd` inaweza kutumika **kugundua na kutangaza huduma za mtandao**. Hapa kuna baadhi ya mifano ya matumizi yake:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Kutafuta Huduma za SSH

Ili kutafuta huduma za SSH kwenye mtandao, tumia amri ifuatayo:

```bash
dns-sd -B _ssh._tcp
```

Amri hii huanzisha uvinjari wa huduma za \_ssh.\_tcp na kutoa maelezo kama vile muhuri wa muda, alama, kiolesura, kikoa, aina ya huduma na jina la mfano.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Kutangaza Huduma ya HTTP

Ili kutangaza huduma ya HTTP, unaweza kutumia:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Amri hii husajili huduma ya HTTP iitwayo "Index" kwenye mlango wa 80, ikiwa na njia ya `/index.html`.

Kisha, ili kutafuta huduma za HTTP kwenye mtandao:

```bash
dns-sd -B _http._tcp
```

Huduma inapoanza, hutangaza upatikanaji wake kwa vifaa vyote vilivyo kwenye subnet kwa kutangaza uwepo wake kwa njia ya multicast. Vifaa vinavyovutiwa na huduma hizi havihitaji kutuma maombi, bali husikiliza tu matangazo haya.

Kwa kiolesura kinachofaa zaidi kwa mtumiaji, programu ya **Discovery - DNS-SD Browser** , inayopatikana kwenye Apple App Store, inaweza kuonyesha huduma zinazotolewa kwenye mtandao wako wa ndani.

Vinginevyo, hati maalum zinaweza kuandikwa ili kuvinjari na kugundua huduma kwa kutumia maktaba ya `python-zeroconf`. Hati ya [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) inaonyesha jinsi ya kuunda kivinjari cha huduma za `_http._tcp.local.`, na kuchapisha huduma zilizoongezwa au kuondolewa:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Utafutaji wa Bonjour mahususi kwa macOS

Katika mitandao ya macOS, Bonjour mara nyingi ndiyo njia rahisi zaidi ya kupata **sehemu za usimamizi wa mbali** bila kuwasiliana moja kwa moja na lengo. Apple Remote Desktop yenyewe inaweza kugundua wateja kupitia Bonjour, kwa hivyo data hiyo hiyo ya ugunduzi ni muhimu kwa mshambulizi.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Kwa mbinu pana zaidi za **kughushi mDNS, kujifanya kifaa kingine na ugunduzi kati ya mitandao midogo** , angalia ukurasa maalum:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Kuhesabu huduma za Bonjour kupitia mtandao

* **Nmap NSE** – gundua huduma zinazotangazwa na seva pangishi moja:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Hati ya `dns-service-discovery` hutuma swali la `_services._dns-sd._udp.local` kisha kuorodhesha kila aina ya huduma iliyotangazwa. 

* **mdns_recon** – zana ya Python inayochanganua safu nzima kutafuta vijibu vya mDNS *vilivyosanidiwa vibaya* vinavyojibu maswali ya unicast (ni muhimu kutafuta vifaa vinavyofikika kupitia mitandao midogo/WAN):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Hii itarudisha seva pangishi zinazotoa SSH kupitia Bonjour nje ya kiungo cha ndani. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Mazingatio ya usalama na udhaifu wa hivi karibuni (2024-2025)

| Mwaka | CVE | Ukali | Tatizo | Imerekebishwa katika |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Wastani|Hitilafu ya kimantiki katika *mDNSResponder* iliruhusu pakiti iliyoundwa mahsusi kusababisha **kunyimwa huduma**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (Septemba 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Juu|Tatizo la usahihi katika *mDNSResponder* lingeweza kutumiwa vibaya kwa **kupandisha haki za mtumiaji ndani ya mfumo**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (Mei 2025) <sup>[[5]](#references)</sup>|

**Mwongozo wa kupunguza hatari**

1. Zuia UDP 5353 kwenye wigo wa *kiungo cha ndani* – izuie au punguza kasi yake kwenye vidhibiti vya wireless, vipanga njia na ngome za mifumo pangishi.
2. Zima Bonjour kabisa kwenye mifumo isiyohitaji ugunduzi wa huduma:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Kwa mazingira ambamo Bonjour inahitajika ndani ya mtandao lakini haipaswi kamwe kuvuka mipaka ya mtandao, tumia vizuizi vya wasifu wa *AirPlay Receiver* (MDM) au seva mbadala ya mDNS.
4. Washa **System Integrity Protection (SIP)** na usasishe macOS kila wakati – udhaifu wote wawili hapo juu ulizibwa haraka, lakini ulitegemea SIP kuwashwa ili kutoa ulinzi kamili.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Kuzima Bonjour

Ikiwa kuna wasiwasi kuhusu usalama au sababu nyingine za kuzima Bonjour, inaweza kuzimwa kwa kutumia amri ifuatayo:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kitabu cha Mwongozo cha Mdukuzi wa Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - Ujanja wa Red Team kwenye macOS 206: ARD (Itifaki ya Apple Remote Desktop)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - Kusogea kwa Mshambuliaji Kando kwenye macOS: Mbinu za Kipekee na Maarufu na Mifano Halisi](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Usaidizi wa Apple - Kuhusu maudhui ya usalama ya macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Utekelezaji wa Msimbo wa Mbali kwenye Apple Screen Sharing Kabla ya Uthibitishaji](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Usaidizi wa Apple - Kuhusu maudhui ya usalama ya macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - Kutumia Itifaki ya Secure Remote Password (SRP) kwa Uthibitishaji wa TLS](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Sanaa ya Programu Hasidi za Mac, Juzuu ya I: Uchambuzi - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
