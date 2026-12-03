# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Orodha Hakiki ya Kupandisha Haki za Linux

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Orodha Hakiki - Kupandisha Haki za Linux



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Zana bora ya kutafuta njia za kupandisha haki za ndani kwenye Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Taarifa za Mfumo](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Pata **taarifa za Mfumo wa Uendeshaji**
- [ ] Kagua [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path), je, kuna **folda inayoweza kuandikwa**?
- [ ] Kagua [**vigeu vya mazingira**](../linux-basics/linux-privilege-escalation/index.html#env-info), je, kuna maelezo nyeti?
- [ ] Tafuta [**matumizi mabaya ya kernel**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **kwa kutumia hati za skripti** (DirtyCow?)
- [ ] Kabla ya kuendesha PoC ya kernel, thibitisha **mahitaji yake halisi**, si `uname -r` pekee: usanifu, chaguo/moduli zinazohitajika za `CONFIG_*`, uundaji wa namespace na vizuizi vinavyotumika. Kwa mfano, jaribu upatikanaji wa namespace za mtumiaji/mtandao kwa `unshare -Urn true`; matumizi mabaya ya kisasa ya netfilter yanaweza kuhitaji `CONFIG_USER_NS`, namespace za mtumiaji zisizohitaji upendeleo na `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Kagua** ikiwa [**toleo la sudo** lina udhaifu wa kiusalama](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** imeshindwa kuthibitisha sahihi](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Kagua [**usanidi usio sahihi wa moduli za kernel na upakiaji wa moduli**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations): `insmod`, `modinfo`, `lsmod`, `dmesg`, utekelezaji wa uthibitishaji wa sahihi na `modules_disabled`.
- [ ] Kagua [**njia za kutumia vibaya kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) ikiwa njia ya msaidizi inaweza kurekebishwa au kuchochewa.
- [ ] Kagua [**njia za /lib/modules zinazoweza kuandikwa**](kernel-modules-and-modprobe.md#writable-libmodules-review), ikijumuisha faili za `.ko*` na metadata ya `modules.*` zinazoweza kuandikwa.
- [ ] Orodhesha zaidi taarifa za mfumo ([tarehe, takwimu za mfumo, taarifa za CPU, vichapishi](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Orodhesha vizuizi zaidi](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Anatoa](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Orodhesha anatoa zilizopachikwa**
- [ ] **Kuna kiendeshi chochote kisichopachikwa?**
- [ ] **Kuna taarifa za kuingia kwenye fstab?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Programu Zilizosakinishwa**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Angalia kama kuna**[ **programu muhimu**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **zilizosakinishwa**
- [ ] **Angalia** [**programu zilizo hatarini**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **zilizosakinishwa**
- [ ] Kwenye Debian/Ubuntu, angalia ikiwa **uchanganuzi wa mkalimani wa needrestart** umesakinishwa/umewashwa: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Miundo iliyo hatarini ilivuka mpaka wa ruhusa kwa kutumia tena `PYTHONPATH`/`RUBYLIB` inayodhibitiwa na mshambulizi, kushindana na `/proc/<pid>/exe`, au kuchanganua njia za Perl zinazodhibitiwa na mshambulizi wakati APT au `unattended-upgrades` ilipoanzisha needrestart kama root.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Michakato](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Je, kuna **programu isiyojulikana inayoendeshwa**?
- [ ] Je, kuna programu yoyote inayoendeshwa ikiwa na **ruhusa zaidi kuliko inavyopaswa kuwa nayo**?
- [ ] Tafuta **matumizi mabaya ya michakato inayoendeshwa** (hasa toleo linaloendeshwa).
- [ ] Je, unaweza **kurekebisha jozi ya programu** ya mchakato wowote unaoendeshwa?
- [ ] **Fuatilia michakato** na uangalie kama kuna mchakato wowote muhimu unaoendeshwa mara kwa mara.
- [ ] Je, unaweza **kusoma** baadhi ya **kumbukumbu ya mchakato** muhimu (ambapo manenosiri yanaweza kuhifadhiwa)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Ajira zilizopangwa/Cron?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Je, [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)inabadilishwa na cron fulani na unaweza **kuandika** ndani yake?
- [ ] Je, kuna [**kibambo cha wildcard** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)katika kazi ya cron?
- [ ] Je, kuna [**script inayoweza kurekebishwa** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink)inayo**tekelezwa** au iliyo ndani ya **folda inayoweza kurekebishwa**?
- [ ] Je, umegundua kuwa **script** fulani inaweza kutekelezwa au inatekelezwa mara [**nyingi** **sana?**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) (kila dakika 1, 2 au 5)

### <span class="translation-source-anchor" id="services"></span>[Huduma](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Je, kuna faili ya **.service inayoweza kuandikwa** ?
- [ ] Je, kuna **jozi ya programu inayoweza kuandikwa** inayotekelezwa na **huduma**?
- [ ] Je, kuna **msaidizi, faili ya usanidi au ya mazingira inayoweza kuandikwa na kurejelewa na kitengo cha root** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Kagua kitengo kilichounganishwa kwa kutumia `systemctl cat <unit>` na pitia [matumizi mabaya ya faili za service/socket](../interesting-files-permissions/write-to-root.md).
- [ ] Je, mtiririko wa kazi wenye ruhusa za juu unaoanzishwa unapohitajika huendesha msaidizi chini ya saraka inayoweza kuandikwa yenye ruhusa za chini? Kagua msaidizi na saraka yake kuu kwa [utekelezaji wa root wa njia zinazoweza kurekebishwa na mtumiaji](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries); wasaidizi wanaoishi kwa muda mfupi wanaweza kuonekana tu wakati mtiririko wa kazi unaendeshwa.
- [ ] Je, kuna **folda inayoweza kuandikwa katika PATH ya systemd**?
- [ ] Je, kuna **kipengee cha ziada cha kitengo cha systemd kinachoweza kuandikwa** katika `/etc/systemd/system/<unit>.d/*.conf` kinachoweza kubatilisha `ExecStart`/`User`?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Vipima muda](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Je, kuna **kipima muda kinachoweza kuandikwa**?

### <span class="translation-source-anchor" id="sockets"></span>[Soketi](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Je, kuna faili lolote la **.socket linaloweza kuandikwa** ?
- [ ] Je, unaweza **kuwasiliana kupitia soketi yoyote**?
- [ ] **Soketi za HTTP** zenye taarifa za kuvutia?
- [ ] Je, unaweza kufikia [**API ya muda wa utekelezaji wa kontena au wakala wa nodi**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md) kama vile `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` au kituo cha mwisho cha kubelet? Jaribu API ghafi ya HTTP/gRPC hata kama CLI yake ya kawaida haipo.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Je, unaweza **kuwasiliana kupitia D-Bus yoyote**?

### <span class="translation-source-anchor" id="network"></span>[Mtandao](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Chunguza mtandao ili kujua ulipo
- [ ] **Vitambuzi vilivyo wazi ambavyo hukuweza kuvifikia** kabla ya kupata ganda ndani ya mashine?
- [ ] Je, unaweza **kunasa trafiki** ukitumia `tcpdump`?

### <span class="translation-source-anchor" id="users"></span>[Watumiaji](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] **Orodhesha** watumiaji na vikundi vya jumla
- [ ] Je, una **UID kubwa sana**? Je, **mashine** **ina udhaifu**?
- [ ] Je, unaweza [**kuongeza haki kutokana na kikundi**](../user-information/interesting-groups-linux-pe/index.html) ulichomo?
- [ ] Data ya **ubao wa kunakili** ?
- [ ] Sera ya nenosiri?
- [ ] Jaribu **kutumia** kila **nenosiri linalojulikana** ulilogundua awali ili kuingia **kwa kila** **mtumiaji** anayewezekana. Jaribu pia kuingia bila nenosiri.

### <span class="translation-source-anchor" id="writable-path"></span>[PATH inayoweza kuandikwa](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Ikiwa una **ruhusa za kuandika kwenye folda fulani ndani ya PATH** , unaweza kuongeza haki

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[Amri za SUDO na SUID](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Je, unaweza kutekeleza **amri yoyote kwa sudo**? Je, unaweza kuitumia KUSOMA, KUANDIKA au KUTEKELEZA chochote kama root? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Ikiwa `sudo -l` inaruhusu `sudoedit`, kagua **uingizaji wa hoja za sudoedit** (CVE-2023-22809) kupitia `SUDO_EDITOR`/`VISUAL`/`EDITOR` ili kuhariri faili zozote kwenye matoleo yaliyo hatarini (`sudo -V` < 1.9.12p2). Mfano: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Je, kuna **binary yoyote ya SUID inayoweza kutumiwa vibaya**? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Je, amri za [**sudo** **zimewekewa vikwazo** kwa **njia**](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)? Je, unaweza **kukwepa** vikwazo hivyo?
- [ ] [**Binary ya Sudo/SUID bila njia iliyoonyeshwa**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**Binary ya SUID inayobainisha njia**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Kwepa
- [ ] [**Udhaifu wa LD_PRELOAD**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Ukosefu wa maktaba ya .so katika binary ya SUID**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) kutoka kwenye folda inayoweza kuandikwa?
- [ ] [**RPATH/RUNPATH ya SUID au njia ya maktaba inayoweza kuandikwa**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] [**Tokeni za SUDO zinapatikana**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)? [**Je, unaweza kuunda tokeni ya SUDO**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] Je, unaweza [**kusoma au kurekebisha faili za sudoers**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)?
- [ ] Je, unaweza [**kurekebisha /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)?
- [ ] Amri ya [**DOAS ya OpenBSD**](../linux-basics/linux-privilege-escalation/index.html#doas)

### <span class="translation-source-anchor" id="capabilities"></span>[Uwezo](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Je, binary yoyote ina **uwezo usiotarajiwa**?

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Je, faili yoyote ina **ACL isiyotarajiwa**?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Vipindi vya Shell vilivyo wazi](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **skrini**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**OpenSSL PRNG inayotabirika - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Thamani za kuvutia za usanidi wa SSH**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Faili zinazovutia](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Faili za wasifu** - Soma data nyeti? Andika ili kuongeza haki?
- [ ] **Faili za passwd/shadow** - Soma data nyeti? Andika ili kuongeza haki?
- [ ] **Angalia folda zinazovutia kwa kawaida** kwa data nyeti
- [ ] **Faili zilizo katika maeneo yasiyo ya kawaida/zilizo chini ya umiliki wako,** unaweza kuzifikia au kubadilisha faili zinazotekelezeka
- [ ] **Zilizobadilishwa** ndani ya dakika zilizopita
- [ ] **Faili za hifadhidata za SQLite**
- [ ] **Faili zilizofichwa**
- [ ] **Hati/programu-tendaji katika PATH**
- [ ] **Faili za wavuti** (nywila?)
- [ ] **Nakala rudufu**?
- [ ] **Faili zinazojulikana kuwa na nywila**: Tumia **Linpeas** na **LaZagne**
- [ ] **Tafuta kwa ujumla**

### <span class="translation-source-anchor" id="writable-files"></span>[**Faili Zinazoweza Kuandikwa**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] Rekebisha **maktaba ya Python** ili kutekeleza amri zozote?
- [ ] Je, unaweza **kurekebisha faili za kumbukumbu**? Unyonyaji wa **Logtotten**
- [ ] Je, unaweza **kurekebisha /etc/sysconfig/network-scripts/**? Unyonyaji wa CentOS/Red Hat
- [ ] Je, unaweza [**kuandika katika faili za ini, int.d, systemd au rc.d**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Mbinu nyingine**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Je, unaweza [**kutumia vibaya NFS ili kuongeza haki**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)?
- [ ] Je, unahitaji [**kutoka kwenye ganda lenye vizuizi**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)?



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Ushauri wa Sudo: sudoedit inaruhusu kuhariri faili yoyote](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Hati za Oracle Linux: usanidi wa systemd drop-in](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: Mahitaji ya unyonyaji wa CVE-2024-1086 na utafiti](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Ushauri wa Usalama wa Qualys: LPE katika needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
