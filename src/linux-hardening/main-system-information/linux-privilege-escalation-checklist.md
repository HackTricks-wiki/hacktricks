# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Linux-kontrolelys vir voorregteverhoging

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Kontrolelys – Linux-voorregteverhoging



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Beste hulpmiddel om plaaslike Linux-vektore vir voorregteverhoging op te spoor:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Stelselinligting](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Kry **bedryfstelselinligting**
- [ ] Gaan die [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path) na; is daar enige **skryfbare vouer**?
- [ ] Gaan [**omgewingsveranderlikes**](../linux-basics/linux-privilege-escalation/index.html#env-info) na; is daar enige sensitiewe besonderhede?
- [ ] Soek met **skrifte** na [**kernelnutsuitbuitings**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) (DirtyCow?)
- [ ] Voordat jy ’n kernelnut-PoC uitvoer, verifieer die **werklike voorvereistes**, nie net `uname -r` nie: argitektuur, vereiste `CONFIG_*`-opsies/-modules, die skep van naamruimtes en aktiewe versagtings. Toets byvoorbeeld of gebruiker-/netwerknaamruimtes beskikbaar is met `unshare -Urn true`; moderne netfilter-nutsuitbuitings vereis dalk `CONFIG_USER_NS`, onbevoorregte gebruikernaamruimtes en `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Gaan na** of die [**sudo-weergawe kwesbaar is** ](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** -handtekeningverifikasie het misluk](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Hersien [**kernmodule- en modulelaaikonfigurasies wat verkeerd opgestel is**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations): `insmod`, `modinfo`, `lsmod`, `dmesg`, handtekeningafdwinging en `modules_disabled`.
- [ ] Gaan [**misbruikroetes via kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) na as die hulpprogram se pad gewysig of geaktiveer kan word.
- [ ] Gaan [**skryfbare /lib/modules-paaie**](kernel-modules-and-modprobe.md#writable-libmodules-review) na, insluitend skryfbare `.ko*`-lêers en `modules.*`-metadata.
- [ ] Meer stelseleumerasie ([datum, stelselstatistieke, SVE-inligting, drukkers](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Eumer meer verdedigingsmaatreëls](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Aandrywers](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Lys gemonteerde** aandrywers
- [ ] **Is daar enige ongemonteerde aandrywers?**
- [ ] **Is daar enige aanmeldbesonderhede in fstab?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Geïnstalleerde sagteware**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Kyk of**[ **nuttige sagteware**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **geïnstalleer is**
- [ ] **Kyk vir** [**kwesbare sagteware**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **wat geïnstalleer is**
- [ ] Kyk op Debian/Ubuntu of **needrestart-interpreteerder-skandering** geïnstalleer/geaktiveer is: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Kwesbare bouweergawes het die voorreggrens oorgesteek deur aanvallerbeheerde `PYTHONPATH`/`RUBYLIB` te hergebruik, ’n wedloop met `/proc/<pid>/exe` te veroorsaak, of aanvallerbeheerde Perl-paaie te skandeer wanneer APT of `unattended-upgrades` needrestart as root aangeroep het.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Prosesse](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Is enige **onbekende sagteware aan die loop**?
- [ ] Loop enige sagteware met **meer voorregte as wat dit behoort te hê**?
- [ ] Soek na **uitbuitings van prosesse wat loop** (veral die weergawe wat loop).
- [ ] Kan jy **die binêre lêer van enige lopende proses wysig** ?
- [ ] **Monitor prosesse** en kyk of enige interessante proses gereeld loop.
- [ ] Kan jy **lees** uit die **prosesgeheue** van ’n interessante proses (waar wagwoorde dalk gestoor kan wees)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Geskeduleerde take/Cron-take?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Word die [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)deur ’n cron-taak gewysig, en kan jy daarin **skryf** ?
- [ ] Is daar enige [**wildcard** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)in ’n cron-taak?
- [ ] Word ’n [**wysigbare skrip** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink) **uitgevoer** , of is dit in ’n **wysigbare vouer**?
- [ ] Het jy opgemerk dat ’n **skrip** dalk [**uitgevoer word** of **baie gereeld**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) uitgevoer word? (elke 1, 2 of 5 minute)

### <span class="translation-source-anchor" id="services"></span>[Dienste](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Is daar enige **skryfbare .service-lêer** ?
- [ ] Is daar enige **skryfbare binêre lêer** wat deur ’n **diens** uitgevoer word?
- [ ] Is daar enige skryfbare **hulplêer, konfigurasielêer of omgewingslêer waarna ’n root-eenheid verwys** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Ondersoek die saamgevoegde eenheid met `systemctl cat <unit>` en hersien [misbruik van diens-/soklêers](../interesting-files-permissions/write-to-root.md).
- [ ] Laat ’n bevoorregte werkvloei op aanvraag ’n hulpprogram loop vanuit ’n skryfbare gids met laer voorregte? Kontroleer die hulpprogram en sy ouergids vir [root-uitvoering van paaie wat deur gebruikers gewysig kan word](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries); kortstondige hulpprogramme is dalk net sigbaar terwyl die werkvloei loop.
- [ ] Is daar enige **skryfbare vouer in die systemd-PATH**?
- [ ] Is daar enige **skryfbare systemd-eenheid se drop-in-lêer** in `/etc/systemd/system/<unit>.d/*.conf` wat `ExecStart`/`User` kan oorheers?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Tydhouers](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Enige **skryfbare tydhouer**?

### <span class="translation-source-anchor" id="sockets"></span>[Sokke](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Enige **skryfbare .socket-lêer** ?
- [ ] Kan jy **met enige sok kommunikeer**?
- [ ] **HTTP-sokke** met interessante inligting?
- [ ] Kan jy toegang kry tot ’n [**houerlooptyd- of nodusagent-API**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md), soos `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` of ’n kubelet-eindpunt? Toets die rou HTTP/gRPC-API, selfs wanneer die gewone CLI daarvan nie beskikbaar is nie.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Kan jy **met enige D-Bus kommunikeer**?

### <span class="translation-source-anchor" id="network"></span>[Netwerk](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Karteer die netwerk om uit te vind waar jy is
- [ ] **Oop poorte waartoe jy nie toegang gehad het nie** voordat jy ’n dop binne die masjien gekry het?
- [ ] Kan jy verkeer **afluister** met `tcpdump`?

### <span class="translation-source-anchor" id="users"></span>[Gebruikers](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] Algemene **opsporing** van gebruikers/groepe
- [ ] Het jy ’n **baie groot UID**? Is die **masjien** **kwesbaar**?
- [ ] Kan jy [**voorregte eskaleer danksy ’n groep**](../user-information/interesting-groups-linux-pe/index.html) waaraan jy behoort?
- [ ] **Klembord** -data?
- [ ] Wagwoordbeleid?
- [ ] Probeer om elke **bekende wagwoord** wat jy voorheen ontdek het, te **gebruik** om aan te meld **met elke** moontlike **gebruiker**. Probeer ook om sonder ’n wagwoord aan te meld.

### <span class="translation-source-anchor" id="writable-path"></span>[Skryfbare PATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] As jy **skryftoestemmings op ’n vouer in PATH het** , kan jy dalk voorregte eskaleer

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[SUDO- en SUID-opdragte](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Kan jy **enige opdrag met sudo** uitvoer? Kan jy dit gebruik om enigiets as root TE LEES, TE SKRYF of UIT TE VOER? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] As `sudo -l` `sudoedit` toelaat, kyk vir **sudoedit-argumentinspuiting** (CVE-2023-22809) via `SUDO_EDITOR`/`VISUAL`/`EDITOR` om arbitrêre lêers op kwesbare weergawes te wysig (`sudo -V` < 1.9.12p2). Voorbeeld: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Is daar enige **uitbuitbare SUID-binêre**? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Word [**sudo** -opdragte **beperk** deur **pad**? Kan jy die **beperkings omseil** ](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] [**Sudo-/SUID-binêre sonder aangeduide pad**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**SUID-binêre wat 'n pad spesifiseer**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Omseil
- [ ] [**LD_PRELOAD-kwesbaarheid**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Ontbrekende .so-biblioteek in SUID-binêre**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) vanaf 'n skryfbare vouer?
- [ ] [**SUID RPATH/RUNPATH of skryfbare biblioteekpad**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] [**SUDO-tokens beskikbaar**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)? [**Kan jy 'n SUDO-token skep**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] Kan jy [**sudoers-lêers lees of wysig**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)?
- [ ] Kan jy [**/etc/ld.so.conf.d/ wysig**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)?
- [ ] [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas)-opdrag

### <span class="translation-source-anchor" id="capabilities"></span>[Vermoëns](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Het enige binêre lêer 'n **onverwagte vermoë**?

### [ACL's](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Het enige lêer 'n **onverwagte ACL**?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Oop dopwerksessies](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **skerm**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**Voorspelbare PRNG in OpenSSL - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Interessante SSH-konfigurasiewaardes**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Interessante lêers](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Profiel-lêers** - Lees sensitiewe data? Skryf om voorregte te verhoog?
- [ ] **passwd-/shadow-lêers** - Lees sensitiewe data? Skryf om voorregte te verhoog?
- [ ] **Kyk na algemeen interessante vouers** vir sensitiewe data
- [ ] **Vreemde ligging/lêers waarvan jy die eienaar is,** waartoe jy toegang het of wat jy kan verander, insluitend uitvoerbare lêers
- [ ] **Gewysig** in die afgelope paar minute
- [ ] **SQLite-databasislêers**
- [ ] **Versteekte lêers**
- [ ] **Skrifte/binêre lêers in PATH**
- [ ] **Weblêers** (wagwoorde?)
- [ ] **Rugsteune**?
- [ ] **Bekende lêers wat wagwoorde bevat**: Gebruik **Linpeas** en **LaZagne**
- [ ] **Algemene soektog**

### <span class="translation-source-anchor" id="writable-files"></span>[**Skryfbare lêers**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Verander ’n Python-biblioteek** om arbitrêre opdragte uit te voer?
- [ ] Kan jy **loglêers verander**? **Logtotten** -uitbuiting
- [ ] Kan jy **/etc/sysconfig/network-scripts/ verander**? CentOS/Red Hat-uitbuiting
- [ ] Kan jy [**na ini-, int.d-, systemd- of rc.d-lêers skryf**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Ander truuks**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Kan jy [**NFS misbruik om voorregte te verhoog**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)?
- [ ] Moet jy [**uit ’n beperkende dop ontsnap**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)?



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Sudo-veiligheidsadvies: sudoedit laat toe dat enige lêer gewysig word](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Oracle Linux-dokumentasie: systemd-invoegkonfigurasie](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: CVE-2024-1086-uitbuitingsvereistes en navorsing](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Qualys-sekuriteitsadvies: LPE’s in needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
