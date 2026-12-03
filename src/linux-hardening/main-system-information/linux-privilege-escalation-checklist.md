# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Kontrolna lista za eskalaciju privilegija na Linuxu

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Kontrolna lista — eskalacija privilegija na Linuxu



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Najbolji alat za pronalaženje načina za lokalnu eskalaciju privilegija na Linuxu:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Informacije o sistemu](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Pribavite **informacije o operativnom sistemu**
- [ ] Proverite [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path) — ima li **upisivih fascikli**?
- [ ] Proverite [**promenljive okruženja**](../linux-basics/linux-privilege-escalation/index.html#env-info) — ima li osetljivih podataka?
- [ ] Potražite [**eksploite za kernel**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **pomoću skripti** (DirtyCow?)
- [ ] Pre pokretanja PoC-a za kernel proverite njegove **stvarne preduslove**, a ne samo `uname -r`: arhitekturu, potrebne opcije/modуле `CONFIG_*`, kreiranje imenskih prostora i aktivne mere zaštite. Na primer, proverite dostupnost korisničkih i mrežnih imenskih prostora pomoću `unshare -Urn true`; savremeni eksploiti za netfilter mogu zahtevati `CONFIG_USER_NS`, neprivilegovane korisničke imenske prostore i `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Proverite** da li je [**verzija sudo-a** ranjiva](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** — provera potpisa nije uspela](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Pregledajte [**pogrešne konfiguracije kernel modula i njihovog učitavanja**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations): `insmod`, `modinfo`, `lsmod`, `dmesg`, sprovođenje provere potpisa i `modules_disabled`.
- [ ] Proverite [**mogućnosti zloupotrebe kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) ako se putanja pomoćnog programa može izmeniti ili aktivirati.
- [ ] Proverite [**upisive putanje u /lib/modules**](kernel-modules-and-modprobe.md#writable-libmodules-review), uključujući upisive datoteke `.ko*` i metapodatke `modules.*`.
- [ ] Prikupite još podataka o sistemu ([datum, statistika sistema, informacije o procesoru, štampači](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Prikupite još informacija o odbrambenim merama](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Diskovi](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Izlistajte montirane** diskove
- [ ] **Ima li nemontiranih diskova?**
- [ ] **Ima li akreditiva u datoteci fstab?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Instalirani softver**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Proverite da li je**[ **koristan softver**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **instaliran**
- [ ] **Проверите да ли је** **инсталиран** [**рањив софтвер**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed)
- [ ] На Debian/Ubuntu проверите да ли је **скенирање интерпретатора у needrestart** инсталирано/омогућено: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Рањиве верзије су прелазиле границу привилегија поновном употребом вредности `PYTHONPATH`/`RUBYLIB` под контролом нападача, трком за `/proc/<pid>/exe` или скенирањем Perl путања под контролом нападача када су APT или `unattended-upgrades` покретали needrestart са root привилегијама.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Процеси](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Да ли је покренут неки **непознат софтвер**?
- [ ] Да ли неки софтвер ради са **већим привилегијама него што би требало**?
- [ ] Потражите **експлоите за покренуте процесе** (нарочито за верзију која је покренута).
- [ ] Можете ли да **измените бинарну датотеку** неког покренутог процеса?
- [ ] **Надгледајте процесе** и често проверавајте да ли је покренут неки занимљив процес.
- [ ] Можете ли да **прочитате** неку занимљиву **меморију процеса** (у којој би могле бити сачуване лозинке)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Планирани/cron послови?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Да ли неки cron мења [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)и можете ли да **пишете** у њега?
- [ ] Има ли [**џокерских знакова** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)у cron послу?
- [ ] Да ли се [**скрипта коју је могуће изменити** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink) **извршава** или се налази у **директоријуму који је могуће изменити**?
- [ ] Да ли сте открили да би нека **скрипта** могла да се [**извршава** веома **често**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) или се већ тако извршава? (сваког 1, 2 или 5 минута)

### <span class="translation-source-anchor" id="services"></span>[Сервиси](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Постоји ли **.service датотека у коју може да се уписује** ?
- [ ] Постоји ли **бинарна датотека у коју може да се уписује** , а коју извршава неки **сервис**?
- [ ] Постоји ли неки **помоћни програм, конфигурациона датотека или датотека окружења у коју може да се уписује, а на коју упућује root јединица** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Прегледајте спојену јединицу помоћу `systemctl cat <unit>` и проверите [злоупотребу service/socket датотека](../interesting-files-permissions/write-to-root.md).
- [ ] Да ли привилеговани ток рада који се покреће на захтев извршава помоћни програм у директоријуму нижих привилегија у који може да се уписује? Проверите и помоћни програм и његов надређени директоријум у потрази за [извршавањем путања које корисник може да измени са root привилегијама](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries); краткотрајни помоћни програми могу се појавити само док је ток рада у току.
- [ ] Постоји ли **директоријум у systemd путањи у који може да се уписује**?
- [ ] Постоји ли **systemd drop-in датотека јединице у коју може да се уписује** у `/etc/systemd/system/<unit>.d/*.conf` која може да замени вредности `ExecStart`/`User`?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Тајмери](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Има ли **тајмера у који можете да уписујете**?

### <span class="translation-source-anchor" id="sockets"></span>[Сокети](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Постоји ли **.socket датотека у коју можете да уписујете** ?
- [ ] Можете ли да **комуницирате са било којим сокетом**?
- [ ] Има ли **HTTP сокета** са занимљивим информацијама?
- [ ] Можете ли да приступите [**API-ју за извршавање контејнера или API-ју агента чвора**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md), као што су `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` или крајњој тачки kubelet-а? Тестирајте сирови HTTP/gRPC API чак и када његов уобичајени CLI није доступан.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Можете ли да **комуницирате са било којим D-Bus-ом**?

### <span class="translation-source-anchor" id="network"></span>[Мрежа](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Попишите мрежу да бисте сазнали где се налазите
- [ ] Постоје ли **отворени портови којима раније нисте могли да приступите** пре него што сте добили љуску на машини?
- [ ] Можете ли да **њушкате мрежни саобраћај** помоћу `tcpdump`?

### <span class="translation-source-anchor" id="users"></span>[Корисници](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] Опште **пописивање** корисника/група
- [ ] Имате ли **веома велики UID**? Да ли је **машина** **рањива**?
- [ ] Можете ли да [**повећате привилегије захваљујући групи**](../user-information/interesting-groups-linux-pe/index.html) којој припадате?
- [ ] Подаци из **међуспремника** ?
- [ ] Политика лозинки?
- [ ] Покушајте да се **пријавите** помоћу сваке **познате лозинке** коју сте раније открили, за **сваког могућег** **корисника**. Покушајте да се пријавите и без лозинке.

### <span class="translation-source-anchor" id="writable-path"></span>[ПУТАЊА са дозволом за упис](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Ако имате **дозволу за упис у неку фасциклу из ПУТАЊЕ** , можда ћете моћи да повећате привилегије

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[SUDO i SUID komande](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Možete li da izvršite **bilo koju komandu pomoću sudo**? Možete li da ga koristite za ČITANJE, PISANJE ili IZVRŠAVANJE bilo čega kao root? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Ako `sudo -l` dozvoljava `sudoedit`, proverite **ubacivanje argumenata u sudoedit** (CVE-2023-22809) preko `SUDO_EDITOR`/`VISUAL`/`EDITOR` da biste uređivali proizvoljne datoteke na ranjivim verzijama (`sudo -V` < 1.9.12p2). Primer: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Postoji li **ranjiva SUID binarna datoteka**? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Da li su [**sudo** komande **ograničene** prema **putanji**? Možete li da **zaobiđete** ograničenja](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] [**Sudo/SUID binarna datoteka bez navedene putanje**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**SUID binarna datoteka sa navedenom putanjom**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Zaobilaženje
- [ ] [**Ranjivost LD_PRELOAD**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Nedostaje .so biblioteka u SUID binarnoj datoteci**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) iz direktorijuma sa dozvolom upisa?
- [ ] [**SUID RPATH/RUNPATH ili putanja do biblioteke koja dozvoljava upis**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] [**Dostupni su SUDO tokeni**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)? [**Možete li da napravite SUDO token**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] Možete li da [**čitate ili menjate sudoers datoteke**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)?
- [ ] Možete li da [**menjate /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)?
- [ ] [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas) komanda

### <span class="translation-source-anchor" id="capabilities"></span>[Mogućnosti](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Da li neka binarna datoteka ima **neočekivanu mogućnost**?

### <span class="translation-source-anchor" id="acls"></span>[ACL-ovi](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Da li neka datoteka ima **neočekivan ACL**?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Otvorene sesije ljuske](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **екран**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**Predvidivi PRNG u OpenSSL-u - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Zanimljive vrednosti SSH konfiguracije**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Zanimljive datoteke](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Datoteke profila** – Čitati osetljive podatke? Pisati radi eskalacije privilegija?
- [ ] **Datoteke passwd/shadow** – Čitati osetljive podatke? Pisati radi eskalacije privilegija?
- [ ] **Proverite često zanimljive fascikle** da biste pronašli osetljive podatke
- [ ] **Datoteke na neobičnim lokacijama/u vašem vlasništvu,** kojima možda možete pristupiti ili izmeniti izvršne datoteke
- [ ] **Izmenjeno** u poslednjih nekoliko minuta
- [ ] **Datoteke SQLite baze podataka**
- [ ] **Skrivene datoteke**
- [ ] **Skripte/binarne datoteke u PATH-u**
- [ ] **Veb-datoteke** (lozinke?)
- [ ] **Rezervne kopije**?
- [ ] **Poznate datoteke koje sadrže lozinke**: Koristite **Linpeas** i **LaZagne**
- [ ] **Opšta pretraga**

### <span class="translation-source-anchor" id="writable-files"></span>[**Datoteke u koje je moguće upisivati**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Izmeniti Python biblioteku** radi izvršavanja proizvoljnih komandi?
- [ ] Možete li **izmeniti datoteke evidencije**? Eksploatacija **Logtotten**
- [ ] Možete li **izmeniti /etc/sysconfig/network-scripts/**? CentOS/Red Hat eksploatacija
- [ ] Možete li [**pisati u datoteke ini, int.d, systemd ili rc.d**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Ostali trikovi**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Možete li [**zloupotrebiti NFS za eskalaciju privilegija**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)?
- [ ] Treba li da [**izađete iz ograničene ljuske**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)?



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Bezbednosno obaveštenje za sudo: sudoedit omogućava uređivanje proizvoljnih datoteka](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Dokumentacija za Oracle Linux: konfiguracija systemd drop-in datoteka](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: zahtevi za eksploataciju CVE-2024-1086 i istraživanje](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Qualys bezbednosno upozorenje: LPE ranjivosti u needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
