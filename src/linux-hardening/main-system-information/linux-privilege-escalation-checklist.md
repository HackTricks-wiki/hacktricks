# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Контрольний список підвищення привілеїв у Linux

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Контрольний список — підвищення привілеїв у Linux



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Найкращий інструмент для пошуку векторів локального підвищення привілеїв у Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Інформація про систему](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Отримайте **інформацію про ОС**
- [ ] Перевірте [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path): чи є доступні для запису **каталоги**?
- [ ] Перевірте [**змінні середовища**](../linux-basics/linux-privilege-escalation/index.html#env-info): чи є в них конфіденційні дані?
- [ ] Пошукайте [**експлойти ядра**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **за допомогою скриптів** (DirtyCow?)
- [ ] Перш ніж запускати PoC для ядра, перевірте його **фактичні передумови**, а не лише `uname -r`: архітектуру, необхідні параметри/модулі `CONFIG_*`, можливість створення просторів імен та активні засоби захисту. Наприклад, перевірте доступність просторів імен користувача/мережі за допомогою `unshare -Urn true`; для сучасних експлойтів netfilter можуть знадобитися `CONFIG_USER_NS`, непривілейовані простори імен користувачів і `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Перевірте** , чи є [**версія sudo** вразливою](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Помилка перевірки підпису Dmesg** ](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Перевірте [**неправильні налаштування модулів ядра та їх завантаження**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations): `insmod`, `modinfo`, `lsmod`, `dmesg`, примусову перевірку підписів і `modules_disabled`.
- [ ] Перевірте [**можливості зловживання kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks), якщо шлях до допоміжної програми можна змінити або викликати.
- [ ] Перевірте [**доступні для запису шляхи в /lib/modules**](kernel-modules-and-modprobe.md#writable-libmodules-review), зокрема файли `.ko*` і метадані `modules.*`, доступні для запису.
- [ ] Додаткове збирання системної інформації ([дата, статистика системи, дані про процесор, принтери](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Перевірте інші засоби захисту](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Накопичувачі](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Перелічіть змонтовані** накопичувачі
- [ ] **Є незмонтовані накопичувачі?**
- [ ] **Є облікові дані у fstab?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Встановлене програмне забезпечення**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Перевірте, чи**[ **корисне програмне забезпечення**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **встановлено**
- [ ] **Перевірте наявність** [**вразливого програмного забезпечення**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **в системі**
- [ ] У Debian/Ubuntu перевірте, чи встановлено й увімкнено **сканування інтерпретаторів needrestart** : `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Уразливі збірки перетинали межу привілеїв, повторно використовуючи контрольовані зловмисником `PYTHONPATH`/`RUBYLIB`, створюючи умови гонитви `/proc/<pid>/exe` або скануючи контрольовані зловмисником шляхи Perl, коли APT чи `unattended-upgrades` запускали needrestart від імені root.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Процеси](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Чи запущено якесь **невідоме програмне забезпечення**?
- [ ] Чи працює якесь програмне забезпечення з **надмірними привілеями**?
- [ ] Пошукайте **експлойти для запущених процесів** (особливо для їхньої поточної версії).
- [ ] Чи можете ви **змінити виконуваний файл** будь-якого запущеного процесу?
- [ ] **Відстежуйте процеси** й перевіряйте, чи часто запускається якийсь цікавий процес.
- [ ] Чи можете ви **прочитати** деякі цікаві дані з **пам’яті процесу** (де могли зберігатися паролі)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Заплановані завдання/Cron?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Чи змінюється [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)якимось завданням cron і чи можете ви **записувати** до нього?
- [ ] Чи є в завданні cron [**символ підстановки** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)?
- [ ] Чи [**якийсь скрипт, доступний для зміни** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink) **виконується** або міститься в **каталозі, доступному для зміни**?
- [ ] Чи виявили ви, що якийсь **скрипт** може [**виконуватися** дуже **часто**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) або вже виконується так? (кожні 1, 2 або 5 хвилин)

### <span class="translation-source-anchor" id="services"></span>[Служби](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Чи є файл **.service, доступний для запису** ?
- [ ] Чи виконує **служба** якийсь **двійковий файл, доступний для запису** ?
- [ ] Чи є файли **допоміжних програм, конфігурації або середовища, на які посилається модуль root і які доступні для запису** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Перевірте об’єднану конфігурацію модуля за допомогою `systemctl cat <unit>` та перегляньте [можливість зловживання файлами служб/сокетів](../interesting-files-permissions/write-to-root.md).
- [ ] Чи запускає привілейований робочий процес за запитом допоміжну програму з каталогу з нижчими привілеями, доступного для запису? Перевірте допоміжну програму та її батьківський каталог на наявність [виконання від імені root шляхів, які може змінювати користувач](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries); короткочасні допоміжні програми можуть з’являтися лише під час виконання робочого процесу.
- [ ] Чи є в PATH systemd **каталог, доступний для запису**?
- [ ] Чи є в `/etc/systemd/system/<unit>.d/*.conf` **файл-перевизначення модуля systemd, доступний для запису** , який може перевизначити `ExecStart`/`User`?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Таймери](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Є **таймер, доступний для запису**?

### <span class="translation-source-anchor" id="sockets"></span>[Сокети](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Є **файл .socket, доступний для запису** ?
- [ ] Чи можете ви **взаємодіяти з будь-яким сокетом**?
- [ ] Є **HTTP-сокети** з цікавою інформацією?
- [ ] Чи можете ви отримати доступ до [**API середовища виконання контейнерів або агента вузла**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md), наприклад, `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` або кінцевої точки kubelet? Перевірте необроблений HTTP/gRPC API, навіть якщо звичайний інтерфейс командного рядка недоступний.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Чи можете ви **взаємодіяти з будь-яким D-Bus**?

### <span class="translation-source-anchor" id="network"></span>[Мережа](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Перегляньте мережу, щоб визначити, де ви перебуваєте
- [ ] Чи є **відкриті порти, до яких ви не могли отримати доступ** , перш ніж отримали оболонку на комп’ютері?
- [ ] Чи можете ви **перехоплювати трафік** за допомогою `tcpdump`?

### <span class="translation-source-anchor" id="users"></span>[Користувачі](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] Загальний **перелік** користувачів і груп
- [ ] У вас **дуже великий UID**? Чи є **комп’ютер** **вразливим**?
- [ ] Чи можете ви [**підвищити привілеї завдяки групі**](../user-information/interesting-groups-linux-pe/index.html), до якої належите?
- [ ] Дані **буфера обміну** ?
- [ ] Політика паролів?
- [ ] Спробуйте **використати** кожен **відомий пароль** , який ви раніше виявили, щоб увійти **під кожним** можливим **користувачем**. Спробуйте також увійти без пароля.

### <span class="translation-source-anchor" id="writable-path"></span>[Доступний для запису PATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Якщо у вас є **права на запис до якоїсь папки в PATH** , ви можете підвищити привілеї

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[Команди SUDO та SUID](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Чи можете ви виконати **будь-яку команду за допомогою sudo**? Чи можете використовувати його, щоб ЧИТАТИ, ЗАПИСУВАТИ або ВИКОНУВАТИ будь-що від імені root? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Якщо `sudo -l` дозволяє `sudoedit`, перевірте наявність **ін’єкції аргументів sudoedit** (CVE-2023-22809) через `SUDO_EDITOR`/`VISUAL`/`EDITOR`, щоб редагувати довільні файли у вразливих версіях (`sudo -V` < 1.9.12p2). Приклад: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Чи є **експлуатований бінарний файл SUID**? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Чи [обмежені команди **sudo** **шляхом** **до файлу**? Чи можна **обійти** обмеження](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] [**Бінарний файл Sudo/SUID без зазначеного шляху**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**Бінарний файл SUID із зазначеним шляхом**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Обхід
- [ ] [**Вразливість LD_PRELOAD**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Відсутність бібліотеки .so у бінарному файлі SUID**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) у каталозі, доступному для запису?
- [ ] [**SUID RPATH/RUNPATH або шлях до бібліотеки, доступний для запису**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] [**Доступні токени SUDO**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)? [**Чи можете ви створити токен SUDO**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] Чи можете ви [**читати або змінювати файли sudoers**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)?
- [ ] Чи можете ви [**змінити /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)?
- [ ] Команда [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas)

### <span class="translation-source-anchor" id="capabilities"></span>[Можливості](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Чи має якийсь бінарний файл **неочікувану можливість**?

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Чи має якийсь файл **неочікуваний ACL**?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Відкриті сеанси оболонки](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **екран**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**Передбачуваний PRNG OpenSSL — CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Цікаві параметри конфігурації SSH**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Цікаві файли](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Файли профілів** — прочитати конфіденційні дані? Записати дані для підвищення привілеїв?
- [ ] **Файли passwd/shadow** — прочитати конфіденційні дані? Записати дані для підвищення привілеїв?
- [ ] **Перевірте типові цікаві каталоги** на наявність конфіденційних даних
- [ ] **Файли в незвичних місцях або файли, що належать вам,** до яких ви можете отримати доступ або змінити виконувані файли
- [ ] **Змінені** за останні хвилини
- [ ] **Файли баз даних SQLite**
- [ ] **Приховані файли**
- [ ] **Скрипти/бінарні файли в PATH**
- [ ] **Вебфайли** (паролі?)
- [ ] **Резервні копії**?
- [ ] **Відомі файли, що містять паролі**: використайте **Linpeas** і **LaZagne**
- [ ] **Загальний пошук**

### <span class="translation-source-anchor" id="writable-files"></span>[**Файли, доступні для запису**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Змінити бібліотеку Python** , щоб виконувати довільні команди?
- [ ] Чи можете ви **змінювати файли журналів**? Експлойт **Logtotten**
- [ ] Чи можете ви **змінювати /etc/sysconfig/network-scripts/**? Експлойт для CentOS/Red Hat
- [ ] Чи можете ви [**записувати в файли ini, int.d, systemd або rc.d**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Інші прийоми**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Чи можете ви [**скористатися NFS для підвищення привілеїв**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)?
- [ ] Чи потрібно вам [**вийти з обмеженої оболонки**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)?



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Рекомендація щодо sudo: редагування довільних файлів через sudoedit](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Документація Oracle Linux: конфігурація доповнень systemd](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: вимоги до експлойта CVE-2024-1086 та дослідження](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Рекомендація з безпеки Qualys: LPE в needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
