# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Мережеві служби та протоколи macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Служби віддаленого доступу

Це поширені служби для віддаленого доступу до систем macOS.<sup>[[11]](#references)</sup>\
Увімкнути або вимкнути ці служби можна в розділі `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, відомий як «Спільний доступ до екрана» (tcp:5900)
- **SSH**, відомий як «Віддалений вхід» (tcp:22)
- **Apple Remote Desktop** (ARD), або «Віддалене керування» (tcp:3283, tcp:5900)
- **AppleEvent**, відомий як «Віддалена подія Apple» (tcp:3031)

Перевірте, чи ввімкнено якусь із них, за допомогою команди:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Перелік конфігурації спільного доступу на локальному комп’ютері

Якщо ви вже маєте локальне виконання коду на Mac, **перевірте налаштований стан**, а не лише сокети, що прослуховуються. Зазвичай `systemsetup` і `launchctl` показують, чи ввімкнено службу адміністративно, а `kickstart` і `system_profiler` допомагають підтвердити фактичну конфігурацію ARD і спільного доступу:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Тестування на проникнення ARD

Apple Remote Desktop (ARD) — це розширена версія [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing), адаптована для macOS і наділена додатковими функціями. Помітна вразливість ARD полягає в методі автентифікації пароля керування екраном: використовується лише перші 8 символів пароля, що робить службу вразливою до [атак повним перебором](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) за допомогою таких інструментів, як Hydra або [GoRedShell](https://github.com/ahhh/GoRedShell/), оскільки стандартних обмежень частоти запитів немає.<sup>[[2]](#references)</sup>

Вразливі екземпляри можна виявити за допомогою скрипту `vnc-info` для **nmap**. Служби з підтримкою `VNC Authentication (2)` особливо вразливі до атак повним перебором через обрізання пароля до 8 символів.

Щоб увімкнути ARD для різних адміністративних завдань, як-от підвищення привілеїв, доступ до графічного інтерфейсу чи моніторинг користувачів, скористайтеся такою командою:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD надає різні рівні керування, зокрема перегляд, спільне керування та повне керування; сеанси зберігаються навіть після зміни пароля користувача. Служба дає змогу надсилати команди Unix безпосередньо й виконувати їх від імені root для користувачів-адміністраторів. Серед помітних можливостей — планування завдань і віддалений пошук Spotlight, що дають змогу дистанційно шукати конфіденційні файли на кількох комп’ютерах із мінімальним впливом на їхню роботу.

З погляду оператора, у Monterey 12.1+ **змінилися процедури віддаленого ввімкнення** в керованих парках пристроїв. Якщо ви вже контролюєте MDM середовища-жертви, команда Apple `EnableRemoteDesktop` часто є найпростішим способом увімкнути функцію віддаленого робочого столу в новіших системах. Якщо ви вже закріпилися на хості, `kickstart` і далі стане в пригоді для перевірки або переналаштування привілеїв ARD із командного рядка.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Зловживання копіюванням файлів до автентифікації в Apple Screen Sharing (RFB 003.889 / тип безпеки 36)

Нещодавні дослідження `screensharingd` показали, що Apple Screen Sharing не завжди використовує лише класичну автентифікацію VNC: у новіших збірках підтримується **RFB `003.889`** і оголошується **тип безпеки `36`**, де спочатку відбувається автентифікація **SRP** , а **ChaCha20-Poly1305** застосовується лише після успішного виконання `ccsrp_server_verify_session`. У публічному описі повідомляється, що помилку виправлено в **macOS Tahoe 26.6** (**27 липня 2026 року**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Корисний шаблон, який варто запам’ятати, — це **обхід перевірки застарілого статусу**: після успішного зчитування 4-байтової довжини кожна гілка для завеликого значення або помилки має повертати нову помилку. У вразливих збірках довжина кадру SRP у порядку байтів від старшого до молодшого **`>= 32768`** змушує шлях відхилення повторно використати попередній успішний результат `NetBufferRead` (`0`), тож викликач позначає сеанс як автентифікований, хоча перевірка пароля не виконувалася й криптозахист транспортного рівня не було встановлено. Оскільки непрочитані байти залишаються у спільному буфері сокета, зловмисник може **передати некоректні дані SRP і повідомлення RFB після автентифікації одним пакетом TCP** , і їх буде розібрано як **автентифікований трафік у відкритому вигляді**.<sup>[[8]](#references)</sup>

Після обходу власне для Apple повідомлення **копіювання файлів** **`0x22`** стає **механізмом читання й запису файлів від імені root** , оскільки `screensharingd` працює від імені root:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: читання довільного файлу
- `kind=2` / `StartFileReceive`: запис довільного файлу
- Різні значення `sid` дають змогу передавати конвеєром кілька транзакцій в одному з’єднанні
- У `kind=101` (`NewItem`) задайте байту `14` / `arg[0]` значення `0x01` для звичайного файлу, у зсуві корисного навантаження `+42` — **ненульовий** розмір файлу у порядку байтів від старшого до молодшого, а у зсуві корисного навантаження `+0x5a` — потрібний режим Unix (`0600`, якщо ціль — crontab)

Цікаві варіанти подальших дій після запису у доступні для запису шляхи включають **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** і **`/var/root/.ssh/authorized_keys`**. **SIP не перешкоджає обходу автентифікації чи читанню файлів від імені root**, але блокує запис у деякі цільові шляхи, як-от **`/var/at`**, тож виконання через cron можливе лише з вимкненим SIP. На системах із типовим увімкненим SIP варто думати про **«запис файлу від імені root у привілейований файл, який автоматично обробляється»** , а не про негайне виконання коду.<sup>[[8]](#references)</sup>

Ще одна помилка з SRP, про яку йдеться в тому самому дослідженні: сервери мають перевіряти умову **`A mod N != 0`** (згідно з RFC 5054), а не лише `A > 0`. Прийняття **`A = N`** може звести спільний секрет до нуля й підірвати перевірку пароля.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Ідеї для виявлення**

- Сеанси з типом захисту `36`, у яких довжина першого кадру SRP становить **`>= 32768`**
- Сеанси, у яких обробка трафіку копіювання файлів у відкритому вигляді **`0x22`** починається до успішного підтвердження SRP або встановлення шифру
- Повторні короткочасні спроби з’єднання з **TCP/5900** і кілька значень `sid` для копіювання файлів, переданих одним пакетом
- Неочікуване створення файлів **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, або **`/var/root/.ssh/authorized_keys`** після надання доступу до спільного екрана

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Тестування на проникнення в Apple Remote Events (RAE / EPPC)

У сучасних системних параметрах Apple називає цю функцію **віддаленим сценарним керуванням програмами** . На технічному рівні вона віддалено надає доступ до **менеджера подій Apple** через **EPPC** на порту **TCP/3031** за допомогою служби `com.apple.AEServer`. Palo Alto Unit 42 знову звернула на неї увагу як на практичний механізм **горизонтального переміщення в macOS** , оскільки дійсні облікові дані та ввімкнена служба RAE дають оператору змогу керувати програмами на віддаленому Mac за допомогою сценаріїв.<sup>[[6]](#references)</sup>

Корисні перевірки:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Якщо на цільовому пристрої у вас уже є права адміністратора/root і ви хочете ввімкнути цю функцію:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Базова перевірка з’єднання з іншого Mac:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

На практиці зловживання цією можливістю не обмежується Finder. Будь-яка **програма, якою можна керувати за допомогою сценаріїв** і яка приймає потрібні події Apple, стає віддаленою поверхнею для атак, що робить RAE особливо цікавою після викрадення облікових даних у внутрішніх мережах macOS.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Нещодавні вразливості Screen Sharing / ARD (2023–2025)

| Рік | CVE | Компонент | Вплив | Виправлено у версії |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Спільний доступ до екрана|Через неправильне відображення сеансу могло передаватися *не те* зображення робочого столу або вікна, що призводило до витоку конфіденційної інформації|macOS Sonoma 14.2.1 (грудень 2023 р.) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Сервер спільного доступу до екрана|Через проблему з керуванням станом користувач із доступом до спільного доступу до екрана міг переглядати **екран іншого користувача**|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (жовтень–грудень 2024 р.) <sup>[[7]](#references)</sup>|

**Поради щодо посилення захисту**

* Вимикайте *Спільний доступ до екрана*/*Віддалене керування* , якщо вони не потрібні.
* Підтримуйте macOS у повністю оновленому стані (Apple зазвичай випускає виправлення безпеки для трьох останніх основних версій).
* Використовуйте **надійний пароль** *і* , якщо можливо, залишайте параметр *«Переглядачі VNC можуть керувати екраном за паролем»* **вимкненим** .
* Розмістіть службу за VPN замість того, щоб відкривати порти TCP 5900/3283 для Інтернету.
* Додайте правило для брандмауера програм, щоб обмежити `ARDAgent` локальною підмережею:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Протокол Bonjour

Bonjour — технологія, розроблена Apple, яка дає змогу **пристроям у тій самій мережі виявляти служби, які вони пропонують**. Відомий також як Rendezvous, **Zero Configuration** або Zeroconf, він дає змогу пристрою підключитися до мережі TCP/IP, **автоматично вибрати IP-адресу** та оголосити про свої служби іншим пристроям мережі.

Bonjour забезпечує мережеве підключення без налаштування, завдяки якому пристрої можуть:

- **Автоматично отримувати IP-адресу** навіть за відсутності DHCP-сервера.
- Виконувати **перетворення імен на адреси** без потреби в DNS-сервері.
- **Виявляти служби** , доступні в мережі.

Пристрої, що використовують Bonjour, призначають собі **IP-адресу з діапазону 169.254/16** та перевіряють її унікальність у мережі. Комп’ютери Mac зберігають запис у таблиці маршрутизації для цієї підмережі; його можна перевірити командою `netstat -rn | grep 169`.

Для DNS Bonjour використовує **протокол Multicast DNS (mDNS)**. mDNS працює через **порт 5353/UDP**, використовуючи **стандартні DNS-запити** , але надсилаючи їх на **адресу групової розсилки 224.0.0.251**. Завдяки цьому всі пристрої в мережі, що прослуховують цей трафік, можуть отримувати запити й відповідати на них, оновлюючи свої записи.

Під час підключення до мережі кожен пристрій самостійно вибирає ім’я, яке зазвичай закінчується на **.local** і може походити від імені хоста або генеруватися випадковим чином.

Виявлення служб у мережі забезпечує **DNS Service Discovery (DNS-SD)**. Використовуючи формат DNS SRV-записів, DNS-SD застосовує **DNS PTR-записи** , щоб уможливити перелік кількох служб. Клієнт, який шукає певну службу, запитує PTR-запис для `<Service>.<Domain>`, а якщо службу пропонують кілька хостів, отримує у відповідь список PTR-записів у форматі `<Instance>.<Service>.<Domain>`.

Утиліту `dns-sd` можна використовувати для **виявлення та оголошення мережевих служб**. Ось кілька прикладів її використання:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Пошук служб SSH

Щоб знайти служби SSH у мережі, виконайте таку команду:

```bash
dns-sd -B _ssh._tcp
```

Ця команда запускає пошук служб \_ssh.\_tcp і виводить такі відомості, як часова позначка, прапорці, інтерфейс, домен, тип служби та назва екземпляра.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Оголошення служби HTTP

Щоб оголосити службу HTTP, можна скористатися командою:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Ця команда реєструє службу HTTP з назвою "Index" на порту 80 і шляхом `/index.html`.

Щоб потім знайти служби HTTP у мережі:

```bash
dns-sd -B _http._tcp
```

Коли служба запускається, вона повідомляє про свою доступність усім пристроям у підмережі, надсилаючи оголошення широкомовною розсилкою. Пристроям, які зацікавлені в цих службах, не потрібно надсилати запити — достатньо прослуховувати такі оголошення.

Зручніший інтерфейс пропонує застосунок **Discovery - DNS-SD Browser** з Apple App Store: він дає змогу переглядати служби, доступні у вашій локальній мережі.

Крім того, для перегляду й виявлення служб можна написати власні скрипти, використовуючи бібліотеку `python-zeroconf`. Скрипт [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) демонструє створення браузера служб для служб `_http._tcp.local.` і виведення доданих або видалених служб:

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

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Пошук Bonjour у macOS

У мережах macOS Bonjour часто є найпростішим способом знайти **поверхні віддаленого адміністрування** , не взаємодіючи безпосередньо з цільовим пристроєм. Apple Remote Desktop може виявляти клієнтів через Bonjour, тож ті самі дані виявлення корисні зловмиснику.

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

Докладніше про методи **підміни mDNS, видавання себе за інший пристрій і виявлення в різних підмережах** читайте на окремій сторінці:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Перелік пристроїв Bonjour у мережі

* **Nmap NSE** — виявлення служб, оголошених одним хостом:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Скрипт `dns-service-discovery` надсилає запит `_services._dns-sd._udp.local`, а потім перелічує кожен оголошений тип служби. 

* **mdns_recon** — інструмент на Python, який сканує цілі діапазони в пошуках *неправильно налаштованих* відповідачів mDNS, що реагують на одноадресні запити (корисно для пошуку пристроїв, доступних через інші підмережі або WAN):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Це покаже хости, які оголошують SSH через Bonjour за межами локального сегмента мережі. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Міркування щодо безпеки та нещодавні вразливості (2024–2025)

| Рік | CVE | Рівень серйозності | Проблема | Виправлено у версії |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Середній|Логічна помилка в *mDNSResponder* давала змогу спеціально сформованому пакету спричинити **відмову в обслуговуванні**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (вересень 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Високий|Помилку коректності в *mDNSResponder* можна було використати для **локального підвищення привілеїв**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (травень 2025) <sup>[[5]](#references)</sup>|

**Рекомендації щодо пом’якшення ризиків**

1. Обмежте UDP 5353 областю *локального каналу* — блокуйте його або обмежуйте його швидкість на бездротових контролерах, маршрутизаторах і хостових брандмауерах.
2. Повністю вимкніть Bonjour у системах, яким не потрібне виявлення служб:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. У середовищах, де Bonjour потрібен усередині мережі, але не повинен перетинати її межі, використовуйте обмеження профілю *AirPlay Receiver* (MDM) або проксі-сервер mDNS.
4. Увімкніть **захист цілісності системи (SIP)** і постійно оновлюйте macOS — обидві наведені вище вразливості швидко усунули, але повний захист забезпечувався лише за ввімкненого SIP.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Вимкнення Bonjour

Якщо є побоювання щодо безпеки або інші причини вимкнути Bonjour, це можна зробити за допомогою такої команди:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Посібник хакера Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx — Red Teaming macOS 206: ARD (протокол Apple Remote Desktop)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD — CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD — CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD — CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 — Горизонтальне переміщення в macOS: унікальні й поширені методи та приклади з реальних атак](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Підтримка Apple — Про вміст оновлення безпеки macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Віддалене виконання коду в Apple Screen Sharing до автентифікації](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Підтримка Apple — Про вміст оновлення безпеки macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 — Використання протоколу безпечного віддаленого пароля (SRP) для автентифікації TLS](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Мистецтво шкідливого ПЗ для Mac, том I: аналіз — Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
