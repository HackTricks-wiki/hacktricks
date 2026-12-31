# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Перевірка локальної мережі та сокетів

{{#include ../../banners/hacktricks-training.md}}

Після отримання оболонки на хості Linux найкорисніші мережеві цілі часто не доступні ззовні. Служби, доступні лише через loopback, мережі veth, Unix-сокети, тимчасові слухачі, захоплення пакетів і локальні правила брандмауера можуть відкривати облікові дані або поверхні атаки, доступні лише локально.

Ця сторінка присвячена практичним методам локальної постексплуатації, а не загальному тестуванню на проникнення через віддалену мережу. Див. [Відомості про мережу](./), щоб ознайомитися з пов’язаними сценаріями.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Перелік інтерфейсу loopback і локальних служб

Почніть із визначення служб, що очікують на з’єднання, адрес прив’язки та процесу-власника, якщо це дозволяють права доступу.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Важливі закономірності:

- `127.0.0.1:<port>` або `[::1]:<port>`: за замовчуванням доступні лише з хоста.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: доступний на всіх інтерфейсах IPv4, якщо доступ не обмежено фільтрацією.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` або `192.168.0.0/16` на `veth*`, `docker*`, `br-*`, `cni*`: імовірно, мережі контейнерів або локального лабораторного середовища.<sup>[[23]](#references)[[24]](#references)</sup>
- Unix-сокети в `/run`, `/var/run`, `/tmp` або каталогах застосунків: локальні поверхні IPC.<sup>[[5]](#references)</sup>

Щодо історичної [проблеми розбору сокета snapd, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), перевірте запущений демон, його локальний API-сокет і встановлену версію пакета або snap на відповідність виправленню для цього дистрибутива. Помилка полягала в перевірці snapd адреси сокета іншого процесу, а не в `snap-confine`; сам файл `snap-confine` із set-user-ID або лише рядок версії upstream не дають змоги встановити наявність уразливості. Ubuntu постачала виправлення у версіях пакетів, специфічних для кожного випуску, а snapd міг оновитися зі snap незалежно від пакета дистрибутива. Перш ніж оцінювати межу привілейованого API, перевірте фактичну збірку, що працює, і доступність локального сокета. Пасивне перерахування не повинно надсилати спеціально сформований запит до сокета або встановлювати snap.

Слухач loopback, запущений через [`socat` із `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html), може передавати введені локальним клієнтом дані окремій програмі. Перш ніж вважати власну службу з власником root зачіпкою для підвищення привілеїв, зіставте команду слухача, шлях до виконуваного файла, ефективну ідентичність дочірнього процесу, локальну доступність і автентифікацію. Щоб підтвердити вразливість пам’яті або небезпечний шлях від введених даних до команди, потрібні докази для конкретного двійкового файла та збірки; сам номер порту, процес `socat` або власник root цього не доводять. Пасивне перерахування має обмежуватися метаданими процесів, сокетів і файлів, а не надсиланням даних службі.

Локальний головний вузол Salt може очікувати на TCP-портах 4505 і 4506, зокрема на loopback або порту хоста, опублікованому контейнером. У [нотатках до випуску Salt 3000.2](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) описано вразливість доступу до методів без автентифікації, CVE-2020-11651, виправлену в upstream-версіях 2019.2.4 і 3000.2. Перш ніж вважати це зачіпкою для підвищення привілеїв, зіставте слухач із фактичним процесом `salt-master`, доступним інтерфейсом, встановленим пакетом і виправленнями постачальника, а також ефективною ідентичністю контейнера або хоста; сам порт або версія upstream нічого не доводять. Якщо головний вузол працює в контейнері, вплив на root хоста — це окрема межа: перевірте, чи змонтовано в цьому контейнері доступний сокет API середовища виконання хоста, яким можна скористатися. Щоб визначити наявність уразливості, пасивне перерахування не повинно надсилати запити до сервера запитів Salt або створювати контейнер. Див. [документацію Salt щодо портів](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) і [розбір проблем із API під час виконання](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Визначте локальні порти за допомогою легких проб.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

За наявності використовуйте локально `nmap`.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Служби, активовані сокетами, і успадкований мережевий доступ

Сокет, яким керує systemd, може запускати наразі неактивну службу під час першого підключення. Не відкидайте кінцеву точку лише тому, що її демон відсутній у `ps`.<sup>[[29]](#references)</sup>

Зіставте адреси сокетів із модулями, які вони активують. Параметр `--all` охоплює неактивні модулі сокетів, тому зіставте список із `ActiveState` та активними слухачами. Команда менеджера користувача охоплює менеджер поточного користувача, а не сокети всіх користувачів.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Замініть `app.socket` на знайдений модуль і перевірте ціль `ACTIVATES`/`Triggers`. За значення `Accept=yes` перевірте відповідний шаблон `app@.service` і будь-який активний екземпляр, а не припускайте, що йдеться про `app.service`.<sup>[[29]](#references)</sup> Прочитайте обидва файли модулів і файли доповнень за допомогою `cat`, а потім порівняйте завантажені властивості з результатом `show`: файли, відредаговані без перезавантаження менеджера, можуть відрізнятися від завантаженої конфігурації.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Перевірте, чи не застосовано обмеження не до того рівня:

- **`PrivateNetwork=yes` для служби:** сокети активації зазвичай перебувають у мережевому просторі імен хоста й залишаються доступними ізольованій службі. Перевірте з простору імен сокета, а не з приватного інтерфейсу loopback служби; з’ясуйте, чи не вибирає сам модуль сокета інший простір імен.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` для служби:** це не забороняє успадкований TCP-сокет. Обмежується створення сокетів, а не використання дескрипторів активації сокетів.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` лише для служби:** її список IP-доступу не фільтрує дескриптори, отримані через активацію сокета. Перш ніж робити висновок, що кінцеву точку заблоковано, перевірте власні списки дозволів і заборон модуля сокета та його батьківських зрізів. Ці IP-фільтри не поширюються на Unix-сокети.<sup>[[32]](#references)</sup>

Після виявлення HTTP-слухача перевірте його доступність від імені облікового запису, отриманого як точка опори, не змінюючи модулі чи правила брандмауера. Запит може активувати службу.<sup>[[29]](#references)</sup> Для цієї прямої перевірки вимкніть використання проксі й обмежте тривалість запиту.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Відповідь підтверджує доступність, але не дозвіл виконувати привілейовані операції API. За потреби продовжте з [взаємодії з Unix-сокетом](#unix-socket-interaction-and-command-injection) або [ін’єкції команд через сокет](socket-command-injection.md). [Модулі служб/сокетів із правом запису](../interesting-files-permissions/write-to-root.md#service--socket-files) — це окремий шлях підвищення привілеїв.

Ubuntu 24.04 LTS — практичний приклад згенерованої конфігурації слухача: генератор SSH-сокета визначає налаштування порту й адреси на основі конфігурації демона SSH. Перевіряйте файли доповнень сокетів і завантажені слухачі, а не покладайтеся лише на файл конфігурації демона.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Приховані підмережі veth і контейнерів

У контейнеризованих або лабораторних середовищах служби часто доступні лише через міст або підмережу veth. Перш ніж вважати службу недоступною, перелічіть інтерфейси й маршрути.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Визначте ймовірні локальні підмережі.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Обережно перевірте виявлену підмережу.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Цей метод корисний, коли вебпанель, кінцева точка налагодження або допоміжна служба прихована від зовнішнього сканування, але доступна зі зламаного хоста чи з контейнерної мережі.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Токени служби Notebook між обліковими записами користувачів

Служба Notebook, прив’язана до loopback-інтерфейсу, може автентифікуватися за допомогою токена запуску, виведеного у stdout процесу. Якщо цей вивід перенаправлено до журналу, доступного для читання іншому локальному обліковому запису, токен може перетнути межу між користувачами й надати змогу виконувати код від імені облікового запису сервера Notebook. Перш ніж вважати шлях до журналу зачіпкою для підвищення привілеїв, зіставте власника процесу, що прослуховує з’єднання, призначення й дозволи журналу, поточну конфігурацію токена та засоби контролю доступу до Notebook. Під час пасивного переліку перегляньте метадані журналів; не виводьте токени й не підключайтеся до служби лише для класифікації вузла.

Служба Jupyter Lab також може розкривати свій токен у доступному для читання `ExecStart` systemd або в командному рядку запущеного процесу (`ps auxww`), а не лише в журналах запуску. У наведеному прикладі `User=analyst` і `--ServerApp.token` вказували і на облікові дані, і на обліковий запис, якому належав слухач `127.0.0.1:8888`. За наявності доступу до вузла токен і `ssh -L 8888:127.0.0.1:8888 user@host` дали змогу отримати доступ до термінала Jupyter Lab від імені користувача цієї служби. Перевірте разом ефективного користувача служби, аргументи процесу, слухач і чинність токена; прив’язка лише до loopback-інтерфейсу не є межею авторизації.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Локальне перенаправлення за допомогою socat або SSH

Якщо служба прив’язана до loopback-інтерфейсу, надайте до неї доступ через дозволений канал, а не змінюйте саму службу.

Перенаправте локальну HTTP-службу за допомогою SSH.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

З’єднайте локальні порти за допомогою `socat`, якщо вже маєте доступ до оболонки.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Перенаправте Unix-сокет на TCP для локального тестування.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Саме по собі це нічого не експлуатує. Це робить поверхню, доступну лише локально, досяжною з ваших інструментів, щоб ви могли взаємодіяти з нею як зі звичайною службою.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Збирання банерів і прості протоколи

Не всі служби використовують HTTP. Багато локальних служб розкривають достатньо інформації через банер або однорядковий протокол.

Базові проби.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Перевірка HTTP без браузера.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Для TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

Мета — визначити протокол, схему автентифікації, версію та те, чи довіряє служба локальним клієнтам.

Для слухача aiohttp перевірте не лише його версію, а й конфігурацію статичних маршрутів. CVE-2024-23334 стосується aiohttp версій до 3.9.2 включно, якщо для статичного маршруту ввімкнено `follow_symlinks=True`: запити до цього маршруту можуть читати файли поза кореневим каталогом статики. Якщо служба працює від імені root, вона може відкривати доступ до файлів, доступних для читання root, за умови, що маршрут досяжний. Сам по собі банер із версією або прив’язування до loopback-інтерфейсу не підтверджує наявність уразливої конфігурації чи доступ до файлів.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Захоплення loopback-трафіку

Локальний трафік може розкривати заголовки, токени Bearer, облікові дані Basic Auth або секрети, специфічні для застосунку.<sup>[[17]](#references)[[25]](#references)</sup> Захоплюйте трафік лише в авторизованих середовищах.

Захопити HTTP-трафік loopback.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Захопити трафік певної локальної служби.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Декодувати Basic Auth із захопленого або записаного в журнал заголовка.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Корисні рядки, які варто шукати в текстових дампах:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Журналювання ключів TLS

Якщо в лабораторному середовищі ви можете керувати середовищем процесу клієнта, `SSLKEYLOGFILE` дає змогу розшифровувати сеанси TLS у Wireshark або сумісних інструментах.<sup>[[19]](#references)[[20]](#references)</sup> Це корисно для аналізу локального HTTPS-трафіку без атаки на сам TLS.

Запустіть клієнт із увімкненим журналюванням ключів.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Одночасно захоплюйте трафік.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Потім завантажте `/tmp/tls.pcap` і `/tmp/sslkeys.log` у Wireshark. Це працює лише тоді, коли бібліотека клієнта підтримує журналювання ключів у стилі NSS і ви можете задати середовище до встановлення з’єднання.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Взаємодія із сокетами Unix та ін’єкція команд

Сокети Unix — це локальні кінцеві точки IPC.<sup>[[5]](#references)</sup> Вони можуть надавати HTTP API, власні протоколи або небезпечні обробники команд.<sup>[[12]](#references)[[14]](#references)</sup>

Сокет, що належить root і має дозвіл на запис для групи, є межею авторизації, а не вразливістю сам по собі. Перш ніж оцінювати ризик, порівняйте його групу й режим доступу з поточним обліковим записом, визначте процес, що прослуховує сокет, і перевірте, які дані цей процес приймає від клієнтів. Зокрема, привілейована служба, що виконує надісланий PHP-код, може перетнути ще одну межу, якщо вона також довіряє заданому викликачем шляху `php.ini` або дозволяє викликачу змінювати `disable_functions` чи `open_basedir`; перевірте фактичну конфігурацію та шлях перевірки запитів у службі. Ці директиви пояснено в [посібнику з конфігурації PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md). Одні лише метадані сокета не підтверджують виконання коду.

Знайти сокети.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Взаємодіяти з HTTP через сокет Unix.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Взаємодіяти з необробленим сокетом.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Якщо введені користувачем дані для сокета передаються оболонці або привілейованій допоміжній програмі, це може призвести до ін’єкції команд.<sup>[[26]](#references)</sup> Для прикладу з конкретним розглядом див. [Ін’єкція команд через сокет](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Перевірка nftables і авторизована зміна правил

Локальні правила брандмауера можуть пояснити, чому служба доступна локально, але заблокована віддалено, або чому високий порт недоступний через один з інтерфейсів.<sup>[[22]](#references)</sup>

Перегляньте правила.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Шукайте правила, що відкидають трафік до цільового порту.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

В авторизованому лабораторному середовищі видаліть конкретне правило блокування за його дескриптором.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Віддавайте перевагу видаленню правила за точним дескриптором, а не очищенню всіх таблиць. Суть методу — визначити точний фільтр, що спричиняє таку поведінку, і змінити лише це правило.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Швидкий робочий процес

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Насамперед перевіряйте служби, доступні лише локально, запущені від імені користувача з вищими привілеями, що надають адміністративні функції чи функції налагодження або довіряють клієнтам із петльової адреси чи мережі контейнерів.



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [ss(8) — сторінка посібника Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — сторінка посібника Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — сторінка посібника Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: архітектура адресації IP версії 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — сторінка посібника Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Переспрямування (довідник Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [виклик timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Методи сканування портів (довідник Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Виявлення вузлів (довідник Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Зазначення портів і порядок сканування (довідник Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — сторінка посібника Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — сторінка посібника Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — сторінка посібника OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — документація OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — сторінка посібника Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: схема HTTP-автентифікації «Basic»](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [виклик base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — документація OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — вікі Wireshark](https://wiki.wireshark.org/tls)
- [21] [Посібник користувача Wireshark](https://www.wireshark.org/docs/wsug_html/)
- [22] [Посібник з nftables](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Розподіл адрес для приватних мереж (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — сторінка посібника Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Інфраструктура авторизації OAuth 2.0: використання токенів Bearer (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: неналежна нейтралізація спеціальних символів у команді ОС](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Повідомлення від супроводжувача aiohttp: обхід статичних маршрутів із follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — токен Jupyter розкрито через systemd і аргументи процесу](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — конфігурація сокетних модулів](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — перегляд модулів, сокетів і завантажених властивостей](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — мережеві простори імен і обмеження сімейств адрес](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — списки доступу IP для сокетів і служб](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd тепер використовує активацію на основі сокетів](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: параметр RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
