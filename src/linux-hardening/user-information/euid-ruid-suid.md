# <span class="translation-source-anchor" id="euid-ruid-suid"></span>euid、ruid、suid

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>ユーザー識別変数

- **`ruid`**：**実ユーザー ID**は、プロセスを起動したユーザーを示します。<sup>[[1]](#references)</sup>
- **`euid`**：**実効ユーザー ID**とも呼ばれ、プロセスの権限をシステムが判断する際に使用するユーザー ID を表します。通常、`euid`は`ruid`と同じですが、SetUID バイナリの実行時（set-user-ID による移行が適用される場合）などは例外です。この場合、`euid`はファイル所有者の ID となり、特定の操作権限が付与されます。<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**：この**保存ユーザー ID**は、特権の高いプロセス（通常は root として実行）が、特定のタスクを行うために一時的に権限を放棄し、その後、元の昇格した状態に戻す必要がある場合に重要です。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>重要な注意事項

非特権プロセスが`euid`を変更できるのは、現在の`ruid`、`euid`、または`suid`と一致させる場合に限られます。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>set\*uid 関数について

- **`setuid`**：当初の想定とは異なり、`setuid`は呼び出し元プロセスの`euid`を設定します。特権プロセスの場合、指定したユーザーに`ruid`と`suid`も設定します。すべての ID を root に設定すると、そのプロセスは`setuid`を使って以前の ID に戻ることはできません。詳しくは[setuid の man ページ](https://man7.org/linux/man-pages/man2/setuid.2.html)をご覧ください。<sup>[[2]](#references)</sup>
- **`setreuid`** と **`setresuid`**：`setreuid`は`ruid`と`euid`を変更し、`setresuid`は3つすべての ID を変更します。非特権プロセスでは、`setresuid`で設定できる各 ID は、現在の`ruid`、`euid`、または`suid`に限られます。`setreuid`では、`euid`はこれらの値に、`ruid`は現在の`ruid`または`euid`に限られます。`CAP_SETUID`を持つプロセスは、各呼び出しでサポートされる ID に任意の値を設定できます。詳しくは[setresuid の man ページ](https://man7.org/linux/man-pages/man2/setresuid.2.html)および[setreuid の man ページ](https://man7.org/linux/man-pages/man2/setreuid.2.html)をご覧ください。<sup>[[3]](#references)[[4]](#references)</sup>

これらの機能はセキュリティ機構としてではなく、実効ユーザー ID を変更してプログラムが別のユーザーになりすます場合など、意図された操作の流れを実現するために設計されています。<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

特権プロセスから`setuid`を呼び出すと3つすべての ID を設定できる一方、`setreuid`と`setresuid`では異なる制御が可能です。ユーザー ID の移行を理解するには、これらの関数の違いを把握することが重要です。<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Linux におけるプログラム実行の仕組み

#### <span class="translation-source-anchor" id="execve-system-call"></span>**`execve`システムコール**

- **機能**：`execve`は、最初の引数で指定されたプログラムを起動します。2つの配列引数を受け取り、`argv`は引数、`envp`は環境変数を表します。<sup>[[5]](#references)</sup>
- **動作**：呼び出し元のメモリ空間は保持されますが、スタック、ヒープ、データセグメントは更新されます。プログラムのコードは新しいプログラムに置き換えられます。<sup>[[5]](#references)</sup>
- **ユーザー ID の維持**：
  - `ruid`と補助グループ ID は変更されません。<sup>[[5]](#references)</sup>
  - `euid`は通常変化しませんが、新しいプログラムにSetUIDビットが設定されている場合は変化することがあります。<sup>[[5]](#references)</sup>
  - 実行後、`suid`は`euid`の値に更新されます。<sup>[[5]](#references)</sup>
- **ドキュメント**：詳しい情報は[`execve`のmanページ](https://man7.org/linux/man-pages/man2/execve.2.html)を参照してください。<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**`system`関数**

- **機能**：`execve`とは異なり、`system`は`fork`を使って子プロセスを作成し、その子プロセス内で`execl`を使ってコマンドを実行するかのように動作します。<sup>[[6]](#references)</sup>
- **コマンドの実行**：`sh`を介して、`execl("/bin/sh", "sh", "-c", command, (char *) NULL);`によりコマンドを実行します。<sup>[[6]](#references)</sup>
- **動作**：`execl`は`exec`ファミリーの呼び出しであるため、新しい子プロセスのコンテキストで`execve`と同様に動作します。<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **ドキュメント**：詳しくは[`system`のmanページ](https://man7.org/linux/man-pages/man3/system.3.html)を参照してください。<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**SUIDに対する`bash`と`sh`の動作**

- **`bash`**:
  - `-p`オプションがあり、`euid`と`ruid`の扱いに影響します。<sup>[[7]](#references)</sup>
  - `-p`を指定しない場合、初期状態で両者が異なると、`bash`は`euid`を`ruid`に設定します。<sup>[[7]](#references)</sup>
  - `-p`を指定すると、初期の`euid`が保持されます。<sup>[[7]](#references)</sup>
  - 詳しくは[`bash`のmanページ](https://linux.die.net/man/1/bash)を参照してください。<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIXの`sh`には、Bash形式の権限保持用`-p`オプションは定義されていません。<sup>[[8]](#references)</sup>
  - POSIXのオプション一覧には`-i`が含まれており、対話モードを選択しますが、実IDと実効IDが異なる場合は拒否されることがあります。<sup>[[8]](#references)</sup>
  - 詳しくは[`sh`のmanページ](https://man7.org/linux/man-pages/man1/sh.1p.html)を参照してください。<sup>[[8]](#references)</sup>

これらの仕組みはそれぞれ動作が異なり、プログラムの実行や切り替えに幅広い選択肢を提供します。また、ユーザーIDの管理や保持の方法にも固有の違いがあります。

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>実行時のユーザーIDの動作をテストする

例はhttps://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail,から引用しています。詳しくはそちらを確認してください。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>ケース1：`setuid`と`system`の使用

**目的**：`setuid`を`system`および`sh`としての`bash`と組み合わせた場合の効果を理解します。

**Cコード**：

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    system("id");
    return 0;
}
```

**コンパイルと権限：**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**分析：**

- `ruid` と `euid` は、それぞれ 99（nobody）と 1000（frank）で始まります。
- この非特権コンテキストでは、`setuid(1000)` を実行しても `ruid` は 99、`euid` は 1000 のままです。<sup>[[1]](#references)</sup>
- `system` は、sh から bash へのシンボリックリンクにより、`/bin/bash -c id` を実行します。
- `bash` は `-p` を指定しない場合、`euid` を `ruid` に合わせて調整するため、どちらも 99（nobody）になります。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>ケース 2：system で setreuid を使用する

**C コード**：

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setreuid(1000, 1000);
    system("id");
    return 0;
}
```

**コンパイルと権限：**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**実行と結果：**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**分析：**

- `setreuid` は ruid と euid の両方を 1000 に設定します。
- `system` は bash を呼び出します。ruid と euid が等しいため、bash はユーザー ID を維持し、実質的に frank として動作します。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>ケース 3：execve で setuid を使用する

目的：setuid と execve の相互作用を調べる。

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/usr/bin/id", NULL, NULL);
    return 0;
}
```

**実行と結果：**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**分析：**

- `ruid` は 99 のままですが、setuid の効果により euid は 1000 に設定されます。<sup>[[1]](#references)</sup>

**C コード例 2（Bash の呼び出し）：**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/bin/bash", NULL, NULL);
    return 0;
}
```

**実行と結果：**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**分析：**

- `euid` は `setuid` によって 1000 に設定されますが、`-p` がないため、`bash` は euid を `ruid`（99）にリセットします。<sup>[[1]](#references)</sup>

**C コード例 3（bash -p を使用）：**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char *const paramList[10] = {"/bin/bash", "-p", NULL};
    setuid(1000);
    execve(paramList[0], paramList, NULL);
    return 0;
}
```

**実行と結果：**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [SetUIDの迷宮 - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - setuid の man ページ](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - setresuid の man ページ](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - setreuid の man ページ](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - execve の man ページ](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - system の man ページ](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - bash の man ページ](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - POSIX sh の man ページ](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
