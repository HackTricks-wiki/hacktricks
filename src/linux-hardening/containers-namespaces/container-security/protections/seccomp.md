# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概要

**seccomp** は、プロセスが呼び出せるシステムコールにカーネルがフィルターを適用できるようにする仕組みです。コンテナ化された環境では、通常 seccomp はフィルターモードで使用されます。プロセスに漠然と「制限付き」の印を付けるのではなく、具体的なシステムコールポリシーを適用するためです。これは、多くのコンテナ脱出攻撃で、非常に特定のカーネルインターフェースに到達する必要があるため重要です。プロセスが該当するシステムコールを正常に呼び出せなければ、名前空間やケイパビリティの細かな違いが問題になる前に、多くの攻撃が成立しなくなります。

基本的な考え方はシンプルです。名前空間は**プロセスに何が見えるか**を決め、ケイパビリティは**プロセスが名目上どの特権操作を試みることを許されているか**を決め、seccomp は**試みた操作のシステムコールの入口をカーネルが受け付けるかどうか**を決めます。このため、ケイパビリティだけを見れば可能に思える攻撃も、seccomp によって阻止されることがよくあります。

## <span class="translation-source-anchor" id="security-impact"></span>セキュリティへの影響

危険なカーネル機能の多くは、比較的少数のシステムコールを通じてのみ利用できます。コンテナのセキュリティ強化で繰り返し重要になる例として、`mount`、`unshare`、特定のフラグを指定した`clone`や`clone3`、`bpf`、`ptrace`、`keyctl`、`perf_event_open`があります。これらのシステムコールを利用できる攻撃者は、新しい名前空間を作成したり、カーネルサブシステムを操作したり、通常のアプリケーションコンテナにはまったく必要のない攻撃対象領域にアクセスしたりする可能性があります。

このため、ランタイムのデフォルトの seccomp プロファイルは非常に重要です。単なる「追加の防御」ではありません。多くの環境では、カーネル機能の広範な部分を利用できるコンテナと、アプリケーションが実際に必要とするものに近いシステムコールの範囲に制限されたコンテナとの差を生みます。

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>モードとフィルターの構築

seccomp にはかつて、ごく少数のシステムコールだけが引き続き利用可能となる厳格モードがありました。しかし、最新のコンテナランタイムで重要なのは seccomp フィルターモードで、一般に**seccomp-bpf**と呼ばれます。このモデルでは、カーネルがフィルタープログラムを評価し、システムコールを許可するか、errno を返して拒否するか、トラップするか、ログに記録するか、プロセスを終了させるかを決定します。<sup>[[1]](#references)</sup> コンテナランタイムがこの仕組みを使うのは、通常のアプリケーションの動作を許可しつつ、危険なシステムコールを幅広く阻止できるだけの表現力があるためです。

仕組みを抽象的なものではなく具体的に理解するために、低レベルの例を2つ見てみましょう。厳格モードは、古い「最小限のシステムコールだけが使える」モデルを示しています。

```c
#include <fcntl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void) {
  int output = open("output.txt", O_WRONLY);
  const char *val = "test";
  prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  write(output, val, strlen(val) + 1);
  open("output.txt", O_RDONLY);
}
```

最後の`open`によってプロセスが終了します。これは厳格モードで許可される最小限のシステムコールに含まれていないためです。

libseccomp を使ったフィルターの例を見ると、現代的なポリシーモデルがよりよく分かります。

```c
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(getpid), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 2,
    SCMP_A0(SCMP_CMP_EQ, 1),
    SCMP_A2(SCMP_CMP_LE, 512));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(write), 1,
    SCMP_A0(SCMP_CMP_NE, 1));
  seccomp_load(ctx);
  seccomp_release(ctx);
  printf("pid=%d\n", getpid());
}
```

ランタイムの seccomp プロファイルについて考えるとき、ほとんどの読者がイメージすべきなのは、このようなポリシーです。

## <span class="translation-source-anchor" id="lab"></span>実習

コンテナ内で seccomp が有効かどうかを簡単に確認する方法は次のとおりです。

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

デフォルトプロファイルで通常制限される操作を試すこともできます。

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

コンテナが通常のデフォルト seccomp プロファイルで実行されている場合、`unshare`系の操作はしばしばブロックされます。これは、イメージ内にユーザー空間ツールが存在していても、それが必要とするカーネルの機能は利用できない場合があることを示す、有用なデモです。
コンテナが通常のデフォルト seccomp プロファイルで実行されている場合、`unshare`系の操作は、イメージ内にユーザー空間ツールが存在していても、しばしばブロックされます。

プロセスの状態をより一般的に確認するには、次を実行します。

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-usage"></span>ランタイムでの利用

Docker はデフォルトとカスタムの両方の seccomp プロファイルに対応しており、管理者は `--security-opt seccomp=unconfined` を使って無効にできます。<sup>[[2]](#references)</sup> Podman も同様に対応しており、seccomp をrootless実行と組み合わせることが多く、非常に妥当なデフォルト設定となっています。rootless実行と組み合わせることが多く、非常に妥当なデフォルト設定となっています。Kubernetes ではワークロードの設定を通じて seccomp を指定します。通常、`RuntimeDefault` が妥当な基本設定であり、`Unconfined` は便利な切り替え設定ではなく、正当な理由を要する例外として扱うべきです。<sup>[[3]](#references)</sup>

containerd および CRI-O ベースの環境では、手順はより多層的になりますが、原則は同じです。上位のエンジンまたはオーケストレーターが実行内容を決定し、最終的にランタイムがコンテナプロセスに適用する seccomp ポリシーを設定します。最終的な結果は、カーネルに渡されるランタイム設定によって決まります。

### <span class="translation-source-anchor" id="custom-policy-example"></span>カスタムポリシーの例

Docker などのエンジンでは、JSON 形式のカスタム seccomp プロファイルを読み込めます。`chmod`を拒否し、それ以外はすべて許可する最小限の例は次のとおりです。

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "name": "chmod",
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}
```

次のコマンドで適用します。

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

このコマンドは `Operation not permitted` で失敗します。これは、この制限が通常のファイル権限だけでなく、システムコールポリシーによるものであることを示しています。実際のセキュリティ強化では、一般に、制限の緩いデフォルト設定に少数のブラックリストを加えるよりも、許可リストのほうが強固です。

## <span class="translation-source-anchor" id="misconfigurations"></span>設定ミス

最もありがちな重大な誤りは、アプリケーションがデフォルトポリシーで失敗したからといって、seccomp を**unconfined**に設定することです。これはトラブルシューティング時によく見られますが、恒久的な対処法としては非常に危険です。フィルターを取り除くと、多くのシステムコールを利用した脱出手段が再び使えるようになります。特に、強力なケーパビリティやホストの名前空間共有も存在する場合は危険です。

もう一つよくある問題は、十分な確認をせずにブログや社内の回避策から流用した**制限の緩いカスタムプロファイル**を使うことです。プロファイルが「アプリを壊さない」ことを基準に作られ、「アプリが実際に必要とするものだけを許可する」ことを基準にしていなかったために、チームが危険なシステムコールをほぼすべて許可したままにしていることがあります。3つ目の誤解は、非rootコンテナでは seccomp の重要性が低いと思い込むことです。実際には、プロセスが UID 0 でなくても、カーネルの攻撃対象領域の多くは依然として関係します。

## <span class="translation-source-anchor" id="abuse"></span>悪用

seccompが存在しない、または大幅に弱められている場合、攻撃者は名前空間作成システムコールを呼び出したり、`bpf`や`perf_event_open`を通じて到達可能なカーネル攻撃対象領域を広げたり、`keyctl`を悪用したり、そうしたシステムコールの経路を`CAP_SYS_ADMIN`などの危険なケイパビリティと組み合わせたりできる可能性があります。実際の攻撃の多くでは、欠けている制御はseccompだけではありません。しかし、seccompがないと、権限モデルのほかの要素が働き始める前に危険なシステムコールを阻止できる数少ない防御策の一つが失われるため、エクスプロイトの経路が大幅に短くなります。

実用上、最も有効なテストは、通常のプロファイルでブロックされるシステムコール群を実際に試すことです。突然使えるようになっていれば、コンテナのセキュリティ態勢は大きく変化しています。

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

`CAP_SYS_ADMIN`などの強力なケイパビリティがある場合は、マウントを利用した悪用を防ぐ最後の障壁がseccompだけかどうかをテストします。

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

一部のターゲットでは、直ちに得られる利点は完全な脱出ではなく、情報収集やカーネル攻撃対象領域の拡大です。次のコマンドで、特に機微なシステムコール経路に到達できるかどうかを確認できます。

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

seccompがなく、さらにコンテナがほかの点でも特権を持っている場合は、従来のコンテナ脱出ページですでに解説した、より具体的な脱出手法へ切り替える意味があります。

### <span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>完全な例：`unshare`を阻止していたのはseccompだけ

多くのターゲットでは、seccompを取り除くと、名前空間の作成やマウントのシステムコールが突然動作するようになるのが実際の影響です。コンテナに`CAP_SYS_ADMIN`もある場合、次の手順が可能になることがあります。

```bash
grep Seccomp /proc/self/status
capsh --print | grep cap_sys_admin
mkdir -p /tmp/nsroot
unshare -m sh -c '
  mount -t tmpfs tmpfs /tmp/nsroot &&
  mkdir -p /tmp/nsroot/proc &&
  mount -t proc proc /tmp/nsroot/proc &&
  mount | grep /tmp/nsroot
'
```

これだけではまだホストへの脱出にはなりませんが、マウント関連の悪用を阻止していた障壁がseccompだったことを示しています。

### <span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>完全な例：seccomp無効＋cgroup v1の`release_agent`

seccompが無効で、コンテナからcgroup v1の階層をマウントできる場合、cgroupsのセクションで説明した`release_agent`手法が利用可能になります。

```bash
grep Seccomp /proc/self/status
mount | grep cgroup
unshare -UrCm sh -c '
  mkdir /tmp/c
  mount -t cgroup -o memory none /tmp/c
  echo 1 > /tmp/c/notify_on_release
  echo /proc/self/exe > /tmp/c/release_agent
  (sleep 1; echo 0 > /tmp/c/cgroup.procs) &
  while true; do sleep 1; done
'
```

これはseccompだけを利用したエクスプロイトではありません。重要なのは、seccompが制限されていない状態になると、以前はブロックされていたシステムコールを多用する脱出チェーンが、記述どおりに動作し始める可能性があることです。

## <span class="translation-source-anchor" id="チェック"></span><span class="translation-source-anchor" id="checks"></span>確認項目

これらの確認の目的は、seccompが有効かどうか、`no_new_privs`が併用されているか、そしてランタイム設定でseccompが明示的に無効化されているかを確認することです。

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

注目すべき点：

- `Seccomp`の値が0以外ならフィルタリングが有効です。通常、`0`はseccompによる保護がないことを意味します。
- ランタイムのセキュリティオプションに`seccomp=unconfined`が含まれている場合、そのワークロードは最も有用なシステムコールレベルの防御策の一つを失っています。
- `NoNewPrivs`自体はseccompではありませんが、どちらもない状態より、両方が設定されている状態のほうが、より慎重なハードニングが行われていることを示す場合がほとんどです。

コンテナにすでに不審なマウント、広範なケイパビリティ、またはホストの名前空間の共有があり、さらにseccompも制限されていない場合、その組み合わせは重大な権限昇格の兆候として扱うべきです。コンテナから簡単に脱出できるとは限りませんが、攻撃者が利用できるカーネルのエントリーポイントは大幅に増えています。

## <span class="translation-source-anchor" id="runtime-defaults"></span>実行時のデフォルト設定

| ランタイム／プラットフォーム | デフォルトの状態 | デフォルトの動作 | よくある手動での弱体化 |
| --- | --- | --- | --- |
| Docker Engine | 通常はデフォルトで有効 | 上書きされない限り、Docker組み込みのデフォルトseccompプロファイルを使用 | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | 通常はデフォルトで有効 | 上書きされない限り、ランタイムのデフォルトseccompプロファイルを適用 | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **デフォルトでは保証されない** | `securityContext.seccompProfile`が未設定の場合、デフォルトは`Unconfined`です。ただし、kubeletで`--seccomp-default`が有効になっている場合を除きます。それ以外の場合は、`RuntimeDefault`または`Localhost`を明示的に設定する必要があります | `securityContext.seccompProfile.type: Unconfined`、`seccompDefault`のないクラスターではseccompを未設定のままにする、`privileged: true` |
| Kubernetes 上の containerd / CRI-O | KubernetesのノードおよびPodの設定に従う | Kubernetesが`RuntimeDefault`を要求した場合、またはkubeletのseccompデフォルト設定が有効な場合に、ランタイムプロファイルが使用される | Kubernetesの行と同じ。直接のCRI/OCI設定では、seccompを完全に省略することもできる |

運用者が最も予想外に感じることが多いのは、Kubernetesの動作です。多くのクラスターでは、Podがseccompを要求するか、kubeletが`RuntimeDefault`をデフォルトにするよう設定されていない限り、seccompは依然として適用されません。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Linuxカーネルドキュメント: Seccomp BPF（フィルターを使用したセキュアコンピューティング）](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Kubernetesドキュメント: seccompを使用してコンテナのシステムコールを制限する](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
