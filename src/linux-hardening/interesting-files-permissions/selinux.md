# SELinux

{{#include ../../banners/hacktricks-training.md}}

SELinuxは**ラベルベースの強制アクセス制御（MAC）** システムです。実際には、DAC権限、グループ、またはLinuxケーパビリティが操作に十分に見えても、要求されたクラス／権限で**ソースコンテキスト**から**ターゲットコンテキスト**へのアクセスが許可されていないため、カーネルが操作を拒否することがあります。<sup>[[1]](#references)</sup>

コンテキストは通常、次のような形式です。<sup>[[1]](#references)</sup>

```text
user:role:type:level
system_u:system_r:httpd_t:s0
unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023
```

権限昇格の観点では、`type`（プロセスの場合はドメイン、オブジェクトの場合はタイプ）が通常、最も重要なフィールドです。<sup>[[1]](#references)</sup>

- プロセスは、`unconfined_t`、`staff_t`、`httpd_t`、`container_t`、`sysadm_t`などの**ドメイン**で実行されます
- ファイルやソケットには、`admin_home_t`、`shadow_t`、`httpd_sys_rw_content_t`、`container_file_t`などの**タイプ**があります
- ポリシーは、一方のドメインから他方のドメインへの読み取り／書き込み／実行／遷移が可能かどうかを決定します

## <span class="translation-source-anchor" id="fast-enumeration"></span>簡易調査

SELinuxが有効な場合は、早い段階で列挙してください。一般的なLinuxの権限昇格手段が失敗する理由や、「無害な」SELinuxツールを実行する特権ラッパーが実際には重要である理由を説明できるためです。<sup>[[1]](#references)</sup>

```bash
getenforce
sestatus
id -Z
ps -eZ | head
cat /proc/self/attr/current
ls -Zd / /root /home /tmp /etc /var/www 2>/dev/null
```

追加で確認するとよい項目：<sup>[[1]](#references)[[3]](#references)[[4]](#references)[[7]](#references)[[12]](#references)</sup>

```bash
# Installed policy modules and local customizations
semodule -lfull 2>/dev/null
semanage fcontext -C -l 2>/dev/null
semanage permissive -l 2>/dev/null
semanage login -l 2>/dev/null
semanage user -l 2>/dev/null

# Labels that frequently reveal mistakes or unusual paths
find / -context '*:default_t:*' -o -context '*:file_t:*' 2>/dev/null

# Compare current label vs policy default for a path
matchpathcon -V /path/of/interest 2>/dev/null
restorecon -n -v /path/of/interest 2>/dev/null
```

注目すべき調査結果：<sup>[[1]](#references)[[3]](#references)[[7]](#references)[[19]](#references)</sup>

- `Disabled`モードまたは`Permissive`モードでは、境界としてのSELinuxの価値がほとんど失われます。
- `unconfined_t`は通常、SELinuxは存在するものの、そのプロセスを実質的に制限していないことを意味します。
- `default_t`、`file_t`、またはカスタムパスに明らかに誤ったラベルが付いている場合は、ラベル付けの誤りやデプロイの不備が考えられます。
- `file_contexts.local`のローカル上書きはポリシーのデフォルトより優先されるため、注意して確認してください。

## <span class="translation-source-anchor" id="policy-analysis"></span>ポリシー分析

次の2つの質問に答えられると、SELinuxへの攻撃や回避が格段に容易になります。

1. **現在のドメインから何にアクセスできますか？**
2. **どのドメインに遷移できますか？**

そのための最も便利なツールは、`sepolicy`と**SETools**（`seinfo`、`sesearch`、`sedta`）です。<sup>[[2]](#references)[[9]](#references)</sup>

```bash
# Transition graph from the current domain
sepolicy transition -s "$(id -Z | awk -F: '{print $3}')" 2>/dev/null

# Search allow and type_transition rules
sesearch -A -s staff_t 2>/dev/null | head
sesearch --type_transition -s staff_t 2>/dev/null | head

# Inspect policy components
seinfo -t 2>/dev/null | head
seinfo -r 2>/dev/null | head
```

ホストが全ユーザーを`unconfined_u`に割り当てるのではなく、**制限されたユーザー**を使用している場合に特に有用です。その場合は、次を確認してください。<sup>[[3]](#references)</sup>

- `semanage login -l`によるユーザーマッピング
- `semanage user -l`で確認できるロール
- `sysadm_t`、`secadm_t`、`webadm_t`など、アクセス可能な管理ドメイン
- `sudoers`または`ROLE=`を使う`TYPE=`エントリ

`sudo -l`に次のようなエントリが含まれている場合、SELinuxは権限境界の一部です。<sup>[[3]](#references)</sup>

```text
linux_user ALL=(ALL) ROLE=webadm_r TYPE=webadm_t /bin/bash
```

`newrole`が利用可能かどうかも確認してください。<sup>[[3]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
sudo -l
which newrole runcon
newrole -V 2>/dev/null
```

`runcon`と`newrole`は、それだけで自動的に悪用可能になるわけではありません。しかし、特権ラッパーや`sudoers`ルールによって、より有利なロール／タイプを選択できる場合は、価値の高い権限昇格手段になります。<sup>[[3]](#references)[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="audit-writable-transition-entrypoints"></span>書き込み可能な遷移のエントリポイントを監査する

遷移グラフは、あくまでポリシー調査の手掛かりです。攻撃経路に結び付けるには、より有用なドメインに入る実行ファイルのタイプを特定し、そのラベルが付いた実行ファイルを変更できるか、または親ディレクトリを通じて置き換えられるかを確認します。<sup>[[9]](#references)[[20]](#references)</sup> 自動`execve`遷移には、適用可能な`type_transition`ルール、ソースドメインでの実行アクセス、ターゲットドメインでの`entrypoint`アクセス、およびドメイン間の遷移を許可する権限が必要です。<sup>[[20]](#references)</sup> ターゲットドメインではSELinuxアクセス権が得られることがありますが、実行してもLinuxのUID自体は変わりません。別途[SUID/SGIDとACL](suid-sgid-and-acl-triage.md)を確認してください。<sup>[[20]](#references)[[21]](#references)</sup>

報告されたエントリポイントのタイプを使って該当するルールを確認し、次にパスとその親ディレクトリへの書き込みアクセスを調べます。<sup>[[9]](#references)[[20]](#references)[[22]](#references)</sup>

```bash
src=$(id -Z | cut -d: -f3)
sepolicy transition -s "$src"                 # Note target domain and entrypoint type
dst=target_t                                   # Substitute a domain from the report
entry=target_exec_t                            # Substitute its entrypoint type
sesearch -T -s "$src" -t "$entry" -c process
sesearch --allow -s "$src" -t "$dst" -c process -p transition
sesearch --allow -s "$src" -t "$entry" -c file -p execute
sesearch --allow -s "$dst" -t "$entry" -c file -p entrypoint
sesearch --allow -s "$src" -t "$entry" -c file -p write
ls -lZ /path/to/entrypoint
namei -l /path/to/entrypoint
getfacl -p /path/to/entrypoint
getfacl -p /path/to
```

エントリポイントのタイプを実際の実行ファイルのパスと照合します。ポリシー上のエッジを到達可能と判断する前に、DAC、ACL、ファイルまたは親ディレクトリに対するSELinuxの書き込み権限、ファイルラベル、条件付きブール値を調べてください。<sup>[[20]](#references)[[22]](#references)</sup> パスをその場で編集せずに置き換える場合は、新しいinodeのコンテキストを確認してください。ファイルシステムのラベルは拡張属性として保存されるため、置き換え後もエントリポイントのタイプが維持されるとは限りません。<sup>[[21]](#references)</sup> SELinux対応プログラムは`setexeccon`を使って遷移を要求できるため、自動`type_transition`ルールがないからといって、あらゆる遷移が否定されるわけではありません。<sup>[[20]](#references)</sup>

## <span class="translation-source-anchor" id="files-relabeling-and-high-value-misconfigurations"></span>ファイル、ラベルの再設定、高価値な設定ミス

一般的なSELinuxツールの運用上、最も重要な違いは次のとおりです。<sup>[[1]](#references)[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- `chcon`：特定のパスのラベルを一時的に変更する
- `semanage fcontext`：パスとラベルの対応ルールを永続的に設定する
- `restorecon`／`setfiles`：ポリシーまたはデフォルトのラベルを再適用する

これは権限昇格の調査で非常に重要です。**ラベルの再設定は単なる見た目の問題ではありません**。ファイルが「ポリシーによってアクセスを拒否される」状態から、「制限付きの特権サービスが読み取り／実行できる」状態に変わる可能性があります。<sup>[[1]](#references)[[7]](#references)[[8]](#references)</sup>

ローカルのラベル再設定ルールと、ラベルのずれがないか確認してください。<sup>[[1]](#references)[[7]](#references)[[8]](#references)</sup>

```bash
grep -R . /etc/selinux/*/contexts/files/file_contexts.local 2>/dev/null
restorecon -nvr / 2>/dev/null | head -n 50
matchpathcon -V /etc/passwd /etc/shadow /usr/local/bin/* 2>/dev/null
```

見落としやすいものの役立つ点として、通常の`restorecon`では、疑わしいラベルが**必ずしも完全に元に戻るとは限りません**。対象の型が`customizable_types`に含まれる場合、完全にリセットするには`-F`が必要なことがあります。攻撃者の視点から見ると、これが、通常とは異なる`chcon`による変更が「restoreconはもう実行した」という簡単な後処理の後も残ることがある理由です。<sup>[[8]](#references)</sup>

```bash
grep -R . /etc/selinux/*/contexts/customizable_types 2>/dev/null | head
restorecon -n -v /path/of/interest 2>/dev/null
restorecon -F -v /path/of/interest 2>/dev/null
```

`sudo -l`、root権限で動くラッパー、自動化スクリプト、ファイルケーパビリティで探すべき、重要度の高いコマンド:<sup>[[1]](#references)[[4]](#references)[[5]](#references)[[12]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
which semanage restorecon chcon setfiles semodule audit2allow runcon newrole setsebool load_policy 2>/dev/null
getcap -r / 2>/dev/null | grep -E 'cap_mac_admin|cap_mac_override'
```

いずれかのMACケーパビリティが見つかった場合は、[Linuxケーパビリティのページ](linux-capabilities.md)も確認してください。Linuxケーパビリティのドキュメントでは、`cap_mac_admin`と`cap_mac_override`はSmack固有と説明されています。そのため、名前だけでSELinuxを回避できると思い込まないでください。<sup>[[5]](#references)</sup>

特に注目すべきもの:<sup>[[1]](#references)[[4]](#references)[[7]](#references)[[8]](#references)[[12]](#references)[[13]](#references)</sup>

- `semanage fcontext`: パスに付与すべきラベルを永続的に変更する
- `restorecon` / `setfiles`: その変更を大規模に再適用する
- `semodule -i`: カスタムポリシーモジュールを読み込む
- `semanage permissive -a <domain_t>`: ホスト全体を切り替えずに、特定のドメインを1つだけ permissive にする
- `setsebool -P`: ポリシーのブール値を永続的に変更する
- `load_policy`: 有効なポリシーを再読み込みする

これらは単独でroot権限を奪うエクスプロイトではなく、**補助的なプリミティブ**であることがよくあります。これらを使えば、次のことが可能になります:<sup>[[1]](#references)[[4]](#references)[[7]](#references)[[8]](#references)[[12]](#references)[[13]](#references)[[14]](#references)</sup>

- 標的ドメインをpermissiveにする
- 自分のドメインと保護対象の型の間でアクセスを拡大する
- 攻撃者が制御するファイルのラベルを変更し、特権サービスがそのファイルを読み取ったり実行したりできるようにする
- 制限されたサービスを弱体化させ、既存のローカルの脆弱性を悪用可能にする

確認例:<sup>[[1]](#references)[[7]](#references)[[8]](#references)</sup>

```bash
# If sudo exposes semanage/restorecon, think in terms of policy abuse
sudo -l | grep -E 'semanage|restorecon|setfiles|semodule|runcon|newrole|setsebool|load_policy'

# Look for places where local file-context overrides may matter
semanage fcontext -C -l 2>/dev/null
restorecon -n -v /usr/local/bin /opt /srv /var/www 2>/dev/null
```

rootとしてポリシーモジュールを読み込めるなら、通常、SELinuxの境界を制御できます:<sup>[[1]](#references)[[4]](#references)[[14]](#references)</sup>

```bash
ausearch -m AVC,USER_AVC -ts recent 2>/dev/null | audit2allow -M localfix
sudo semodule -i localfix.pp
```

そのため、侵害後の調査では、`audit2allow`、`semodule`、`semanage permissive`を機密性の高い管理機能として扱う必要があります。これらは、従来のUNIXパーミッションを変更せずに、遮断されていた一連の処理をひそかに実行可能にすることがあります。<sup>[[1]](#references)[[4]](#references)[[12]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-denials-and-module-extraction"></span>隠れた拒否とモジュールの抽出

攻撃時によくある厄介な状況として、無難な`EACCES`で処理が失敗する一方、予想されるAVC拒否ログがまったく出ないことがあります。`dontaudit`ルールによって、必要な権限が隠されている可能性があります。`semodule`や別の特権ラッパー経由で`sudo`を実行できる場合、`dontaudit`を一時的に無効にすれば、何も出ない失敗が、ポリシーに関する明確な手がかりに変わることがあります:<sup>[[4]](#references)[[15]](#references)</sup>

```bash
# Rebuild policy without dontaudit rules, trigger the action again, then inspect AVCs
sudo semodule -DB
ausearch -m AVC,USER_AVC,SELINUX_ERR -ts recent 2>/dev/null | tail -n 50
sudo semodule -B

# Extract installed modules for offline review / diffing
semodule -lfull 2>/dev/null
semodule -E --cil <module_name> 2>/dev/null
```

これは、ローカル管理者がすでに加えた変更を確認する際にも役立ちます。小規模なカスタムモジュールや、特定のドメインだけをpermissiveにするルールがあると、標的サービスの動作がベースポリシーから想定されるよりも大幅に緩くなることがよくあります。<sup>[[1]](#references)[[4]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="audit-clues"></span>監査の手掛かり

AVCによる拒否は、多くの場合、単なる防御上のノイズではなく、攻撃に役立つシグナルです。次のことが分かります：<sup>[[1]](#references)[[15]](#references)</sup>

- どの対象オブジェクト／型にアクセスしたか
- どの権限が拒否されたか
- 現在どのドメインを制御しているか
- 小さなポリシー変更で一連の処理が成功するかどうか

```bash
ausearch -m AVC,USER_AVC,SELINUX_ERR -ts recent 2>/dev/null
journalctl -t setroubleshoot --no-pager 2>/dev/null | tail -n 50
```

ローカルでのエクスプロイトや永続化の試みが、rootに見えるDAC権限があるにもかかわらず、`EACCES`や奇妙な「権限が拒否されました」エラーで失敗し続ける場合は、その手段を諦める前にSELinuxを確認する価値があります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="selinux-users"></span>SELinuxユーザー

通常のLinuxユーザーに加えて、SELinuxユーザーも存在します。ポリシーの一部として各LinuxユーザーがSELinuxユーザーにマッピングされるため、システムはアカウントごとに異なるロールやドメインを許可できます。<sup>[[3]](#references)</sup>

簡単な確認項目：<sup>[[3]](#references)</sup>

```bash
id -Z
semanage login -l 2>/dev/null
semanage user -l 2>/dev/null
sudo -l 2>/dev/null
grep -R "ROLE=\|TYPE=" /etc/sudoers /etc/sudoers.d 2>/dev/null
```

多くの一般的なシステムでは、ユーザーは`unconfined_u`にマッピングされているため、ユーザーの制限による実質的な影響は小さくなります。ただし、セキュリティ強化された環境では、制限されたユーザーがいると、`sudo`、`su`、`newrole`、`runcon`がはるかに重要になります。というのも、**権限昇格の経路は、UID 0になることだけでなく、より有利なSELinuxロール／型への移行に依存している可能性がある**からです。また、ポリシーで基盤となるsetuid遷移が明示的に許可されていない限り、一部の制限ユーザーは`sudo`／`su`をまったく実行できないことにも注意してください。そのため、`staff_u` + `sysadm_r`を使用するホストでは、一見ささいな`sudo ROLE=`／`TYPE=`ルールが、実際の権限境界になり得ます。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="selinux-in-containers"></span>コンテナ内のSELinux

コンテナランタイムは、一般にワークロードを`container_t`などの制限されたドメインで起動し、コンテナのコンテンツに`container_file_t`のラベルを付けます。コンテナプロセスが脱出しても、コンテナのラベルが付いたままであれば、ラベルによる境界は維持されているため、ホストへの書き込みは引き続き失敗することがあります。<sup>[[1]](#references)[[17]](#references)</sup>

簡単な例：<sup>[[16]](#references)[[18]](#references)</sup>

```shell
$ podman run -d fedora sleep 100
d4194babf6b877c7100e79de92cd6717166f7302113018686cea650ea40bd7cb
$ podman top -l label
LABEL
system_u:system_r:container_t:s0:c647,c780
```

`c647,c780`の部分は飾りではありません。多くのコンテナ環境では、ランタイムがMCSカテゴリを動的に割り当てるため、`container_t`として実行される2つのプロセスも互いに分離されます。脱出によってホストの名前空間に入っても、元のカテゴリセットが維持されている場合、カテゴリの不一致により、一部のホストパスが読み取り不可または書き込み不可のままである理由を説明できることがあります。<sup>[[17]](#references)</sup>

最近のコンテナ操作で注意すべき点：<sup>[[16]](#references)[[17]](#references)</sup>

- `--security-opt label=disable`を指定すると、コンテナのSELinuxラベルによる分離が無効になります
- `:z`／`:Z`を指定したバインドマウントは、共有／プライベートなコンテナ利用に合わせてホストパスのラベルを再設定します
- ホストコンテンツの広範なラベル再設定は、それ自体がセキュリティ上の問題になる可能性があります

このページでは重複を避けるため、コンテナーの内容を簡潔にしています。コンテナー固有の不正利用の事例と実行時の例については、以下を参照してください。

{{#ref}}
../containers-namespaces/container-security/protections/selinux.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Red Hat ドキュメント: SELinux の使用](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/using_selinux/index)
- [2] [SETools: SELinux のポリシー分析ツール](https://github.com/SELinuxProject/setools)
- [3] [制限ユーザーと非制限ユーザーの管理 - RHEL 9 ドキュメント](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/managing-confined-and-unconfined-users_using-selinux)
- [4] [semodule(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/semodule.8.html)
- [5] [capabilities(7) - Linux マニュアルページ](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [6] [chcon(1) - Linux マニュアルページ](https://man7.org/linux/man-pages/man1/chcon.1.html)
- [7] [semanage-fcontext(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/semanage-fcontext.8.html)
- [8] [restorecon(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/restorecon.8.html)
- [9] [sepolicy-transition(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/sepolicy-transition.8.html)
- [10] [runcon(1) - Linux マニュアルページ](https://man7.org/linux/man-pages/man1/runcon.1.html)
- [11] [newrole(1) - Linux マニュアルページ](https://man7.org/linux/man-pages/man1/newrole.1.html)
- [12] [semanage-permissive(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/semanage-permissive.8.html)
- [13] [setsebool(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/setsebool.8.html)
- [14] [audit2allow(1) - Linux マニュアルページ](https://man7.org/linux/man-pages/man1/audit2allow.1.html)
- [15] [ausearch(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/ausearch.8.html)
- [16] [Podman run のドキュメント](https://docs.podman.io/en/latest/markdown/podman-run.1.html)
- [17] [Linux コンテナーで Multi-Category Security を使用すべき理由](https://www.redhat.com/en/blog/why-you-should-be-using-multi-category-security-your-linux-containers)
- [18] [Podman top のドキュメント](https://docs.podman.io/en/latest/markdown/podman-top.1.html)
- [19] [selinux(8) - Linux マニュアルページ](https://man7.org/linux/man-pages/man8/selinux.8.html)
- [20] [SELinux ノートブック: ドメインとオブジェクトの遷移](https://github.com/SELinuxProject/selinux-notebook/blob/main/src/domain_object_transitions.md)
- [21] [Red Hat Enterprise Linux 10: SELinux の使用](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html-single/using_selinux/using_selinux)
- [22] [SETools sesearch(1) マニュアル](https://manpages.debian.org/testing/setools/sesearch.1.en.html)
{{#include ../../banners/hacktricks-training.md}}
