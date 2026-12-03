# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Linux権限昇格チェックリスト

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>チェックリスト - Linux権限昇格



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Linuxのローカル権限昇格につながる要素を探すのに最適なツール:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[システム情報](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] **OS情報**を取得する
- [ ] [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path)を確認する。**書き込み可能なフォルダー**はあるか？
- [ ] [**環境変数**](../linux-basics/linux-privilege-escalation/index.html#env-info)を確認する。機密情報は含まれているか？
- [ ] **スクリプトを使って** [**カーネルエクスプロイト**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits)を検索する（DirtyCowなど）
- [ ] カーネルPoCを実行する前に、`uname -r`だけでなく、**実際の前提条件**を確認する。アーキテクチャ、必要な`CONFIG_*`オプションやモジュール、名前空間の作成可否、有効な緩和策を確認する。たとえば、`unshare -Urn true`でユーザー／ネットワーク名前空間が利用可能かテストする。最近のnetfilterエクスプロイトでは、`CONFIG_USER_NS`、非特権ユーザー名前空間、および`CONFIG_NF_TABLES`が必要になる場合がある。<sup>[[3]](#references)</sup>
- [ ] [**sudoのバージョン**に脆弱性があるか](../linux-basics/linux-privilege-escalation/index.html#sudo-version)を**確認する**
- [ ] [**Dmesg**の署名検証失敗](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] [**カーネルモジュールとモジュール読み込みの設定ミス**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations)を確認する: `insmod`、`modinfo`、`lsmod`、`dmesg`、署名強制、および`modules_disabled`。
- [ ] ヘルパーのパスを変更または起動できる場合は、[**kernel.modprobe / modprobe_pathの悪用経路**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks)を確認する。
- [ ] [**書き込み可能な/lib/modulesのパス**](kernel-modules-and-modprobe.md#writable-libmodules-review)を確認する。書き込み可能な`.ko*`ファイルや`modules.*`メタデータも対象とする。
- [ ] その他のシステム情報を列挙する（[日付、システム統計、CPU情報、プリンター](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration)）
- [ ] [その他の防御策を列挙する](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[ドライブ](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] マウント済みドライブを**一覧表示する**
- [ ] **マウントされていないドライブはあるか？**
- [ ] **fstabに認証情報はあるか？**

### <span class="translation-source-anchor" id="installed-software"></span>[**インストール済みソフトウェア**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **役立つソフトウェア**[ **が**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **インストールされているか確認する**
- [ ] **確認する** [**脆弱なソフトウェア**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **がインストールされているか**
- [ ] Debian/Ubuntu では、**needrestart のインタープリター・スキャン**がインストールまたは有効になっているか確認します: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. 脆弱なビルドでは、APT または `unattended-upgrades` が needrestart を root として実行したときに、攻撃者が制御する `PYTHONPATH`/`RUBYLIB` を再利用する、`/proc/<pid>/exe` との競合を起こす、または攻撃者が制御する Perl パスをスキャンすることで、権限境界を越えられました。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[プロセス](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] **見覚えのないソフトウェアが実行**されていますか？
- [ ] 本来よりも**高い権限で実行**されているソフトウェアはありますか？
- [ ] **実行中のプロセスに対するエクスプロイト**（特に実行中のバージョンのもの）を探します。
- [ ] 実行中のプロセスの**バイナリを変更**できますか？
- [ ] **プロセスを監視**し、注目すべきプロセスが頻繁に実行されていないか確認します。
- [ ] 興味深い**プロセスメモリ**（パスワードが保存されている可能性がある場所）の一部を**読み取る**ことができますか？

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[スケジュール済みジョブ／Cron ジョブ](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] cron によって [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)が変更されており、その中に**書き込み**できますか？
- [ ] cron ジョブに[**ワイルドカード** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)はありますか？
- [ ] [**変更可能なスクリプト** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink)が**実行**されている、または**変更可能なフォルダー**内にありますか？
- [ ] ある**スクリプト**が[**非常に**頻繁に**実行** ](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs)される可能性、または実際にそうなっていることを検出しましたか？（1、2、または5分ごと）

### <span class="translation-source-anchor" id="services"></span>[サービス](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] **書き込み可能な .service**ファイルはありますか？
- [ ] **サービス**によって実行される**書き込み可能なバイナリ**はありますか？
- [ ] root のユニットから参照される、書き込み可能な**ヘルパー、設定ファイル、または環境ファイル**（`ExecStartPre=`、`ExecStartPost=`、`EnvironmentFile=`）はありますか？`systemctl cat <unit>` でマージ済みユニットを調べ、[サービス／ソケットファイルの悪用](../interesting-files-permissions/write-to-root.md)を確認します。
- [ ] オンデマンドで実行される特権ワークフローが、低い権限で書き込み可能なディレクトリ内のヘルパーを実行していますか？ヘルパーとその親ディレクトリの両方について、[ユーザーが変更可能なパスが root 権限で実行されるケース](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries)を確認します。短時間だけ実行されるヘルパーは、ワークフローの実行中にしか現れないことがあります。
- [ ] **systemd の PATH に書き込み可能なフォルダー**はありますか？
- [ ] `/etc/systemd/system/<unit>.d/*.conf` 内に、`ExecStart`/`User` を上書きできる**書き込み可能な systemd ユニットのドロップイン**はありますか？<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[タイマー](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] **書き込み可能なタイマー**はありますか？

### <span class="translation-source-anchor" id="sockets"></span>[ソケット](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] 書き込み可能な **.socket**ファイルはありますか？
- [ ] **いずれかのソケットと通信**できますか？
- [ ] 興味深い情報を含む**HTTPソケット**はありますか？
- [ ] 次のような[**コンテナランタイムまたはノードエージェントのAPI**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md)にアクセスできますか。たとえば、`docker.sock`、`containerd.sock`、`crio.sock`、`podman.sock`、`buildkitd.sock`、またはkubeletエンドポイントなど）にアクセスできますか？通常使うCLIがなくても、生のHTTP/gRPC APIを試してください。

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] **いずれかのD-Busと通信**できますか？

### <span class="translation-source-anchor" id="network"></span>[ネットワーク](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] 現在地を把握するためにネットワークを列挙する
- [ ] マシン内でシェルを取得した**後に、以前はアクセスできなかったポートが開いていますか**？
- [ ] `tcpdump`を使って**トラフィックを盗聴**できますか？

### <span class="translation-source-anchor" id="users"></span>[ユーザー](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] 一般的なユーザー／グループの**列挙**
- [ ] **非常に大きなUID**を持っていますか？**マシン**は**脆弱**ですか？
- [ ] 所属しているグループを利用して[**権限昇格**](../user-information/interesting-groups-linux-pe/index.html)できますか？
- [ ] **クリップボード**のデータはありますか？
- [ ] パスワードポリシーは？
- [ ] これまでに発見した**既知のパスワード**をすべて**使い**、可能な**ユーザー**ごとに**それぞれ**ログインを試してください。パスワードなしでのログインも試してください。

### <span class="translation-source-anchor" id="writable-path"></span>[書き込み可能なPATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] PATH内のフォルダーに**書き込み権限**があれば、権限を昇格できる可能性があります

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[SUDOおよびSUIDコマンド](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] **sudoを使って任意のコマンド**を実行できますか？rootとして任意の操作を読み取り、書き込み、実行できますか？（[**GTFOBins**](https://gtfobins.github.io)）
- [ ] `sudo -l`で`sudoedit`が許可されている場合、脆弱なバージョン（`sudo -V` < 1.9.12p2）で任意のファイルを編集するため、`SUDO_EDITOR`/`VISUAL`/`EDITOR`を介した**sudoedit引数インジェクション**（CVE-2023-22809）を確認してください。例：`SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`。<sup>[[1]](#references)</sup>
- [ ] **悪用可能なSUIDバイナリ**はありますか？（[**GTFOBins**](https://gtfobins.github.io)）
- [ ] 知りたいのは、[**sudo**コマンドは**制限**されていますか？**パス**によって制限されていますか？制限を**回避**できますか](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)？
- [ ] [**パスの指定がないSudo/SUIDバイナリ**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)はありますか？
- [ ] [**パスを指定するSUIDバイナリ**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)？回避
- [ ] [**LD_PRELOADの脆弱性**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] 書き込み可能なフォルダーにある[**SUIDバイナリの.soライブラリの欠落**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection)？
- [ ] [**SUIDのRPATH/RUNPATH、または書き込み可能なライブラリパス**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)？
- [ ] [**SUDOトークンが利用可能**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)ですか？[**SUDOトークンを作成できますか**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)？
- [ ] [**sudoersファイルを読み取る、または変更する**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)ことができますか？
- [ ] [**/etc/ld.so.conf.d/を変更する**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)ことができますか？
- [ ] [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas)コマンド

### <span class="translation-source-anchor" id="capabilities"></span>[ケイパビリティ](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] 予期しない**ケイパビリティ**を持つバイナリはありますか？

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] 予期しない**ACL**を持つファイルはありますか？

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[オープンシェルセッション](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **画面**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**OpenSSLの予測可能なPRNG - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**SSHの興味深い設定値**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[興味深いファイル](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **プロファイルファイル** - 機密データを読み取れるか？権限昇格に利用できるか？
- [ ] **passwd/shadowファイル** - 機密データを読み取れるか？権限昇格に利用できるか？
- [ ] **よく確認される興味深いフォルダーをチェック**して機密データを探す
- [ ] **不審な場所にあるファイル／所有ファイル**。実行可能ファイルにアクセスしたり、変更したりできる可能性があります
- [ ] **直近数分以内に変更**
- [ ] **SQLite DBファイル**
- [ ] **隠しファイル**
- [ ] **PATH内のスクリプト／バイナリ**
- [ ] **Webファイル**（パスワード？）
- [ ] **バックアップ**？
- [ ] **パスワードを含む既知のファイル**：**Linpeas**と**LaZagne**を使用
- [ ] **一般的な検索**

### <span class="translation-source-anchor" id="writable-files"></span>[**書き込み可能なファイル**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Pythonライブラリを変更**して任意のコマンドを実行できるか？
- [ ] **ログファイルを変更**できるか？ **Logtotten**のエクスプロイト
- [ ] **/etc/sysconfig/network-scripts/を変更**できるか？ CentOS/Red Hatのエクスプロイト
- [ ] [**ini、int.d、systemd、またはrc.dファイルに書き込める**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)か？

### <span class="translation-source-anchor" id="other-tricks"></span>[**その他のテクニック**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] [**NFSを悪用して権限を昇格できる**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)か？
- [ ] [**制限付きシェルから脱出する**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)必要があるか？



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Sudoアドバイザリ：sudoeditによる任意ファイル編集](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Oracle Linuxドキュメント：systemdドロップイン設定](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn：CVE-2024-1086のエクスプロイト要件と調査](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Qualysセキュリティアドバイザリ：needrestartのLPE](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
