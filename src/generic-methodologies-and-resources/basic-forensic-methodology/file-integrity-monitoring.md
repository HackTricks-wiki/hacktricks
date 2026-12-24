# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>ファイル整合性監視

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>ベースライン

ベースラインとは、システムの特定部分のスナップショットを取得し、**将来の状態と比較して変更点を明らかにする**ものです。

たとえば、ファイルシステム内の各ファイルのハッシュを計算して保存すれば、どのファイルが変更されたかを特定できます。\
作成されたユーザーアカウント、実行中のプロセスやサービスなど、大きく、あるいはまったく変化しないはずのものについても同様に確認できます。

**有用なベースライン**には、通常、ダイジェスト以外の情報も保存されます。権限、所有者、グループ、タイムスタンプ、inode、シンボリックリンクの参照先、ACL、選択した拡張属性も追跡する価値があります。<sup>[[4]](#references)</sup>攻撃者を探す観点では、これにより、コンテンツハッシュが最初に変化するとは限らない場合でも、**権限のみを狙った改ざん**、**アトミックなファイル置換**、**変更されたサービス／ユニットファイルを介した永続化**の検出に役立ちます。

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>ファイル整合性監視

ファイル整合性監視（FIM）は、ファイルの変更を追跡してIT環境とデータを保護する、重要なセキュリティ技術です。通常、次の機能を組み合わせます。<sup>[[1]](#references)[[3]](#references)</sup>

1. **ベースラインとの比較：** メタデータと暗号学的チェックサム（`SHA-256`以上を推奨）を保存し、後で比較します。
2. **リアルタイム通知：** OSネイティブのファイルイベントを購読し、**どのファイルがいつ変更され、できればどのプロセス／ユーザーが操作したか**を把握します。
3. **定期的な再スキャン：** 再起動、イベントの取りこぼし、エージェントの停止、意図的なフォレンジック対策活動の後に、信頼性を再確認します。

脅威ハンティングでは、通常、次のような**重要度の高いパス**に対象を絞るとFIMがより役立ちます。

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- `systemd`ユニット、cronの配置場所、SSH関連ファイル、PAMモジュール、Webルート
- Windowsの永続化に使われる場所、サービスのバイナリ、スケジュールされたタスクのファイル、スタートアップフォルダー
- コンテナの書き込み可能レイヤーと、バインドマウントされたシークレット／設定

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>リアルタイムのバックエンドと死角

### Linux

収集バックエンドも重要です。<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify`／`fsnotify`**：手軽で一般的ですが、監視数の上限に達することがあり、一部の例外的なケースを見落とします。
- **`auditd`／監査フレームワーク**：**誰がファイルを変更したか**（ログインUID、プロセスID、プロセス名）を知る必要がある場合に適しています。
- **`eBPF`／`kprobes`**：最新のFIMスタックで、イベントの情報を拡充し、単純な`inotify`の導入に伴う運用上の負担を一部軽減するために使われる新しい選択肢です。

実運用で注意すべき点：<sup>[[1]](#references)[[5]](#references)</sup>

- プログラムがファイルを`write temp -> rename`で**置き換える**と、ファイル自体を監視していても役に立たなくなる場合があります。ファイルだけでなく、**親ディレクトリを監視してください**。
- `inotify`ベースのコレクターは、**巨大なディレクトリツリー**や**ハードリンクの操作**を見落としたり、パフォーマンスが低下したりすることがあります。また、**監視対象のファイルが削除された後**にも同様の問題が起こる場合があります。
- 再帰的な監視対象が非常に多い場合、`fs.inotify.max_user_watches`、`max_user_instances`、または`max_queued_events`の値が小さすぎると、気づかないうちに監視に失敗することがあります。
- `inotify`ベースの監視では、リモートの変更が通知されないため、ネットワークファイルシステムは監視の死角になります。

AIDEを使ったベースライン作成と検証の例：<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

攻撃者の永続化に使われるパスに焦点を当てた`osquery` FIM設定の例：<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

パスレベルの変更だけでなく**プロセスへの帰属特定**が必要な場合は、`osquery`の`process_file_events`やWazuhの`whodata`モードなど、監査ベースのテレメトリを優先してください。<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`：システムコールのテレメトリはFIMではない

最新のLinuxでは、`openat(2)`、`write(2)`などのシステムコール入口を監視しても、**結果として生じるファイルシステム操作を監視することと同等ではありません**。2025年の**Curing**の概念実証では、ファイル要求とネットワーク要求を`io_uring`経由でキューに入れていました。そのため、対応する個々の操作のシステムコール入口だけに結び付けられた製品やポリシーでは、プロセスのテレメトリが失われました。同じテストでも、パスを対象とするFIMコンポーネントはファイルの変更を引き続き検知していました。これは**フックの配置による死角**であり、権限の回避でも、あらゆるFIMバックエンドを無効化する手段でもありません。<sup>[[10]](#references)</sup>

センサーを検証するときは、同じカナリアファイルを、通常の`write`、`mmap` + `msync`、`truncate`、`sendfile`/`copy_file_range`、アトミック置換、`io_uring`など、複数の経路で変更してください。最終的なハッシュの変化が検知されるかだけでなく、イベントに原因となったプロセス、コンテナ/cgroup、名前空間から見えるパス、inode、名前変更前後のペアが保持されるかも確認してください。リアルタイムイベントが欠落し、その後の定期スキャンで不一致が見つかった場合は、通常の原因不明の変更ではなく、**テレメトリの欠落**として扱う必要があります。<sup>[[10]](#references)[[11]](#references)</sup>

eBPFベースの監視では、システムコール入口のプローブを列挙するより、一般的なカーネルの適用ポイントを優先してください。たとえば、Tetragonのファイルアクセス・ポリシーでは`security_file_permission`を使い、通常のI/O、`sendfile`、`copy_file_range`、AIO、`io_uring`をカバーします。また、メモリマッピングは`security_mmap_file`、サイズ変更は`security_path_truncate`で個別にカバーします。これは、単一のフックで完全にカバーできることはめったにない理由も示しています。<sup>[[11]](#references)</sup>

### Windows

Windowsでは、**変更ジャーナル**と**信頼度の高いプロセス／ファイルのテレメトリ**を組み合わせると、FIMの効果が高まります。<sup>[[6]](#references)[[7]](#references)</sup>

- **NTFS USN Journal**は、ボリュームごとのファイル変更を永続的に記録します。
- **Sysmon Event ID 11**は、ファイルの作成や上書きの検知に役立ちます。
- **Sysmon Event ID 2**は、**タイムスタンプの偽装**の検知に役立ちます。
- **Sysmon Event ID 15**は、`Zone.Identifier`や隠しペイロードストリームなどの**名前付き代替データストリーム（ADS）** の検知に役立ちます。

USNの簡易トリアージ例：<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

**タイムスタンプの操作**、**ADSの悪用**、**USNの改ざん**に関する、より詳しいアンチフォレンジックの手法については、[アンチフォレンジック手法](anti-forensic-techniques.md)をご覧ください。

### <span class="translation-source-anchor" id="containers"></span>コンテナ

コンテナのFIMでは、実際の書き込み先を見落とすことがよくあります。Dockerの`overlay2`では、コンテナのファイルシステムは読み取り専用イメージの`lowerdir`レイヤーと、書き込み可能な**upper layer**（`upperdir`/`diff`）を組み合わせて構成されます。イメージ内のファイルに書き込むと、そのファイルはこの上位レイヤーにコピーアップされます。<sup>[[8]](#references)</sup>したがって：

- 短時間しか存在しないコンテナの**内部**のパスだけを監視していると、コンテナが再作成された後の変更を見落とす場合があります。
- 書き込み可能レイヤーを支える**ホストパス**や、関連するバインドマウントボリュームを監視するほうが、多くの場合有用です。
- イメージレイヤー上のFIMは、実行中のコンテナファイルシステム上のFIMとは異なります。

調査中のスナップショット比較については、[Dockerコンテナとイメージの変更分析](docker-forensics.md#container-modification)を参照してください。

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>攻撃者の視点に立ったハンティングの注意点

- バイナリと同じように、**サービス定義**や**タスクスケジューラ**も注意深く追跡しましょう。攻撃者は`/bin/sshd`にパッチを当てるのではなく、ユニットファイル、cronエントリ、タスクXMLを変更して永続化することがよくあります。
- コンテンツハッシュだけでは不十分です。多くの侵害では、まず**所有者／モード／拡張属性／ACLの差異**として変化が現れます。
- 侵入が長期化している疑いがある場合は、両方を実施してください。新たな活動を捉える**リアルタイムFIM**と、信頼できるメディアからの**オフラインでのベースライン比較**です。
- 攻撃者がroot権限またはカーネルでのコード実行権限を持っている場合、FIMエージェントとそのデータベースは信頼できないものとして扱ってください。可能な限り、ログとベースラインはリモートまたは読み取り専用メディアに保存してください。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>ツール

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh ファイル整合性監視 / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Elastic Auditbeatファイル整合性モジュール](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [osqueryによるファイル整合性監視](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Linuxのトレース：ファイル整合性監視のユースケース（Elastic）](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Wazuhのファイル整合性監視（Syscheckとwhodataモード）](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [AIDEマニュアル バージョン0.16.2](https://aide.github.io/doc/)
- [5] [inotify(7) Linuxマニュアルページ](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [OverlayFSストレージドライバー](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Wazuh FIMの詳細設定](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [io_uringルートキットによるLinuxセキュリティツールの回避（ARMO）](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [ファイル名へのアクセス：同期、非同期、メモリマップ、切り詰めの各パスへの対応（Tetragon）](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
