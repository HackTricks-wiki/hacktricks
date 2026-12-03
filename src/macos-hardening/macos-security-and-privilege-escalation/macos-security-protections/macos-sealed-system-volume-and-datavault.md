# <span class="translation-source-anchor" id="macos-sealed-system-volume--datavault"></span>macOSの封印されたシステムボリュームとDataVault

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="sealed-system-volume-ssv"></span>封印されたシステムボリューム（SSV）

### <span class="translation-source-anchor" id="basic-information"></span>基本情報

**macOS Big Sur（11.0）** 以降、システムボリュームは**APFSスナップショットのハッシュツリー**を使用して暗号学的に封印されています。これは**封印されたシステムボリューム（SSV）** と呼ばれます。システムパーティションは**読み取り専用**でマウントされ、変更を加えると封印が破られます。この封印は起動時に検証されます。<sup>[[11]](#references)</sup>

SSVは次の機能を提供します：
- **改ざんの検出** — システムバイナリやフレームワークに変更を加えると、Merkleツリーのルートが変わり、Apple署名済みの封印が無効になります
- **起動時の認証** — 起動チェーンは、選択されたシステムスナップショットがルートファイルシステムになる前に検証します
- **ルートキットへの耐性** — authenticated rootを無効にするか、許可されたアップデート経路を侵害しない限り、rootであっても認証済みシステムスナップショット内のファイルを永続的に置き換えることはできません

SSVが保護するのは**System**ボリュームであり、対になっている書き込み可能な**Data**ボリュームではありません。Firmlinkは両方のボリュームを、`/`から見える名前空間に統合します。そのため、書き込み可能に見えるパスであっても、基になるオブジェクトが封印されたスナップショットに属しているとは限りません。FileVaultとデータ保護は、保存データの機密性を保護するものであり、SSVの完全性とは別のものです。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="checking-ssv-status"></span>SSVの状態を確認する

```bash
# Check if authenticated root is enabled (SSV seal verification)
csrutil authenticated-root status

# List APFS snapshots (the sealed snapshot is the boot volume)
diskutil apfs listSnapshots disk3s1

# Check mount status (should show read-only)
mount | grep " / " 

# Show the volume group and the current Sealed field
diskutil apfs listVolumeGroups
diskutil apfs list | grep -B 8 -A 8 'Sealed:'
```

### <span class="translation-source-anchor" id="effective-system-view-ssv--cryptex-grafts"></span>実効的なシステムビュー：SSVとCryptexのグラフト

最近のmacOSリリースでは、`/System`以下に見える実行ファイルがすべて、起動済みのSSVスナップショットに由来するとは限りません。**Cryptex**は、個別に認証されたAPFSディスクイメージで、その内容が特定のディレクトリにグラフトされます。そのため、Rapid Security Responseでは、ベースとなるSSVを再構築せずに、セキュリティ上重要なコンポーネントを置き換えられます。永続化の調査やシステムコードの差分確認を行う際は、ベーススナップショットだけをハッシュ化するのではなく、稼働中のマウントとPreboot Cryptexストアをインベントリしてください：

```bash
mount | grep -Ei 'cryptex|graft'
find /System/Volumes/Preboot/Cryptexes -maxdepth 4 -type d 2>/dev/null
```

起動チェーンとRapid Security Responseの詳細については、[macOSアーキテクチャ — Cryptex](../mac-os-architecture/README.md#cryptexes-and-rapid-security-responses)で説明しています。このセクションではSSVの境界そのものに焦点を当てます。

### <span class="translation-source-anchor" id="ssv-writer-entitlements"></span>SSV書き込み権限

一部のAppleシステムバイナリには、封印されたシステムボリュームの変更や管理を可能にするエンタイトルメントがあります：

| エンタイトルメント | 目的 |
|---|---|
| `com.apple.private.apfs.revert-to-snapshot` | システムボリュームを以前のスナップショットに戻す |
| `com.apple.private.apfs.create-sealed-snapshot` | システムアップデート後に新しい封印済みスナップショットを作成する |
| `com.apple.rootless.install.heritable` | SIPで保護されたパスへの書き込み（子プロセスにも継承） |
| `com.apple.rootless.install` | SIPで保護されたパスへの書き込み |

### <span class="translation-source-anchor" id="finding-ssv-writers"></span>SSV書き込み権限の検出

```bash
# Search for binaries with SSV-related entitlements
find /System /usr -type f -perm +111 -exec sh -c '
  ents=$(codesign -d --entitlements - "{}" 2>&1)
  echo "$ents" | grep -q "apfs.revert-to-snapshot\|apfs.create-sealed-snapshot\|rootless.install" && echo "{}"
' \; 2>/dev/null

# Using the scanner database
sqlite3 /tmp/executables.db "
SELECT e.path, c.name
FROM executables e
JOIN executable_capabilities ec ON e.id = ec.executable_id
JOIN capabilities c ON ec.capability_id = c.id
WHERE c.name = 'ssv_writer';"
```

### <span class="translation-source-anchor" id="attack-scenarios"></span>攻撃シナリオ

#### <span class="translation-source-anchor" id="snapshot-rollback-attack"></span>スナップショットのロールバック攻撃

攻撃者が`com.apple.private.apfs.revert-to-snapshot`を持つバイナリを侵害すると、**システムボリュームをアップデート前の状態にロールバック**し、既知の脆弱性を復活させることができます。

```bash
# Conceptual — the snapshot revert operation would:
# 1. List available snapshots
diskutil apfs listSnapshots disk3s1

# 2. Revert to an older snapshot (requires the entitlement)
# This restores the system to a state with known, patched vulnerabilities
```

> [!WARNING]
> スナップショットのロールバックは、事実上**セキュリティアップデートを取り消し**、以前に修正されたカーネルやシステムの脆弱性を復活させます。これは、最新のmacOSで可能な操作の中でも最も危険なものの1つです。

#### <span class="translation-source-anchor" id="system-binary-replacement"></span>システムバイナリの置き換え

SIPの回避とSSVへの書き込み機能を組み合わせると、攻撃者は次のことができます。

1. システムボリュームを読み書き可能な状態でマウントする
2. システムデーモンまたはフレームワークライブラリをトロイの木馬化したバージョンに置き換える
3. スナップショットを再封印する（または、SIPがすでに劣化している場合は封印が壊れたままにする）
4. ルートキットは再起動後も残存し、ユーザーランドの検出ツールからは見えません

### <span class="translation-source-anchor" id="real-world-cves"></span>実際のCVE

| CVE | 説明 |
|---|---|
| CVE-2021-30892 | **Shrootless** — `system_installd`の`com.apple.rootless.install.heritable`エンタイトルメントを悪用して、任意のインストール後スクリプトを実行するSIP回避の脆弱性 （[Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)）<sup>[[1]](#references)</sup> |
| CVE-2022-22583 | SIP回避：`system_installd`は、`/tmp`配下のSIP保護フォルダにインストール後スクリプトを配置しましたが、`/tmp`自体はSIPで保護されていないため、そのフォルダにイメージをマウントすることで、フォルダを差し替えることができました（[Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html)）<sup>[[2]](#references)</sup> |
| CVE-2022-46689 | **MacDirtyCow** — XNUにおけるコピーオンライトの競合状態により、読み取り専用のroot所有ファイルへの書き込みが可能になる脆弱性（[Worth Doing Badly](https://worthdoingbadly.com/macdirtycow/)）<sup>[[3]](#references)</sup> |

---

## DataVault

### <span class="translation-source-anchor" id="basic-information-1"></span>基本情報

**DataVault**は、機密ファイルやディレクトリを保護する、エンタイトルメントでアクセスを制御するファイルシステム機能です。BSDフラグ`UF_DATAVAULT`（`0x00000080`）は、オブジェクトの読み取りと書き込みの両方にエンタイトルメントが必要であることを示します。通常のDACとは異なり、保護が有効な間は、単に**root**になったり、フルディスクアクセスを取得したりしても、このチェックを満たしません。<sup>[[4]](#references)[[13]](#references)</sup>

「DataVault」を、あらゆる保護されたデータベースの同義語として使わないでください。TCCデータベースはTCC/FDAおよびSIP固有のポリシーによって管理されます（[macOS TCC](macos-tcc/README.md)を参照）。一方、キーチェーン項目へのアクセスは、キーチェーンACLと暗号化保護にも依存します（[macOS Keychain](../../macos-red-teaming/macos-keychain.md)を参照）。実際のDataVaultの例は、Screen Timeのストアなど、`/private/var/folders/.../0/`配下にあるサービス所有のストアとして見つかることがよくあります。親ディレクトリをstatできる場合、このフラグはBSDファイルフラグで`datavault`として確認できます。

### <span class="translation-source-anchor" id="datavault-controller-entitlements"></span>DataVaultコントローラのエンタイトルメント

| エンタイトルメント | 境界 |
|---|---|
| `com.apple.rootless.datavault.controller` | `UF_DATAVAULT`オブジェクトへのアクセス／管理<sup>[[13]](#references)</sup> |
| `com.apple.private.tcc.manager` | TCCの決定を管理する（関連はあるものの、別個のプライバシー境界） |
| `com.apple.private.tcc.allow` | エンタイトルメント値で指定された一部のTCCサービスをバイパスする |
| `com.apple.rootless.storage.TCC` | SIPで保護されたTCCストアに書き込む |

DataVaultコントローラのエンタイトルメントと、FDA、バックアップ、インデックス作成、またはIPC機能を組み合わせたプロセスは、特に注目すべき対象です。ボールトを直接開こうとするのではなく、保護されたオブジェクトを通常のパスにコピーする、confused deputyのプリミティブを探してください。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="finding-datavault-controllers"></span>DataVaultコントローラの発見

```bash
# BSD flags: a protected object is printed with the `datavault` keyword
ls -ldeO@ /private/var/folders/*/*/0/com.apple.ScreenTimeAgent 2>/dev/null
sudo find /private/var/folders -flags +datavault -print 2>/dev/null

# Find Apple binaries carrying DataVault/TCC controller entitlements
find /System /usr -type f -perm +111 -exec sh -c '
  ents=$(codesign -d --entitlements - "{}" 2>&1)
  echo "$ents" | grep -q "datavault.controller\|private.tcc\|rootless.storage.TCC" && echo "{}"
' \; 2>/dev/null

# Using the scanner
sqlite3 /tmp/executables.db "
SELECT e.path, c.name
FROM executables e
JOIN executable_capabilities ec ON e.id = ec.executable_id
JOIN capabilities c ON ec.capability_id = c.id
WHERE c.name = 'datavault_controller';"
```

### <span class="translation-source-anchor" id="attack-scenarios-1"></span>攻撃シナリオ

#### <span class="translation-source-anchor" id="direct-tcc-database-modification-separate-tcc-boundary"></span>TCCデータベースの直接変更（別個のTCC境界）

攻撃者がTCCマネージャプロセス（例：`com.apple.private.tcc.manager`を持つプロセスへのコードインジェクション）を侵害した場合、**TCCデータベースを直接変更**して、任意のアプリケーションに任意のTCC権限を付与できます。<sup>[[12]](#references)</sup>

```sql
-- Grant Full Disk Access to a malicious binary (conceptual)
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.attacker.malware', 0, 2, 4, 1);

-- Grant camera access without a prompt
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceCamera', 'com.attacker.malware', 0, 2, 4, 1);
```

> [!CAUTION]
> TCCデータベースの変更は**究極のプライバシーバイパス**です。ユーザーへの確認も目に見える兆候もなく、あらゆる権限を付与できます。過去には、複数のmacOS権限昇格チェーンが、最終ペイロードとしてTCCデータベースへの書き込みに至っています。

#### <span class="translation-source-anchor" id="keychain-database-access"></span>キーチェーンデータベースへのアクセス

キーチェーンのバックエンドデータベースへの生のアクセスは、秘密情報を平文で取得することと同じではありません。別の権限境界によって攻撃者がデータベースをコピーできたとしても、キーマテリアルと項目ACLへの攻撃が別途必要です。DataVaultコントローラのエンタイトルメントだけで十分だと決めつけず、専用の[macOS Keychain](../../macos-red-teaming/macos-keychain.md)ページを参照してください。

#### <span class="translation-source-anchor" id="backup-copy-boundary-time-machine"></span>バックアップコピー境界：Time Machine

2026年の分析では、有用な一般的パターンが示された。`backupd`は、保護されたストアをコピーできるよう、`com.apple.rootless.datavault.controller`とフルディスクアクセスの両方を備えている。テスト対象の構成では、`/private/var/folders`がTime Machineに含まれており、マウントされたバックアップコピーには、稼働中のDataVault境界が適用されなかった。研究者はこれを利用してスクリーンタイムのSQLiteストアを特定し、稼働中のVaultを開くことなく、制限用PINを平文で読み取った。これは**コピー境界攻撃**として捉えること。より制限の緩いマウントまたはパスのもとでVaultデータを実体化できる、バックアップ、エクスポート、移行、インデックス作成、診断の各代理プロセスを列挙する。<sup>[[13]](#references)[[14]](#references)</sup>

```bash
# Confirm the deputy's privileges and whether the source tree is included
codesign -d --entitlements - /System/Library/CoreServices/TimeMachine/backupd 2>&1
tmutil isexcluded /private/var/folders

# Inspect the newest mounted backup; paths vary per host
backup="$(tmutil latestbackup)"
db="$(find "$backup/Data/private/var/folders" -path '*/com.apple.ScreenTimeAgent/Store/RMAdminStore-Local.sqlite' -print -quit 2>/dev/null)"
sqlite3 "$db" 'SELECT ZPASSCODE1 FROM ZCOREORGANIZATIONSETTINGS WHERE ZPASSCODE1 IS NOT NULL LIMIT 1;'
```

この挙動はOSバージョンとバックアップのレイアウトに依存する。対象ビルドで検証し、暗号化されたTime Machineの保存先がコピーを保護するのはロック中だけであることを忘れないこと。マウント後は、そのアクセス制御も攻撃対象領域の一部となる。

### <span class="translation-source-anchor" id="real-world-cves-involving-datavaulttcc-bypass"></span>DataVault/TCCバイパスに関する実際のCVE

| CVE | 説明 |
|---|---|
| CVE-2024-44131 | FileProviderのシンボリックリンク競合により、特権ヘルパーがTCCで保護されたデータにアクセス可能に（[Jamf](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/)）<sup>[[5]](#references)</sup> |
| CVE-2023-40424 | root権限で、**攻撃者が制御する`TCC.db`を指す`NFSHomeDirectory`を持つ新規ユーザーを作成する**。ログイン時に`tccd`がそれを読み込み、許可が適用されるため、他のユーザーのデータにもアクセスできる（[Kandji](https://blog.kandji.io/malware-bypass-tcc)）<sup>[[6]](#references)</sup> |
| CVE-2021-30970 | 「powerdir」：ユーザーのホームディレクトリを変更し、攻撃者が制御するTCC.dbを仕込む（[Microsoft](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/)）<sup>[[7]](#references)</sup> |
| CVE-2021-30713 | バンドル判定の欠陥により、アプリがプロンプトなしで**提供元バンドルのTCC許可を継承**できる。**XCSSET**が実環境で悪用し、デスクトップのスクリーンショットを取得（[Jamf](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/)）<sup>[[8]](#references)</sup> |
| CVE-2020-9934 | `tccd`は`$HOME`からDBパスを組み立てていたため、`launchctl setenv HOME`で攻撃者が制御する`TCC.db`へリダイレクトできた（[Matt Shockley](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8)）<sup>[[9]](#references)</sup> |
| CVE-2020-29621 | `coreaudiod`は`com.apple.private.tcc.manager`を保持し、さらに**ライブラリ検証を無効にしていた**ため、`/Library/Audio/Plug-Ins/HAL`に配置されたHALプラグインが任意のTCC権限を付与できた（[Wojciech Reguła](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)）<sup>[[10]](#references)</sup> |



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Microsoftが新たなmacOS脆弱性「Shrootless」を発見、システム整合性保護を回避可能](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [2] [技術分析：CVE-2022-22583 - Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html)
- [3] [MacDirtyCow - ひどい出来でもやる価値あり](https://worthdoingbadly.com/macdirtycow/)
- [4] [Appleプラットフォームのセキュリティ — データ保護](https://support.apple.com/guide/security/data-protection-overview-sece3bee0835/web)
- [5] [Jamf Threat Labs - CVE-2024-44131：TCCの回避によりiCloudからデータを窃取](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/)
- [6] [Kandji - macOSマルウェアの解明：TCCの回避](https://blog.kandji.io/malware-bypass-tcc)
- [7] [新たなmacOSの脆弱性「powerdir」により、ユーザーデータへの不正アクセスが可能に](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/)
- [8] [XCSSETマルウェアでゼロデイのTCC回避が発見される](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/)
- [9] [CVE-2020–9934：macOSの透明性・同意・制御（TCC）フレームワークの回避](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8)
- [10] [音楽を再生してTCCを回避する、別名CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [11] [Apple OTAアップデートの悪夢（APFSスナップショット）](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [12] [Objective-See — TCCの悪用](https://objective-see.org/blog/blog_0x4C.html)
- [13] [XNU `stat.h` — `UF_DATAVAULT`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h)
- [14] [自分のスクリーンタイム・パスコードを回避する方法 — ソースコードとTime Machine／DataVaultの分析](https://tangled.org/dunkirk.sh/zera/commit/e6b6236c395e5c9ec1a27ad2a76217d8cc2b4312)
{{#include ../../../banners/hacktricks-training.md}}
