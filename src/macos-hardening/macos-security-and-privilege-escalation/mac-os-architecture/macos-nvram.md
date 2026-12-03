# macOS NVRAM

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

**NVRAM**（不揮発性ランダムアクセスメモリ）は、通常の macOS ファイルシステムの外部にファームウェアや起動初期の状態を保存します。セキュリティへの影響は、変数と起動アーキテクチャの両方によって異なります。

| 変数 | 用途／セキュリティ上の関連性 |
|---|---|
| `boot-args` | カーネルに渡される引数。デバッグ用またはセキュリティを低下させる引数は、起動ポリシーで許可されない限りフィルタリングされます。 |
| `csr-active-config` | Intel Mac の SIP ビットマスク。Apple シリコンでは、同等のポリシーはボリュームごとの `LocalPolicy` に保持され、この変数から直接信頼されることはありません。 |
| `efi-boot-device` / `efi-boot-device-data` | Intel EFI の起動先。 |
| `boot-volume` | Apple シリコンの起動ボリューム選択状態。 |
| `SystemAudioVolume`, `prev-lang:kbd` | 一般的な永続設定の例。 |

重要なのは、**NVRAM に保存されたデータ**と**起動チェーンによって受け入れられたセキュリティポリシー**を区別することです。Apple シリコンでは、Secure Enclave が起動ボリュームグループごとの `LocalPolicy` に署名し、Secure Storage Component に保持された nonce がリプレイ攻撃を防止します。したがって、同じような名前の NVRAM プロパティを変更しても、それだけで受け入れ済みの起動ポリシーが書き換わるわけではありません。<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>ユーザー空間からの NVRAM アクセス

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>読み取りとベースラインの収集

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

見慣れないキーをすべて悪意のあるものと判断しないでください。ハードウェア、recoveryOS、アップデート、「探す」、起動失敗によって、モデルやバージョンに応じた変数が作成されます。取得したデータは**同じ Mac**の以前のベースラインと比較し、予期しないバイナリデータ、起動先の変更、セキュリティを低下させる引数は、侵害の証拠ではなく調査の手がかりとして扱ってください。

### <span class="translation-source-anchor" id="writing-nvram"></span>NVRAM への書き込み

root は多くの通常の変数を作成または変更できますが、保護された変数には、変数の名前空間、SIP、変数ごとのカーネルルール、および制限付きの Apple エンタイトルメントも関係します。そのため、無害なカスタムキーに対する `sudo` が成功しても、プロセスが `boot-args`、SIP、またはシステム領域の変数を変更できる**とは限りません**。

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> テスト中に `nvram -c` を実行しないでください。削除可能な変数をすべて削除するよう要求し、起動や復旧の動作が変わる可能性があります。カーネルのみが操作できる変数、エンタイトルメントで保護された変数、読み取り時に非表示となる変数、または NVRAM のリセット時にしか削除できない変数もあります。

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>NVRAM エンタイトルメントと `CS_NVRAM_UNRESTRICTED`

exec 時に XNU は `com.apple.rootless.restricted-nvram-variables.heritable` をプロセスフラグ **`CS_NVRAM_UNRESTRICTED`**（`0x00008000`）にマッピングします。これは通常の実効 UID 0 のチェックと同等ではありません。特定の変数や操作を対象とする、より限定的なプライベートエンタイトルメントもあります。

`codesign` が表示する汎用的な flags 行に頼らず、エンタイトルメントを確認してください。

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

特権ヘルパーを監査する際は、**実際のクライアントIDとリクエスト経路**を追跡します。権限を付与されたサービスにおける混乱した代理人のバグは、`nvram`を直接呼び出すより有用な場合がありますが、アクセス可能な変数や操作は依然としてXNUによって制限されている可能性があります。

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>IntelのSIP状態とApple Siliconの`LocalPolicy`

### <span class="translation-source-anchor" id="intel-csr-active-config"></span>Intel：`csr-active-config`

Intelでは、`csr-active-config`が`CSR_ALLOW_*`の例外をエンコードします。一般に関係するビット位置は次のとおりです：

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

有効な設定は`csrutil status`で確認します。生の`nvram`出力では、パーセントエンコードされたリトルエンディアンのバイトが使われることがあります。保護とバイパスの影響については[macOS SIP](../macos-security-protections/macos-sip.md)を参照してください。

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon：受け入れられた起動ポリシーを調べる

Apple Siliconでは、Secure Enclaveで署名された`LocalPolicy`内の`sip0`に、以前はNVRAMに保存されていたSIPポリシービットが格納されています。その他の関連ポリシーフィールドは、`sip1`（SSVのルートハッシュ検証失敗を許可）、`sip2`（CTRRによるカーネルメモリのロックを行わない）、`sip3`（iBootの`boot-args`許可リストを無効化）です。これらのフィールドを変更できるのは、ペアリング済みのOne True recoveryOS（1TR）からのみです。`sip3`を有効にするには、Permissive Securityへのダウングレードも必要です。<sup>[[4]](#references)</sup>

列挙時は表示用の操作だけを使用してください：

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> 監査中に、ポリシーを変更する`bputil`のオプションを使用しないでください。通常のmacOS侵害で、上記のフィールドを気付かれずに有効化できるべきではありません。ダウングレード経路では、意図的にペアリング済みの1TRへの物理的な移行と、所有者認証が必須となっています。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>セキュリティへの影響

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>侵害後の増幅要因としての`boot-args`

カーネルデバッグオプション、`kcsuffix=development`、`amfi_get_out_of_my_way=1`などの引数は、後続の起動段階の保護を弱める可能性がありますが、それはプラットフォームがそれらを受け入れる場合に限られます。Apple Siliconでは、Full SecurityまたはReduced Securityの設定で、iBootがセキュリティを低下させる引数をフィルタリングします。制限のない引数を使うには、前述の`sip3`ポリシーへのダウングレードが必要です。Intelでは、SIPによるNVRAMの制限も同様に、rootシェルが自動的に`boot-args`を制御できると考えることを防ぎます。

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

過去の引数がすべてのmacOSリリースで同じように動作すると決めつけず、[AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md)と[カーネルデバッグ](macos-kernel-extensions.md)を参照してください。

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>NVRAMを利用する`rc.trampoline`の実行

近年の調査では、NVRAMデータを利用する具体例として、Appleのプラットフォームバイナリ`/System/Library/CoreServices/rc.trampoline`が報告されています。launchdが起動引数`rc.trampoline=1`を検出すると、この起動タスクは`IODeviceTree:/options`から`apple-trusted-trampoline`プロパティを読み取り、一時実行ファイルに書き込み、停止状態で起動して、そのコード署名の状態を確認し、リンクを解除した後に再開します。この起動タスクは、子プロセスが終了するまでlaunchdをブロックします。<sup>[[5]](#references)</sup>

これは**SIPのバイパスではなく、ダウングレード後の永続化プリミティブ**です。実証された経路では、起動タスクを実行し`boot-args`を設定できるように、SIPを無効にする必要がありました。この調査では、値のサイズ上限が約390 KBであることも確認されました。その価値は、実行可能なバイト列を通常のファイルシステムの外部に置き、攻撃者が必要なセキュリティダウングレードをすでに実行した後、起動時に実体化できる点にあります。<sup>[[5]](#references)</sup>

必要な両方のアーティファクトと、launchd のイベントを探します。

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

任意のカスタム NVRAM 変数は、それ以外の場合は単なる**ストレージ**にすぎません。ファームウェア、Apple の起動コンポーネント、または別個の永続化メカニズムが読み取らない限り、何も実行しません。この区別により、`nvram attacker-config=...`のようなマーカーをファームウェアコードの実行だと誇張して解釈することを防げます。

## <span class="translation-source-anchor" id="enumeration-script"></span>列挙スクリプト

<details>
<summary>NVRAM と Apple シリコンの起動ポリシー監査</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Apple プラットフォームセキュリティガイド — 起動プロセス](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Apple セキュリティアップデート — NVRAM 関連の CVE](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Apple T2 のセキュリティ](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Apple プラットフォームセキュリティ — Apple シリコン搭載 Mac の LocalPolicy ファイルの内容](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [従来の LaunchAgents を超えて — apple-trusted-trampoline による NVRAM 経由の永続化](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
