# <span class="translation-source-anchor" id="macos-kernel-vulnerabilities"></span>macOSカーネルの脆弱性

{{#include ../../../banners/hacktricks-training.md}}

近年のmacOSカーネル侵害は、「単純な未署名kextを読み込んでring-0を得る」というよりも、**Mach/MIGパーサー**、**IOKitユーザークライアント**、**XNU内部のデータのみを扱う競合状態**、そしてカーネルの攻撃対象領域を再び広げることができる**特別な権限を持つデーモン**を悪用するものになっています。具体的なインターフェースをリバースエンジニアリングするには、[**IOKit**](macos-iokit.md)と[**カーネル拡張機能／kernelcacheの抽出**](macos-kernel-extensions.md)に関するページも確認してください。

## <span class="translation-source-anchor" id="attack-surfaces-that-still-matter"></span>今も重要な攻撃対象領域

- システムデーモンやカーネルと連携するサービスの**Mach/MIGハンドラー**：不正な記述子、アウトオブライン（OOL）データ、状態を持つ複数メッセージのやり取り。
- **IOKitユーザークライアント**：セレクターごとの解析、エンタイトルメントで制限されるメソッド、実際の呼び出し経路を隠すラッパーライブラリ／デーモン。
- **XNUのデータのみを扱うプリミティブ**：認証情報、SMRで保護されたポインター、読み取り専用ゾーンなどをめぐる競合状態や、RIP/PCの制御を奪う前にメモリー破損によってポリシーが変わるほかの箇所。
- **サードパーティ／補助的なカーネルコード**：レガシーkextは減っていますが、企業の端末群、セキュリティレベルを下げたApple Siliconシステム、ベンダーの`.fs`／ヘルパーバンドルは、今も価値の高いカーネル隣接の経路を生み出しています。

## <span class="translation-source-anchor" id="pwning-ota"></span>[OTAの攻略](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)

[**このレポート**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)では、ソフトウェアアップデートのパイプラインとrootless関連の機能を悪用し、OTA／アップデートチェーンの複数のバグを組み合わせてカーネル侵害に至っています。<sup>[[3]](#references)</sup>

[**PoC**](https://github.com/jhftss/POC/tree/main/CVE-2022-46722)。

---

## <span class="translation-source-anchor" id="2024-in-the-wild-kernel-protection-bypass-chain-cve-2024-23225--cve-2024-23296"></span>2024年：実環境で悪用されたカーネル保護回避チェーン（CVE-2024-23225およびCVE-2024-23296）

Appleの[**2024年3月のmacOSセキュリティリリース**](https://support.apple.com/en-us/120895)では、**実際に悪用されていた**2件の問題が修正されました。<sup>[[6]](#references)</sup>

- **CVE-2024-23225 – カーネル**：任意のカーネル読み書きが可能な攻撃者が、カーネルメモリー保護を回避できるメモリー破損のバグ。
- **CVE-2024-23296 – RTKit**：同じ影響内容が公表されている、2件目のメモリー破損バグ。

根本原因に関する公開情報はまだ乏しいものの、この2件は、近年のAppleのエクスプロイトチェーンでは多くの場合、**「単なる」カーネルの読み書き以上のもの**が必要になることを改めて示しています。メモリー保護、コプロセッサに隣接するコード、または二次的な信頼境界を狙う侵害後の作業が、チェーンを安定させるうえで重要になることがよくあります。

パッチの簡易トリアージ：

```bash
sw_vers
uname -v
softwareupdate --history | tail -n 20
```

---

## <span class="translation-source-anchor" id="2025-smr--read-only-credential-race-cve-2025-24118"></span>2025年：SMRと読み取り専用認証情報の競合状態（CVE-2025-24118）

Joseph Ravichandranによる[**TRAVERTINEの解説**](https://jprx.io/cve-2025-24118/)は、典型的なバッファーオーバーフローでは**ない**ため、現代のXNUを知るうえで非常に優れた事例です。<sup>[[1]](#references)</sup>

- `proc_ro.p_ucred`は、**SMRで保護されたポインター**であり、**読み取り専用**の`proc_ro`オブジェクトに格納されています。
- 書き込み側は、このポインターを**アトミックに**更新する必要があります。
- `kauth_cred_proc_update()`は`p_ucred`の変更に`zalloc_ro_mut(...)`を使用していましたが、x86_64ではこの処理経路が最終的に`memcpy`／`rep movsb`に至るため、同時に実行中の読み取り側から**途中まで更新されたポインター**が見える可能性があります。
- このバグは**データのみを利用する権限昇格**につながります。破損した認証情報ポインターが別の有効な認証情報オブジェクトを指すと、明らかな制御フローの乗っ取りに成功しなくても、現在のスレッドがより高い権限の状態を引き継ぐ可能性があります。

最小限のトリガーパターン：

```c
// writer thread: force frequent credential swaps
while (1) {
    setgid(real_gid);
    setgid(saved_or_effective_gid);
}

// reader thread: repeatedly dereference current credentials
while (1) {
    (void)getgid();
}
```

有用な監査ヒューリスティック: カーネルの経路で**SMRリーダー**、**読み取り専用ゾーンの変更**、**認証情報またはタスクのメタデータ**が組み合わさっている場合は、更新にコピー方式のヘルパーではなく、アトミックな`zalloc_ro_mut_*`バリアントが使われていることを確認してください。

---

## <span class="translation-source-anchor" id="2024-2025-sip-bypass-that-re-opens-kernel-loading-paths-cve-2024-44243"></span>2024～2025年: カーネル読み込み経路を再び開くSIPバイパス（CVE-2024-44243）

Microsoftは、`storagekitd`を悪用して**SIPをバイパス**し、本来なら「kext後」の状態に見えるマシンで、サードパーティ製カーネルコードを再び有効にできることを示しました。要点は次のとおりです。<sup>[[2]](#references)</sup>

1. 悪意のある`.fs`バンドルを`/Library/Filesystems`に配置するか、既存のものを上書きする。
2. Disk Utilityまたは`diskutil`を使って`storagekitd`を起動する。
3. 特別な権限を持つデーモンに、**適切に権限を落としたり、パスを検証したりせずに**バンドルの実行ファイルを起動させる。
4. その結果生じるSIPバイパスを利用して保護されたファイルシステムの状態を変更する。Microsoftの実証では、カーネル拡張の除外リストを上書きする。

カーネル研究者にとって重要な教訓は、サードパーティ製kextの直接読み込みが厳しく制限されていても、**ユーザーランドの管理デーモンからカーネルの攻撃対象領域が再び持ち込まれる可能性がある**ということです。

トリアージに役立つ項目:

```bash
ls -la /Library/Filesystems
find /Library/Filesystems -maxdepth 3 -type f \( -name 'mount_*' -o -name 'fsck_*' -o -name 'newfs_*' \) 2>/dev/null
log stream --style syslog --predicate 'process == "storagekitd" || process == "diskarbitrationd"'
kmutil showloaded --collection aux
```

---

## <span class="translation-source-anchor" id="fuzzing--research-workflow"></span>ファジングと研究のワークフロー

この種のバグを積極的に探しているなら、最近の公開研究は同じ方向を示しています。

- [**KextFuzz**](https://www.usenix.org/conference/usenixsecurity23/presentation/yin)は、Apple Silicon時代のカーネル研究において、今なお最良の参考資料の一つです。**静的バイナリ書き換え**でカバレッジを回復し、テスト中は**エンタイトルメントで制限された**経路を無効にして、ユーザー空間のラッパーからインターフェース構造を推定します。<sup>[[4]](#references)</sup>
- Project Zeroの[**IDAとTinyInstを使った、ユーザー空間でのシンプルなmacOSカーネル拡張ファジング**](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html)では、実用的なワークフローが紹介されています。パーサー処理の多いコードをデバイス上で再現する前に、はるかに高速にファジングできるよう、**kext / filesetをユーザー空間にリベースする**方法です。<sup>[[5]](#references)</sup>
- Machを多用するターゲットでは、単一のセレクターデータだけでなく、**実際のメッセージレイアウトと複数呼び出しにまたがる状態機械**を中心にハーネスを構築しましょう。Project Zeroの最近のCoreAudio/Mach研究や、**Fuzzing at Mach Speed**などのカンファレンストークが示すように、状態を持つメッセージ列は継続的に成果をもたらします。

実際によく使う、手早く実行できるローカルコマンド:

```bash
# Loaded auxiliary / 3rd party kernel code
kmutil showloaded --collection aux

# Fileset entries in the boot kernel collection
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Diffable version info before matching a KDK / symbols pack
sw_vers
uname -a
```

## <span class="translation-source-anchor" id="quick-enumeration-cheatsheet"></span>簡易列挙チートシート

```bash
uname -a                          # Kernel build
sw_vers                           # ProductVersion / BuildVersion
kmutil showloaded                 # List loaded kernel extensions
kmutil showloaded --collection aux  # Auxiliary / 3rd party collections
kextstat 2>/dev/null | grep -v com.apple
csrutil status                    # Check SIP state
spctl --status                    # Confirm Gatekeeper state
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Joseph Ravichandran - トラバーチン: CVE-2025-24118](https://jprx.io/cve-2025-24118/)
- [2] [Microsoft Security Blog - CVE-2024-44243の分析: カーネル拡張を介したmacOSのシステム整合性保護のバイパス](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Mickey Jin - AppleのOTAアップデートの悪夢: 署名検証のバイパスとカーネルの乗っ取り](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [4] [Tingting Yinほか - KextFuzz: 緩和策の悪用によるApple Silicon上のmacOSカーネル拡張のファジング（USENIX Security '23）](https://www.usenix.org/conference/usenixsecurity23/presentation/yin)
- [5] [Ivan Fratric（Project Zero） - IDAとTinyInstを使った、ユーザー空間でのシンプルなmacOSカーネル拡張ファジング](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html)
- [6] [macOS Sonoma 14.4のセキュリティコンテンツについて - Appleサポート](https://support.apple.com/en-us/120895)

{{#include ../../../banners/hacktricks-training.md}}
