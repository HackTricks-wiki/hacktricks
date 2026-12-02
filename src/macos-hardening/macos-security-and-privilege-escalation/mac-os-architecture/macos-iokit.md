# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

I/O Kit は、XNU カーネル内のオープンソースでオブジェクト指向の **デバイスドライバフレームワーク** であり、**動的にロードされるデバイスドライバ** を扱います。多様なハードウェアに対応するため、モジュール化されたコードを実行中のカーネルに追加できます。

IOKit ドライバは基本的に **カーネルから関数を公開します**。これらの関数のパラメータの **型** は **事前に定義** されており、検証されます。また、XPC と同様に、IOKit も **Mach メッセージの上に構築された** もう一つのレイヤーにすぎません。

**IOKit の XNU カーネルコード** は Apple によって [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit) でオープンソースとして公開されています。また、ユーザー空間の IOKit コンポーネントも [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser) でオープンソースとして公開されています。

ただし、**IOKit ドライバは一つも** オープンソースとして公開されていません。それでも、ドライバのリリースにシンボルが含まれている場合があり、デバッグが容易になります。[**ファームウェアからドライバ拡張を取得する方法はこちら**](macos-kernel-extensions.md#download)**。**

これは **C++** で書かれています。デマングルされた C++ シンボルは、次の方法で取得できます:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> IOKit の **公開された関数** は、クライアントが関数を呼び出そうとしたときに **追加のセキュリティチェック** を行う場合があります。ただし、通常、アプリが操作できる IOKit の関数は **sandbox** によって **制限** されていることに注意してください。

## <span class="translation-source-anchor" id="drivers"></span>ドライバ

macOS では、次の場所にあります。

- **`/System/Library/Extensions`**
  - OS X オペレーティングシステムに組み込まれている KEXT ファイル。
- **`/Library/Extensions`**
  - サードパーティ製ソフトウェアによってインストールされた KEXT ファイル。

iOS では、次の場所にあります。

- **`/System/Library/Extensions`**

```bash
#Use kextstat to print the loaded drivers
kextstat
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
    1  142 0                  0          0          com.apple.kpi.bsd (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    2   11 0                  0          0          com.apple.kpi.dsep (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    3  170 0                  0          0          com.apple.kpi.iokit (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    4    0 0                  0          0          com.apple.kpi.kasan (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    5  175 0                  0          0          com.apple.kpi.libkern (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    6  154 0                  0          0          com.apple.kpi.mach (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    7   88 0                  0          0          com.apple.kpi.private (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    8  106 0                  0          0          com.apple.kpi.unsupported (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    9    2 0xffffff8003317000 0xe000     0xe000     com.apple.kec.Libm (1) 6C1342CC-1D74-3D0F-BC43-97D5AD38200A <5>
   10   12 0xffffff8003544000 0x92000    0x92000    com.apple.kec.corecrypto (11.1) F5F1255F-6552-3CF4-A9DB-D60EFDEB4A9A <8 7 6 5 3 1>
```

リストの9番までのドライバは **アドレス0にロードされています**。これは、それらが実際のドライバではなく、**カーネルの一部であり、アンロードできない**ことを意味します。

特定の拡張機能を探すには、次を使用できます。

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

カーネル拡張をロードおよびアンロードするには、次を実行します。

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** は、macOS と iOS の IOKit フレームワークの重要な構成要素であり、システムのハードウェア構成と状態を表すデータベースとして機能します。システムに読み込まれた **すべてのハードウェアとドライバーを表すオブジェクトの階層的な集合** であり、それらの相互関係も表します。

コンソールから調べるには、CLI の **`ioreg`** を使って IORegistry を取得できます（特に iOS で便利です）。

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

**`IORegistryExplorer`** は **Xcode Additional Tools** から [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) を通じてダウンロードでき、**macOS IORegistry** を **グラフィカル** インターフェースで調べられます。

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

IORegistryExplorer では、「プレーン」を使って IORegistry 内のさまざまなオブジェクト間の関係を整理し、表示します。各プレーンは、特定の種類の関係、またはシステムのハードウェアとドライバー構成に関する特定のビューを表します。IORegistryExplorer で見られる一般的なプレーンには、次のようなものがあります。

1. **IOService プレーン**: 最も汎用的なプレーンで、ドライバーと nub（ドライバー間の通信チャネル）を表すサービスオブジェクトを表示します。これらのオブジェクト間のプロバイダーとクライアントの関係を示します。
2. **IODeviceTree プレーン**: デバイスがシステムに接続される際の物理的な接続を表します。USB や PCI などのバスを介して接続されたデバイスの階層を可視化するためによく使われます。
3. **IOPower プレーン**: 電源管理の観点からオブジェクトとその関係を表示します。どのオブジェクトがほかのオブジェクトの電源状態に影響しているかを示すことができ、電源関連の問題のデバッグに役立ちます。
4. **IOUSB プレーン**: USB デバイスとその関係に特化し、USB ハブと接続されたデバイスの階層を示します。
5. **IOAudio プレーン**: システム内のオーディオデバイスとその関係を表すためのプレーンです。
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>ドライバーとの通信コードの例

次のコードは IOKit サービス `YourServiceNameHere` に接続し、セレクター 0 を呼び出します。

- まず **`IOServiceMatching`** と **`IOServiceGetMatchingServices`** を呼び出して、サービスを取得します。
- 次に **`IOServiceOpen`** を呼び出して、接続を確立します。
- 最後に **`IOConnectCallScalarMethod`** を使って関数を呼び出し、セレクター 0 を指定します（セレクターは、呼び出したい関数に割り当てられた番号です）。

<details>
<summary>ユーザー空間からドライバーのセレクターを呼び出す例</summary>

```objectivec
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Get a reference to the service using its name
        CFMutableDictionaryRef matchingDict = IOServiceMatching("YourServiceNameHere");
        if (matchingDict == NULL) {
            NSLog(@"Failed to create matching dictionary");
            return -1;
        }

        // Obtain an iterator over all matching services
        io_iterator_t iter;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matchingDict, &iter);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to get matching services");
            return -1;
        }

        // Get a reference to the first service (assuming it exists)
        io_service_t service = IOIteratorNext(iter);
        if (!service) {
            NSLog(@"No matching service found");
            IOObjectRelease(iter);
            return -1;
        }

        // Open a connection to the service
        io_connect_t connect;
        kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to open service");
            IOObjectRelease(service);
            IOObjectRelease(iter);
            return -1;
        }

        // Call a method on the service
        // Assume the method has a selector of 0, and takes no arguments
        kr = IOConnectCallScalarMethod(connect, 0, NULL, 0, NULL, NULL);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to call method");
        }

        // Cleanup
        IOServiceClose(connect);
        IOObjectRelease(service);
        IOObjectRelease(iter);
    }
    return 0;
}
```

</details>

**`IOConnectCallScalarMethod`** 以外にも、**`IOConnectCallMethod`** や **`IOConnectCallStructMethod`** など、IOKit 関数を呼び出すために使える **ほかの** 関数があります。

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>ドライバーのエントリーポイントをリバースエンジニアリングする

たとえば、[**ファームウェアイメージ（ipsw）**](macos-kernel-extensions.md#download) からこれらを取得できます。その後、使い慣れたデコンパイラーに読み込ませます。

**`externalMethod`** 関数からデコンパイルを始めるとよいでしょう。これは呼び出しを受け取り、適切な関数を呼び出すドライバーの関数です。

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

このひどく読みにくい呼び出しをデマングルすると、次の意味になります。

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

前述の定義では **`self`** パラメータが抜けている点に注意してください。正しい定義は次のとおりです：

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

実際の定義は、[https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388)で確認できます：

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

この情報を使って、Ctrl+Right -> `Edit function signature` で書き換え、既知の型を設定できます。

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

新しく逆コンパイルされたコードは次のようになります。

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

次のステップでは、**`IOExternalMethodDispatch2022`** 構造体を定義しておく必要があります。これは [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176) でオープンソースとして公開されており、次のように定義できます。

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

ここで `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` をたどると、多くのデータが見えます。

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Data Type を **`IOExternalMethodDispatch2022:`** に変更します。

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

変更後は次のようになります。

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

また、ここには **7つの要素からなる配列** があることが分かっているので（最終的な逆コンパイル結果を確認してください）、クリックして7つの要素からなる配列を作成します。

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

配列を作成すると、エクスポートされたすべての関数を確認できます。

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> 覚えているかもしれませんが、ユーザー空間から **エクスポートされた** 関数を **呼び出す** には、関数名ではなく **セレクター番号** を使います。ここでは、セレクター **0** に対応する関数が **`initializeDecoder`**、セレクター **1** が **`startDecoder`**、セレクター **2** が **`initializeEncoder`** であることが分かります...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>最近のIOKit攻撃対象領域（2023～2025年）

- **IOHIDFamily 経由のキーストローク取得** – CVE-2024-27799 (14.5) では、許可が緩い `IOHIDSystem` クライアントが、セキュア入力が有効でも HID イベントを取得できることが示された。`externalMethod` ハンドラーでは、ユーザークライアントの種類だけでなく、エンタイトルメントを確認するようにする。<sup>[[2]](#references)</sup>
- **IOGPUFamily のメモリ破損** – CVE-2024-44197 と CVE-2025-24257 では、不正な形式の可変長データを GPU ユーザークライアントに渡すサンドボックス化されたアプリから到達可能な OOB 書き込みが修正された。典型的なバグは、`IOConnectCallStructMethod` 引数の境界チェックが不十分なことにある。<sup>[[1]](#references)</sup>
- **従来のキーストローク監視** – CVE-2023-42891 (14.2) により、HID ユーザークライアントが依然としてサンドボックス脱出の経路となることが確認された。キーボードやイベントのキューを公開するドライバーはすべてファジングする。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>迅速なトリアージとファジングのヒント

- ファザーの初期入力を得るため、ユーザーランドからユーザークライアントのすべての外部メソッドを列挙する:

```bash
# list selectors for a service
python3 - <<'PY'
from ioreg import IORegistry
svc = 'IOHIDSystem'
reg = IORegistry()
obj = reg.get_service(svc)
for sel, name in obj.external_methods():
    print(f"{sel:02d} {name}")
PY
```

- リバースエンジニアリング時には、`IOExternalMethodDispatch2022` のカウントに注意してください。最近の CVE でよく見られるバグのパターンは、`structureInputSize`/`structureOutputSize` と実際の `copyin` の長さが一致せず、`IOConnectCallStructMethod` でヒープの範囲外アクセスが発生するというものです。
- サンドボックスからアクセスできるかどうかは、依然としてエンタイトルメントに左右されます。対象の調査に時間を費やす前に、サードパーティ製アプリからそのクライアントの使用が許可されているか確認してください。

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- GPU/iomfb のバグでは、`IOConnectCallMethod` を通じてサイズが過大な配列を渡すだけで、不適切な境界チェックを引き起こせることがよくあります。サイズの取り違えを引き起こすための最小限のハーネス（selector X）:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — ユーザー空間ドライバ

### <span class="translation-source-anchor" id="driverkit-basics"></span>DriverKit の基本

**DriverKit** は、macOS 10.15 で導入された、カーネル拡張（kext）に代わる Apple のユーザー空間向けの仕組みです。DriverKit のバイナリ（`.dext` バンドル）はユーザー空間のプロセスとして実行されますが、特権を持つ IOKit インターフェースを通じてカーネルと直接通信します。<sup>[[4]](#references)</sup>

DriverKit 拡張は、次のハードウェアを管理します。
- **USB** コントローラとデバイス
- **Thunderbolt** / PCIe デバイス
- **HID** （キーボード、マウス、ゲームコントローラ）
- **オーディオ** ハードウェア
- **ネットワーク** インターフェース
- **シリアル** デバイスと **ブロックストレージ** デバイス

kext（SIP を無効にした状態での起動、または公証が必要だったもの）とは異なり、DriverKit 拡張は `SystemExtensions.framework` を介してインストールされ、**一度だけのユーザー承認** が必要です。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>検出と列挙

```bash
# List all installed system extensions (includes DriverKit)
systemextensionsctl list

# Find all DriverKit extension bundles
find / -name "*.dext" -type d 2>/dev/null

# Check a binary's DriverKit entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 | grep driverkit

# Common DriverKit entitlements:
# com.apple.developer.driverkit                    — Base DriverKit
# com.apple.developer.driverkit.transport.usb      — USB device access
# com.apple.developer.driverkit.transport.hid      — HID device access
# com.apple.developer.driverkit.transport.pci      — PCIe device access
# com.apple.developer.driverkit.transport.serial   — Serial port access
# com.apple.developer.driverkit.family.networking  — Network interface
# com.apple.developer.driverkit.family.audio       — Audio device
```

### <span class="translation-source-anchor" id="security-implications"></span>セキュリティ上の影響

> [!WARNING]
> DriverKit のバイナリには、**カーネルとの直接的な通信チャネル** があります。このチャネルを通じて不正な形式のメッセージを送信すると、カーネルの脆弱性が引き起こされる可能性があります。各ドライバは特定のユーザークライアントクラスを登録しており、不正な形式の `IOConnectCallMethod` 呼び出しはカーネルメモリの破損を引き起こす可能性があります。

**攻撃対象領域：**
1. **カーネルの IOKit メッセージのファジング** — 各 DriverKit ユーザークライアントは、ユーザー空間から呼び出せるセレクタを公開します。不正な形式の引数はカーネルのバグを引き起こします。
2. **USB デバイスのなりすまし** — 侵害された USB DriverKit バイナリは、悪意のある USB デバイスプロファイルを提示できます（例：HID インジェクションのためにキーボードをエミュレートする）。
3. **DMA 攻撃** — PCIe/Thunderbolt の DriverKit 拡張機能は、物理メモリに DMA でアクセスできる可能性があります。
4. **永続化** — DriverKit バイナリはシステム拡張機能としてインストールされると、再起動やアプリの更新を経ても残存します。

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>DriverKit の IOKit ユーザークライアントのファジング

```bash
# Enumerate DriverKit user-client classes from entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 \
  | grep -A5 "com.apple.developer.driverkit.transport"

# List IOService matching for DriverKit drivers
ioreg -l | grep -i "UserClientClass" | sort -u

# Check if the driver's user-client is reachable from a sandboxed app
ioreg -c IOService -r -d 1 | grep -E '"IOClass"|"CFBundleIdentifier"' | head -40

# Minimal fuzzing harness for a DriverKit selector:
```

```c
#include <IOKit/IOKitLib.h>

io_connect_t conn;
// ... open connection to the DriverKit service ...

// Fuzz selector X with oversized struct input
uint8_t buf[0x2000];
memset(buf, 'A', sizeof(buf));
size_t outSz = sizeof(buf);
kern_return_t kr = IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
// If the driver doesn't validate structureInputSize, this causes kernel OOB
```

### <span class="translation-source-anchor" id="driverkit-cves"></span>DriverKit の CVE

| CVE | 説明 |
|---|---|
| CVE-2022-26766 | DriverKit の USB スタックの脆弱性 — カーネルコードの実行 |
| CVE-2021-30838 | グラフィックドライバーにおける IOKit user-client の型の混同 |
| CVE-2024-44197 | 不正な形式の DriverKit 引数による IOGPUFamily の範囲外書き込み |

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Apple のセキュリティアップデート – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – IOHIDFamily CVE-2024-27799 の概要](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple のセキュリティアップデート - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — システム拡張](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
