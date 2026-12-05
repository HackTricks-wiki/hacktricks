# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

I/O Kitは、XNUカーネルにおけるオープンソースのオブジェクト指向型**デバイスドライバーフレームワーク**であり、**動的に読み込まれるデバイスドライバー**を処理します。カーネルにモジュール式のコードをその場で追加できるため、多様なハードウェアをサポートします。

IOKitドライバーは基本的に、**カーネルから関数を公開**します。これらの関数の引数の**型**は**あらかじめ定義**され、検証されています。さらに、XPCと同様に、IOKitは単に**Machメッセージ上に構築された**別のレイヤーです。

**IOKitのXNUカーネルコード**はAppleによって[https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit)でオープンソース化されています。さらに、ユーザー空間のIOKitコンポーネントも[https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser)でオープンソース化されています。

ただし、**IOKitドライバーはオープンソースではありません**。とはいえ、ドライバーのリリースにデバッグを容易にするシンボルが含まれることがあります。[**こちらでファームウェアからドライバー拡張機能を取得する方法を確認してください**](macos-kernel-extensions.md#download)。

これは**C++** で書かれています。次の方法で、C++の名前修飾を解除したシンボルを取得できます。

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> IOKitの**公開関数**は、クライアントが関数を呼び出そうとしたときに**追加のセキュリティチェック**を実行できます。ただし、アプリがやり取りできるIOKit関数は通常、**サンドボックス**によって**制限**されることに注意してください。

## <span class="translation-source-anchor" id="drivers"></span>ドライバー

macOSでは、次の場所にあります。

- **`/System/Library/Extensions`**
  - OS Xオペレーティングシステムに組み込まれているKEXTファイル。
- **`/Library/Extensions`**
  - サードパーティ製ソフトウェアによってインストールされたKEXTファイル

iOSでは、次の場所にあります。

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

番号9までに列挙されているドライバーは、**アドレス0にロード**されています。つまり、これらは実際のドライバーではなく、**カーネルの一部であり、アンロードできません**。

特定の拡張機能を探すには、次のコマンドを使用できます。

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

カーネル拡張機能をロードおよびアンロードするには、次のようにします。

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry**はmacOSおよびiOSのIOKitフレームワークにおける重要な要素で、システムのハードウェア構成と状態を表すデータベースとして機能します。これは、システムにロードされた**すべてのハードウェアとドライバー、およびそれらの相互関係を表すオブジェクトの階層的な集合**です。

コンソールから調べるには、CLIの **`ioreg`** を使ってIORegistryを取得できます（特にiOSで便利です）。

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Xcode Additional Toolsから[Apple Developer Downloads](https://developer.apple.com/download/all/)にアクセスして`IORegistryExplorer`をダウンロードすると、グラフィカルインターフェイスでmacOSのIORegistryを調べられます。

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

IORegistryExplorerでは、「プレーン」を使ってIORegistry内のさまざまなオブジェクト間の関係を整理し、表示します。各プレーンは、特定の種類の関係、またはシステムのハードウェアとドライバー構成を特定の視点から表します。IORegistryExplorerでよく見られるプレーンをいくつか紹介します。

1. **IOService Plane**：最も汎用的なプレーンで、ドライバーやヌブ（ドライバー間の通信チャネル）を表すサービスオブジェクトを表示します。これらのオブジェクト間のプロバイダーとクライアントの関係を示します。
2. **IODeviceTree Plane**：デバイスがシステムに接続される際の物理的な接続関係を表すプレーンです。USBやPCIなどのバスを介して接続されたデバイスの階層を可視化するためによく使われます。
3. **IOPower Plane**：電源管理の観点から、オブジェクトとその関係を表示します。どのオブジェクトがほかのオブジェクトの電源状態に影響しているかを示せるため、電源関連の問題のデバッグに役立ちます。
4. **IOUSB Plane**：USBデバイスとその関係に特化しており、USBハブと接続されたデバイスの階層を表示します。
5. **IOAudio Plane**：システム内のオーディオデバイスとその関係を表すプレーンです。
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>ドライバー通信コードの例

次のコードは、IOKitサービス`YourServiceNameHere`に接続し、セレクター0を呼び出します：

- まず、**`IOServiceMatching`** と **`IOServiceGetMatchingServices`** を呼び出してサービスを取得します。
- 次に、**`IOServiceOpen`** を呼び出して接続を確立します。
- 最後に、**`IOConnectCallScalarMethod`** で関数を呼び出し、セレクター0を指定します（セレクターは、呼び出したい関数に割り当てられている番号です）。

<details>
<summary>ドライバーのセレクターを呼び出すユーザー空間の例</summary>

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

**ほかにも**、**`IOConnectCallScalarMethod`** 以外にIOKit関数の呼び出しに使える関数として、 **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>ドライバーのエントリーポイントをリバースエンジニアリングする

たとえば[**ファームウェアイメージ（ipsw）**](macos-kernel-extensions.md#download)から取得できます。それを好みの逆コンパイラーに読み込ませてください。

ドライバー関数の **`externalMethod`** から逆コンパイルを始めるとよいでしょう。この関数が呼び出しを受け取り、適切な関数を呼び出します：

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

このひどい呼び出しのデマングル結果は次のとおりです：

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

前の定義では **`self`** パラメーターが抜けていることに注意してください。正しい定義は次のとおりです：

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

実際の定義は[https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388)で確認できます：

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

この情報を使って、Ctrl+右クリック → `Edit function signature`を選び、既知の型を設定できます：

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

新しい逆コンパイル後のコードは次のようになります：

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

次の手順に進むには、**`IOExternalMethodDispatch2022`** 構造体を定義しておく必要があります。これは[https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176)でオープンソースとして公開されているので、定義できます：

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

次に、`(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`をたどると、多くのデータが確認できます：

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

データ型を **`IOExternalMethodDispatch2022:`** に変更します

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

変更後:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

そして、ここでは**7要素の配列**があるので（最終的な逆コンパイル済みコードを確認してください）、クリックして7要素の配列を作成します:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

配列を作成すると、エクスポートされた関数がすべて表示されます:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> 覚えているかもしれませんが、ユーザー空間から**エクスポートされた**関数を**呼び出す**には、関数名ではなく**セレクター番号**を呼び出します。ここでは、セレクター**0**が関数 **`initializeDecoder`** であることがわかります。セレクター**1**は **`startDecoder`**、セレクター**2**は **`initializeEncoder`** です…

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>最近のIOKit攻撃対象領域（2023～2025年）

- **IOHIDFamily経由のキーストローク取得** – CVE-2024-27799（14.5）では、権限の緩い`IOHIDSystem`クライアントがセキュア入力中でもHIDイベントを取得できることが示されました。`externalMethod`ハンドラーが、ユーザークライアントの種類だけでなく、エンタイトルメントも必ず検証するようにしてください。<sup>[[2]](#references)</sup>
- **IOGPUFamilyのメモリ破損** – CVE-2024-44197およびCVE-2025-24257では、サンドボックス化されたアプリが不正な可変長データをGPUユーザークライアントに渡すことで到達可能な範囲外書き込みが修正されました。典型的なバグは、`IOConnectCallStructMethod`の引数に対する境界チェックの不備です。<sup>[[1]](#references)</sup>
- **従来型のキーストローク監視** – CVE-2023-42891（14.2）により、HIDユーザークライアントが依然としてサンドボックス脱出の経路となることが確認されました。キーボード／イベントキューを公開するドライバーにはファジングを実施してください。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>迅速なトリアージとファジングのヒント

- ファザーの初期化に向けて、ユーザーランドからユーザークライアントのすべての外部メソッドを列挙します:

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

- リバースエンジニアリングでは、`IOExternalMethodDispatch2022`の件数に注意してください。最近のCVEによく見られるバグのパターンは、`structureInputSize`／`structureOutputSize`と実際の`copyin`の長さが一致せず、`IOConnectCallStructMethod`でヒープの範囲外アクセスが発生することです。
- サンドボックスから到達できるかどうかは、依然としてエンタイトルメントに左右されます。対象に時間をかける前に、サードパーティ製アプリからクライアントへのアクセスが許可されているか確認してください:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- GPU／iomfbのバグでは、`IOConnectCallMethod`経由で大きすぎる配列を渡すだけで、不適切な境界チェックを引き起こせることがよくあります。サイズの誤認を引き起こす最小限のハーネス（セレクターX）:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — ユーザー空間ドライバー

### <span class="translation-source-anchor" id="driverkit-basics"></span>DriverKitの基本

**DriverKit**は、macOS 10.15で導入された、カーネル拡張（kext）に代わるAppleのユーザー空間ソリューションです。DriverKitバイナリ（`.dext`バンドル）はユーザー空間プロセスとして実行されますが、特権付きIOKitインターフェースを介してカーネルと直接通信します。<sup>[[4]](#references)</sup>

DriverKit拡張機能は、次のハードウェアを管理します:
- **USB**コントローラーとデバイス
- **Thunderbolt**／PCIeデバイス
- **HID**（キーボード、マウス、ゲームコントローラー）
- **オーディオ**ハードウェア
- **ネットワーク**インターフェース
- **シリアル**および**ブロックストレージ**デバイス

kext（SIPを無効にした状態での起動または公証が必要）とは異なり、DriverKit拡張機能は`SystemExtensions.framework`経由でインストールされ、必要なのは**ユーザーによる初回の承認**だけです。<sup>[[5]](#references)</sup>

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

### <span class="translation-source-anchor" id="security-implications"></span>セキュリティへの影響

> [!WARNING]
> DriverKitバイナリには、**カーネルとの直接通信チャネル**があります。このチャネルを介して不正な形式のメッセージを送信すると、カーネルの脆弱性を引き起こす可能性があります。各ドライバは特定のユーザークライアントクラスを登録しており、不正な形式の`IOConnectCallMethod`呼び出しによって、カーネルメモリが破損する恐れがあります。

**攻撃対象領域：**
1. **カーネルのIOKitメッセージファジング** — 各DriverKitユーザークライアントは、ユーザー空間から呼び出せるセレクターを公開します。不正な引数によってカーネルのバグが引き起こされます。
2. **USBデバイスのなりすまし** — 侵害されたUSB DriverKitバイナリは、悪意のあるUSBデバイスプロファイルを提示できます（例：HIDインジェクションのためにキーボードをエミュレートする）。
3. **DMA攻撃** — PCIe／Thunderbolt DriverKit拡張機能は、物理メモリへのDMAアクセスが可能な場合があります。
4. **永続化** — システム拡張機能としてインストールされると、DriverKitバイナリは再起動やアプリのアップデート後も残ります。

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>DriverKit IOKitユーザークライアントのファジング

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>DriverKitのCVE

| CVE | 説明 |
|---|---|
| CVE-2022-26766 | DriverKit USBスタックの脆弱性 — カーネルコード実行 |
| CVE-2021-30838 | グラフィックドライバにおけるIOKitユーザークライアントの型混同 |
| CVE-2024-44197 | 不正な形式のDriverKit引数によるIOGPUFamilyの範囲外書き込み |

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Appleセキュリティアップデート – macOS Sequoia 15.1／Sonoma 14.7.1（IOGPUFamily）](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – IOHIDFamily CVE-2024-27799の概要](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Appleセキュリティアップデート - macOS Sonoma 14.2（CVE-2023-42891 IOKit）](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — システム拡張機能](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
