# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>SMBの任意ポートを介したローカルNTLMリフレクション

{{#include ../../banners/hacktricks-training.md}}

最近のWindowsビルドでは、**代替TCPポートに対応したSMBクライアント**が導入されました。この機能は、攻撃者が次のことを行える場合、**ローカルNTLM認証**を**SYSTEM権限へのローカル特権昇格**に悪用できます。<sup>[[1]](#references)</sup>

1. 攻撃者が制御するリスナーに、**445以外のポート**でSMB接続を確立する
2. そのTCP接続を維持する
3. **ローカルの特権クライアント**に**同じSMB共有パス**へアクセスさせる
4. その結果生じる**ローカルNTLM認証**を、マシン本来のSMBサービスに中継する

これは**CVE-2026-24294**の基盤となる手法で、**2026年3月**に修正されました。<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>動作する理由

従来のCMTI／シリアライズされたSPNを使うリフレクション手法については、こちらで解説しています：

{{#ref}}
../ntlm/README.md
{{#endref}}

この新しい亜種では、マーシャリングされたホスト名は**不要**です。代わりに、次の2つのSMBクライアントの動作を悪用します。<sup>[[1]](#references)</sup>

- **代替ポートのサポート**は**Windows 11 24H2**および**Windows Server 2025**で利用でき、ユーザーには`net use \\host\share /tcpport:<port>`を通じて公開されています
- **SMB接続の再利用／多重化**。複数の認証済みセッションが同じTCP接続を共有できます

つまり、低権限ユーザーはまず、SMBクライアントから攻撃者のSMBサーバーへ高位ポートでTCP接続を確立し、その後、特権サービスに**まったく同じUNCパス**へアクセスさせることができます。Windowsが既存のTCP接続を再利用すると判断した場合、特権NTLM認証のやり取りは攻撃者が制御する通信経路を通じて送信され、ローカルSMBサーバーへ中継される可能性があります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>前提条件

- 対象がSMBの代替ポートに対応していること：<sup>[[2]](#references)</sup>
  - **Windows 11 24H2**以降
  - **Windows Server 2025**以降
- 攻撃者が、選択した高位ポートでローカルまたはリモートのSMBサーバーを実行できること
- 攻撃者が、特権サービスにUNCパスへアクセスさせられること
- 特権認証が**ローカルNTLM認証**であること
- 対象がリレー可能であること：<sup>[[1]](#references)</sup>
  - Synacktivの報告によると、**Windows Server 2025**では既定の状態で機能しました
  - **Windows 11 24H2**では送信SMB署名が既定で強制されるため、彼らの攻撃チェーンは**機能しませんでした**

## <span class="translation-source-anchor" id="userland-and-internals"></span>ユーザーランドと内部実装

コマンドラインから見ると、この機能はシンプルです。

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

プログラムからは、クライアントは未公開の`lpUseOptions`データを指定して`WNetAddConnection4W`を使用します。関連するオプションは`TraP`（トランスポートパラメーター）で、最終的にはFSCTL経由でカーネルのSMBクライアントに渡され、`mrxsmb`によって解析されます。<sup>[[1]](#references)[[3]](#references)</sup>

実用上の重要な注意点：<sup>[[1]](#references)</sup>

- **UNC構文にはポートを指定するフィールドが依然としてありません**
- **`net use`はログオンセッションごとに適用されます**
- この回避策が依然として機能するのは、**TCP接続とSMBセッションが別個のオブジェクトだからです**
- 悪用が、SMBクライアントによる以前に作成されたTCP接続の再利用に依存する場合、**同じ共有パス**を再利用する必要があります

## <span class="translation-source-anchor" id="exploitation-flow"></span>悪用の流れ

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. 攻撃者が制御するSMBトランスポートを作成する

高いポート番号でSMBサーバーを実行し、Windowsを接続させます。

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

サーバーは、たとえば`user:user`など、任意の認証情報の組み合わせを受け付けるようにできます。この手順の目的は、まだ権限昇格ではありません。WindowsのSMBクライアントに、リスナーへの再利用可能なTCP接続を開かせ、維持させることです。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. 特権サービスを同じUNCパスへ誘導する

**PetitPotam**などの誘導手段を使い、**同じ** `\\192.168.56.3\share`パスに接続させます。誘導されたクライアントが特権を持ち、ターゲット名がローカル（`localhost`またはローカルIPアドレス／ホスト名）であれば、Windowsは**NTLMローカル認証**を実行します。

TCP接続が再利用されるため、この特権NTLM認証のやり取りは実際のローカルSMBサーバーに直接送られるのではなく、攻撃者のSMBサービスへ送られます。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. 特権認証をローカルSMBへ中継する

攻撃者が制御するSMBサービスは、特権NTLM認証のやり取りを`ntlmrelayx.py`に転送します。これがマシンの実際のSMBリスナーへ中継し、`NT AUTHORITY\SYSTEM`としてセッションを確立します。<sup>[[1]](#references)</sup>

公開された解説で使われている一般的なツール：<sup>[[1]](#references)</sup>

- 再利用されたTCP接続を通じて特権認証を受け取るための、カスタムポート上の`smbserver.py`
- キャプチャしたNTLM認証をローカルSMBへ中継する`ntlmrelayx.py`
- 特権認証を強制するための`PetitPotam.exe`またはその他の誘導手段

## <span class="translation-source-anchor" id="operator-notes"></span>実行者向けの注意事項

- これは**ローカル権限昇格**の手法であり、汎用的なリモート中継の手口ではありません<sup>[[1]](#references)</sup>
- 攻撃者が制御するSMBサービスは、共有のマウント時に最初に使われた**同じTCP接続**上で、特権認証を処理する必要があります<sup>[[1]](#references)</sup>
- 強制されたアクセスが**異なる共有パス**に到達すると、Windows が別の接続を確立する可能性があり、連鎖が途切れます<sup>[[1]](#references)</sup>
- SMB 署名の要件により、任意のポートを使う手順が機能しても、リレーが失敗することがあります<sup>[[1]](#references)</sup>
- Kerberos の情報しか持っていない場合、またはローカル NTLM を強制できない場合、この特定の手法では不十分です<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>検知と強化

- **2026年3月のPatch Tuesday**で**CVE-2026-24294**にパッチを適用<sup>[[4]](#references)</sup>
- **既定以外の SMB ポート**を使用する`net use`または`New-SmbMapping`を監視<sup>[[1]](#references)</sup>
- ワークステーションやサーバーから**高位 TCP ポート**への不審なアウトバウンド SMB 通信を検知<sup>[[1]](#references)</sup>
- **EFSRPC / PetitPotam 型**のトリガーなど、認証を強制する手段を確認<sup>[[1]](#references)</sup>
- 可能な場合は SMB 署名を強制します。Synacktiv は、Windows 11 24H2 でこれにより自らのリレーがブロックされたと明記しています<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Synacktiv - Windows の認証リフレクション緩和策を回避して SYSTEM シェルを取得する - パート 1](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - Windows Server 2025 で代替 SMB ポートを構成する](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Microsoft Learn - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
