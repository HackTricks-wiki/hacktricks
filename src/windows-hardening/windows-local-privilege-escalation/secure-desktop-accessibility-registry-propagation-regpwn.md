# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>セキュアデスクトップのアクセシビリティ レジストリ伝播によるLPE（RegPwn）

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概要

このページでは**修正前の動作**について説明します。MDSecは、RegPwnが**2026年3月のPatch Tuesday更新プログラム**で修正されたと報告しています。<sup>[[1]](#references)</sup>

Windowsのアクセシビリティ機能は、ユーザー設定をHKCUに保存し、セッションごとのHKLMの場所に伝播します。**セキュアデスクトップ**への切り替え（ロック画面またはUACプロンプト）の際、**SYSTEM**コンポーネントがこれらの値を再コピーします。**セッションごとのHKLMキーがユーザーによって書き込み可能**な場合、特権書き込みの集中箇所となり、**レジストリ シンボリックリンク**でリダイレクトすることで、**任意のSYSTEMレジストリ書き込み**が可能になります。<sup>[[1]](#references)</sup>

RegPwn手法は、この伝播チェーンを悪用し、`osk.exe`が使用するファイルに対する**オポチュニスティック ロック（oplock）** で短い競合ウィンドウを安定化させます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>レジストリ伝播チェーン（アクセシビリティ -> セキュアデスクトップ）

機能の例：**スクリーン キーボード**（`osk`）。関連する場所は次のとおりです。

- **システム全体の機能一覧**：
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **ユーザーごとの構成（ユーザーが書き込み可能）**：
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **セッションごとのHKLM構成（`winlogon.exe`が作成、ユーザーが書き込み可能）**：
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **LocalSystemプロファイルのハイブ（SYSTEMコンテキスト）**：
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT`は**LocalSystemプロファイルのハイブ**であり、新しいユーザープロファイルの作成に使用される既定のプロファイルテンプレート（`C:\Users\Default\NTUSER.DAT`）ではありません。<sup>[[3]](#references)[[4]](#references)</sup>

セキュアデスクトップへの切り替え時の伝播（簡略図）：

1. **ユーザーの`atbroker.exe`** が`HKCU\...\ATConfig\osk`を`HKLM\...\Session<session id>\ATConfig\osk`にコピーします。
2. **SYSTEMの`atbroker.exe`** が`HKLM\...\Session<session id>\ATConfig\osk`を`HKU\.DEFAULT\...\ATConfig\osk`にコピーします。
3. **SYSTEMの`osk.exe`** が`HKU\.DEFAULT\...\ATConfig\osk`を`HKLM\...\Session<session id>\ATConfig\osk`にコピーし戻します。

セッションのHKLMサブツリーがユーザーによって書き込み可能な場合、手順2／3により、ユーザーが置き換え可能な場所を介してSYSTEMによる書き込みが可能になります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>プリミティブ：レジストリリンクによる任意のSYSTEMレジストリ書き込み

ユーザーが書き込み可能なセッションごとのキーを、攻撃者が選んだ宛先を指す**レジストリ シンボリックリンク**に置き換えます。SYSTEMによるコピーが行われると、リンクをたどり、攻撃者が制御する値を任意の対象キーに書き込みます。

要点：

- 被害者側の書き込み先（ユーザーが書き込み可能）：
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- 攻撃者はそのキーを、任意の別のキーを指す**レジストリリンク**に置き換えます。
- SYSTEMがコピーを実行し、SYSTEM権限で攻撃者が選んだキーに書き込みます。

これにより、**任意のSYSTEMレジストリ書き込み**プリミティブが得られます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Oplockで競合ウィンドウを制する

**SYSTEM `osk.exe`** の起動からセッションごとのキーを書き込むまでには、短いタイミングウィンドウがあります。これを確実にするため、エクスプロイトでは次の項目に**oplock**を設定します。

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

oplockが発動すると、攻撃者はセッションごとのHKLMキーをレジストリリンクに差し替え、SYSTEMによる書き込みを完了させてから、リンクを削除します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>エクスプロイトの流れ（概要）

1. アクセストークンから現在の**セッションID**を取得します。
2. 非表示の`osk.exe`インスタンスを起動し、少し待機します（oplockが発動するようにします）。
3. 攻撃者が制御する値を次の場所に書き込みます。
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`に**oplock**を設定します。
5. **セキュアデスクトップ**を起動し（`LockWorkstation()`）、SYSTEMとして`atbroker.exe` / `osk.exe`を起動させます。
6. oplockの発動時に、`HKLM\...\Session<session id>\ATConfig\osk`を任意のターゲットへの**レジストリリンク**に置き換えます。
7. SYSTEMによるコピーが完了するまで少し待機してから、リンクを削除します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>プリミティブをSYSTEM実行に変換する

簡単な手順の一つは、**サービス構成**の値（例：`ImagePath`）を上書きしてから、サービスを起動することです。RegPwn PoCは **`msiserver`** の`ImagePath`を上書きし、**MSI COMオブジェクト**をインスタンス化して起動することで、**SYSTEM**権限でのコード実行を実現します。<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>関連項目

UAC の昇格プロンプトを制御するポリシーについては、[UAC - ユーザー アカウント制御](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac)を参照してください。

その他のセキュアデスクトップ / UIAccessの動作については、次を参照してください。

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [RegPwnの概念実証（PoC）](https://github.com/mdsecactivebreach/RegPwn)
- [3] [.Default ユーザーは既定のユーザーではない - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [CopyProfile を使用して既定のユーザー プロファイルをカスタマイズする - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
