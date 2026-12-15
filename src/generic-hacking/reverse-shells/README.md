# <span class="translation-source-anchor" id="reverse-shells"></span>リバースシェル

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[シェル - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[シェル - Windows](windows.md)

リバース接続を確立できないもののコマンドを実行できる場合は、[既存のRCEチャネルを介したフォワードシェル](../forward-shells-over-rce.md)を参照してください。

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>仮想化されたWindowsペイロードの実行

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - チートシート](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[完全なTTY](full-ttys.md)

ローカルリスナーをインターネット経由で到達可能にする方法については、[パブリックHTTPおよびTCPトンネルの選択肢](../expose-local-to-the-internet.md)を参照してください。

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>自動生成シェルツール

さまざまなインタープリターやオペレーティングシステム向けのバインドシェルおよびリバースシェルのペイロードを生成できる、ウェブおよびコマンドラインのヘルパーツールがいくつかあります。

- **reverse-shell.sh**と**revshells.com**は、ブラウザーで使えるペイロードジェネレーターを提供します。<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**、**ShellPop**、**ShellReverse**、**Reverse Shell Generator**、**revshellgen**、および**rsg**は、コマンドラインまたはローカルインターフェースからペイロードを生成します。<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc**は、LinuxおよびWindows向けの小型クロスプラットフォーム・リバースシェルです。<sup>[[7]](#references)</sup>
- **pyminifier**はシェルジェネレーターではありませんが、その変換が有用な場合にPythonペイロードを縮小または難読化できます。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [reverse-shell.sh - リバースシェルジェネレーター](https://reverse-shell.sh/)
- [2] [revshells.com - リバースシェルジェネレーター](https://www.revshells.com/)
- [3] [Shellerator - 複数の言語でバインドシェルとリバースシェルを生成するCLIツール](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - マスターのようにシェルを起動](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Python、Perl、Ruby、Bash、Netcat、PHP、Java、PowerShellなど向けのリバースシェル作成ツール](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Pythonコードの縮小・難読化ツール](https://liftoff.github.io/pyminifier/)
- [7] [xc - LinuxおよびWindows向けの小型リバースシェル](https://github.com/xct/xc/)
- [8] [リバースシェル生成ツール](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Python 3で書かれたリバースシェルジェネレーター](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - リバースシェルを生成するツール](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
