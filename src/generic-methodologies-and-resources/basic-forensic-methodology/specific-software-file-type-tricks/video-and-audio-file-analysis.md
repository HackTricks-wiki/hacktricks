# <span class="translation-source-anchor" id="video-and-audio-file-analysis"></span>動画・音声ファイルの解析

{{#include ../../../banners/hacktricks-training.md}}

**音声・動画ファイルの操作**は、**CTFのフォレンジック課題**で定番の手法です。**ステガノグラフィ**やメタデータ解析を利用して、秘密のメッセージを隠したり見つけたりします。**[mediainfo](https://mediaarea.net/en/MediaInfo)** や **`exiftool`** などのツールは、ファイルのメタデータを調べ、コンテンツの種類を特定するうえで欠かせません。<sup>[[1]](#references)</sup>

音声に関する課題では、**[Audacity](http://www.audacityteam.org/)** が、波形の表示やスペクトログラムの解析に優れたツールとして際立っており、音声に埋め込まれたテキストを見つけるのに役立ちます。詳細なスペクトログラム解析には、**[Sonic Visualiser](http://www.sonicvisualiser.org/)** が強く推奨されます。**Audacity**を使えば、再生速度を落としたりトラックを逆再生したりして、隠されたメッセージを検出できます。**[Sox](http://sox.sourceforge.net/)** はコマンドラインユーティリティで、音声ファイルの変換や編集に優れています。<sup>[[1]](#references)</sup>

**最下位ビット（LSB）** の操作は、音声や動画のステガノグラフィでよく使われる手法です。メディアファイルを構成する固定サイズのデータチャンクを利用して、データを目立たないように埋め込みます。**[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** は、**DTMFトーン**や**モールス信号**として隠されたメッセージのデコードに役立ちます。<sup>[[1]](#references)</sup>

音声に特化したスペクトログラム、WAVのLSB、DTMFの抽出手順については、[音声ステガノグラフィ](../../../stego/audio/README.md)を参照してください。

動画の課題では、音声ストリームと動画ストリームをまとめたコンテナ形式がよく扱われます。**[FFmpeg](http://ffmpeg.org/)** は、これらの形式を解析・操作するための定番ツールで、ストリームの分離やコンテンツの再生が可能です。開発者向けには、**[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** を使うとFFmpegの機能をPythonに統合し、高度なスクリプト制御ができます。<sup>[[1]](#references)</sup>

こうしたツール群は、CTF課題で求められる汎用性の高さを示しています。参加者は、音声・動画ファイルに隠されたデータを見つけるため、幅広い解析・操作手法を活用する必要があります。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [動画・音声ファイルの解析 – Trail of Bits CTF Field Guide](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
