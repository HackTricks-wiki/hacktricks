# <span class="translation-source-anchor" id="video-and-audio-file-analysis"></span>Analiza plików wideo i audio

{{#include ../../../banners/hacktricks-training.md}}

**Manipulowanie plikami audio i wideo** to podstawa **wyzwań CTF z zakresu analizy śledczej**, wykorzystująca **steganografię** i analizę metadanych do ukrywania lub ujawniania tajnych wiadomości. Narzędzia takie jak **[mediainfo](https://mediaarea.net/en/MediaInfo)** i **`exiftool`** są niezbędne do sprawdzania metadanych plików i identyfikowania typów zawartości.<sup>[[1]](#references)</sup>

Wyzwania związane z dźwiękiem: **[Audacity](http://www.audacityteam.org/)** to doskonałe narzędzie do wyświetlania przebiegów falowych i analizowania spektrogramów, co jest niezbędne do odkrywania tekstu zakodowanego w dźwięku. **[Sonic Visualiser](http://www.sonicvisualiser.org/)** jest zdecydowanie polecany do szczegółowej analizy spektrogramów. **Audacity** umożliwia obróbkę dźwięku, na przykład spowalnianie lub odwracanie ścieżek, by wykrywać ukryte wiadomości. **[Sox](http://sox.sourceforge.net/)**, narzędzie wiersza poleceń, doskonale sprawdza się przy konwertowaniu i edytowaniu plików audio.<sup>[[1]](#references)</sup>

Manipulowanie **najmniej znaczącymi bitami (LSB)** to powszechna technika stosowana w steganografii audio i wideo, która wykorzystuje fragmenty plików multimedialnych o stałym rozmiarze do dyskretnego osadzania danych. **[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** przydaje się do dekodowania wiadomości ukrytych w postaci **tonów DTMF** lub **kodu Morse’a**.<sup>[[1]](#references)</sup>

Procedury ekstrakcji spektrogramów, bitów LSB z plików WAV i tonów DTMF opisano w sekcji [Steganografia audio](../../../stego/audio/README.md).

Wyzwania dotyczące wideo często obejmują formaty kontenerów łączące strumienie audio i wideo. **[FFmpeg](http://ffmpeg.org/)** to podstawowe narzędzie do analizowania i manipulowania tymi formatami, umożliwiające demultipleksowanie i odtwarzanie zawartości. Dla programistów **[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** udostępnia możliwości FFmpeg w Pythonie, umożliwiając zaawansowaną interakcję za pomocą skryptów.<sup>[[1]](#references)</sup>

Ten zestaw narzędzi podkreśla wszechstronność wymaganą w wyzwaniach CTF, w których uczestnicy muszą stosować szeroki wachlarz technik analizy i manipulacji, aby odkrywać ukryte dane w plikach audio i wideo.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Analiza plików wideo i audio – przewodnik terenowy Trail of Bits CTF](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
