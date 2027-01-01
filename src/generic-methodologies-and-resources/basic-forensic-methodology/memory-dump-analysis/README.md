# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Analiza zrzutu pamięci

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Wybierz według dowodów lub zadania

Wybierz ścieżkę analizy dla posiadanych już dowodów albo skorzystaj z odnośników do pozyskiwania danych właściwych dla danej platformy. Wymagania wstępne i ograniczenia dotyczące zbierania danych są opisane w poszczególnych procedurach.

| Dowód lub zadanie | Zacznij tutaj |
| --- | --- |
| Pozyskany obraz pamięci systemowej | [Przegląd Volatility](#volatility) i [Symbole systemu operacyjnego i profile](volatility-cheatsheet.md#os-profiles) |
| Mały zrzut awaryjny | [Analiza raportu o awarii w formacie minidump](#mini-dump-crash-report) |
| Pozyskiwanie pamięci z działającego systemu Linux | [Pozyskiwanie danych za pomocą LiME, zgodne nagłówki jądra i formaty wyjściowe](../linux-forensics.md#memory-dump) |
| Pozyskiwanie pamięci fizycznej urządzenia z systemem Android | [Pozyskiwanie danych za pomocą LiME oraz wymagania dotyczące urządzenia i jądra](../android-forensics.md#memory) |
| Pozyskiwanie pamięci fizycznej z obsługiwanego starszego komputera Mac z procesorem Intel | [Procedura osxpmem i ograniczenia dotyczące współczesnych wersji macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Zapis zrzutu pamięci procesu w systemie macOS | [Zrzut procesu za pomocą LLDB i wymagania dotyczące podłączania do procesu](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Zapis lub inspekcja migawki sterty/pamięci wirtualnej w systemie macOS | [Tworzenie zrzutu `.memgraph`, inspekcja offline i analiza porównawcza](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility to framework open source do analizy zrzutów pamięci**. To narzędzie napisane w Pythonie analizuje zrzuty pochodzące ze źródeł zewnętrznych lub maszyn wirtualnych VMware, identyfikując takie dane jak procesy i hasła na podstawie profilu systemu operacyjnego zrzutu. Można je rozszerzać za pomocą wtyczek, dzięki czemu jest bardzo wszechstronne w badaniach kryminalistycznych.<sup>[[1]](#references)[[2]](#references)</sup>

[**Znajdź tutaj ściągawkę**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Raport awarii minizrzutu

Jeśli zrzut jest niewielki (ma zaledwie kilka KB, a może kilka MB), może to być raport awarii minizrzutu, a nie pełny zrzut pamięci.<sup>[[3]](#references)</sup>

![Volatility — raport awarii minizrzutu: mały plik zrzutu rozpoznany jako raport awarii Mini DuMP](<../../../images/image (532).png>)

Jeśli masz zainstalowane Visual Studio, możesz otworzyć ten plik, aby wyświetlić podstawowe informacje, takie jak nazwa procesu, architektura, szczegóły wyjątku i załadowane moduły:<sup>[[4]](#references)</sup>

![Volatility — raport awarii minizrzutu: jeśli masz zainstalowane Visual Studio, możesz otworzyć ten plik i uzyskać podstawowe informacje, takie jak nazwa procesu, architektura, informacje o wyjątku i...](<../../../images/image (263).png>)

Możesz też sprawdzić wyjątek i wyświetlić kod asemblera modułu.<sup>[[4]](#references)</sup>

![Panel Actions w Visual Studio dla minizrzutu z opcjami natywnego debugowania i ustawiania ścieżek symboli](<../../../images/image (142).png>)

![Dezasemblacja instrukcji z wyjątku minizrzutu w Visual Studio](<../../../images/image (610).png>)

Tak czy inaczej, Visual Studio nie jest najlepszym narzędziem do przeprowadzania dogłębnej analizy zrzutu.

Powinieneś go **otworzyć** w **IDA** lub **Radare** , aby dokładnie go **zbadać**.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Powiązane dowody z PCAP

Zacznij **szukać** **złośliwego oprogramowania** w pliku PCAP. Użyj **narzędzi** wymienionych w sekcji [**Analiza złośliwego oprogramowania**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Volatility Framework](https://github.com/volatilityfoundation/volatility)
- [2] [Korzystanie z Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Pliki minizrzutów](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Używanie plików zrzutu w debugerze Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
