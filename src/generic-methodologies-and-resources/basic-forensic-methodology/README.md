# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Podstawowa metodologia kryminalistyczna

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Wybierz według rodzaju dowodów

Skorzystaj z sekcji **Informatyka śledcza** w nawigacji książki albo wybierz punkt wyjścia odpowiadający dowodom, które już masz. Poniższe sekcje zawierają również odnośniki do artefaktów specyficznych dla platform oraz analizy złośliwego oprogramowania.

| Dowód lub zadanie | Zacznij tutaj |
| --- | --- |
| Urządzenie lub obraz dysku do pozyskania | [Pozyskiwanie i weryfikacja obrazu](image-acquisition-and-mount.md#acquisition) |
| Obraz do zamontowania w celu analizy | [Montowanie obrazów i obsługa niebezpiecznych systemów plików](image-acquisition-and-mount.md#mount) |
| Pozyskiwanie pamięci działającego systemu | [Punkty wejścia do pozyskiwania pamięci według platformy](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Obraz pamięci | [Analiza zrzutu pamięci i Volatility](memory-dump-analysis/README.md#volatility) |
| Mały zrzut awaryjny | [Analiza raportu o awarii w formacie minidump](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Przechwycony ruch sieciowy | [Analiza plików PCAP i ekstrakcja informacji](pcap-inspection/README.md#extract-information) |
| Logi Zeek | [Analiza logów połączeń i DNS w Zeek](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Ślady w systemie plików Windows, aplikacjach lub rejestrze | [Katalog artefaktów systemu Windows](windows-forensics/README.md#choose-by-evidence-type) |
| Dzienniki zdarzeń systemu Windows (EVTX) | [Lokalizacje dzienników, przeglądarki i analiza zdarzeń](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Dzienniki systemowe i uwierzytelniania oraz historia systemu Linux | [Pliki dzienników i artefakty historii systemu Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Dzienniki systemd lub rejestry audytu systemu Linux | [Zachowywanie dziennika, inspekcja w trybie offline i filtrowanie](linux-log-analysis.md#systemd-journal-triage-journalctl); [przypisywanie zdarzeń przez auditd i wyszukiwanie według kluczy](linux-log-analysis.md#audit-framework-triage-auditd) |
| Zmiany plików lub odchylenia od stanu bazowego | [Monitorowanie integralności plików (FIM) i porównywanie ze stanem bazowym](file-integrity-monitoring.md#baseline) |
| Odzyskany artefakt aplikacji lub formatu pliku | [Analiza specyficzna dla oprogramowania i typu pliku](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Tworzenie i montowanie obrazu


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Analiza złośliwego oprogramowania

To **nie musi być pierwszy krok po uzyskaniu obrazu**. Możesz jednak stosować te techniki analizy złośliwego oprogramowania niezależnie, jeśli masz plik, obraz systemu plików, obraz pamięci, plik PCAP... warto więc **zapamiętać te działania**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Analiza obrazu

jeśli otrzymasz **obraz kryminalistyczny** urządzenia, możesz zacząć **analizować partycje i użyty system plików** oraz **odzyskiwać** potencjalnie **interesujące pliki** (nawet usunięte). Dowiedz się, jak to zrobić:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

W zależności od używanego systemu operacyjnego, a nawet platformy, warto szukać różnych interesujących artefaktów:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Informacje o ścieżkach pozyskiwania danych z zablokowanego urządzenia z Androidem i tworzeniu obrazów pamięci znajdziesz w artykule [Analiza kryminalistyczna Androida](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Szczegółowa analiza określonych typów plików i oprogramowania

Jeśli masz bardzo **podejrzany** **plik**, to **w zależności od typu pliku i oprogramowania** , które go utworzyło, przydatnych może być kilka **sztuczek** .\
Przeczytaj poniższą stronę, aby poznać kilka interesujących sztuczek:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

W przypadku obrazu, pliku audio, dokumentu lub innego odzyskanego pliku, który może ukrywać dane, przed ekstrakcją właściwą dla danego formatu skorzystaj z [procedury wstępnej analizy steganograficznej](../../stego/workflow/README.md#quick-triage-checklist).

Chcę szczególnie wyróżnić stronę:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Analiza zrzutu pamięci


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Analiza pliku PCAP


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Techniki antykryminalistyczne**

Pamiętaj o możliwości zastosowania technik antykryminalistycznych:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Monitorowanie integralności plików i wzorce bazowe


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Źródła

{{#include ../../banners/hacktricks-training.md}}
