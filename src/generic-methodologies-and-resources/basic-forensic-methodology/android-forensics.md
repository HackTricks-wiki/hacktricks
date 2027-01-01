# <span class="translation-source-anchor" id="android-forensics"></span>Informatyka śledcza Androida

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>Zablokowane urządzenie

Preferuj metody pozyskiwania danych, które zachowują stan urządzenia, i dokumentuj każde działanie. Jeśli urządzenie jest zablokowane, dostępne opcje zależą od modelu, wersji Androida, poziomu poprawek oraz tego, czy przed zajęciem urządzenia skonfigurowano dostęp. NIST zaleca wybór metody odpowiedniej do urządzenia i uprawnień do przeprowadzenia badania.<sup>[[1]](#references)</sup>

- Sprawdź, czy włączono debugowanie USB i czy stacja robocza do pozyskiwania danych jest już autoryzowana. Dostęp ADB zwykle wymaga odblokowania urządzenia przez użytkownika i potwierdzenia klucza RSA stacji roboczej.<sup>[[3]](#references)</sup>
- Rozważ, czy dostęp biometryczny jest nadal możliwy zgodnie z obowiązującymi przepisami i procedurami.
- **Atak z użyciem śladów palców** może pomóc odtworzyć wzór odblokowujący na podstawie pozostałości na ekranie, jednak późniejsze dotknięcia i czyszczenie zmniejszają jego wiarygodność.<sup>[[2]](#references)</sup>
- Jeśli autoryzowane narzędzia obsługują dokładny model urządzenia i kompilację oprogramowania, mogą podjąć próbę odzyskania lub złamania metodą brute force kodu PIN, hasła albo wzoru. Weryfikacja poświadczeń wspomagana sprzętowo, opóźnienia między próbami i zasady usuwania danych sprawiają, że ta metoda zależy w dużej mierze od konkretnego urządzenia. Nie należy więc traktować techniki ani wyniku dotyczącego iPhone’a jako dowodu obsługi urządzenia z Androidem.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>Pozyskiwanie danych

Na starszych urządzeniach starsza funkcja [kopii zapasowej ADB](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup) może utworzyć plik `.backup`, który można rozpakować za pomocą Android Backup Extractor:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

Nie zakładaj, że w ten sposób zostaną zebrane dane każdej aplikacji. ADB oznacza to polecenie jako przestarzałe, a Android 12 wyklucza dane aplikacji przeznaczonych dla interfejsu API na poziomie 31 lub nowszym, chyba że aplikacja umożliwia debugowanie.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Dostęp przez roota lub fizyczny dostęp debugowania

Mając dostęp przez roota do działającego urządzenia, najpierw zinwentaryzuj partycje i punkty montowania; poniższe polecenia nie mają bezpośredniego zastosowania do pozyskiwania danych przez fizyczny interfejs JTAG. Właściwe urządzenie blokowe zależy od sprzętu, dlatego nie zakładaj, że zawsze jest to `mmcblk0`. Utwórz obraz wyłącznie ze zweryfikowanego źródła na oddzielnym nośniku:<sup>[[1]](#references)</sup>

Pozyskiwanie danych przez JTAG wykorzystuje natomiast sprzętowy interfejs testowy urządzenia oraz zgodny sprzęt do pozyskiwania danych, aby odczytać dostępną pamięć. Rozkład pinów, obsługa chipsetu, stan urządzenia oraz rozróżnienie między pamięcią ulotną i nieulotną zależą od konkretnego urządzenia; udokumentuj ścieżkę sprzętową i zastosuj zwalidowaną procedurę dla danego modelu.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

Na przykład, jeśli inwentaryzacja partycji potwierdza, że `/dev/block/mmcblk0` jest całym urządzeniem pamięci flash, a miejsce docelowe ma wystarczającą pojemność, pierwotne polecenie pozyskiwania danych ma postać:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

W tym przypadku `df /data` pomaga powiązać `/data` z zamontowanym systemem plików; nie należy traktować go jako dowodu, że `mmcblk0` jest właściwym źródłem obejmującym całe urządzenie ani że `4096` jest jedynym prawidłowym rozmiarem bloku dla `dd`.

Oblicz skrót wyniku i zapisz dokładne polecenie, identyfikatory urządzeń, godzinę oraz wszelkie zmiany wprowadzone podczas pozyskiwania danych.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>Pamięć

LiME może pozyskiwać obraz pamięci fizycznej z systemu Linux i niektórych urządzeń z Androidem, ale jego moduł jądra musi być zbudowany dla jądra docelowego i załadowany z odpowiednimi uprawnieniami. Podpisywanie modułów, blokada jądra i nowoczesne zabezpieczenia Androida mogą uniemożliwić jego załadowanie.<sup>[[5]](#references)</sup>

Przepływ pracy projektu dla Androida przesyła odpowiedni moduł za pomocą ADB, przekierowuje port TCP, ładuje moduł z powłoki roota i przechwytuje strumień na hoście badawczym:<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

LiME może zamiast tego zapisywać dane w pamięci urządzenia za pomocą `path=/sdcard/ram.lime`, ale zmienia to zawartość pamięci urządzenia i wymaga wystarczającej ilości wolnego miejsca. Odnotuj ten skutek uboczny i oblicz skrót pozyskanego obrazu.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

Informacje o analizie obrazów pamięci i punktach wejścia dotyczących zrzutów awaryjnych opisanych w książce znajdziesz w artykule [Analiza zrzutów pamięci](memory-dump-analysis/README.md#choose-by-evidence-or-task).

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [NIST SP 800-101 Rev. 1 — Wytyczne dotyczące informatyki śledczej urządzeń mobilnych](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 — Ataki Smudge na ekrany dotykowe smartfonów](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Android Developers — Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Android Developers — ograniczenie tworzenia kopii zapasowych ADB w Androidzie 12](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs — Linux Memory Extractor (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Ekstraktor kopii zapasowych Androida](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
