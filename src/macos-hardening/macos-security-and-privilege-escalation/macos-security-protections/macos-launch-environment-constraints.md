# <span class="translation-source-anchor" id="macos-launchenvironment-constraints--trust-cache"></span>Ograniczenia uruchamiania i środowiska w macOS oraz pamięć zaufania

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

Ograniczenia uruchamiania w macOS wprowadzono w celu zwiększenia bezpieczeństwa poprzez **regulowanie sposobu, podmiotu i miejsca, z którego można uruchomić proces**. Wprowadzone w macOS Ventura, zapewniają strukturę, która przypisuje **każdy plik binarny systemu do odrębnych kategorii ograniczeń**, zdefiniowanych w **pamięci zaufania** — wykazie zawierającym pliki binarne systemu i odpowiadające im skróty​. Ograniczenia te obejmują każdy plik wykonywalny w systemie i określają zestaw **reguł** definiujących wymagania dotyczące **uruchomienia danego pliku binarnego**. Reguły obejmują ograniczenia własne, które musi spełniać plik binarny, ograniczenia procesu nadrzędnego, które musi spełniać jego proces nadrzędny, oraz ograniczenia odpowiedzialnego procesu, których muszą przestrzegać inne właściwe podmioty​.<sup>[[1]](#references)[[4]](#references)</sup>

Od systemu macOS Sonoma mechanizm obejmuje również aplikacje innych firm za pośrednictwem **ograniczeń środowiska**, umożliwiając deweloperom ochronę aplikacji przez określenie **zestawu kluczy i wartości dla ograniczeń środowiska.**<sup>[[5]](#references)</sup>

**Ograniczenia środowiska uruchomieniowego i bibliotek** definiuje się w słownikach ograniczeń, które można zapisać w **plikach list właściwości `launchd`** albo w **osobnych plikach list właściwości** używanych przy podpisywaniu kodu.<sup>[[5]](#references)</sup>

Istnieją 4 rodzaje ograniczeń:

- **Ograniczenia własne**: ograniczenia stosowane do **uruchomionego** pliku binarnego.
- **Proces nadrzędny**: ograniczenia stosowane do **procesu nadrzędnego danego procesu** (na przykład **`launchd`** uruchamiający usługę XPC)
- **Ograniczenia odpowiedzialnego procesu**: ograniczenia stosowane do **procesu wywołującego usługę** w komunikacji XPC
- **Ograniczenia ładowania bibliotek**: służą do selektywnego określania kodu, który może zostać załadowany

Gdy więc proces próbuje uruchomić inny proces — wywołując `execve(_:_:_:)` lub `posix_spawn(_:_:_:_:_:_:)` — system operacyjny sprawdza, czy plik **wykonywalny** **spełnia** **własne ograniczenie**. Sprawdza również, czy plik wykonywalny **procesu** **nadrzędnego** **spełnia** **ograniczenie procesu nadrzędnego** pliku wykonywalnego, a także czy plik wykonywalny **odpowiedzialnego** **procesu** **spełnia ograniczenie odpowiedzialnego procesu** pliku wykonywalnego. Jeśli którekolwiek z tych ograniczeń uruchamiania nie jest spełnione, system operacyjny nie uruchomi programu.

Jeśli podczas ładowania biblioteki dowolna część **ograniczenia biblioteki nie jest spełniona**, proces **nie załaduje** tej biblioteki.

## <span class="translation-source-anchor" id="lc-categories"></span>Kategorie LC

LC składa się z **faktów** i **operacji logicznych** (i, lub...), które łączą fakty.

[**Fakty, z których może korzystać LC, zostały udokumentowane**](https://developer.apple.com/documentation/security/defining_launch_environment_and_library_constraints). Na przykład:

- is-init-proc: wartość logiczna wskazująca, czy plik wykonywalny musi być procesem inicjalizacyjnym systemu operacyjnego (`launchd`).
- is-sip-protected: wartość logiczna wskazująca, czy plik wykonywalny musi być plikiem chronionym przez ochronę integralności systemu (SIP).
- `on-authorized-authapfs-volume:` wartość logiczna wskazująca, czy system operacyjny załadował plik wykonywalny z autoryzowanego, uwierzytelnionego woluminu APFS.
- `on-authorized-authapfs-volume`: Wartość logiczna wskazująca, czy system operacyjny załadował plik wykonywalny z autoryzowanego, uwierzytelnionego woluminu APFS.
  - Wolumin Cryptexes
- `on-system-volume:`Wartość logiczna wskazująca, czy system operacyjny załadował plik wykonywalny z aktualnie uruchomionego woluminu systemowego.
  - Wewnątrz /System...
- ...

Podczas podpisywania pliku binarnego Apple **przypisuje go do kategorii LC** w **pamięci podręcznej zaufania**.

- **Kategorie LC w iOS 16** zostały [**odtworzone i opisane tutaj**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056).<sup>[[6]](#references)</sup>
- Aktualne **kategorie LC (macOS 14** – Somona) zostały odtworzone, a ich [**opisy można znaleźć tutaj**](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53).<sup>[[7]](#references)</sup>

Na przykład kategoria 1 to:<sup>[[7]](#references)</sup>

```
Category 1:
        Self Constraint: (on-authorized-authapfs-volume || on-system-volume) && launch-type == 1 && validation-category == 1
        Parent Constraint: is-init-proc
```

- `(on-authorized-authapfs-volume || on-system-volume)`: Musi znajdować się na woluminie System lub Cryptexes.
- `launch-type == 1`: Musi być usługą systemową (plik plist w LaunchDaemons).
- `validation-category == 1`: Plik wykonywalny systemu operacyjnego.
- `is-init-proc`: Launchd

### <span class="translation-source-anchor" id="reversing-lc-categories"></span>Odtwarzanie kategorii LC

Więcej informacji [**na ten temat znajdziesz tutaj**](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints), ale w skrócie: są one zdefiniowane w **AMFI (AppleMobileFileIntegrity)**, więc musisz pobrać Kernel Development Kit, aby uzyskać **KEXT**. Symbole zaczynające się od **`kConstraintCategory`** są **interesujące** . Po ich wyodrębnieniu otrzymasz strumień zakodowany w formacie DER (ASN.1), który trzeba zdekodować za pomocą narzędzia [ASN.1 Decoder](https://holtstrom.com/michael/tools/asn1decoder.php) lub biblioteki python-asn1 i jej skryptu `dump.py`, [andrivet/python-asn1](https://github.com/andrivet/python-asn1/tree/master), który zwróci bardziej zrozumiały ciąg znaków.<sup>[[3]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="environment-constraints"></span>Ograniczenia środowiskowe

Są to skonfigurowane ograniczenia uruchamiania ustawiane w **aplikacjach innych firm**. Deweloper może wybrać **fakty** i **operatory logiczne, których użyje** w swojej aplikacji, aby ograniczyć dostęp do niej.

Ograniczenia środowiskowe aplikacji można wyliczyć za pomocą:

```bash
codesign -d -vvvv app.app
```

## <span class="translation-source-anchor" id="trust-caches"></span>Pamięci podręczne zaufania

W systemie **macOS** istnieje kilka pamięci podręcznych zaufania:

- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4`**
- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4`**
- **`/System/Library/Security/OSLaunchPolicyData`**

W systemie iOS wygląda na to, że znajduje się ona w **`/usr/standalone/firmware/FUD/StaticTrustCache.img4`**.

> [!WARNING]
> W systemie macOS działającym na urządzeniach z układami Apple Silicon AMFI odmówi załadowania podpisanego przez Apple pliku binarnego, jeśli nie znajduje się on w pamięci podręcznej zaufania.

### <span class="translation-source-anchor" id="enumerating-trust-caches"></span>Wyliczanie pamięci podręcznych zaufania

Poprzednie pliki pamięci podręcznej zaufania są w formacie **IMG4** i **IM4P**, przy czym IM4P jest sekcją ładunku formatu IMG4.

Możesz użyć [**pyimg4**](https://github.com/m1stadev/PyIMG4), aby wyodrębnić ładunek baz danych:

```bash
# Installation
python3 -m pip install pyimg4

# Extract payloads data
cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/BaseSystemTrustCache.img4 -p /tmp/BaseSystemTrustCache.im4p
pyimg4 im4p extract -i /tmp/BaseSystemTrustCache.im4p -o /tmp/BaseSystemTrustCache.data

cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/StaticTrustCache.img4 -p /tmp/StaticTrustCache.im4p
pyimg4 im4p extract -i /tmp/StaticTrustCache.im4p -o /tmp/StaticTrustCache.data

pyimg4 im4p extract -i /System/Library/Security/OSLaunchPolicyData -o /tmp/OSLaunchPolicyData.data
```

(Inną możliwością jest użycie narzędzia [**img4tool**](https://github.com/tihmstar/img4tool), które będzie działać nawet na M1, mimo że jest przestarzałe, a także na x86_64, jeśli zainstalujesz je we właściwych lokalizacjach).

Teraz możesz użyć narzędzia [**trustcache**](https://github.com/CRKatri/trustcache), aby uzyskać informacje w czytelnym formacie:

```bash
# Install
wget https://github.com/CRKatri/trustcache/releases/download/v2.0/trustcache_macos_arm64
sudo mv ./trustcache_macos_arm64 /usr/local/bin/trustcache
xattr -rc /usr/local/bin/trustcache
chmod +x /usr/local/bin/trustcache

# Run
trustcache info /tmp/OSLaunchPolicyData.data | head
trustcache info /tmp/StaticTrustCache.data | head
trustcache info /tmp/BaseSystemTrustCache.data | head

version = 2
uuid = 35EB5284-FD1E-4A5A-9EFB-4F79402BA6C0
entry count = 969
0065fc3204c9f0765049b82022e4aa5b44f3a9c8 [none] [2] [1]
00aab02b28f99a5da9b267910177c09a9bf488a2 [none] [2] [1]
0186a480beeee93050c6c4699520706729b63eff [none] [2] [2]
0191be4c08426793ff3658ee59138e70441fc98a [none] [2] [3]
01b57a71112235fc6241194058cea5c2c7be3eb1 [none] [2] [2]
01e6934cb8833314ea29640c3f633d740fc187f2 [none] [2] [2]
020bf8c388deaef2740d98223f3d2238b08bab56 [none] [2] [3]
```

Pamięć podręczna zaufania ma następującą strukturę, więc **kategoria LC znajduje się w 4. kolumnie**

```c
struct trust_cache_entry2 {
	uint8_t cdhash[CS_CDHASH_LEN];
	uint8_t hash_type;
	uint8_t flags;
	uint8_t constraintCategory;
	uint8_t reserved0;
} __attribute__((__packed__));
```

Następnie możesz użyć skryptu takiego jak [**ten**](https://gist.github.com/xpn/66dc3597acd48a4c31f5f77c3cc62f30), aby wyodrębnić dane.

Na podstawie tych danych możesz sprawdzić aplikacje, których **wartość ograniczeń uruchamiania wynosi `0`** — są to aplikacje, które nie podlegają ograniczeniom ([**sprawdź tutaj**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056), co oznacza każda z wartości).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="attack-mitigations"></span>Ograniczanie skutków ataków

Ograniczenia uruchamiania mogłyby zapobiec kilku starszym atakom, **uniemożliwiając uruchomienie procesu w nieoczekiwanych warunkach:** na przykład z nieoczekiwanych lokalizacji lub przez nieoczekiwany proces nadrzędny (jeśli powinien go uruchamiać wyłącznie launchd).

Ponadto ograniczenia uruchamiania **ograniczają również ataki polegające na obniżeniu wersji.**

Nie zapobiegają jednak **typowym nadużyciom XPC** , wstrzykiwaniu kodu do **Electron** ani **wstrzykiwaniu dylib** bez weryfikacji bibliotek (chyba że znane są identyfikatory zespołów, których biblioteki mogą być ładowane).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="xpc-daemon-protection"></span>Ochrona demonów XPC

W wydaniu Sonoma warto zwrócić uwagę na **konfigurację odpowiedzialności** usługi XPC demona. Usługa XPC odpowiada sama za siebie, w przeciwieństwie do sytuacji, w której odpowiedzialność spoczywa na łączącym się kliencie. Opisano to w zgłoszeniu opinii FB13206884. Taka konfiguracja może wydawać się wadliwa, ponieważ umożliwia określone interakcje z usługą XPC:

- **Uruchamianie usługi XPC**: Jeśli uznamy to za błąd, ta konfiguracja nie pozwala na uruchomienie usługi XPC za pomocą kodu atakującego.
- **Łączenie się z aktywną usługą**: Jeśli usługa XPC już działa (być może została aktywowana przez pierwotną aplikację), nic nie stoi na przeszkodzie, by się z nią połączyć.

Chociaż wprowadzenie ograniczeń dla usługi XPC mogłoby być korzystne, **zawężając okno potencjalnych ataków**, nie rozwiązuje to głównego problemu. Zapewnienie bezpieczeństwa usługi XPC wymaga przede wszystkim **skutecznej weryfikacji łączącego się klienta**. To jedyny sposób na zwiększenie bezpieczeństwa tej usługi. Warto też zauważyć, że wspomniana konfiguracja odpowiedzialności działa obecnie, co może być niezgodne z zamierzonym projektem.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="electron-protection"></span>Ochrona Electron

Nawet jeśli wymagane jest, aby aplikacja była **otwierana przez LaunchService** (zgodnie z ograniczeniami procesów nadrzędnych), można to zrobić za pomocą **`open`** (które może ustawiać zmienne środowiskowe) albo interfejsu API **Launch Services** (w którym można określić zmienne środowiskowe).<sup>[[3]](#references)</sup>

Ogólne informacje o mechanizmie MACF stojącym za atrybutami uruchamiania specyficznymi dla zasad znajdziesz w artykule [Atrybuty uruchamiania specyficzne dla zasad MACF](macos-macf-mandatory-access-control-framework.md#policy-specific-spawn-attributes-as-a-macf-input).

### <span class="translation-source-anchor" id="cve-2025-43253---overriding-the-built-in-constraints-at-spawn-time"></span>CVE-2025-43253 — nadpisywanie wbudowanych ograniczeń podczas uruchamiania

Ograniczenia uruchamiania (oficjalnie **lekkie wymagania dotyczące kodu**, *LWCR*) są egzekwowane przez **zasady MAC AMFI**. `posix_spawn` pozwala wywołującemu przekazać dowolny blok danych do zasad MAC za pośrednictwem **`posix_spawnattr_setmacpolicyinfo_np()`**, a AMFI akceptowało tą drogą dostarczony przez wywołującego słownik LWCR. Błąd polegał na tym, że **ograniczenia dostarczone przez atakującego zastępowały wbudowane ograniczenia binarne** , zamiast być sprawdzane dodatkowo:

- Utwórz minimalny (nawet pusty) słownik ograniczeń uruchamiania.
- Ustaw **kategorię ograniczenia na `127`** — wartość dozwoloną przez AMFI w atrybutach uruchamiania, ale **nieegzekwowaną** ; zamiast blokować wykonanie, system tylko rejestruje komunikat `Launch Constraint Violation (not enforcing)`.
- Przekaż go przez atrybuty uruchamiania, a proces zostanie uruchomiony w kontekście, na który nie pozwoliłyby jego rzeczywiste ograniczenia własne/nadrzędne.

Po poprawce weryfikowane są **zarówno** ograniczenia wbudowane, jak i dostarczone, więc dostarczony słownik nie może już osłabić wbudowanych ograniczeń.<sup>[[2]](#references)</sup>

> [!TIP]
> To ogólny schemat, którego warto szukać podczas audytu egzekwowania ograniczeń: API pozwalające niezaufanym danym wejściowym *dostarczyć* zasady jest warte uwagi, gdy silnik zasad traktuje dostarczoną wartość jako zamiennik, a nie dodatkowy wymóg.



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Objective by the Sea #OBTS v6.0, dzień 2 (transmisja na żywo)](https://youtu.be/f1HA5QhLQ7Y?t=24146)
- [2] [CVE-2025-43253: omijanie ograniczeń uruchamiania w systemie macOS (wts.dev)](https://wts.dev/posts/bypassing-launch-constraints/)
- [3] [Szczegółowe omówienie ograniczeń uruchamiania i środowiska — theevilbit](https://theevilbit.github.io/posts/launch_constraints_deep_dive/)
- [4] [Dlaczego aplikacja systemowa lub narzędzie wiersza poleceń nie chce się uruchomić? Ograniczenia uruchamiania i pamięci podręczne zaufania — The Eclectic Light Company](https://eclecticlight.co/2023/06/13/why-wont-a-system-app-or-command-tool-run-launch-constraints-and-trust-caches/)
- [5] [Chroń aplikację Maca za pomocą ograniczeń środowiska — WWDC23](https://developer.apple.com/videos/play/wwdc2023/10266/)
- [6] [Opis ograniczeń uruchamiania wprowadzonych w iOS 16 (gist Linusa Henze)](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)
- [7] [Ograniczenia uruchamiania w macOS Sonoma (14) (gist theevilbit)](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53)
- [8] [Nie tylko stare, dobre LaunchAgents — więcej na ten temat tutaj](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints)
{{#include ../../../banners/hacktricks-training.md}}
