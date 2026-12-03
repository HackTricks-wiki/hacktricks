# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>Obejście bezpiecznego rozruchu MediaTek bl2_ext (wykonanie kodu EL3)

{{#include ../../banners/hacktricks-training.md}}

Ta strona opisuje praktyczne przełamanie bezpiecznego rozruchu na wielu platformach MediaTek, wykorzystujące lukę w weryfikacji występującą, gdy konfiguracja bootloadera urządzenia (seccfg) jest „odblokowana”. Luka umożliwia uruchomienie zmodyfikowanego bl2_ext na poziomie ARM EL3 w celu wyłączenia weryfikacji podpisów w dalszych etapach, przerwania łańcucha zaufania i załadowania dowolnych niepodpisanych komponentów TEE/GZ/LK/Kernel.<sup>[[1]](#references)</sup>

> Uwaga: modyfikacja na wczesnym etapie rozruchu może trwale uszkodzić urządzenie, jeśli przesunięcia są nieprawidłowe. Zawsze zachowuj pełne zrzuty i niezawodny sposób odzyskiwania.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Podatny przebieg rozruchu (MediaTek)

- Zwykła ścieżka: BootROM → Preloader → bl2_ext (EL3, weryfikowany) → TEE → GenieZone (GZ) → LK/AEE → jądro Linuksa (EL1)
- Podatna ścieżka: gdy seccfg jest ustawione na „odblokowane”, Preloader może pominąć weryfikację bl2_ext. Preloader nadal przekazuje sterowanie do bl2_ext na poziomie EL3, więc spreparowany bl2_ext może następnie załadować nieweryfikowane komponenty.

Kluczowa granica zaufania:
- bl2_ext działa na poziomie EL3 i odpowiada za weryfikację TEE, GenieZone, LK/AEE oraz jądra. Jeśli sam bl2_ext nie jest uwierzytelniony, ominięcie pozostałej części łańcucha jest trywialne.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Przyczyna źródłowa

Na podatnych urządzeniach Preloader nie wymusza uwierzytelniania partycji bl2_ext, gdy seccfg wskazuje stan „odblokowany”. Umożliwia to wgranie kontrolowanego przez atakującego bl2_ext, który działa na poziomie EL3.

W bl2_ext można zmodyfikować funkcję określającą zasady weryfikacji tak, aby bezwarunkowo zwracała informację, że weryfikacja nie jest wymagana (lub że zawsze kończy się powodzeniem), co zmusza łańcuch rozruchowy do akceptowania niepodpisanych obrazów TEE/GZ/LK/Kernel. Ponieważ ta modyfikacja działa na poziomie EL3, jest skuteczna nawet wtedy, gdy dalsze komponenty przeprowadzają własne kontrole.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Praktyczny łańcuch ataku

1. Pozyskaj partycje bootloadera (Preloader, bl2_ext, LK/AEE itd.) z pakietów OTA/firmware, odczytu przez EDL/DA lub zrzutu sprzętowego.
2. Zidentyfikuj procedurę weryfikacji bl2_ext i zmodyfikuj ją tak, by zawsze pomijała weryfikację lub ją akceptowała.
3. Wgraj zmodyfikowany bl2_ext za pomocą fastboot, DA lub podobnych kanałów serwisowych, które są nadal dostępne na odblokowanych urządzeniach.
4. Uruchom ponownie urządzenie; Preloader przekaże sterowanie do zmodyfikowanego bl2_ext na poziomie EL3, a ten załaduje niepodpisane obrazy dalszych komponentów (zmodyfikowane TEE/GZ/LK/Kernel) i wyłączy wymuszanie weryfikacji podpisów.<sup>[[1]](#references)</sup>

Jeśli urządzenie jest skonfigurowane jako zablokowane (seccfg locked), Preloader powinien weryfikować bl2_ext. W tej konfiguracji atak się nie powiedzie, chyba że inna luka pozwala załadować niepodpisany bl2_ext.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Analiza wstępna (logi rozruchu expdb)

- Zrzuć logi rozruchu/expdb z momentu ładowania bl2_ext. Jeśli `img_auth_required = 0`, a weryfikacja certyfikatu trwa około 0 ms, weryfikacja jest prawdopodobnie pomijana.<sup>[[1]](#references)</sup>

Przykładowy fragment logu:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Na niektórych urządzeniach weryfikacja bl2_ext jest pomijana nawet w stanie zablokowanym; tę samą lukę zaobserwowano w ścieżkach wtórnego bootloadera lk2. Jeśli Preloader po aktualizacji OTA rejestruje `img_auth_required = 1` dla bl2_ext, gdy urządzenie jest odblokowane, wymuszanie weryfikacji prawdopodobnie przywrócono.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Lokalizacje logiki weryfikacji

- Odpowiedni mechanizm sprawdzający znajduje się zazwyczaj w obrazie bl2_ext, w funkcjach o nazwach podobnych do `verify_img` lub `sec_img_auth`.
- Poprawiona wersja wymusza zwrócenie przez funkcję powodzenia albo całkowicie pomija wywołanie weryfikacji.<sup>[[1]](#references)</sup>

Przykładowe podejście do poprawki (koncepcyjne):
- Znajdź funkcję, która wywołuje `sec_img_auth` dla obrazów TEE, GZ, LK i jądra.
- Zastąp jej treść procedurą pośredniczącą, która natychmiast zwraca powodzenie, albo nadpisz skok warunkowy obsługujący błąd weryfikacji.

Upewnij się, że poprawka zachowuje konfigurację stosu/ramki i zwraca kod statusu oczekiwany przez funkcje wywołujące.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Przebieg PoC Fenrir (Nothing/CMF)

Fenrir to referencyjny zestaw narzędzi do poprawiania tego problemu (pełna obsługa Nothing Phone (2a); częściowa obsługa CMF Phone 1).<sup>[[1]](#references)</sup> W skrócie:
- Umieść obraz bootloadera urządzenia jako `bin/<device>.bin`.
- Zbuduj poprawiony obraz, który wyłącza zasady weryfikacji bl2_ext.
- Wgraj wynikowy ładunek (dostępne narzędzie pomocnicze fastboot).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Jeśli fastboot jest niedostępny, użyj innego kanału flashowania.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Uwagi dotyczące poprawek EL3

- bl2_ext działa w ARM EL3. Awaria na tym etapie może zablokować urządzenie do czasu ponownego wgrania oprogramowania przez EDL/DA lub punkty testowe.
- Użyj logowania/UART właściwego dla danej płyty, aby zweryfikować ścieżkę wykonania i zdiagnozować awarie.
- Zachowaj kopie zapasowe wszystkich modyfikowanych partycji i najpierw testuj na sprzęcie, którego utraty możesz sobie pozwolić.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Konsekwencje

- Wykonywanie kodu EL3 po Preloaderze i całkowite załamanie łańcucha zaufania na pozostałej ścieżce rozruchu.
- Możliwość uruchamiania niepodpisanych obrazów TEE/GZ/LK/jądra, z pominięciem zabezpieczeń bezpiecznego/zweryfikowanego rozruchu i umożliwieniem trwałego przejęcia kontroli.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Uwagi dotyczące urządzeń

- Potwierdzona obsługa: Nothing Phone (2a) (Pacman)
- Działa (niepełna obsługa): CMF Phone 1 (Tetris)
- Zaobserwowano: według doniesień Vivo X80 Pro nie weryfikował bl2_ext nawet przy zablokowanym urządzeniu<sup>[[1]](#references)</sup>
- NothingOS 4 stable (BP2A.250605.031.A3, listopad 2025) ponownie włączył weryfikację bl2_ext; fenrir `pacman-v2.0` przywraca obejście, łącząc wersję beta Preloadera z poprawionym LK<sup>[[3]](#references)</sup>
- Branżowe doniesienia wskazują na kolejnych dostawców opartych na lk2, którzy wprowadzają do obiegu tę samą lukę logiczną, więc można spodziewać się dalszych podobieństw w wydaniach MTK z lat 2024–2025.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Odczyt danych DA i manipulowanie seccfg w MTK za pomocą Penumbry

Penumbra to biblioteka Rust / CLI / TUI, która automatyzuje komunikację przez USB z preloaderem/bootromem MTK na potrzeby operacji w trybie DA. Mając fizyczny dostęp do podatnego telefonu (z obsługą rozszerzeń DA), można wykryć port USB MTK, załadować plik binarny Download Agent (DA) i wydawać uprzywilejowane polecenia, takie jak przełączanie blokady seccfg i odczytywanie partycji.<sup>[[5]](#references)</sup>

- **Konfiguracja środowiska/sterowników**: W systemie Linux zainstaluj `libudev`, dodaj użytkownika do grupy `dialout` i utwórz reguły udev lub uruchom program za pomocą `sudo`, jeśli węzeł urządzenia jest niedostępny. Obsługa systemu Windows jest zawodna; czasami działa dopiero po zastąpieniu sterownika MTK sterownikiem WinUSB za pomocą Zadig (zgodnie z instrukcjami projektu).
- **Przebieg pracy**: Odczytaj ładunek DA (np. `std::fs::read("../DA_penangf.bin")`), sprawdzaj dostępność portu MTK za pomocą `find_mtk_port()` i utwórz sesję, używając `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Po zakończeniu uzgadniania połączenia przez `init()` i zebraniu informacji o urządzeniu sprawdź zabezpieczenia w polach bitowych `dev_info.target_config()` (ustawiony bit 0 → włączone SBC). Przejdź do trybu DA i spróbuj użyć `set_seccfg_lock_state(LockFlag::Unlock)` — powodzenie jest możliwe tylko wtedy, gdy urządzenie obsługuje rozszerzenia. Partycje można zrzucić za pomocą `read_partition("lk_a", &mut progress_cb, &mut writer)` na potrzeby analizy offline lub wprowadzania poprawek.
- **Wpływ na bezpieczeństwo**: Pomyślne odblokowanie seccfg ponownie otwiera możliwość flashowania niepodpisanych obrazów rozruchowych, co umożliwia trwałe naruszenie bezpieczeństwa, takie jak opisane wyżej poprawianie EL3 za pomocą bl2_ext. Odczyt partycji dostarcza artefaktów oprogramowania układowego do inżynierii wstecznej i tworzenia zmodyfikowanych obrazów.

<details>
<summary>Sesja Rust DA + odblokowanie seccfg + zrzut partycji (Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Fenrir – obejście bezpiecznego rozruchu bl2_ext w MediaTek (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – opublikowano PoC exploita na podatność umożliwiającą wykonanie kodu w Nothing Phone](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Wydanie Fenrir pacman-v2.0 (pakiet obejścia zabezpieczeń NothingOS 4)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – PoC Fenrir łamie bezpieczny rozruch w Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – narzędzia MTK DA do flashowania/odczytu i obsługi seccfg](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
