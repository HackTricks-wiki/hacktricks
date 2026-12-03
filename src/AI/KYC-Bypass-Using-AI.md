# <span class="translation-source-anchor" id="kyc-bypass-using-ai"></span>Obejście KYC z użyciem AI

{{#include ../banners/hacktricks-training.md}}

Modele generatywne mogą służyć do **omijania procesów KYC, weryfikacji wieku i biometrycznego potwierdzania żywotności opartych na przeglądarce**. Słabym punktem często **nie** jest transport ani dostawca usługi weryfikacji żywotności w chmurze, lecz **granica zaufania kamery**: przeglądarka na komputerze zwykle ufa dowolnemu urządzeniu udostępnianemu jako kamera internetowa przez `getUserMedia()`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-attack-chain"></span>Praktyczny łańcuch ataku

1. **Wygeneruj materiały spełniające wymagania wyzwania** za pomocą modelu przekształcającego wideo na wideo, korzystając z aktora źródłowego i obrazu referencyjnego ofiary.<sup>[[1]](#references)</sup>
2. **Wstrzyknij sfałszowany strumień przed podpisaniem lub przesłaniem**, na przykład za pośrednictwem wirtualnej kamery Linuksa utworzonej przy użyciu `v4l2loopback` i zasilanej przez OBS lub FFmpeg.<sup>[[3]](#references)</sup>
3. Pozwól przeglądarce i SDK dostawcy (WebRTC, AWS itp.) **przechwycić, podpisać i przesłać klatki kontrolowane przez atakującego, tak jakby pochodziły z prawdziwej kamery internetowej**.<sup>[[2]](#references)</sup>

Ma to znaczenie podczas testów, ponieważ podpisane fragmenty WebSocket lub własny format ramek SDK mogą sprawić, że **manipulowanie na poziomie sieci** będzie niepraktyczne, podczas gdy **wstrzykiwanie na poziomie kamery** nadal zadziała.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="high-value-testing-angles"></span>Najważniejsze obszary testów

- **Akceptowanie wirtualnych kamer internetowych**: jeśli proces działa w przeglądarce na komputerze, sprawdź, czy OBS, `v4l2loopback` lub wirtualne kamery dostawców są akceptowane jako zwykłe urządzenia peryferyjne.<sup>[[1]](#references)</sup>
- **Przekierowanie API kamery na urządzeniach mobilnych**: natywne procesy mogą nadal być podatne na ataki, gdy instrumentacja w czasie działania, na przykład Frida, przechwytuje wywołania API kamery i zastępuje bufory z sensora klatkami z pliku MP4 lub wirtualnej kamery opartej na emulatorze. Wymaga to kontroli nad środowiskiem wykonawczym klienta i powinno być oceniane łącznie z sygnałami root/jailbreak oraz integralności aplikacji.<sup>[[1]](#references)</sup>
- **Osłabianie ograniczeń**: strony wymagające dokładnych wartości `deviceId`, `frameRate`, `width`, `height` lub `facingMode` można czasem obejść, modyfikując metodą monkeypatch `navigator.mediaDevices.getUserMedia` i zastępując ścisłe ograniczenia szerszymi zakresami.<sup>[[4]](#references)</sup>
- **Generowanie materiałów niskiej jakości i późniejsza obróbka**: sprawdź, czy niedrogie wygenerowane wideo można przeskalować lub interpolować jego klatki za pomocą FFmpeg na tyle, by spełnić wymagania dotyczące przechwytywania.<sup>[[1]](#references)</sup>
- **Przewidywalne aktywne wyzwania**: warto nagrywać i odtwarzać w ramach procesu generatywnego powtarzające się sekwencje ruchów głowy lub błysków światła.
- **Słabe wykrywanie odtworzeń**: proste zmiany sceny, takie jak przesunięcia kadru lub położenia, zmiany nakładek bądź niewielki ruch, mogą wystarczyć, jeśli logika ochrony przed odtworzeniem sprawdza jedynie powierzchowne podobieństwo klatek.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mobile-vs-desktop-trust-differences"></span>Różnice w poziomie zaufania: urządzenia mobilne a komputery

Natywne aplikacje mobilne mogą podnieść koszt ataku dzięki:<sup>[[1]](#references)</sup>

- **sygnałom pochodzenia lub atestacji wspieranym sprzętowo**, w tym dowodom opartym na Secure Element, o ile platforma i stos przechwytywania faktycznie je udostępniają;
- sygnałom **integralności środowiska wykonawczego** , takim jak **Play Integrity** lub **App Attest**;<sup>[[5]](#references)[[6]](#references)</sup>
- **korelacji ruchu** między obrazem wideo a telemetrią z akcelerometru lub żyroskopu.

Procesy internetowe na komputerach zwykle nie mają równoważnego łańcucha zaufania kamery, dlatego na ogół są najłatwiejszą drogą ataku.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-review-notes"></span>Uwagi do przeglądu zabezpieczeń

Podczas przeglądu integracji KYC lub weryfikacji żywotności sprawdź, czy:<sup>[[1]](#references)</sup>

- umożliwia **awaryjne użycie przeglądarki na komputerze** w procesie, który modelowano zagrożeniami wyłącznie dla rejestrowania obrazu na urządzeniu mobilnym;
- opiera się głównie na **algorytmicznym wykrywaniu żywotności** , bez skutecznego przekazywania podejrzanych sesji do weryfikacji przez człowieka;
- wykorzystuje **stałe lub przewidywalne wyzwania** , które można wcześniej nagrać i wykorzystać w procesie generowania;
- wykrywa **modyfikowanie `getUserMedia` za pomocą monkeypatchingu**, kamery wirtualne, niespójne dane telemetryczne dotyczące sprzętu przeglądarki lub brak poświadczenia urządzenia.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Synacktiv — KYC: obejście weryfikacji wieku za pomocą generatywnych modeli wideo](https://www.synacktiv.com/en/publications/kyc-bypass-age-verification-using-generative-video-models.html)
- [2] [Amazon Rekognition — weryfikacja żywotności twarzy](https://docs.aws.amazon.com/rekognition/latest/dg/face-liveness.html)
- [3] [v4l2loopback](https://github.com/v4l2loopback/v4l2loopback)
- [4] [MDN — MediaDevices.getUserMedia()](https://developer.mozilla.org/en-US/docs/Web/API/MediaDevices/getUserMedia)
- [5] [Deweloperzy Androida — interfejs API Play Integrity](https://developer.android.com/google/play/integrity)
- [6] [Apple dla deweloperów — App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)

{{#include ../banners/hacktricks-training.md}}
