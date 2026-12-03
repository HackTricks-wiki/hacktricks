# <span class="translation-source-anchor" id="investment-terms"></span>Terminologia inwestycyjna

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="spot"></span>Rynek spot

Handel spot polega na wymianie aktywów z natychmiastową dostawą. Zlecenie z limitem określa ilość i cenę graniczną; jest realizowane tylko wtedy, gdy rynek może zapewnić tę cenę lub lepszą. Zlecenie rynkowe ma natomiast na celu szybką realizację po najlepszych dostępnych w danej chwili cenach i może wiązać się z poślizgiem cenowym.<sup>[[4]](#references)</sup>

Zlecenie stop-limit ma cenę aktywacji, po osiągnięciu której uruchamiane jest zlecenie z limitem. Pozwala ono ograniczyć cenę realizacji, ale nie gwarantuje realizacji, jeśli rynek przekroczy cenę graniczną.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>Kontrakty futures

Kontrakt futures to standardowa umowa kupna lub sprzedaży określonego towaru albo instrumentu finansowego w przyszłym terminie. Na przykład dwie strony mogą uzgodnić cenę 70 000 $ za jednego bitcoina, z rozliczeniem za sześć miesięcy.<sup>[[1]](#references)</sup>

Jeśli cena rozliczeniowa wyniesie 80 000 $, strona długa zyska, a krótka straci w odniesieniu do ceny kontraktowej wynoszącej 70 000 $. Jeśli wyniesie 60 000 $, sytuacja będzie odwrotna. Rzeczywiste kontrakty futures notowane na giełdach są rozliczane według wartości rynkowej i zwykle zamykane lub rolowane przed wygaśnięciem, więc jest to uproszczony przykład.<sup>[[2]](#references)</sup>

Producenci i konsumenci wykorzystują kontrakty futures do zabezpieczania się przed ryzykiem cenowym; inni uczestnicy używają ich, by szukać zysku lub zapewniać płynność.<sup>[[1]](#references)</sup>

- **Pozycja długa** zazwyczaj przynosi zysk, gdy cena kontraktu rośnie.
- **Pozycja krótka** zazwyczaj przynosi zysk, gdy cena kontraktu spada.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>Zabezpieczanie ryzyka za pomocą kontraktów futures

Jeśli zarządzający funduszem spodziewa się spadku wartości portfela, może zająć krótką pozycję w kontrakcie futures na indeks giełdowy, który jest z nim dostatecznie skorelowany. Zyski z krótkiej pozycji zabezpieczającej mogą zrównoważyć część strat portfela; ryzyko bazy oznacza, że kompensacja rzadko jest dokładna. Kontrakt futures na bitcoina zabezpiecza ekspozycję na bitcoina, a nie automatycznie portfel akcji.

Jeśli zabezpieczany rynek spada, krótka pozycja w kontraktach futures może przynosić zysk, podczas gdy wartość posiadanych aktywów maleje. Jeśli rynek rośnie, wartość aktywów może wzrosnąć, a pozycja zabezpieczająca przynieść stratę. Zabezpieczanie ogranicza wybrane ryzyko, ale nie gwarantuje zysku.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>Kontrakty futures bezterminowe

Kontrakty bezterminowe to instrumenty pochodne bez ustalonej daty wygaśnięcia. Giełdy kryptowalutowe często stosują okresowe płatności finansujące, aby utrzymać ich cenę blisko ceny aktywa bazowego na rynku spot; warunki różnią się w zależności od platformy.<sup>[[3]](#references)</sup>

Informacje o testach nadużyć związanych ze stopą finansowania w protokołach bezterminowych on-chain znajdziesz w artykule [Wykorzystywanie stopy finansowania kontraktów bezterminowych](perpetual-funding-rate-exploitation.md).

Zysk i strata zmieniają się wraz ze zmianą ceny referencyjnej. Zmiana ceny o 1% powoduje w przybliżeniu zmianę wartości nominalnej pozycji o 1% przed uwzględnieniem opłat i płatności finansujących, ale dźwignia może sprawić, że zmiana ta będzie znacznie większa w stosunku do wniesionego zabezpieczenia.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>Kontrakty futures z dźwignią

**Dźwignia** pozwala traderowi kontrolować pozycję o większej wartości nominalnej przy mniejszym depozycie zabezpieczającym. Straty nie zawsze ograniczają się do początkowego depozytu: likwidacja pozycji, luki cenowe, opłaty i zasady platformy mogą prowadzić do dodatkowych strat.<sup>[[3]](#references)</sup>

Na przykład depozyt zabezpieczający w wysokości 100 $ przy dźwigni 50x pozwala kontrolować pozycję o wartości 5 000 $. Pomijając opłaty, płatności finansujące i mechanizmy likwidacji, korzystna zmiana o 1% przynosi zysk w wysokości 50 $ (50% początkowego depozytu zabezpieczającego), a niekorzystna zmiana o 1% powoduje stratę 50 $. Niekorzystna zmiana o 2% odpowiada kwocie 100 $, choć platforma zazwyczaj zlikwiduje pozycję, zanim cały depozyt zabezpieczający zostanie wykorzystany.

Dźwignia powiększa zarówno zyski, jak i straty oraz sprawia, że likwidacja może nastąpić po stosunkowo niewielkiej niekorzystnej zmianie ceny.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>Różnice między kontraktami futures a opcjami

Kupujący opcję otrzymuje prawo, a nie obowiązek, do jej wykonania na warunkach określonych w kontrakcie. Wystawca opcji ma odpowiadający mu obowiązek, jeśli kupujący wykona opcję. Kupujący płaci wystawcy premię za to prawo.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **Obowiązek a prawo:**

* **Kontrakty futures:** Kupując lub sprzedając kontrakt futures, zawierasz **wiążącą umowę** kupna lub sprzedaży aktywa po określonej cenie w przyszłym terminie. Zarówno kupujący, jak i sprzedający są **zobowiązani** do realizacji kontraktu w dniu wygaśnięcia (chyba że zostanie on zamknięty wcześniej).
* **Opcje:** W przypadku opcji masz **prawo, ale nie obowiązek** kupna (w przypadku **opcji kupna**) lub sprzedaży (w przypadku **opcji sprzedaży**) aktywa po określonej cenie przed określoną datą wygaśnięcia lub w tym dniu. **Kupujący** może zdecydować o wykonaniu opcji, natomiast **sprzedający** jest zobowiązany do realizacji transakcji, jeśli kupujący zdecyduje się wykonać opcję.

### <span class="translation-source-anchor" id="2-risk"></span>2. **Ryzyko:**

* **Kontrakty futures:** Obie strony mogą ponieść znaczne straty. To, czy strata jest teoretycznie nieograniczona, zależy od pozycji i aktywa bazowego: pozycja krótka może wiązać się z nieograniczoną stratą teoretyczną, podczas gdy pozycja długa nie może przynieść straty przekraczającej wartość nominalną, jeśli wartość aktywa bazowego nie może spaść poniżej zera.
* **Opcje:** Kupujący, który nie wystawia innej opcji, ryzykuje zazwyczaj utratę zapłaconej premii. Wystawca niepokrytej opcji kupna może ponieść teoretycznie nieograniczoną stratę; inne strategie wystawiania opcji wiążą się z różnymi ograniczonymi lub nieograniczonymi profilami ryzyka.

### <span class="translation-source-anchor" id="3-cost"></span>3. **Koszt:**

* **Kontrakty futures:** Nie ma kosztu początkowego poza depozytem zabezpieczającym wymaganym do utrzymania pozycji, ponieważ zarówno kupujący, jak i sprzedający są zobowiązani do zawarcia transakcji.
* **Opcje:** Kupujący musi z góry zapłacić **premię opcyjną** za prawo do wykonania opcji. Premia ta stanowi zasadniczo koszt opcji.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **Potencjał zysku:**

* **Kontrakty futures:** Zysk lub strata zależą od różnicy między ceną rynkową w dniu wygaśnięcia a ceną uzgodnioną w kontrakcie.
* **Opcje:** Kupujący osiąga zysk, gdy zmiana ceny rynkowej jest korzystna i przekracza cenę wykonania o więcej niż zapłacona premia. Sprzedający osiąga zysk, zachowując premię, jeśli opcja nie zostanie wykonana.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [CFTC — Ekonomiczny cel rynków kontraktów futures](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC — Podstawy rynku kontraktów futures](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC — Poznaj ryzyko związane z handlem wirtualnymi walutami](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [Słownik CFTC — opcja, premia i wykonanie](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
