# <span class="translation-source-anchor" id="sub-ghz-rf"></span>RF poniżej 1 GHz

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>Bramy garażowe

Piloty do bram garażowych korzystają z kilku pasm poniżej 1 GHz, zależnych od regionu i produktu. Spotyka się częstotliwości takie jak 300, 310, 315, 390 i 433,92 MHz, ale nie istnieje uniwersalne pasmo „300–190 MHz” dla bram garażowych. Przed nadawaniem sprawdź etykietę urządzenia docelowego, region regulacyjny i zaobserwowany sygnał.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>Drzwi samochodowe

Wiele pilotów samochodowych używa częstotliwości **315 MHz lub 433,92 MHz**, a wybór zależy od przepisów regionalnych i konstrukcji pojazdu. Sama częstotliwość nie sprawia, że sygnał 433 MHz ma większy zasięg niż 315 MHz: znaczenie mają również moc nadawcza, sprawność anteny, modulacja, czułość odbiornika, propagacja i lokalne przepisy. W Europie powszechnie stosuje się 433,92 MHz, natomiast w Ameryce Północnej i Japonii często używa się 315 MHz.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**Atak siłowy**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

W zademonstrowanym systemie ze stałym kodem wysłanie każdego kodu raz zamiast pięć razy skraca szacowany czas do sześciu minut:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

Usunięcie 2-milisekundowej przerwy między sygnałami skraca czas tej demonstracji do około trzech minut.

Zastosowanie ciągu de Bruijna, który nakłada na siebie kandydackie ciągi bitów, skraca zademonstrowany atak do około ośmiu sekund, jeśli odbiornik akceptuje ciągły sygnał bez wymaganego preambuły ani resetowania ramki.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame realizuje ten atak przeciwko zgodnym systemom ze stałym kodem.<sup>[[5]](#references)</sup>

Wymóg **preambuły pozwala uniknąć optymalizacji z użyciem ciągu de Bruijna** , a **kody zmienne uniemożliwiają ten atak** (zakładając, że kod jest wystarczająco długi, aby nie dało się go złamać metodą siłową).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>Atak na pasmo poniżej 1 GHz

Aby zaatakować te sygnały za pomocą Flipper Zero, sprawdź:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>Ochrona za pomocą kodów zmiennych

Automatyczne mechanizmy otwierania bram garażowych zazwyczaj używają pilota bezprzewodowego do otwierania i zamykania bramy. Pilot **wysyła sygnał o częstotliwości radiowej (RF)** do mechanizmu otwierania bramy garażowej, który uruchamia silnik otwierający lub zamykający bramę.

Ktoś może użyć urządzenia znanego jako przechwytywacz kodów, aby przechwycić sygnał RF i nagrać go do późniejszego wykorzystania. Nazywa się to **atakiem typu replay**. Aby zapobiec tego rodzaju atakom, wiele nowoczesnych mechanizmów otwierania bram garażowych korzysta z bezpieczniejszej metody szyfrowania, znanej jako system **kodu zmiennego** .

**Sygnał RF jest zazwyczaj przesyłany z użyciem kodu zmiennego**, co oznacza, że kod zmienia się przy każdym użyciu. Sprawia to, że **trudno** komuś **przechwycić** sygnał i **wykorzystać** go, aby uzyskać **nieuprawniony** dostęp do garażu.

W systemie kodu zmiennego pilot i mechanizm otwierania bramy garażowej korzystają ze **wspólnego algorytmu** , który za każdym użyciem pilota **generuje nowy kod** . Mechanizm otwierania bramy garażowej reaguje tylko na **prawidłowy kod**, co znacznie utrudnia uzyskanie nieuprawnionego dostępu do garażu przez samo przechwycenie kodu.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**Atak z brakującym sygnałem**

Zasadniczo nasłuchujesz sygnału z przycisku i **przechwytujesz go, gdy pilot znajduje się poza zasięgiem** urządzenia (na przykład samochodu lub garażu). Następnie podchodzisz do urządzenia i **używasz przechwyconego kodu, aby je otworzyć**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>Atak polegający na całkowitym zagłuszaniu sygnału

> [!CAUTION]
> Celowe zakłócanie sygnałów radiowych jest nielegalne w wielu jurysdykcjach i może zakłócać działanie systemów związanych z bezpieczeństwem. Testy zagłuszania przeprowadzaj wyłącznie w ekranowanym, autoryzowanym laboratorium oraz zgodnie z obowiązującymi przepisami dotyczącymi łączności radiowej.<sup>[[6]](#references)</sup>

Atakujący może **zagłuszać sygnał w pobliżu pojazdu lub odbiornika** , uniemożliwiając odbiornikowi zdekodowanie kodu, osobno przechwycić zablokowaną transmisję, przerwać zagłuszanie, a następnie odtworzyć przechwycony kod.<sup>[[2]](#references)</sup>

W pewnym momencie ofiara użyje **kluczyków, aby zamknąć samochód**, ale atakujący zdąży **nagrać wystarczającą liczbę kodów „zamknij drzwi”** , które być może będzie można ponownie wysłać, aby otworzyć drzwi (może być potrzebna **zmiana częstotliwości** ponieważ niektóre samochody używają tych samych kodów do otwierania i zamykania, ale nasłuchują obu poleceń na różnych częstotliwościach).

> [!WARNING]
> **Zagłuszanie działa**, ale można je zauważyć: jeśli **osoba zamykająca samochód po prostu sprawdzi drzwi** , aby upewnić się, że są zamknięte, zauważy, że samochód jest odblokowany. Ponadto, jeśli ofiara wiedziałaby o takich atakach, mogłaby zwrócić uwagę, że drzwi nie wydały dźwięku **zamka** albo że **światła** samochodu nie mignęły po naciśnięciu przycisku „zamknij”.

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**Atak polegający na przechwytywaniu kodu (tzw. RollJam)**

To bardziej **skryta technika zagłuszania**. Atakujący zagłusza sygnał, więc gdy ofiara próbuje zamknąć drzwi, polecenie nie zadziała, ale atakujący **nagrywa ten kod**. Następnie ofiara **ponownie próbuje zamknąć samochód** , naciskając przycisk, a samochód **zapisuje ten drugi kod**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
Zaraz potem **atakujący może wysłać pierwszy kod** , a **samochód się zamknie** (ofiara pomyśli, że zamknęło go drugie naciśnięcie). Następnie atakujący będzie mógł **wysłać drugi skradziony kod, aby otworzyć** samochód (zakładając, że kod **„zamknij samochód” może posłużyć również do jego otwarcia**). Może być potrzebna zmiana częstotliwości (ponieważ niektóre samochody używają tych samych kodów do otwierania i zamykania, ale nasłuchują obu poleceń na różnych częstotliwościach).

Jedna z implementacji RollJam wykorzystuje szerokość pasma odbiornika: zagłuszacz nadaje na częstotliwości dostatecznie bliskiej częstotliwości nośnej pilota, aby zmniejszyć czułość szerszego odbiornika pojazdu, podczas gdy węższy odbiornik atakującego pozostaje dostrojony do pilota i nadal może rejestrować jego sygnał. Dokładne przesunięcie i szerokość pasma zależą od docelowego sprzętu.<sup>[[2]](#references)</sup>

> [!WARNING]
> Inne implementacje opisane w specyfikacjach pokazują, że **kod zmienny stanowi część** całego wysyłanego kodu. Czyli wysyłany kod to **24-bitowy klucz** , w którym pierwsze **12 bitów stanowi kod zmienny**, kolejne **8 bitów to polecenie** (na przykład zamknięcie lub otwarcie), a ostatnie 4 bity to **suma kontrolna**. Pojazdy wykorzystujące ten typ rozwiązania są również podatne na atak: atakujący musi jedynie zastąpić fragment kodu zmiennego, aby móc **używać dowolnego kodu zmiennego na obu częstotliwościach**.

> [!CAUTION]
> Należy pamiętać, że jeśli ofiara wyśle trzeci kod, gdy atakujący wysyła pierwszy, pierwszy i drugi kod zostaną unieważnione.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>Atak polegający na zagłuszaniu i uruchomieniu alarmu

Podczas testów systemu zmiennego kodu zamontowanego w samochodzie jako wyposażenie dodatkowe **dwukrotne wysłanie tego samego kodu** natychmiast **uruchomiło alarm** i immobilizer, stwarzając wyjątkową możliwość przeprowadzenia **ataku typu odmowa usługi** . Co ironiczne, **wyłączenie alarmu** i immobilizera wymagało **naciśnięcia** przycisku **pilota**, co umożliwiało atakującemu **ciągłe przeprowadzanie ataku DoS**. Można też połączyć ten atak z **poprzednim, aby uzyskać więcej kodów** , ponieważ ofiara chciałaby jak najszybciej zakończyć atak.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Dokumentacja Flipper Zero — regionalne częstotliwości Sub-GHz](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [Omijanie systemów z kodem zmiennym — Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar — DEF CON 23: Prowadź tak, jakbyś zhakował samochód (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [Jak zhakować samochód — odtworzenie ataku RollJam z użyciem YARD Stick One / RTL-SDR](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [Kod źródłowy OpenSesame](https://github.com/samyk/opensesame)
- [6] [Komunikat o egzekwowaniu przepisów FCC — egzekwowanie zakazu używania zagłuszarek](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
