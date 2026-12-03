# <span class="translation-source-anchor" id="building-a-portable-hid-maxiprox-125-khz-mobile-cloner"></span>Budowa przenośnego klonera HID MaxiProx 125 kHz

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="goal"></span>Cel
Przekształć zasilany z sieci czytnik dalekiego zasięgu HID MaxiProx 5375 125 kHz w zasilany bateryjnie kloner identyfikatorów, gotowy do użycia w terenie i dyskretnie odczytujący karty zbliżeniowe podczas audytów bezpieczeństwa fizycznego.

Opisana tu przeróbka bazuje na serii badawczej TrustedSec „Let’s Clone a Cloner – Part 3: Putting It All Together” i uwzględnia kwestie mechaniczne, elektryczne oraz radiowe, dzięki czemu gotowe urządzenie można wrzucić do plecaka i od razu użyć na miejscu.<sup>[[1]](#references)</sup>

> [!warning]
> Praca z urządzeniami zasilanymi z sieci oraz akumulatorami litowo-jonowymi może być niebezpieczna. Sprawdź wszystkie połączenia **przed** włączeniem zasilania i pozostaw anteny, przewód koncentryczny oraz płaszczyzny masy dokładnie w takim układzie, jaki przewidziano w fabrycznej konstrukcji, aby uniknąć rozstrojenia czytnika.

## <span class="translation-source-anchor" id="bill-of-materials-bom"></span>Zestawienie materiałów (BOM)

* Czytnik HID MaxiProx 5375 (lub dowolny czytnik dalekiego zasięgu HID Prox® 12 V)
* ESP RFID Tool v2.2 (oparty na ESP32 sniffer/rejestrator Wiegand)
* Moduł wyzwalający USB-PD (Power Delivery), negocjujący 12 V przy ≥3 A
* Powerbank USB-C 100 W (wyjściowy profil PD 12 V)
* Przewód montażowy z izolacją silikonową 26 AWG – czerwony/biały
* Przełącznik dźwigienkowy SPST do montażu w panelu (wyłącznik sygnalizatora dźwiękowego)
* Osłona przełącznika NKK AT4072 / nasadka zabezpieczająca przed przypadkowym przełączeniem
* Lutownica, plecionka do rozlutowywania i odsysacz do cyny
* Narzędzia ręczne do ABS-u: piła włośnica, nóż uniwersalny, pilniki płaski i półokrągły
* Wiertła 1/16″ (1,5 mm) i 1/8″ (3 mm)
* Dwustronna taśma 3M VHB i opaski zaciskowe

## <span class="translation-source-anchor" id="1-power-sub-system"></span>1. Podsystem zasilania

1. Wylutuj i usuń fabryczną płytkę przetwornicy obniżającej napięcie, która dostarcza 5 V do płytki logiki.
2. Zamontuj moduł wyzwalający USB-PD obok ESP RFID Tool i poprowadź jego gniazdo USB-C na zewnątrz obudowy.
3. Moduł wyzwalający PD negocjuje z powerbankiem napięcie 12 V i podaje je bezpośrednio do MaxiProx (czytnik obsługuje standardowo napięcie 10–14 V). Dodatkowa linia 5 V z płytki ESP zasila akcesoria.
4. Powerbank 100 W umieść ciasno przy wewnętrznym wsporniku, tak aby **żadne** przewody zasilające nie przebiegały nad anteną ferrytową, co pozwoli zachować parametry radiowe.

## <span class="translation-source-anchor" id="2-beeper-kill-switch--silent-operation"></span>2. Wyłącznik sygnalizatora dźwiękowego – cicha praca

1. Znajdź dwa pola lutownicze głośnika na płytce logiki MaxiProx.
2. Oczyść *obie* podkładki plecionką, a następnie ponownie przylutuj tylko podkładkę **ujemną** .
3. Przylutuj przewody 26 AWG (biały = ujemny, czerwony = dodatni) do podkładek brzęczyka i poprowadź je przez nowo wycięty otwór do montowanego w panelu przełącznika SPST.
4. Gdy przełącznik jest otwarty, obwód brzęczyka jest przerwany, a czytnik działa całkowicie bezgłośnie — idealnie do potajemnego pozyskiwania danych z kart identyfikacyjnych.
5. Załóż na przełącznik dźwigniowy sprężynową osłonę bezpieczeństwa NKK AT4072. Ostrożnie powiększ otwór piłą włosową i pilnikiem, aż osłona zatrzaśnie się na korpusie przełącznika. Osłona zapobiega przypadkowemu uruchomieniu urządzenia w plecaku.

## <span class="translation-source-anchor" id="3-enclosure--mechanical-work"></span>3. Obudowa i prace mechaniczne

• Przy użyciu obcinaczek czołowych, a następnie noża i pilnika *usuń* wewnętrzne wybrzuszenie z ABS, aby duży akumulator USB-C leżał płasko na wsporniku.
• Wytnij w ściance obudowy dwa równoległe kanały na kabel USB-C; unieruchomi to akumulator i wyeliminuje jego przemieszczanie się oraz wibracje.
• Wytnij prostokątny otwór na przycisk **zasilania** akumulatora:
  1. Przyklej papierowy szablon w odpowiednim miejscu.
  2. Wywierć otwory pilotujące o średnicy 1/16″ we wszystkich czterech narożnikach.
  3. Powiększ je wiertłem 1/8″.
  4. Połącz otwory piłą włosową; wykończ krawędzie pilnikiem.  
  ✱  Obrotowego narzędzia Dremel *unikano* – szybkoobrotowe wiertło topi gruby ABS i pozostawia nieestetyczną krawędź.

## <span class="translation-source-anchor" id="4-final-assembly"></span>4. Montaż końcowy

1. Zamontuj ponownie płytkę logiczną MaxiProx i przylutuj przewód SMA do pola masy na płytce drukowanej czytnika.
2. Zamocuj ESP RFID Tool i wyzwalacz USB-PD za pomocą taśmy 3M VHB.
3. Uporządkuj całe okablowanie opaskami zaciskowymi, prowadząc przewody zasilające **z dala** od pętli anteny.
4. Dokręcaj śruby obudowy, aż akumulator zostanie lekko ściśnięty; tarcie wewnątrz zapobiegnie przesuwaniu się pakietu, gdy urządzenie odskakuje po każdym odczycie karty.

## <span class="translation-source-anchor" id="5-range--shielding-tests"></span>5. Testy zasięgu i ekranowania

* Przenośny kloner, testowany kartą **Pupa** 125 kHz, odczytywał karty niezawodnie z odległości **około 8 cm** w wolnej przestrzeni — tak samo jak przy zasilaniu sieciowym.<sup>[[1]](#references)</sup>
* Umieszczenie czytnika w cienkościennej metalowej kasetce (symulującej biurko w holu banku) zmniejszyło zasięg do ≤ 2 cm, potwierdzając, że masywne metalowe obudowy skutecznie ekranują fale radiowe.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="usage-workflow"></span>Procedura użycia

1. Naładuj akumulator USB-C, podłącz go i przestaw główny przełącznik zasilania.
2. (Opcjonalnie) Otwórz osłonę brzęczyka i włącz sygnał dźwiękowy podczas testów na stanowisku; przed potajemnym użyciem w terenie zamknij osłonę.
3. Przejdź obok posiadacza docelowej karty — MaxiProx zasili kartę, a ESP RFID Tool przechwyci strumień Wieganda.
4. Zrzuć przechwycone dane uwierzytelniające przez Wi-Fi lub USB-UART, a następnie odtwórz je lub sklonuj w razie potrzeby.

## <span class="translation-source-anchor" id="troubleshooting"></span>Rozwiązywanie problemów

| Objaw | Prawdopodobna przyczyna | Rozwiązanie |
|---------|--------------|------|
| Czytnik uruchamia się ponownie po przyłożeniu karty | Wyzwalacz PD wynegocjował 9 V zamiast 12 V | Sprawdź zworki wyzwalacza / wypróbuj mocniejszy kabel USB-C |
| Brak zasięgu odczytu | Akumulator lub przewody znajdują się *nad* anteną | Poprowadź przewody inaczej i zachowaj 2 cm odstępu wokół pętli ferrytowej |
| Brzęczyk nadal popiskuje | Przełącznik podłączono do przewodu dodatniego zamiast ujemnego | Przenieś wyłącznik, aby przerywał **ujemną** ścieżkę głośnika |

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Sklonujmy klonera — część 3 (TrustedSec)](https://trustedsec.com/blog/lets-clone-a-cloner-part-3-putting-it-all-together)

{{#include ../../banners/hacktricks-training.md}}