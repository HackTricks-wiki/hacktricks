# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blockchain i kryptowaluty

{{#include ../../banners/hacktricks-training.md}}

Ten rozdział omawia koncepcje blockchaina i bezpieczeństwo on-chain. W przypadku dostępnego z zewnątrz węzła Bitcoin zacznij od [enumeracji usług Bitcoin P2P](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md); w przypadku interfejsu przeglądarkowego, połączenia z portfelem lub backendu off-chain użyj [testów penetracyjnych DApp](../../pentesting-web/dapps-DecentralizedApplications.md). Informacje o operacjach związanych z prywatnością kryptowalut i ich ograniczeniach znajdziesz w [rozdziale poświęconym prywatności kryptowalut](../../privacy/cryptocurrency-privacy.md).

## <span class="translation-source-anchor" id="basic-concepts"></span>Podstawowe pojęcia

- **Inteligentne kontrakty** to programy uruchamiane na blockchainie po spełnieniu określonych warunków, które automatyzują realizację umów bez pośredników.
- **Aplikacje zdecentralizowane (dApps)** bazują na inteligentnych kontraktach i obejmują przyjazny dla użytkownika interfejs oraz przejrzysty, możliwy do audytu backend.
- **Tokeny i monety** różnią się tym, że monety pełnią funkcję cyfrowego pieniądza, a tokeny reprezentują wartość lub własność w określonym kontekście.
  - **Tokeny użytkowe** zapewniają dostęp do usług, a **tokeny papierów wartościowych** oznaczają własność aktywów.
- **DeFi** to zdecentralizowane finanse, oferujące usługi finansowe bez centralnych organów.
- **DEX** i **DAO** oznaczają odpowiednio zdecentralizowane platformy wymiany i zdecentralizowane autonomiczne organizacje.

Terminy dotyczące zleceń spot, kontraktów futures, dźwigni i opcji używane na rynkach kryptowalut znajdziesz w [terminologii inwestycyjnej](investment-terms.md). Informacje o nadużyciach związanych ze stopą finansowania w protokołach perpetual znajdziesz w [wykorzystywaniu stóp finansowania kontraktów perpetual](perpetual-funding-rate-exploitation.md).

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Mechanizmy konsensusu

Mechanizmy konsensusu zapewniają bezpieczną i uzgodnioną walidację transakcji w blockchainie:

- **Proof of Work (PoW)** opiera się na mocy obliczeniowej do weryfikacji transakcji.
- **Proof of Stake (PoS)** wymaga od walidatorów posiadania określonej liczby tokenów, ograniczając zużycie energii w porównaniu z PoW.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Podstawy Bitcoina

### <span class="translation-source-anchor" id="transactions"></span>Transakcje

Transakcje Bitcoin polegają na przesyłaniu środków między adresami. Są weryfikowane za pomocą podpisów cyfrowych, co gwarantuje, że transfer może zainicjować wyłącznie właściciel klucza prywatnego.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Kluczowe elementy:

- **Transakcje z wieloma podpisami** wymagają wielu podpisów, aby autoryzować transakcję.<sup>[[3]](#references)</sup>
- Transakcje składają się z **wejść** (źródła środków), **wyjść** (adresu docelowego), **opłat** (płaconych górnikom) oraz **skryptów** (reguł transakcji).

### Lightning Network

Ma na celu zwiększenie skalowalności Bitcoina poprzez umożliwienie wielu transakcji w ramach kanału i publikowanie w łańcuchu bloków wyłącznie jego końcowego stanu.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Obawy dotyczące prywatności w Bitcoinie

Ataki na prywatność, takie jak **założenie wspólnego właściciela wejść** i **wykrywanie adresu reszty UTXO**, wykorzystują wzorce transakcji. Strategie takie jak **usługi mieszające** i **CoinJoin** zwiększają anonimowość, zaciemniając powiązania między transakcjami użytkowników.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Anonimowe nabywanie bitcoinów

Metody obejmują transakcje gotówkowe, kopanie oraz korzystanie z usług mieszających. **CoinJoin** łączy wiele transakcji, utrudniając ich śledzenie, natomiast **PayJoin** maskuje transakcje CoinJoin jako zwykłe transakcje, zapewniając większą prywatność.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Podsumowanie ataków na prywatność w Bitcoinie

W świecie Bitcoina prywatność transakcji i anonimowość użytkowników często budzą obawy. Oto uproszczony przegląd kilku popularnych metod, za pomocą których atakujący mogą naruszyć prywatność w Bitcoinie.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Założenie wspólnego właściciela wejść**

Łączenie wejść pochodzących od różnych użytkowników w jednej transakcji jest na ogół rzadkie ze względu na związaną z tym złożoność. Dlatego **często zakłada się, że dwa adresy wejściowe w tej samej transakcji należą do tego samego właściciela**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**Wykrywanie adresu reszty UTXO**

UTXO, czyli **niewydane wyjście transakcji**, musi zostać w całości wydane w ramach transakcji. Jeśli na inny adres zostanie wysłana tylko jego część, reszta trafia na nowy adres reszty. Obserwatorzy mogą założyć, że ten nowy adres należy do nadawcy, co narusza jego prywatność.

### <span class="translation-source-anchor" id="example"></span>Przykład

Aby temu zapobiec, można skorzystać z usług mieszających lub używać wielu adresów, co utrudni ustalenie właściciela.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Ujawnianie danych w sieciach społecznościowych i na forach**

Użytkownicy czasami udostępniają swoje adresy Bitcoin w internecie, przez co **łatwo powiązać adres z jego właścicielem**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**Analiza grafu transakcji**

Transakcje można przedstawić w postaci grafów, które ujawniają potencjalne powiązania między użytkownikami na podstawie przepływu środków.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Heurystyka zbędnego wejścia (heurystyka optymalnej reszty)**

Ta heurystyka polega na analizowaniu transakcji z wieloma wejściami i wyjściami, aby odgadnąć, które wyjście stanowi resztę zwracaną nadawcy.

### <span class="translation-source-anchor" id="example-1"></span>Przykład

```bash
2 btc --> 4 btc
3 btc     1 btc
```

Jeśli dodanie większej liczby wejść sprawi, że wyjście reszty będzie większe niż każde pojedyncze wejście, może to zmylić tę heurystykę.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Wymuszone ponowne użycie adresu**

Atakujący mogą wysyłać niewielkie kwoty na wcześniej używane adresy, licząc na to, że odbiorca połączy je z innymi wejściami w przyszłych transakcjach, łącząc w ten sposób te adresy.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Prawidłowe działanie portfela

Portfele powinny unikać używania monet otrzymanych na wcześniej używanych, pustych adresach, aby zapobiec temu wyciekowi prywatności.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Inne techniki analizy łańcucha bloków**

- **Dokładne kwoty płatności:** Transakcje bez reszty prawdopodobnie zachodzą między dwoma adresami należącymi do tego samego użytkownika.
- **Równe kwoty:** Okrągła kwota w transakcji sugeruje, że jest to płatność, a kwota nieokrągła prawdopodobnie stanowi resztę.
- **Odcisk palca portfela:** Różne portfele mają charakterystyczne wzorce tworzenia transakcji, co pozwala analitykom rozpoznać użyte oprogramowanie i potencjalnie adres reszty.
- **Korelacje kwot i czasu:** Ujawnienie czasu lub kwot transakcji może umożliwić ich śledzenie.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Analiza ruchu sieciowego**

Monitorując ruch sieciowy, atakujący mogą potencjalnie powiązać transakcje lub bloki z adresami IP, naruszając prywatność użytkowników. Dotyczy to zwłaszcza sytuacji, gdy dany podmiot obsługuje wiele węzłów Bitcoina, co zwiększa jego możliwości monitorowania transakcji.

## <span class="translation-source-anchor" id="more"></span>Więcej

Pełną listę ataków na prywatność i metod obrony znajdziesz na stronie [Prywatność Bitcoina w Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy).

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Anonimowe transakcje Bitcoinem

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Sposoby anonimowego zdobywania bitcoinów

- **Transakcje gotówkowe**: Zdobywanie bitcoinów za gotówkę.
- **Alternatywy dla gotówki**: Kupowanie kart podarunkowych i wymienianie ich online na bitcoiny.
- **Kopanie**: Najbardziej prywatnym sposobem zarabiania bitcoinów jest kopanie, zwłaszcza w pojedynkę, ponieważ pule wydobywcze mogą znać adres IP kopiącego. [Informacje o pulach wydobywczych](https://en.bitcoin.it/wiki/Pooled_mining)
- **Kradzież**: Teoretycznie kradzież bitcoinów mogłaby być innym sposobem ich anonimowego zdobycia, ale jest nielegalna i niezalecana.

## <span class="translation-source-anchor" id="mixing-services"></span>Usługi miksujące

Korzystając z usługi miksującej, użytkownik może **wysłać bitcoiny** i otrzymać w zamian **inne bitcoiny**, co utrudnia ustalenie tożsamości pierwotnego właściciela. Wymaga to jednak zaufania, że usługa nie będzie przechowywać logów i rzeczywiście zwróci bitcoiny. Alternatywą są kasyna Bitcoin.

## CoinJoin

**CoinJoin** łączy wiele transakcji różnych użytkowników w jedną, utrudniając dopasowanie wejść do wyjść. Mimo skuteczności tej metody nadal można potencjalnie prześledzić transakcje o unikatowych rozmiarach wejść i wyjść.

Przykłady transakcji, w których mogła zostać użyta metoda CoinJoin: `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` i `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`.

Więcej informacji znajdziesz na stronie [CoinJoin](https://coinjoin.io/en). Informacje o mikserze opartym na inteligentnym kontrakcie Ethereum, który oddziela wpłaty od późniejszych wypłat, znajdziesz na stronie [Tornado Cash](https://tornado.cash).

## PayJoin

Odmiana CoinJoin, **PayJoin** (lub P2EP), maskuje transakcję między dwiema stronami (np. klientem i sprzedawcą) jako zwykłą transakcję, bez charakterystycznych dla CoinJoin równych kwot wyjściowych. To sprawia, że wykrycie jest niezwykle trudne i może podważyć heurystykę wspólnego właściciela wejść, stosowaną przez podmioty monitorujące transakcje.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Transakcje takie jak powyższa mogą być transakcjami PayJoin, zwiększającymi prywatność, a jednocześnie nieodróżnialnymi od standardowych transakcji bitcoinowych.

**Wykorzystanie PayJoin może znacząco zakłócić tradycyjne metody nadzoru**, co czyni je obiecującym rozwiązaniem w dążeniu do zapewnienia prywatności transakcji.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Najlepsze praktyki zapewniania prywatności w kryptowalutach

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Metody synchronizacji portfela**

Aby zachować prywatność i bezpieczeństwo, kluczowa jest synchronizacja portfela z łańcuchem bloków. Wyróżniają się dwie metody:

- **Pełny węzeł**: Pobranie całego łańcucha bloków przez pełny węzeł zapewnia maksymalną prywatność. Wszystkie dotychczasowe transakcje są przechowywane lokalnie, co uniemożliwia przeciwnikom ustalenie, które transakcje lub adresy interesują użytkownika.
- **Filtrowanie bloków po stronie klienta**: Metoda ta polega na tworzeniu filtrów dla każdego bloku w łańcuchu bloków, dzięki czemu portfele mogą rozpoznawać istotne transakcje bez ujawniania konkretnych zainteresowań obserwatorom sieci. Lekkie portfele pobierają te filtry i pobierają pełne bloki tylko wtedy, gdy zostanie znalezione dopasowanie do adresów użytkownika.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Korzystanie z Tora w celu zachowania anonimowości**

Ponieważ Bitcoin działa w sieci peer-to-peer, zaleca się korzystanie z Tora, aby ukryć adres IP i zwiększyć prywatność podczas komunikacji z siecią.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Zapobieganie ponownemu używaniu adresów**

Aby chronić prywatność, należy używać nowego adresu dla każdej transakcji. Ponowne używanie adresów może naruszyć prywatność, łącząc transakcje z tym samym podmiotem. Nowoczesne portfele z założenia zniechęcają do ponownego używania adresów.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**Strategie ochrony prywatności transakcji**

- **Wiele transakcji**: Podzielenie płatności na kilka transakcji może zaciemnić jej kwotę i udaremnić ataki naruszające prywatność.
- **Unikanie reszty**: Wybieranie transakcji, które nie wymagają zwrotu reszty, zwiększa prywatność, zakłócając metody wykrywania reszty.
- **Wiele wyjść reszty**: Jeśli uniknięcie reszty nie jest możliwe, utworzenie wielu wyjść reszty może nadal poprawić prywatność.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero: Latarnia anonimowości**

Monero zaprojektowano z myślą o priorytetowym traktowaniu prywatności transakcji.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum: opłaty za gas i transakcje**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Zrozumienie pojęcia gas**

Gas określa ilość pracy obliczeniowej potrzebnej do wykonania operacji w sieci Ethereum. Jego cena jest wyrażana w **gwei**. Na przykład transakcja kosztująca 2 310 000 gwei (czyli 0,00231 ETH) obejmuje limit gasu i opłatę bazową, a także opłatę priorytetową zachęcającą walidatora do uwzględnienia jej w bloku. Użytkownicy mogą ustawić maksymalną opłatę, aby uniknąć przepłacania; nadwyżka zostanie zwrócona.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**Wykonywanie transakcji**

Transakcje w Ethereum obejmują nadawcę i odbiorcę, którymi mogą być adresy użytkowników lub inteligentnych kontraktów. Wymagają opłaty i muszą zostać uwzględnione w bloku. Do najważniejszych informacji w transakcji należą odbiorca, podpis nadawcy, wartość, opcjonalne dane, limit gazu i opłaty. Warto zauważyć, że adres nadawcy jest wyprowadzany z podpisu, więc nie trzeba go umieszczać w danych transakcji.<sup>[[4]](#references)</sup>

Te praktyki i mechanizmy stanowią podstawę dla każdego, kto chce korzystać z kryptowalut, stawiając na pierwszym miejscu prywatność i bezpieczeństwo.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Red teaming Web3 zorientowany na wartość

- Sporządź wykaz komponentów przechowujących wartość (podpisujących, wyroczni, mostów, automatyzacji), aby ustalić, kto może przesuwać środki i w jaki sposób.
- Przyporządkuj każdy komponent do odpowiednich taktyk MITRE AADAPT, aby ujawnić ścieżki eskalacji uprawnień.
- Przećwicz łańcuchy ataków z użyciem pożyczek błyskawicznych, wyroczni, danych uwierzytelniających i ataków międzyłańcuchowych, aby zweryfikować skutki i udokumentować warunki wstępne umożliwiające wykorzystanie podatności.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Kompromitacja procesu podpisywania w Web3

- Manipulacja łańcuchem dostaw interfejsów portfeli może zmieniać ładunki EIP-712 tuż przed podpisaniem, pozyskując prawidłowe podpisy do przejęć proxy opartych na delegatecall (np. nadpisania slotu 0 pola masterCopy w Safe).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Abstrakcja kont (ERC-4337)

- Typowe tryby awarii inteligentnych kont obejmują omijanie kontroli dostępu `EntryPoint`, niepodpisane pola gazu, walidację ze zmianą stanu, ponowne użycie ERC-1271 oraz wyczerpywanie środków przez revert po walidacji.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Bezpieczeństwo inteligentnych kontraktów

- Testowanie mutacyjne w celu wykrywania luk w zestawach testów:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>Integralność dowodów ZK / gościa zkVM

Gdy dowodzący używa **zkVM** lub obwodu dowodowego dostosowanego do konkretnej aplikacji, aby poświadczyć twierdzenie, weryfikator dowiaduje się jedynie, że **program gościa wykonał się zgodnie z zapisem**. Jeśli gość zawiera **niebezpieczną deserializację**, **niezdefiniowane zachowanie** lub **brak ograniczeń semantycznych**, złośliwy dowodzący może wygenerować dowód, który przejdzie weryfikację, mimo że **publiczne metryki lub deklarowany niezmiennik są fałszywe**.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Niebezpieczna deserializacja wewnątrz gości dowodów

- Traktuj prywatne dane świadka i bajty obwodu jako **niezaufane dane wejściowe kontrolowane przez atakującego** , nawet jeśli są ukryte przez dowód.
- Unikaj ich deserializacji za pomocą niezabezpieczonych funkcji pomocniczych, takich jak `rkyv::access_unchecked`, chyba że bajty zostały wcześniej zweryfikowane inną metodą.
- Wartości dyskryminantów wariantów, wskaźniki względne, długości i indeksy wczytane z niezaufanych danych serializowanych należy zweryfikować, zanim wpłyną na przepływ sterowania lub dostęp do pamięci.

Praktyczny wzorzec audytu:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

Jeśli pole takie jak `op.kind` jest wariantem wyliczeniowym, a atakujący może wprowadzić **dyskryminant spoza dozwolonego zakresu**, każde dalsze użycie `match` na tej wartości budzi podejrzenia.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Obejście tabeli skoków / licznika UB

Jeśli Rust obniża duże wyrażenie `match` do **tabeli skoków**, nieprawidłowy dyskryminant enuma może spowodować **niezdefiniowany przepływ sterowania**. Niebezpieczny wzorzec wygląda tak:<sup>[[7]](#references)[[9]](#references)</sup>

1. Jedno wyrażenie `match` aktualizuje **liczniki/ograniczenia krytyczne z punktu widzenia bezpieczeństwa**.
2. Drugie wyrażenie `match` realizuje **rzeczywistą semantykę instrukcji**.
3. Dyskryminant spoza zakresu indeksuje pamięć poza pierwszą tabelą skoków i trafia do kodu powiązanego z drugą tabelą.

W rezultacie operacja nadal jest wykonywana, ale ścieżka zliczania zostaje pominięta. W zkVM może to umożliwić spreparowanie dowodów, które podają niemożliwe metryki, takie jak mniejsza liczba bramek, kosztownych operacji lub innych ograniczonych zasobów.

Lista kontrolna przeglądu:

- Szukaj enumów kontrolowanych przez atakującego, deserializowanych z danych świadka/prywatnych danych wejściowych.
- Sprawdź powtarzające się instrukcje `match` dotyczące tego samego pola opcode/rodzaju.
- Połączenie `unsafe` + deserializacji bez kontroli + dużego rozgałęzienia opcode traktuj jako kombinację wysokiego ryzyka.
- W razie potrzeby przeprowadź inżynierię wsteczną wygenerowanego pliku binarnego; układ tabeli skoków może mieć większe znaczenie niż kod źródłowy.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Brak ograniczeń semantycznych w odwracalnych/specjalizowanych interpreterach

Nie sprawdzaj wyłącznie bezpieczeństwa pamięci; sprawdź również **reguły semantyczne** , których egzekwowanie ma zapewniać dowód.

W przypadku odwracalnych/zbliżonych do kwantowych zestawów instrukcji upewnij się, że operandy, które muszą być różne, są rzeczywiście ograniczone tak, by były różne. Operacja podobna do Toffoliego/CCX zaimplementowana jako:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

staje się niebezpieczna, jeśli program gościa nie odrzuca:

```text
op.q_control1 == op.q_control2 == op.q_target
```

W takim przypadku przejście sprowadza się do:

```text
q = q ^ (q & q) = 0
```

Tworzy to **deterministyczną operację resetowania**, naruszając założenia odwracalności i umożliwiając tańsze obliczenia niezgodne z zamierzeniami. W systemach dowodowych, które poświadczają zużycie zasobów, atakujący mogą dzięki temu spełnić kontrole funkcjonalne, omijając jednocześnie model kosztów, którego egzekwowania oczekuje weryfikator.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Niedostatecznie ograniczone wskazówki proverów i arytmetyka modularna

Wartości wczytywane ze **stosu wskazówek/świadka są kontrolowane przez prover**, nawet jeśli opisano je jako wstępnie obliczone ilorazy, reszty, odwrotności lub podpowiedzi. Dowód potwierdza jedynie, że świadek spełnia zaimplementowane ograniczenia; nie potwierdza, że wykonano zamierzone obliczenie, jeśli w ograniczeniach brakuje sprawdzenia typu, zakresu lub postaci kanonicznej.<sup>[[13]](#references)</sup>

W przypadku funkcji pomocniczej do redukcji lub dzielenia euklidesowego sprawdź pełną zależność między liczbami całkowitymi, a nie tylko końcowe odejmowanie lub mnożenie. Każda część `q` i `r` musi być ograniczona do zadeklarowanej szerokości, rekonstrukcja `x = q * m + r` musi zachodzić w zamierzonej reprezentacji liczb całkowitych, a kanoniczne ograniczenie `0 <= r < m` musi być egzekwowane. Sprawdź wartość **przed** przekazaniem jej do instrukcji o węższym typie `u32`/`u64`; operacja na węższym typie nie dowodzi wstecznie, że pierwotny element ciała lub wartość wielosłowowa miały oczekiwany typ.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Błąd `mod_12289` w Miden ilustruje ten schemat exploita: iloraz sprawdzano jako 64-bitową wartość złożoną z dwóch słów, ale reszta dostarczona przez advice trafiała do `u32overflowing_sub` bez równoważnej walidacji. Złośliwy dowodzący mógł skoordynować nieprawidłowe wartości ilorazu i reszty tak, aby zaimplementowane ograniczenia odejmowania nadal były spełnione, a procedura zwracała niezgodną z matematyką resztę. Ponieważ ten wynik był wykorzystywany do weryfikacji Falcon, błąd w poprawności mógł zostać wykorzystany do sfałszowania podpisów autoryzacyjnych, a nie tylko do uzyskania błędnego wyniku arytmetycznego.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Audytowanie kryptograficznych maszyn wirtualnych z niejawnym stosem

Języki stosowe ukrywają operandy, dlatego najpierw należy przekształcić instrukcje do postaci IR, w której każda pobrana ze stosu i umieszczona na nim wartość jest wyrażeniem z informacją o pochodzeniu. Następnie można zastosować zachowawczy potok analizy, który:<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Buduje graf wywołań i wnioskuje o wpływie procedur na stos wejściowy i wyjściowy.
2. Wykonuje symbolicznie obsługiwane instrukcje i przekształca przepływ sterowania w wyrażenia SSA lub strukturalne.
3. Propaguje fakty abstrakcyjne, takie jak `Unknown`, `ProvenU32`, `Bool`, pochodzenie wartości i inicjalizacja lokalnych zmiennych, aż do osiągnięcia punktu stałego.
4. Wskazuje wartości pochodzące z danych wejściowych, które docierają do typowanej arytmetyki lub miejsc wymagających wartości niezerowej bez walidatora na **każdej** ścieżce wejściowej.
5. Porównuje zadeklarowane i wywnioskowane sygnatury oraz sprawdza, czy każde wyjście zachowuje wartości stosu należące do wywołującego.

Nieznaną sygnaturę lub nieobsługiwaną konstrukcję należy traktować jako **lukę w analizie**, a nie wynik potwierdzający bezpieczeństwo. Wywołania dynamiczne, pętle, które nie zachowują stanu stosu, oraz rozgałęzienia o różnym wpływie na stos mogą uniemożliwić poprawne śledzenie pozycji na stosie; bezpieczniejszy dekompilator odrzuca takie przypadki lub je oznacza, zamiast generować wiarygodnie wyglądający, lecz niepoprawny pseudokod.<sup>[[10]](#references)[[13]](#references)</sup>

W punktach połączenia przepływu sterowania należy zachować daną właściwość tylko wtedy, gdy obowiązuje ona dla każdego poprzednika (na przykład `ProvenU32 join Unknown = Unknown`). Należy też odróżnić zbieżność do punktu stałego od osiągnięcia limitu iteracji: tylko zbieżne, poprawne nadprzybliżenie może uzasadniać traktowanie braku diagnostyki jako dowodu, że wszystkie reprezentowane wykonania spełniają daną właściwość.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Ujawnianie ukrytych warunków wstępnych za pomocą zobowiązań dowodowych

W przypadku niewielkich zestawów instrukcji należy przekształcić procedury w wykonywalny formalny model maszyny wirtualnej i udowodnić zarówno wynik, jak i pełną transformację stosu. Twierdzenie powinno obejmować zakończenie działania, typowane dane wejściowe, oczekiwany prefiks wyniku oraz zachowanie nietkniętej części stosu wywołującego. Treść twierdzenia należy sprawdzać równie starannie jak dowód: jądro może zweryfikować dowód dla twierdzenia, które nieumyślnie osłabiono.<sup>[[12]](#references)[[13]](#references)</sup>

Nieoczekiwane założenia są cennymi ustaleniami. W audycie Miden dowód poprawności 64-bitowej rotacji w prawo wymagał `shift mod 32 != 0`, co ujawniło błąd brzegowy dla dużych danych wejściowych, gdy przesunięcie było wielokrotnością 32; inny dowód wykazał, że 256-bitowe `wrapping_mul` usuwało ze stosu wartości należące do wywołującego. Należy dodać wykryty przypadek brzegowy do testów, a następnie naprawić implementację lub świadomie zaostrzyć warunek wstępny interfejsu publicznego, zamiast po cichu akceptować dodatkowe założenie.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>Co testować w systemach ZK

- Testować fuzzingiem wszystkie parsery po stronie programu gościa, używając nieprawidłowo zakodowanych świadków i danych wejściowych prywatnych.
- Sprawdzać walidację zakresu wartości wyliczeniowych przed dyspozycją kodów operacji.
- Dodaj kontrole semantyczne aliasowania operandów i innych nieprawidłowych form instrukcji.
- Prześledź każde źródło advice/witness aż do każdego typowanego miejsca docelowego operacji arytmetycznej i wymagaj walidacji na każdej ścieżce.<sup>[[11]](#references)[[13]](#references)</sup>
- Testuj funkcje pomocnicze operacji arytmetycznych z niekanonicznymi limbami, resztami spoza zakresu i granicznymi wartościami liczby przesunięć.<sup>[[12]](#references)[[13]](#references)</sup>
- Przy każdym powrocie sprawdzaj wysokość stosu oraz zachowanie wartości znajdujących się poniżej zadeklarowanych argumentów procedury.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Porównuj zgłaszane/publiczne liczniki z niezależną implementacją referencyjną.
- Pamiętaj, że poprawny dowód może nadal dowodzić **niewłaściwego twierdzenia** , jeśli program gościnny zawiera błędy.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Autoryzacja zależna od stanu

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>Eksploity DeFi/AMM

Jeśli badasz praktyczne ataki na DEX-y i AMM-y (hooki Uniswap v4, nadużycia zaokrągleń/precyzji, swapy przekraczające progi dzięki pożyczkom flash), sprawdź:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

W przypadku ważonych pul wieloaktywowych, które buforują wirtualne salda i mogą zostać zatrute, gdy `supply == 0`, zapoznaj się z:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Dowód stawki – Wikipedia](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Wyjaśnienie klucza publicznego i prywatnego - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [Czym są transakcje z wieloma podpisami? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [Transakcje | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gas i opłaty | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Prywatność - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Złamaliśmy zero-knowledge proof Google'a dotyczący kwantowej kryptoanalizy](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Zabezpieczanie kryptowalut opartych na krzywych eliptycznych przed zagrożeniami kwantowymi: szacunki zasobów i środki zaradcze (załatana wersja)](https://arxiv.org/abs/2603.28846v2)
- [9] [Repozytorium proof of concept Trail of Bits](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [Architektura dekompilatora MASM](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [Silnik analizy statycznej MASM](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [Model MASM-to-Lean i dowody poprawności](https://github.com/trailofbits/masm-lean)
- [13] [Audytowanie w erze (wystarczająco dobrej) sztucznej inteligencji](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
