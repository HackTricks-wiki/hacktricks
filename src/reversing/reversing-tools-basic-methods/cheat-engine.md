# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) to przydatny program do znajdowania miejsc w pamięci działającej gry, w których zapisane są ważne wartości, oraz do ich zmieniania.\
Po pobraniu i uruchomieniu programu zostanie Ci **przedstawiony** **samouczek** pokazujący, jak korzystać z tego narzędzia. Jeśli chcesz nauczyć się korzystać z tego narzędzia, zdecydowanie zalecamy ukończenie samouczka.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>Czego szukasz?

![Cheat Engine — Czego szukasz?: Czego szukasz?](<../../images/image (762).png>)

To narzędzie jest bardzo przydatne do znajdowania **miejsca, w którym jakaś wartość** (zwykle liczba) **jest przechowywana w pamięci** programu.\
**Liczby są zwykle** przechowywane w postaci **4-bajtowej** , ale można je też znaleźć w formacie **double** lub **float** . Można również szukać czegoś **innego niż liczba**. Dlatego trzeba pamiętać, aby **wybrać** , czego chcesz **szukać**:

![Cheat Engine — Czego szukasz?: Liczby są zwykle przechowywane w postaci 4-bajtowej, ale można je też znaleźć w formacie double lub float. Można również szukać czegoś...](<../../images/image (324).png>)

Możesz też wskazać **różne** rodzaje **wyszukiwania**:

![Cheat Engine — Czego szukasz?: Możesz też wskazać różne rodzaje wyszukiwania](<../../images/image (311).png>)

Możesz również zaznaczyć pole, aby **zatrzymać grę podczas skanowania pamięci**:

![Cheat Engine — Czego szukasz?: Możesz również zaznaczyć pole, aby zatrzymać grę podczas skanowania pamięci](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Skróty klawiszowe

W sekcji _**Edit --> Settings --> Hotkeys**_ można ustawić różne **skróty klawiszowe** do różnych celów, na przykład do **zatrzymywania** **gry** (co jest bardzo przydatne, gdy w pewnym momencie chcesz przeskanować pamięć). Dostępne są też inne opcje:

![Czego szukasz? — Skróty klawiszowe: W sekcji Edit -- Settings -- Hotkeys można ustawić różne skróty klawiszowe do różnych celów, na przykład do zatrzymywania gry (co jest bardzo przydatne, gdy w pewnym momencie...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Modyfikowanie wartości

Gdy już **znajdziesz** **wartość** , której **szukasz** (więcej na ten temat w kolejnych krokach), możesz ją **zmodyfikować** , klikając ją dwukrotnie, a następnie dwukrotnie klikając jej wartość:

![Skróty klawiszowe — Modyfikowanie wartości: Gdy już znajdziesz wartość, której szukasz (więcej na ten temat w kolejnych krokach), możesz ją zmodyfikować, klikając ją dwukrotnie, a następnie dwukrotnie klikając...](<../../images/image (563).png>)

Na koniec **zaznacz pole wyboru** , aby zmiana została wprowadzona w pamięci:

![Skróty klawiszowe — Modyfikowanie wartości: Na koniec zaznacz pole wyboru, aby zmiana została wprowadzona w pamięci](<../../images/image (385).png>)

**Zmiana** w **pamięci** zostanie natychmiast **zastosowana** (pamiętaj, że dopóki gra ponownie nie użyje tej wartości, **nie zostanie ona zaktualizowana w grze**).

## <span class="translation-source-anchor" id="searching-the-value"></span>Wyszukiwanie wartości

Załóżmy więc, że istnieje ważna wartość (na przykład życie twojej postaci), którą chcesz zwiększyć, i szukasz jej w pamięci)

### <span class="translation-source-anchor" id="through-a-known-change"></span>Przy znanej zmianie

Załóżmy, że szukasz wartości 100. **wykonujesz skanowanie** w poszukiwaniu tej wartości i znajdujesz wiele trafień:

![Wyszukiwanie wartości — przy znanej zmianie: Załóżmy, że szukasz wartości 100. Wykonujesz skanowanie w poszukiwaniu tej wartości i znajdujesz wiele trafień](<../../images/image (108).png>)

Następnie robisz coś, co powoduje **zmianę wartości**, po czym **zatrzymujesz** grę i **wykonujesz** **kolejne skanowanie**:

![Wyszukiwanie wartości — przy znanej zmianie: Następnie robisz coś, co powoduje zmianę wartości, po czym zatrzymujesz grę i wykonujesz kolejne skanowanie](<../../images/image (684).png>)

Cheat Engine wyszuka **wartości** , które **zmieniły się ze 100 na nową wartość**. Gratulacje, **znalazłeś** **adres** szukanej wartości. Możesz ją teraz zmodyfikować.\
_Jeśli nadal masz kilka wartości, ponownie zmień tę wartość, a następnie wykonaj kolejne „skanowanie” („next scan”), aby odfiltrować adresy._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Nieznana wartość, znana zmiana

Jeśli wiesz, **jak zmienić wartość** (a nawet o ile), ale **nie znasz jej wartości** , możesz poszukać swojej liczby.

Zacznij więc od skanowania typu „**Nieznana wartość początkowa**”:

![Przy znanej zmianie — nieznana wartość, znana zmiana: Zacznij więc od skanowania typu „Nieznana wartość początkowa”](<../../images/image (890).png>)

Następnie zmień wartość, określ, **jak** **wartość** **się zmieniła** (w moim przypadku zmniejszyła się o 1) i wykonaj **kolejne skanowanie**:

![Przy znanej zmianie — nieznana wartość, znana zmiana: Następnie zmień wartość, określ, jak zmieniła się wartość (w moim przypadku zmniejszyła się o 1) i wykonaj kolejne skanowanie](<../../images/image (371).png>)

Zostaną wyświetlone **wszystkie wartości, które zmieniły się w wybrany sposób**:

![Przy znanej zmianie — nieznana wartość, znana zmiana: Zostaną wyświetlone wszystkie wartości, które zmieniły się w wybrany sposób](<../../images/image (569).png>)

Gdy znajdziesz swoją wartość, możesz ją zmodyfikować.

Pamiętaj, że istnieje **wiele możliwych zmian** i możesz powtarzać te **kroki dowolną liczbę razy** , aby odfiltrować wyniki:

![Przy znanej zmianie — nieznana wartość, znana zmiana: Pamiętaj, że istnieje wiele możliwych zmian i możesz powtarzać te kroki dowolną liczbę razy, aby odfiltrować wyniki](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Losowy adres pamięci — znajdowanie kodu

Do tej pory nauczyliśmy się znajdować adres przechowujący wartość, ale jest bardzo prawdopodobne, że **w kolejnych uruchomieniach gry ten adres będzie znajdował się w innym miejscu pamięci**. Dowiedzmy się więc, jak zawsze znajdować ten adres.

Korzystając z niektórych opisanych sztuczek, znajdź adres, pod którym uruchomiona gra przechowuje ważną wartość. Następnie (możesz zatrzymać grę) kliknij **prawym przyciskiem myszy** znaleziony **adres** i wybierz „**Sprawdź, co uzyskuje dostęp do tego adresu**” lub „**Sprawdź, co zapisuje pod tym adresem**”:

![Nieznana wartość, znana zmiana — losowy adres pamięci — znajdowanie kodu: Korzystając z niektórych opisanych sztuczek, znajdź adres, pod którym uruchomiona gra przechowuje ważną wartość. Następnie...](<../../images/image (1067).png>)

**Pierwsza opcja** pozwala sprawdzić, które **fragmenty** **kodu** **korzystają** z tego **adresu** (co przydaje się również do takich rzeczy jak **sprawdzenie, gdzie można zmodyfikować kod** gry).\
**Druga opcja** jest bardziej **szczegółowa** i w tym przypadku będzie bardziej pomocna, ponieważ chcemy wiedzieć, **skąd zapisywana jest ta wartość**.

Po wybraniu jednej z tych opcji **debugger** zostanie **podłączony** do programu i pojawi się nowe **puste okno** . Teraz **uruchom** **grę** i **zmień** tę **wartość** (bez ponownego uruchamiania gry). **Okno** powinno zostać **wypełnione** **adresami** , które **modyfikują** tę **wartość**:

![Nieznana wartość, znana zmiana — losowy adres pamięci — znajdowanie kodu: Po wybraniu jednej z tych opcji debugger zostanie podłączony do programu i pojawi się nowe puste okno...](<../../images/image (91).png>)

Gdy znajdziesz adres, który modyfikuje tę wartość, możesz **zmodyfikować kod według własnego uznania** (Cheat Engine pozwala błyskawicznie zastąpić go instrukcjami NOP):

![Nieznana wartość, znana zmiana — losowy adres pamięci — znajdowanie kodu: Gdy znajdziesz adres, który modyfikuje tę wartość, możesz zmodyfikować kod według własnego uznania (Cheat Engine...](<../../images/image (1057).png>)

Możesz więc zmodyfikować go tak, aby kod nie wpływał na twoją liczbę albo zawsze wpływał na nią w pozytywny sposób.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Losowy adres pamięci — znajdowanie wskaźnika

Wykonaj poprzednie kroki, aby znaleźć interesującą cię wartość. Następnie użyj opcji „**Znajdź instrukcje zapisujące pod tym adresem**”, aby sprawdzić, który adres zapisuje tę wartość, i kliknij go dwukrotnie, aby wyświetlić widok deasemblacji:

![Losowy adres pamięci — znajdowanie kodu — losowy adres pamięci — znajdowanie wskaźnika: Wykonaj poprzednie kroki, aby znaleźć interesującą cię wartość. Następnie użyj opcji „Znajdź instrukcje zapisujące...](<../../images/image (1039).png>)

Następnie wykonaj nowe skanowanie, **wyszukując wartość szesnastkową znajdującą się między „\[]”** (w tym przypadku wartość $edx):

![Losowy adres pamięci — znajdowanie kodu — losowy adres pamięci — znajdowanie wskaźnika: Następnie wykonaj nowe skanowanie, wyszukując wartość szesnastkową znajdującą się między „()” (w tym przypadku wartość $edx)](<../../images/image (994).png>)

(_Jeśli pojawi się ich kilka, zazwyczaj należy wybrać adres o najmniejszej wartości_)\
Teraz z**naleźliśmy wskaźnik, który będzie modyfikował interesującą nas wartość**.

Kliknij „**Dodaj adres ręcznie**”:

![Losowy adres pamięci — znajdowanie kodu — losowy adres pamięci — znajdowanie wskaźnika: Kliknij „Dodaj adres ręcznie”](<../../images/image (990).png>)

Teraz zaznacz pole wyboru „Pointer” i wpisz znaleziony adres w polu tekstowym (w tym przykładzie znaleziony adres z poprzedniego obrazu to „Tutorial-i386.exe”+2426B0):

![Losowy adres pamięci — znajdowanie kodu — losowy adres pamięci — znajdowanie wskaźnika: Teraz zaznacz pole wyboru „Pointer” i wpisz znaleziony adres w polu tekstowym (w tym przykładzie...](<../../images/image (392).png>)

(Zwróć uwagę, że pierwsze pole „Address” zostaje automatycznie wypełnione wprowadzonym adresem wskaźnika)

Kliknij OK, a zostanie utworzony nowy wskaźnik:

![Losowy adres pamięci — znajdowanie kodu — losowy adres pamięci — znajdowanie wskaźnika: Kliknij OK, a zostanie utworzony nowy wskaźnik](<../../images/image (308).png>)

Od tej pory za każdym razem, gdy zmienisz tę wartość, będziesz **modyfikować ważną wartość, nawet jeśli adres pamięci, pod którym się ona znajduje, będzie inny.**

### <span class="translation-source-anchor" id="code-injection"></span>Wstrzykiwanie kodu

Wstrzykiwanie kodu to technika polegająca na umieszczeniu fragmentu kodu w procesie docelowym, a następnie przekierowaniu wykonywania kodu tak, aby uruchamiał napisany przez Ciebie kod (na przykład przyznając Ci punkty zamiast je odejmować).

Wyobraź sobie, że udało Ci się znaleźć adres instrukcji odejmującej 1 punkt życia Twojej postaci:

![Losowy adres pamięci — znajdowanie wskaźnika — wstrzykiwanie kodu: Wyobraź sobie, że udało Ci się znaleźć adres instrukcji odejmującej 1 punkt życia Twojej postaci](<../../images/image (203).png>)

Kliknij „Pokaż dezasembler”, aby wyświetlić **zdezasemblowany kod**.\
Następnie naciśnij **CTRL+a** , aby otworzyć okno automatycznego asemblera, i wybierz _**Template --> Code Injection**_

![Losowy adres pamięci — znajdowanie wskaźnika — wstrzykiwanie kodu: Następnie naciśnij CTRL+a, aby otworzyć okno automatycznego asemblera, i wybierz Template -- Code Injection](<../../images/image (902).png>)

Wpisz **adres instrukcji, którą chcesz zmodyfikować** (zwykle jest wypełniony automatycznie):

![Losowy adres pamięci — znajdowanie wskaźnika — wstrzykiwanie kodu: Wpisz adres instrukcji, którą chcesz zmodyfikować (zwykle jest wypełniony automatycznie)](<../../images/image (744).png>)

Zostanie wygenerowany szablon:

![Losowy adres pamięci — znajdowanie wskaźnika — wstrzykiwanie kodu: Zostanie wygenerowany szablon](<../../images/image (944).png>)

Wstaw więc nowy kod asemblera w sekcji „**newmem**” i usuń oryginalny kod z sekcji „**originalcode**”, jeśli nie chcesz, aby został wykonany. W tym przykładzie wstrzyknięty kod doda 2 punkty zamiast odejmować 1:

![Losowy adres pamięci — znajdowanie wskaźnika — wstrzykiwanie kodu: Wstaw więc nowy kod asemblera w sekcji „ newmem ” i usuń oryginalny kod z sekcji „ originalcode ”, jeśli nie chcesz, aby został...](<../../images/image (521).png>)

**Kliknij „Execute” i wykonaj pozostałe kroki — kod powinien zostać wstrzyknięty do programu, zmieniając działanie funkcji!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Bezpieczne przy relokacji wstrzykiwanie kodu z sygnaturami AOB

Skrypt odwołujący się do `game.exe+123456` może przestać działać po zastosowaniu ASLR lub aktualizacji oprogramowania. Sygnatura **Array of Bytes (AOB)** znajduje instrukcję na podstawie otaczającego ją kodu maszynowego. Użyj `aobscanmodule`, aby ograniczyć wyszukiwanie do jednego modułu. Sygnatura powinna być wystarczająco długa, aby zwracała tylko jedno dopasowanie. Zastąp symbolami wieloznacznymi bajty relokacji, adresy i inne bajty, które mogą ulec zmianie. Nie zastępuj symbolami wieloznacznymi całej instrukcji, którą trzeba przywrócić.<sup>[[4]](#references)</sup>

W widoku pamięci zaznacz instrukcję i wybierz **Narzędzia → Automatyczny asembler → Szablon → Wstrzykiwanie AOB**. Wygenerowany blok `[DISABLE]` jest ważny. Musi przywracać każdy nadpisany bajt i zwalniać przydzieloną pamięć.<sup>[[4]](#references)</sup>

<details>
<summary>Minimalny szkielet wstrzykiwania AOB dla x64</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Przed włączeniem skryptu sprawdź następujące kwestie:

1. AOB zwraca **jeden** adres. Jeśli zwraca ich więcej, dodaj stabilne instrukcje po obu stronach.
2. Skok zastępuje całe instrukcje. Nigdy nie dziel instrukcji.
3. Przydzielony obszar pamięci musi być osiągalny przez wygenerowany skok. W x64 skok daleki może wymagać 14 bajtów.
4. Wstrzyknięty kod zachowuje rejestry, flagi i wyrównanie stosu wymagane przez oryginalną funkcję.
5. Blok wyłączający przywraca dokładnie oryginalne bajty. Przed zapisaniem tabeli kilkakrotnie przetestuj włączanie i wyłączanie.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Niezawodny sposób pracy ze wskaźnikami

Wskaźnik znaleziony podczas jednego uruchomienia jest tylko kandydatem. Twórz mapy wskaźników w kilku nowych uruchomieniach i ponownie skanuj wyniki względem każdej z nich. Uruchamiaj ponownie program docelowy między zrzutami, aby zmieniły się ASLR i przydziały sterty. Preferuj ścieżki, których bazą jest moduł lub inny stabilny symbol. Odrzucaj ścieżki działające tylko dla jednego zapisu stanu gry, poziomu lub instancji obiektu.

Filtr **wskaźnik musi kończyć się określonymi przesunięciami** oraz opcja odchylenia mogą zachować przydatne ścieżki, gdy pobliskie pole zmienia się między kompilacjami. W wydaniu 7.5 dodano także tę kontrolę odchylenia. To filtr, a nie dowód na stabilność łańcucha wskaźników.<sup>[[1]](#references)</sup>

Gdy struktura przemieszcza się zbyt często, by skanowanie wskaźników było skuteczne, podłącz hak do instrukcji, która uzyskuje do niej dostęp. Przechwyć bieżący wskaźnik obiektu z rejestru do przydzielonego symbolu. Jest to często bardziej niezawodne w przypadku list encji i obiektów zarządzanych.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Śledzenie kodu zamiast skanowania wartości

Użyj opcji **Znajdź, co zapisuje pod ten adres** , gdy wartość jest modyfikowana bezpośrednio. Użyj opcji **Znajdź, co odczytuje ten adres** , gdy potrzebujesz obiektu nadrzędnego lub gdy zapis odbywa się za pośrednictwem skopiowanych danych. Wykonaj w programie docelowym tylko jedną czynność. Następnie porównaj liczbę trafień i stan rejestrów.

**Ultimap 2** korzysta z Intel Processor Trace na obsługiwanych procesorach Intel. Rejestruje wykonany przepływ sterowania, powodując mniej przerw niż śledzenie każdej instrukcji krok po kroku. Odfiltruj kod wykonany podczas interesującej czynności i usuń kod, który był wykonywany także podczas rejestrowania bezczynności. Intel PT nie jest funkcją ukrywania się. Program docelowy nadal może wykryć śledzenie, zmiany czasu działania lub samo Cheat Engine.<sup>[[1]](#references)</sup>

Cheat Engine 7.5 dodał również interfejs Intel PT udostępniany przez system Windows. Starszy tryb Ultimap oparty na DBVM i tryb Intel PT mają różne wymagania sprzętowe i systemowe. Nie zakładaj, że procesor obsługujący DBVM obsługuje Intel PT.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Wybór debuggera i punktu przerwania

Wybierz najmniej inwazyjny debugger, który działa:

- **Debugger systemu Windows** jest prosty, ale generuje zwykłe zdarzenia debugowania. Mechanizmy ochrony przed debugowaniem mogą go wykryć.
- **Debugger VEH** obsługuje punkty przerwania za pomocą wektorowego procedury obsługi wyjątków. Omija niektóre podstawowe kontrole debuggera, ale nie jest niewidoczny.
- **Sprzętowe punkty przerwania** nie modyfikują bajtów instrukcji, ale architektury x86/x64 udostępniają tylko niewielką liczbę rejestrów debugowania.
- **Programowe punkty przerwania** zastępują bajt instrukcją `INT3`. Łatwo je wykryć i mogą kolidować z kontrolami integralności.
- **Debugger DBVM** przenosi część operacji poniżej systemu operacyjnego gościa. Ma znacznie wyższe uprawnienia i w razie błędnej konfiguracji może doprowadzić do awarii hosta.

Cheat Engine 7.5 może użyć jednobajtowego skoku opartego na procedurze obsługi wyjątków i `INT3`, gdy brakuje miejsca na zwykły skok względny. Traktuj go jak programowy punkt przerwania. Sprawdź przepływ obsługi wyjątków i nie zakładaj, że pozwala ominąć zabezpieczenia przed manipulacją.<sup>[[1]](#references)</sup>

DBVM to hipernadzorca, a nie uniwersalny przełącznik niewidzialności. Używaj go wyłącznie w jednorazowym środowisku testowym. Nie udostępniaj jego interfejsu sterującego niezaufanemu kodowi. Mechanizmy antycheat działające w jądrze oraz produkty ochrony punktów końcowych nadal mogą wykrywać sterownik, stan hipernadzorcy lub zmodyfikowaną pamięć.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Środowiska zarządzane i funkcje nowszych wersji 7.6/7.7

W przypadku celów Mono, IL2CPP, .NET i Java, jeśli to możliwe, wybieraj metadane środowiska uruchomieniowego zamiast ślepego skanowania. Otwórz **Mono → Aktywuj funkcje Mono** lub odpowiednie okno informacji o środowisku uruchomieniowym. Najpierw znajdź klasę, pole lub metodę. Następnie użyj dezasemblacji kodu natywnego, gdy metoda zarządzana zostanie skompilowana JIT.

Wprowadzona w linii 7.6 funkcja `AOBSCANEX` wyszukuje sygnatury wyłącznie w pamięci wykonywalnej. Dodano również interfejs debuggera `gdbserver`, inspekcję metadanych Java, szybsze wyliczanie elementów IL2CPP oraz opcję skanowania wskaźników pomijającą górny bajt wskaźnika wykorzystywany przez tagowanie pamięci ARM. W linii 7.7 dodano natywne kompilacje dla systemu Linux, `HOOK`/`UNHOOK`, `aobscanfunction`, lepsze wyszukiwanie ogólnych metod Mono, ulepszoną obsługę struktur PDB oraz podstawową analizę struktur silnika Unreal Engine.<sup>[[3]](#references)</sup>

Te dodatki umożliwiają przydatny przepływ pracy:

1. Znajdź zarządzaną metodę lub pole statyczne na podstawie metadanych.
2. Śledź lub dezasembluj kod natywny wygenerowany dla tej metody.
3. Użyj `AOBSCANEX` lub `aobscanfunction`, aby znaleźć stabilną sygnaturę wykonywalną.
4. Wygeneruj odwracalny hook. Zachowaj oryginalne instrukcje i sprawdź, czy ścieżka wyłączania działa poprawnie.
5. Ponownie sprawdzaj sygnaturę po każdej aktualizacji celu. Pomyślne dopasowanie nie gwarantuje, że otaczająca je logika nadal ma to samo znaczenie.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Cele zdalne z użyciem `ceserver`

`ceserver` udostępnia interfejsowi graficznemu Cheat Engine funkcje wyliczania procesów, dostępu do pamięci i debugowania. Oficjalne kompilacje obsługują systemy Linux i Android. Uruchom na celu wersję dla odpowiedniej architektury i połącz się przez kartę **Sieć** . W systemie Android przekierowanie domyślnego portu pozwala uniknąć udostępniania go w sieci:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

Mostek innej firmy `frida-ceserver` może udostępnić zgodny z Cheat Engine interfejs dla celów z systemem iOS. Nie jest to oficjalny `ceserver`, a obsługiwane przez niego operacje mogą się różnić.<sup>[[2]](#references)</sup>

Zakładaj, że protokół zapewnia dostęp na poziomie debuggera. Ogranicz nasłuchiwanie do interfejsu pętli zwrotnej albo umieść serwer za tunelem SSH/ADB. Nigdy nie udostępniaj portu TCP 52736 niezaufanej sieci. Zatrzymaj serwer po zakończeniu sesji.

## <span class="translation-source-anchor" id="operational-safety"></span>Bezpieczeństwo operacyjne

Podłączaj się wyłącznie do oprogramowania, które posiadasz lub które masz upoważnienie testować. Nie uruchamiaj Cheat Engine obok gry online ani produkcyjnego punktu końcowego. Zapis do pamięci, wstrzyknięty kod, sterowniki i DBVM mogą spowodować awarię celu lub jego uszkodzenie.<sup>[[3]](#references)</sup>

Pobieraj kompilacje z oficjalnej strony albo kompiluj opublikowany kod źródłowy. Produkty zabezpieczające często klasyfikują edytory pamięci, debugery i ich sterowniki jako narzędzia hakerskie. Nie wyłączaj globalnie ochrony hosta. Używaj dedykowanej maszyny wirtualnej lub hosta laboratoryjnego i zweryfikuj plik przed uruchomieniem.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Informacje o wydaniu Cheat Engine 7.5](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [Mostek frida-ceserver dla celów zdalnych](https://github.com/gmh5225/frida-ceserver)
- [3] [Oficjalne informacje o wydaniach Cheat Engine](https://www.cheatengine.org/)
- [4] [Wiki Cheat Engine: sygnatury AOB w Auto Assemblerze](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
