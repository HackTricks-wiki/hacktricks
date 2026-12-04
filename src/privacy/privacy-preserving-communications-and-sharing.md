# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Komunikacja i udostępnianie z zachowaniem prywatności

{{#include ../banners/hacktricks-training.md}}

Szyfrowanie end-to-end chroni treść. Nie ukrywa automatycznie konta, numeru telefonu, sieci kontaktów, adresu IP, tokenu push, podglądu powiadomienia, czasu, metadanych plików ani zachowania odbiorcy. Wybierz narzędzie w zależności od tego, jakie metadane usuwa i jakich obserwatorów wprowadza.

W przypadku wycieku metadanych specyficznych dla komunikatorów [czas dostarczenia potwierdzenia odbioru](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) pozwala wnioskować o aktywności klienta i lokalizacji w WhatsAppie, Signalu i Threemie, podczas gdy [wyczerpywanie pakietu prekey w WhatsAppie](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) to odrębny serwerowy wyrocznia uzupełniania, która nie wymaga dostarczonych wiadomości.

## <span class="translation-source-anchor" id="compare-communication-models"></span>Porównaj modele komunikacji

| Tool/model | Przydatna właściwość | Pozostali obserwatorzy i ograniczenia |
|---|---|---|
| Sygnał | Dojrzałe szyfrowanie E2EE; nazwy użytkownika umożliwiają nawiązanie kontaktu bez udostępniania numeru; nadawca zastrzeżony ogranicza metadane usługi | Do rejestracji wymagany jest numer telefonu; usługa, dostawca powiadomień push, kontakty i punkty końcowe zachowują część obserwacji |
| SimpleX | Brak globalnego identyfikatora użytkownika; osobne kolejki dla kontaktów; opcjonalny transport przez Tor | Czas i transport przekaźnika, usługa push, zaproszenia i punkty końcowe; nowszy/mniejszy ekosystem |
| Briar | Bezpośrednia synchronizacja; Tor, gdy urządzenie jest online; Bluetooth/Wi-Fi offline; brak centralnego magazynu wiadomości | Kontakty i punkty końcowe; lokalni obserwatorzy łączności radiowej; rozwiązanie ukierunkowane na Androida; obie strony muszą być dostępne albo korzystać ze skrzynki pocztowej |
| OnionShare | Bezpośrednie udostępnianie plików, odbieranie, czat i witryna za pośrednictwem tymczasowej usługi onion; brak dostawcy pamięci masowej | Komputer nadawcy pełni rolę usługi; osoba dysponująca linkiem uzyskuje dostęp; czas i punkty końcowe pozostają widoczne |
| zaszyfrowany plik `age` | Proste szyfrowanie kluczem odbiorcy, niezależne od transportu | Transport ujawnia nadawcę/odbiorcę/czas/rozmiar; nazwy plików, metadane archiwum i punkty końcowe pozostają widoczne |
| Zwykła poczta e-mail + TLS | Szyfrowanie kanału między serwerami | Obaj dostawcy poczty mogą zwykle odczytywać treść wiadomości i przechowywać metadane routingu oraz konta |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: prywatny kontakt bez ujawniania numeru

Nazwy użytkownika w Signal pozwalają rozpocząć czat bez ujawniania nowemu kontaktowi numeru telefonu użytkownika, ale do rejestracji nadal wymagany jest numer telefonu.<sup>[[1]](#references)</sup> Sealed Sender to dodatkowa ochrona metadanych, a nie zabezpieczenie przed wszelką korelacją adresów IP i czasu.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Przebieg działania

1. Zainstaluj Signal z oficjalnego sklepu z aplikacjami lub oficjalnego projektu i najpierw zaktualizuj system operacyjny.
2. Zarejestruj się przy użyciu numeru, którego możesz zgodnie z prawem używać. Nie korzystaj z wynajętych aktywacji SMS, numeru innej osoby ani konta u dostawcy uzyskanego na podstawie fałszywej tożsamości.
3. W **Ustawienia → Prywatność → Numer telefonu** określ, kto może widzieć numer i kto może znaleźć konto po numerze, stosownie do modelu zagrożeń.
4. Utwórz nazwę użytkownika, która umożliwi odnalezienie Cię nowym kontaktom. Udostępnij jej dokładny link lub kod QR przez już uwierzytelniony kanał; nazwy użytkownika mogą się zmieniać i nie są nazwą profilu.
5. Wyłącz przesyłanie kontaktów lub uprawnienia do nich, jeśli wygoda nie jest warta powiązania danych, i dodawaj kontakty ręcznie, jeśli platforma to umożliwia.
6. Otwórz szczegóły kontaktu i porównaj numer bezpieczeństwa lub kod QR za pośrednictwem drugiego kanału albo osobiście, zanim wyślesz poufne treści.
7. Sprawdź połączone urządzenia, blokadę rejestracji lub kod PIN, podgląd powiadomień, zabezpieczenia ekranu, przekazywanie połączeń, domyślne ustawienia znikających wiadomości oraz sposób działania kopii zapasowych.
8. Wyślij niepoufną wiadomość testową i wykonaj połączenie. Sprawdź ślady na ekranie blokady, komputerze, urządzeniach ubieralnych i w powiadomieniach z chmury po obu stronach.
9. Potraktuj zmianę numeru bezpieczeństwa lub nieoczekiwane połączone urządzenie jako powód do sprawdzenia, a nie alert, który należy automatycznie zignorować.

Nie łącz pseudonimowego zdjęcia profilowego, biogramu, członkostwa w grupach ani harmonogramu z kontekstem Signal, który pozwala ustalić Twoją tożsamość.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: połączenia przypisane do kontaktów, bez globalnego identyfikatora

SimpleX przekazuje wiadomości przez jednokierunkowe kolejki i nie przypisuje użytkownikom identyfikatora obejmującego całą sieć. Własna polityka aplikacji nadal opisuje sesje transportowe, tymczasowe dane serwera, kompromisy związane z powiadomieniami push oraz odpowiedzialność za urządzenia końcowe.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Przebieg działania

1. Pobierz aktualizowanego klienta z oficjalnego projektu lub sklepu i zweryfikuj wydawcę. Jeśli tożsamości nie powinny się mieszać, użyj dedykowanego profilu systemu operacyjnego lub aplikacji.
2. Utwórz **lokalny** profil z nazwą wyświetlaną i obrazem dopasowanymi do danego kontekstu. Usunięcie aplikacji bez kopii zapasowej może spowodować utratę profilu i połączeń.
3. Przy pierwszym uruchomieniu świadomie wybierz tryb powiadomień. Natychmiastowe powiadomienia push na urządzeniach mobilnych mogą ujawniać dodatkowe metadane infrastrukturze Apple lub Google.
4. Utwórz jednorazowy link zaproszenia dla jednego kontaktu. Przekaż go przez uwierzytelniony kanał; każda osoba, która uzyska aktywne zaproszenie, może spróbować z niego skorzystać.
5. Po nawiązaniu połączenia otwórz szczegóły kontaktu i porównaj kod bezpieczeństwa osobiście albo za pośrednictwem niezależnego, zweryfikowanego kanału.<sup>[[4]](#references)</sup>
6. Jeśli aplikacja to umożliwia, używaj osobnego profilu incognito dla każdej grupy zamiast ponownie wykorzystywać ten sam profil w niepowiązanych grupach.
7. Skonfiguruj obsługiwany przez klienta transport Tor, jeśli sieć lokalna lub serwer nie powinny widzieć bezpośredniego adresu IP. Po zmianie potwierdź połączenie; nie wymuszaj użycia nieobsługiwanego serwerowego proxy.
8. Sprawdź potwierdzenia dostarczenia, podglądy linków, połączenia, automatyczne pobieranie oraz eksport/kopię zapasową bazy danych. Każda z tych funkcji zmienia metadane lub zwiększa ekspozycję urządzenia końcowego.
9. Przetestuj odzyskiwanie na zapasowym, odizolowanym urządzeniu, nie uruchamiając zduplikowanego, aktywnego profilu; projekt ostrzega, że równoczesne kopie mogą zakłócać rozmowy.

Brak globalnego identyfikatora nie uniemożliwia kontaktowi rozpoznania użytkownika na podstawie treści, ponownego użycia profilu, dostarczenia zaproszenia, czasu lub sieci społecznościowej.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: bezpośrednie przesyłanie wiadomości odporne na zakłócenia

Briar synchronizuje dane bezpośrednio między urządzeniami — przez Tor, gdy jest dostęp do Internetu, oraz przez Bluetooth/Wi-Fi podczas lokalnych przerw w łączności. Oficjalny model zagrożeń zakłada jedynie ograniczony wrogi monitoring łączności radiowej krótkiego zasięgu, więc lokalna sieć bezprzewodowa nie jest niewidoczna.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Przebieg działania

1. Zainstaluj Briar z oficjalnego źródła dystrybucji i zweryfikuj pochodzenie pakietu. Używaj obsługiwanego urządzenia z Androidem z aktualnymi poprawkami bezpieczeństwa.
2. Utwórz konto lokalne z niepowtarzalnym pseudonimem i silnym hasłem. Nie ma możliwości zresetowania hasła — upewnij się, że możesz odzyskać dane potrzebne do odblokowania.
3. W miarę możliwości dodawaj kontakty osobiście, skanując nawzajem swoje kody QR. Pozwala to uwierzytelnić kontakt i uniknąć wysyłania linku kanałem, który można powiązać z użytkownikiem.
4. W ustawieniach łączności włącz tylko potrzebne metody: Tor/Internet, Wi-Fi i/lub Bluetooth. Wyłącz lokalne moduły łączności bezprzewodowej, gdy nie są potrzebne.
5. Aby umożliwić asynchroniczne dostarczanie wiadomości, rozważ użycie Briar Mailbox na dedykowanym, zasilanym urządzeniu; zinwentaryzuj je i chroń fizycznie jak serwer wiadomości.
6. Wyślij nieszkodliwą wiadomość testową, gdy Internet jest dostępny, a następnie przetestuj planowany sposób działania podczas przerwy w łączności, wyłączając Internet w miejscu, w którym masz na to zgodę.
7. Sprawdź kopie zapasowe Androida, podglądy powiadomień, zrzuty ekranu i eksportowane treści. Zaszyfrowane dane lokalne są narażone na dostęp, gdy urządzenie końcowe jest odblokowane lub przejęte.
8. Usuń utracone kontakty/urządzenia i wycofaj cały profil, jeśli doszło do naruszenia fizycznego bezpieczeństwa lub przejęcia hasła do konta.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: bezpośrednie, tymczasowe przesyłanie plików

OnionShare uruchamia usługę onion na komputerze nadawcy/odbiorcy; pliki nie są przesyłane do dostawcy usług przechowywania danych, a ruch jest szyfrowany od końca do końca w sieci Tor.<sup>[[6]](#references)</sup> Pełny adres URL onion jest poświadczeniem typu bearer i należy go chronić.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Udostępnianie plików za pomocą interfejsu graficznego

1. Zainstaluj OnionShare z oficjalnej, podpisanej dystrybucji, a po stronie odbiorcy — Tor Browser.
2. Umieść **oczyszczone kopie** plików w dedykowanym katalogu przejściowym. Nie wskazuj OnionShare osobistego katalogu domowego.
3. Otwórz **Udostępnij pliki**, dodaj tylko pliki z katalogu przejściowego, pozostaw włączone zabezpieczenie kluczem prywatnym/dostępem i włącz opcję **Zatrzymaj udostępnianie po wysłaniu plików** dla jednego odbiorcy.
4. Rozpocznij udostępnianie i wyślij pełny adres URL onion przez wcześniej uwierzytelniony kanał szyfrowany od końca do końca. Nie wklejaj go do wiadomości e-mail, systemów śledzenia zgłoszeń ani czatów publicznych.
5. Odbiorca otwiera adres URL w Tor Browser, potwierdza z nadawcą oczekiwane nazwy i rozmiary plików, a następnie je pobiera.
6. Obie strony porównują wcześniej uzgodniony lub dostarczony osobnym kanałem skrót SHA-256, aby sprawdzić integralność, jeśli plik stanowi granicę bezpieczeństwa.
7. Upewnij się, że OnionShare zatrzymał się po pobraniu; w przeciwnym razie zatrzymaj go ręcznie i zamknij aplikację.
8. Usuń przygotowaną kopię zgodnie z zasadami retencji i sprawdź ustawienia historii/logów OnionShare pod kątem niezamierzonego ujawnienia nazw plików.

### <span class="translation-source-anchor" id="cli-workflow"></span>Praca w CLI

Oficjalny interfejs CLI przyjmuje pliki jako argumenty pozycyjne i kończy działanie po domyślnym udostępnieniu jednego pliku. Na hoście z zainstalowanymi oficjalnym interfejsem CLI i Torem:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Przekaż uzyskany pełny adres URL bezpiecznym kanałem. Nie dodawaj `--public`, `--no-autostop-sharing`, szczegółowego logowania nazw plików ani trwałego przechowywania, chyba że model zagrożeń wyraźnie uzasadnia wynikające z tego ryzyko ujawnienia.<sup>[[7]](#references)</sup>

Traktuj otrzymane dokumenty jako niebezpieczne. Otwieraj je w jednorazowej maszynie wirtualnej lub rendererze w stylu Dangerzone, a nie na hoście powiązanym z Twoją tożsamością.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Zaszyfruj plik niezależnie za pomocą `age`

Szyfrowanie niezależne od sposobu przesyłania jest przydatne, gdy dostawca pamięci masowej lub poczty e-mail może mieć wgląd w plik. Nie ukrywa ono nadawcy, odbiorcy, rozmiaru, czasu ani nazwy pliku, chyba że zadbano o to osobno.

### <span class="translation-source-anchor" id="recipient-setup"></span>Konfiguracja odbiorcy

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Uwierzytelnij publiczny ciąg identyfikujący odbiorcę za pośrednictwem drugiego kanału. Następnie nadawca uruchamia:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

Odbiorca odszyfrowuje plik do nowej ścieżki:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

Oficjalny interfejs CLI ostrzega, że `-o` nadpisuje istniejący plik wyjściowy, dlatego użyj nowego katalogu i sprawdź sumę kontrolną/zawartość przed przeniesieniem pliku.<sup>[[8]](#references)</sup> Nigdy nie wysyłaj pliku tożsamości razem z zaszyfrowanym plikiem.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Powtarzalny proces oczyszczania plików

Usuwanie metadanych zależy od formatu. Zachowaj zaszyfrowany oryginał, jeśli ważne są autentyczność, analiza kryminalistyczna lub łańcuch dowodowy; pracuj na kopii.

### <span class="translation-source-anchor" id="jpeg-example"></span>Przykład dla JPEG

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Jest to zgodne z bezpieczniejszymi zaleceniami ExifTool dotyczącymi JPEG: bezmyślne usunięcie wszystkich znaczników może również usunąć informacje o kolorach.<sup>[[9]](#references)</sup> Następnie obejrzyj obraz, zwracając uwagę na twarze, odbicia, ekrany, punkty orientacyjne oraz charakterystyczne ślady uszkodzeń lub wzory szumu.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Praca z dokumentami Office/PDF

1. Przechowuj edytowalny oryginał w postaci zaszyfrowanej, poza kontekstem publikacji.
2. Usuń komentarze, śledzone zmiany, ukryte slajdy/arkusze, osadzone pliki, osobiste szablony i właściwości dokumentu w aplikacji, w której go utworzono.
3. Wyeksportuj nowy plik PDF z dedykowanego, czystego profilu; nie „drukuj” do drukarki w chmurze.
4. Sprawdź plik zarówno narzędziami uwzględniającymi jego format, jak i w jednorazowym rendererze wizualnym:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Przeszukaj wyrenderowany plik pod kątem nazwisk i nazw, ścieżek, adresów e-mail oraz tekstu zmian. Rasteryzacja może usunąć aktywne elementy, ale pogarsza dostępność i możliwość wyszukiwania, a także nie usuwa widocznej treści ani stylu pisania.
6. Oblicz sumę kontrolną końcowego pliku i prześlij **wyłącznie** tę kopię przez wydzielone środowisko publikacji.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: anonimowe uwierzytelnianie dla projektantów usług

Privacy Pass rozdziela **wydawanie** tokenu od jego **realizacji**. Serwer źródłowy może dowiedzieć się, że klient ma token zatwierdzony przez wystawcę, nie poznając szczegółów interakcji klienta z wystawcą podczas jego wydawania. Ponowne użycie tokenu, unikatowe metadane, znaczniki czasu lub zmowa mogą ponownie umożliwić powiązanie tych czynności.<sup>[[10]](#references)</sup>

Bezpieczny wzorzec wdrożenia:

1. Określ, jakie twierdzenie potwierdza token (na przykład uprawnienie do ograniczenia liczby żądań), zamiast ukrytej globalnej tożsamości.
2. Korzystaj ze standaryzowanej architektury i protokołów wystawiania; nie implementuj samodzielnie kryptografii podpisów ślepych.
3. Rozdziel administrację wystawcy/atestatora i źródła, jeśli wymaga tego oczekiwana właściwość.
4. Ogranicz ilość publicznych i prywatnych metadanych tokena oraz zadbaj o odpowiednio duże zbiory anonimowości.
5. Jeśli to możliwe, wystawiaj tokeny partiami przed ich użyciem, aby czas wystawienia nie pokrywał się w oczywisty sposób z czasem realizacji.
6. Każdy token realizuj tylko raz, weryfikuj wyzwanie powiązane ze źródłem i usuwaj stan wygasłych tokenów.
7. Zadbaj, by pliki cookie, rejestrowanie adresów IP i konta w aplikacji nie niweczyły po cichu właściwości prywatności tokena.
8. Sprawdź, czy na podstawie czasu, metadanych lub unikatowych błędów można połączyć logi wystawcy i źródła dotyczące kontrolowanego zdarzenia wystawienia i realizacji.

Privacy Pass to funkcja aplikacji, a nie coś, co użytkownik może dodać do dowolnego konta.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Lista kontrolna weryfikacji komunikacji

- [ ] Kontakt, zaproszenie lub klucz uwierzytelniono niezależnie.
- [ ] Ustalono zakres ujawnienia numeru telefonu, nazwy użytkownika, profilu, grupy i przesłanych kontaktów.
- [ ] Wskazano podmioty obserwujące bezpośredni adres IP, przekaźnik, sieć Tor, dostawcę powiadomień push i lokalne radio.
- [ ] Przetestowano podgląd powiadomień, urządzenia ubieralne, połączone komputery i kopie zapasowe.
- [ ] Pliki oczyszczono z metadanych, w razie potrzeby zaszyfrowano i otwarto w tymczasowym, odizolowanym środowisku.
- [ ] Odzyskiwanie dostępu działa bez łączenia niezwiązanych tożsamości.
- [ ] Dla logów, historii i tymczasowych usług udostępniania określono zasady wyłączania i przechowywania danych.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Signal — prywatność numeru telefonu i nazwy użytkownika](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — nadawca zapieczętowany](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — polityka prywatności i warunki korzystania](https://simplex.chat/privacy/) oraz [projekt protokołu](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — przewodnik po prywatności i bezpieczeństwie](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — jak to działa](https://briarproject.org/how-it-works/) oraz [szybki start](https://briarproject.org/quick-start/)
- [6] [OnionShare — projekt zabezpieczeń](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — zaawansowane użycie i interfejs wiersza poleceń](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — oficjalny interfejs wiersza poleceń i sposób użycia](https://github.com/FiloSottile/age)
- [9] [FAQ ExifTool — bezpieczne usuwanie metadanych](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — architektura Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — uwierzytelnianie HTTP](https://www.rfc-editor.org/rfc/rfc9577.html), oraz [RFC 9578 — protokoły wydawania](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
