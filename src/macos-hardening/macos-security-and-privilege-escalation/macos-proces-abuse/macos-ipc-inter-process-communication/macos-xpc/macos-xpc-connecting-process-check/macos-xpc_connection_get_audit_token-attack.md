# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>Atak macOS xpc_connection_get_audit_token

{{#include ../../../../../../banners/hacktricks-training.md}}

**Więcej informacji znajdziesz w oryginalnym wpisie:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Oto podsumowanie:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Podstawowe informacje o komunikatach Mach

Jeśli nie wiesz, czym są komunikaty Mach, zacznij od tej strony:


{{#ref}}
../../
{{#endref}}

Na razie zapamiętaj, że ([definicja stąd](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Komunikaty Mach są przesyłane przez _port mach_, czyli wbudowany w jądro Mach kanał komunikacyjny **z jednym odbiorcą i wieloma nadawcami** . **Wiele procesów może wysyłać komunikaty** do portu Mach, ale w danym momencie **tylko jeden proces może je z niego odczytywać**. Podobnie jak deskryptory plików i gniazda, porty Mach są przydzielane i zarządzane przez jądro, a procesy widzą jedynie liczbę całkowitą, której mogą użyć, aby wskazać jądru, którego ze swoich portów Mach chcą użyć.

## <span class="translation-source-anchor" id="xpc-connection"></span>Połączenie XPC

Jeśli nie wiesz, jak ustanawia się połączenie XPC, sprawdź:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Podsumowanie podatności

Warto wiedzieć, że **abstrakcja XPC opiera się na połączeniu jeden do jednego**, ale bazuje na technologii, która **może mieć wielu nadawców, więc:**

- Porty Mach mają jednego odbiorcę i **wielu nadawców**.
- Token audytu połączenia XPC to token audytu **skopiowany z ostatnio odebranego komunikatu**.
- Uzyskanie **tokena audytu** połączenia XPC ma kluczowe znaczenie dla wielu **kontroli bezpieczeństwa**.<sup>[[1]](#references)</sup>

Chociaż powyższa sytuacja wydaje się obiecująca, istnieją scenariusze, w których nie powoduje ona problemów ([stąd](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Tokeny audytu są często używane podczas kontroli autoryzacji, która decyduje o zaakceptowaniu połączenia. Ponieważ odbywa się to za pomocą komunikatu wysyłanego do portu usługi, **połączenie nie zostało jeszcze ustanowione**. Kolejne komunikaty wysyłane do tego portu będą po prostu obsługiwane jako dodatkowe żądania połączenia. Dlatego **kontrole przeprowadzane przed zaakceptowaniem połączenia nie są podatne na atak** (oznacza to również, że token audytu jest bezpieczny wewnątrz `-listener:shouldAcceptNewConnection:`). Szukamy więc **połączeń XPC, które weryfikują określone działania**.
- Procedury obsługi zdarzeń XPC są wykonywane synchronicznie. Oznacza to, że procedura obsługi zdarzenia dla jednego komunikatu musi się zakończyć, zanim zostanie wywołana dla następnego, nawet w przypadku współbieżnych kolejek dyspozytorskich. Dlatego wewnątrz **procedury obsługi zdarzeń XPC token audytu nie może zostać nadpisany** przez inne zwykłe komunikaty (niebędące odpowiedziami!).<sup>[[1]](#references)</sup>

Dwa różne sposoby, na jakie można to wykorzystać:

1. Variant1:
   - **Atakujący** **łączy się** z usługą **A** i usługą **B**
     - Usługa **B** może wywołać **uprzywilejowaną funkcję** w usłudze A, której użytkownik nie może wywołać
   - Usługa **A** wywołuje **`xpc_connection_get_audit_token`** , gdy _**nie**_ znajduje się w **procedurze obsługi zdarzeń** połączenia w **`dispatch_async`**.
     - Tak więc **inna** wiadomość może **nadpisać token audytu** , ponieważ jest asynchronicznie wysyłana poza procedurą obsługi zdarzeń.
   - Exploit przekazuje **usłudze B prawo SEND do usługi A**.
     - W ten sposób usługa **B** będzie faktycznie **wysyłać** **wiadomości** do usługi **A**.
   - **Exploit** próbuje **wywołać** **uprzywilejowaną czynność.** W RC usługa **A** **sprawdza** uprawnienia do tej **czynności** , gdy **usługa B nadpisała token audytu** (zapewniając exploitowi dostęp umożliwiający wywołanie uprzywilejowanej czynności).
2. Wariant 2:
   - Usługa **B** może wywołać **uprzywilejowaną funkcję** w usłudze A, której użytkownik nie może wywołać
   - Exploit łączy się z **usługą A** , która **wysyła** mu **wiadomość oczekującą na odpowiedź** przez określony **port** **odtwarzania**.
   - Exploit wysyła do **usługi** B wiadomość, przekazując **port odpowiedzi**.
   - Gdy usługa **B odpowiada**, **wysyła wiadomość do usługi A**, **podczas gdy** **exploit** wysyła inną **wiadomość do usługi A** , próbując **uzyskać dostęp do uprzywilejowanej funkcji** i licząc na to, że odpowiedź usługi B nadpisze token audytu w idealnym momencie (wyścig).

## Wariant 1: wywołanie xpc_connection_get_audit_token poza procedurą obsługi zdarzeń <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Dwie usługi Mach **`A`** i **`B`** , z którymi możemy się połączyć (na podstawie profilu piaskownicy i kontroli uprawnień przeprowadzanych przed zaakceptowaniem połączenia).
- _**A**_ musi sprawdzać **uprawnienia** do konkretnej czynności, którą **`B`** może wykonać (ale nasza aplikacja nie może).
  - Na przykład jeśli B ma pewne **uprawnienia** lub działa jako **root**, może móc poprosić A o wykonanie uprzywilejowanej czynności.
- Na potrzeby tej kontroli uprawnień **`A`** pobiera token audytu asynchronicznie, na przykład wywołując `xpc_connection_get_audit_token` w **`dispatch_async`**.

> [!CAUTION]
> W takim przypadku atakujący może wywołać **wyścig** , tworząc **exploit** , który **prosi A o wykonanie czynności** wielokrotnie, jednocześnie sprawiając, że **B wysyła wiadomości do `A`**. Gdy RC zakończy się **sukcesem**, **token audytowy** **B** zostanie skopiowany do pamięci **podczas** obsługi żądania naszego **exploita** przez A, **obsługiwanego** zapewniając mu **dostęp do uprzywilejowanej czynności, o którą może poprosić tylko B**.

Tak było w przypadku **`A`** jako `smd` oraz **`B`** jako `diagnosticd`. Funkcji [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) z smb an można użyć do zainstalowania nowego uprzywilejowanego narzędzia pomocniczego (jako **root**). Jeśli **proces działający jako root skontaktuje się z** **smd**, nie zostaną przeprowadzone żadne inne kontrole.

Dlatego usługa **B** to **`diagnosticd`** , ponieważ działa jako **root** i może służyć do **monitorowania** procesu, więc po rozpoczęciu monitorowania będzie **wysyłać wiele komunikatów na sekundę.**

Aby przeprowadzić atak:

1. Nawiąż **połączenie** z usługą o nazwie `smd`, używając standardowego protokołu XPC.
2. Nawiąż drugie **połączenie** z `diagnosticd`. Wbrew zwykłej procedurze, zamiast tworzyć i wysyłać dwa nowe porty mach, prawo do wysyłania portu klienta zostaje zastąpione duplikatem **prawa do wysyłania** powiązanego z połączeniem `smd`.
3. W rezultacie komunikaty XPC mogą być przekazywane do `diagnosticd`, ale odpowiedzi od `diagnosticd` są przekierowywane do `smd`. Dla `smd` wygląda to tak, jakby komunikaty zarówno od użytkownika, jak i od `diagnosticd` pochodziły z tego samego połączenia.

![Obraz przedstawiający przebieg exploita](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. Następny krok polega na nakazaniu `diagnosticd` rozpoczęcia monitorowania wybranego procesu (potencjalnie należącego do samego użytkownika). Jednocześnie do `smd` wysyłana jest lawina typowych komunikatów 1004. Celem jest zainstalowanie narzędzia z podwyższonymi uprawnieniami.
5. Działanie to wywołuje warunek wyścigu w funkcji `handle_bless`. Kluczowe znaczenie ma moment: wywołanie funkcji `xpc_connection_get_pid` musi zwrócić PID procesu użytkownika (ponieważ uprzywilejowane narzędzie znajduje się w pakiecie aplikacji użytkownika). Jednak funkcja `xpc_connection_get_audit_token`, a konkretnie podprocedura `connection_is_authorized`, musi odwoływać się do tokenu audytu należącego do `diagnosticd`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Wariant 2: przekazywanie odpowiedzi

W środowisku XPC (Cross-Process Communication), choć procedury obsługi zdarzeń nie wykonują się równolegle, obsługa komunikatów z odpowiedziami ma wyjątkowe właściwości. Istnieją konkretnie dwie różne metody wysyłania komunikatów oczekujących na odpowiedź:

1. **`xpc_connection_send_message_with_reply`**: tutaj komunikat XPC jest odbierany i przetwarzany w wyznaczonej kolejce.
2. **`xpc_connection_send_message_with_reply_sync`**: natomiast w tej metodzie komunikat XPC jest odbierany i przetwarzany w bieżącej kolejce dispatch.

To rozróżnienie jest kluczowe, ponieważ umożliwia **równoczesne analizowanie pakietów odpowiedzi i wykonywanie procedury obsługi zdarzenia XPC**. Warto zauważyć, że chociaż `_xpc_connection_set_creds` stosuje blokowanie, aby zapobiec częściowemu nadpisaniu tokenu audytu, ochrona ta nie obejmuje całego obiektu połączenia. W konsekwencji powstaje podatność, która pozwala podmienić token audytu w czasie między analizą pakietu a wykonaniem jego procedury obsługi zdarzenia.

Do wykorzystania tej podatności wymagane jest następujące przygotowanie:

- Dwie usługi mach, oznaczone jako **`A`** i **`B`**, z których każda może nawiązać połączenie.
- Usługa **`A`** powinna zawierać kontrolę autoryzacji dla określonej czynności, którą może wykonać tylko **`B`** (aplikacja użytkownika nie może jej wykonać).
- Usługa **`A`** powinna wysłać komunikat, na który oczekuje odpowiedzi.
- Użytkownik może wysłać wiadomość do **`B`** , która na nią odpowie.

Proces wykorzystania luki obejmuje następujące kroki:

1. Poczekaj, aż usługa **`A`** wyśle wiadomość, która wymaga odpowiedzi.
2. Zamiast odpowiedzieć bezpośrednio usłudze **`A`**, przejmuje się port odpowiedzi i wykorzystuje do wysłania wiadomości do usługi **`B`**.
3. Następnie wysyłana jest wiadomość dotycząca niedozwolonej czynności, z założeniem, że zostanie przetworzona równolegle z odpowiedzią od **`B`**.<sup>[[1]](#references)</sup>

Poniżej przedstawiono wizualizację opisanego scenariusza ataku:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Problemy z wykrywaniem

- **Trudności w lokalizowaniu wystąpień**: Wyszukiwanie wystąpień użycia `xpc_connection_get_audit_token` było trudne zarówno statycznie, jak i dynamicznie.
- **Metodologia**: Użyto Fridy do przechwytywania wywołań funkcji `xpc_connection_get_audit_token` i odfiltrowywania wywołań, które nie pochodziły z procedur obsługi zdarzeń. Metoda ta była jednak ograniczona do przechwytywanego procesu i wymagała aktywnego użycia.
- **Narzędzia analityczne**: Do badania osiągalnych usług Mach użyto narzędzi takich jak IDA/Ghidra, ale proces był czasochłonny i komplikowały go wywołania związane ze współdzieloną pamięcią podręczną dyld.
- **Ograniczenia skryptów**: Próby zautomatyzowania analizy wywołań `xpc_connection_get_audit_token` z bloków `dispatch_async` napotykały trudności związane ze złożonością parsowania bloków i interakcjami ze współdzieloną pamięcią podręczną dyld.<sup>[[1]](#references)</sup>

## Poprawka <a href="#the-fix" id="the-fix"></a>

- **Zgłoszone problemy**: Zgłoszono firmie Apple ogólne i szczegółowe problemy wykryte w `smd`.
- **Odpowiedź Apple**: Apple rozwiązało problem w `smd`, zastępując `xpc_connection_get_audit_token` funkcją `xpc_dictionary_get_audit_token`.<sup>[[1]](#references)[[2]](#references)</sup>
- **Charakter poprawki**: Funkcję `xpc_dictionary_get_audit_token` uznaje się za bezpieczną, ponieważ pobiera token audytu bezpośrednio z komunikatu Mach powiązanego z odebraną wiadomością XPC. Nie należy ona jednak do publicznego API, podobnie jak `xpc_connection_get_audit_token`.
- **Brak szerszej poprawki**: Nie wiadomo, dlaczego Apple nie wdrożyło bardziej kompleksowego rozwiązania, na przykład odrzucania wiadomości, których token audytu nie jest zgodny z zapisanym tokenem połączenia. Możliwą przyczyną jest to, że w niektórych sytuacjach token audytu może zmieniać się w uzasadniony sposób (np. przy użyciu `setuid`).
- **Obecny stan**: Problem nadal występuje w systemach iOS 17 i macOS 14, utrudniając jego wykrycie i zrozumienie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Wykrywanie podatnych ścieżek kodu w praktyce (2024–2025)

Podczas audytu usług XPC pod kątem tej klasy błędów skup się na autoryzacji wykonywanej poza procedurą obsługi zdarzenia wiadomości lub równolegle z przetwarzaniem odpowiedzi.

Wskazówki do wstępnej analizy statycznej:
- Szukaj wywołań `xpc_connection_get_audit_token`, do których można dotrzeć z bloków umieszczanych w kolejce za pomocą `dispatch_async`/`dispatch_after` lub z innych kolejek roboczych działających poza procedurą obsługi wiadomości.
- Szukaj funkcji pomocniczych do autoryzacji, które łączą stan połączenia ze stanem wiadomości (np. pobierają PID za pomocą `xpc_connection_get_pid`, a token audytu za pomocą `xpc_connection_get_audit_token`).
- W kodzie NSXPC sprawdź, czy kontrole są wykonywane w `-listener:shouldAcceptNewConnection:` albo, w przypadku kontroli dla poszczególnych wiadomości, czy implementacja używa tokenu audytu przypisanego do konkretnej wiadomości (np. słownika wiadomości za pomocą `xpc_dictionary_get_audit_token` w kodzie niższego poziomu).

Wskazówki do dynamicznej analizy wstępnej:
- Przechwyć `xpc_connection_get_audit_token` i oznacz wywołania, których stos użytkownika nie zawiera ścieżki dostarczania zdarzeń (np. `_xpc_connection_mach_event`). Przykładowy hook Fridy:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- W systemie macOS instrumentowanie chronionych plików binarnych lub plików Apple może wymagać wyłączenia SIP albo środowiska deweloperskiego; do testów najlepiej używać własnych kompilacji lub usług przestrzeni użytkownika.
- W przypadku wyścigów przy przekazywaniu odpowiedzi (wariant 2) monitoruj równoległe parsowanie pakietów odpowiedzi, zmieniając losowo czas wywołań `xpc_connection_send_message_with_reply` względem zwykłych żądań i sprawdzając, czy można wpłynąć na efektywny token audytu używany podczas autoryzacji.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Prymitywy potrzebne do wykorzystania luki

- Konfiguracja wielu nadawców (wariant 1): utwórz połączenia z A i B; zduplikuj prawo do wysyłania portu klienta A i użyj go jako portu klienta B, aby odpowiedzi B trafiały do A.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Przejęcie odpowiedzi (wariant 2): przechwyć prawo do jednorazowego wysłania z oczekującego żądania A (portu odpowiedzi), a następnie wyślij spreparowaną wiadomość do B, używając tego portu odpowiedzi, tak aby odpowiedź B trafiła do A, gdy parsowane jest Twoje żądanie z podwyższonymi uprawnieniami.

Wymaga to niskopoziomowego tworzenia wiadomości Mach dla formatów bootstrapu XPC i wiadomości; dokładne układy pakietów i flagi znajdziesz na stronach wprowadzających do Mach/XPC w tej sekcji.

## <span class="translation-source-anchor" id="useful-tooling"></span>Przydatne narzędzia

- Przechwytywanie XPC i dynamiczna inspekcja: gxpc (sniffer XPC o otwartym kodzie źródłowym) pomaga wyliczać połączenia i obserwować ruch, by weryfikować konfiguracje wielu nadawców oraz czasy. Przykład: `gxpc -p <PID> --whitelist <service-name>`.
- Klasyczne wstawianie między funkcje dyld dla libxpc: wstaw się między wywołania `xpc_connection_send_message*` i `xpc_connection_get_audit_token`, aby rejestrować miejsca wywołań i stosy podczas testów czarnoskrzynkowych.



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Sektor 7 – Nie mówcie wszyscy naraz!Podnoszenie uprawnień w macOS przez fałszowanie tokenu audytu](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Informacje o zawartości zabezpieczeń systemu macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

