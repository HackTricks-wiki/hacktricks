# <span class="translation-source-anchor" id="open-vswitch-forwarded-skb-marker-stripping-to-esp-page-cache-writes"></span>Usuwanie znacznika przekazanego skb przez Open vSwitch przy zapisie ESP do page cache

{{#include ../../../banners/hacktricks-training.md}}

Przydatny wzorzec eksploatacji jądra Linuksa polega na **wyczyszczeniu metadanych własności skb bez usuwania jego obcych fragmentów**, a następnie przekazaniu tego skb do odbiorcy, który zapisuje dane w miejscu. W przypadku Open vSwitch (OVS) nieudane wywołanie upcall w przestrzeni użytkownika usuwa `SKBFL_SHARED_FRAG` z nadal istniejącego skb `MSG_ZEROCOPY`; następnie ESP odszyfrowuje dane bezpośrednio w folio pamięci podręcznej stron pliku tylko do odczytu. Zapewnia to deterministyczny lokalny zapis do pamięci podręcznej stron i zostało opisane w zgłoszeniach CVE-2026-90049, CVE-2026-89487 i CVE-2026-80977.<sup>[[1]](#references)[[2]](#references)</sup>

Jest to problem klasy Copy Fail/Dirty Frag, a nie klasyczne uszkodzenie pamięci: nie jest wymagany wyścig ani ujawnienie adresu, plik musi być jedynie czytelny, a zmienione bajty znajdują się w pamięci podręcznej stron, a nie na dysku.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="security-invariant-foreign-fragments-must-remain-marked"></span>Niezmiennik bezpieczeństwa: obce fragmenty muszą pozostać oznaczone

`SKBFL_SHARED_FRAG` informuje odbiorców zapisujących dane w miejscu, że fragment skb może wskazywać na pamięć, której nie posiadają na wyłączność. Ścieżka szybkiego przetwarzania ESP w `esp_input()` może odszyfrować nieliniowy, nieklonowany skb w miejscu tylko wtedy, gdy `skb_has_shared_frag()` zwraca fałsz; w przeciwnym razie `skb_cow_data()` najpierw tworzy prywatną pamięć. To sprawdzanie po stronie odbiorcy dodano po wykryciu Dirty Frag.<sup>[[5]](#references)</sup>

Niezmiennik ma zatem dwie niezależne składowe:<sup>[[2]](#references)[[4]](#references)[[5]](#references)</sup>

1. Odbiorcy zapisujący dane w miejscu muszą sprawdzać `SKBFL_SHARED_FRAG` i kopiować współdzielone dane przed ich modyfikacją.
2. Każda ścieżka klonowania, łączenia, przekazywania lub przesyłania dalej musi zachować znacznik tak długo, jak długo obca strona pozostaje dołączona.

Fragnesia naruszyła drugą regułę podczas przenoszenia deskryptorów fragmentów w `skb_try_coalesce()`. Ścieżka OVS różni się subtelnie: fragment w ogóle nie jest przekazywany; znacznik jest **usuwany w miejscu z oryginalnego skb, po czym jego przekazywanie jest kontynuowane**.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="unprivileged-ovs-reachability"></span>Dostęp do OVS bez uprawnień

Jądrowa płaszczyzna danych OVS jest kontrolowana za pośrednictwem rodzin generic-netlink, takich jak `ovs_datapath`, `ovs_vport`, `ovs_flow` i `ovs_packet`. Operacje modyfikujące korzystają z uwzględniającego przestrzenie nazw uprawnienia `GENL_UNS_ADMIN_PERM`, więc proces uruchomiony w `unshare -Urn` uzyskuje `CAP_NET_ADMIN` wymagane do utworzenia płaszczyzny danych, podłączenia interfejsu veth i zainstalowania działań przepływu we własnej przestrzeni nazw sieci. Rozpoznanie rodziny OVS może również spowodować automatyczne załadowanie `openvswitch.ko`; do wykorzystania tej powierzchni ataku nie są wymagane uprawnienia hosta `CAP_SYS_MODULE` ani programy `ovs-vsctl` i `ovs-vswitchd`.<sup>[[2]](#references)[[7]](#references)</sup>

Kluczowe jest rozróżnienie dwóch typów upcall:<sup>[[2]](#references)[[7]](#references)</sup>

- **Brak dopasowania przepływu** powoduje wysłanie pakietu do `ovs-vswitchd`; jeśli upcall się nie powiedzie, pakiet jest zwykle odrzucany.
- Jawne działanie `OVS_ACTION_ATTR_USERSPACE` wysyła pożyczoną kopię do wybranego identyfikatora portu, a następnie wykonuje kolejne działania na oryginalnym skb.

Atakujący może więc zainstalować przepływ o następującej strukturze:<sup>[[1]](#references)[[2]](#references)</sup>

```text
in_port(1),ipv4 -> USERSPACE(pid=<unbound-portid>), OUTPUT(0)
```

Żaden odbiornik nie obsługuje wybranego identyfikatora portu, przez co działanie przestrzeni użytkownika przewidywalnie kończy się niepowodzeniem, podczas gdy następujące po nim działanie `OUTPUT` utrzymuje oryginalny pakiet przy życiu.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause-skb_tx_error-on-a-packet-that-survives"></span>Przyczyna źródłowa: `skb_tx_error()` dla pakietu, który przetrwa

Podatna ścieżka obsługi błędu upcall w OVS wywołuje `skb_tx_error(skb)`. Ten pomocnik został zaprojektowany z myślą o nieudanej transmisji, po której skb jest zwalniany; kończy obsługę zerocopy za pomocą `skb_zcopy_clear()`, którego maska flag historycznie usuwała również `SKBFL_SHARED_FRAG`. OVS zignorował błąd akcji użytkownika i kontynuował listę akcji, naruszając kontrakt dotyczący czasu życia obiektu obowiązujący dla tego pomocnika.<sup>[[1]](#references)[[2]](#references)</sup>

Możliwa do wykorzystania zmiana stanu przebiega następująco:<sup>[[2]](#references)</sup>

```text
before failed upcall: flags=0xb, nr_frags=1, page-cache folio attached
skb_tx_error():       zerocopy flags, including SHARED_FRAG, are cleared
after failed upcall:  flags=0x0, nr_frags=1, same folio still attached
OUTPUT:               unmarked skb continues to local ESP input
```

Działa to tylko wtedy, gdy `skb_zcopy()` znajduje stan zerocopy. Fragment zawierający wyłącznie `SKBFL_SHARED_FRAG` nie wystarczy; `MSG_ZEROCOPY` jest przydatne, ponieważ tworzy `SKBFL_ZEROCOPY_ENABLE | SKBFL_SHARED_FRAG` i ustawia również `SKBFL_DONT_ORPHAN`. Ta ostatnia flaga sprawia, że `skb_orphan_frags()` pomija zastępowanie obcych stron podczas kopiowania danych do przestrzeni użytkownika przez OVS.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="building-the-write-primitive"></span>Budowanie prymitywu zapisu

Kompletny mechanizm wyzwalający składa się z następujących elementów.<sup>[[2]](#references)[[3]](#references)</sup>

1. Wejdź do prywatnych przestrzeni nazw użytkownika i sieci za pomocą `unshare -Urn`.
2. Zmapuj czytelny plik docelowy za pomocą `PROT_READ | MAP_SHARED`.
3. Użyj osobnej przestrzeni nazw sieciowej nadawcy i pary veth; lokalna pętla zwrotna skopiowałaby pożyczone strony i zniszczyła prymityw.
4. Zbuduj datapath OVS i przepływ kończący się niepowodzeniem: `USERSPACE`, a następnie `OUTPUT`.
5. Zainstaluj stan XFRM dla ESP-in-UDP w trybie transportowym, używając `rfc4106(gcm(aes))` i portu UDP 4500.
6. Wyślij jeden datagram `MSG_ZEROCOPY` z iovec o układzie `[ESP header | mapped file bytes | invalid ICV]`.

Stan XFRM używa 20 bajtów materiału kluczowego AES-128-GCM: 16 bajtów klucza AES, po których następuje czterobajtowa sól RFC 4106. Dla wybranego jawnego wektora IV o długości ośmiu bajtów poufność danych zaczyna się od bloku licznika `salt || IV || be32(2)`; wartość licznika 1 maskuje natomiast wynik uwierzytelniania.<sup>[[2]](#references)[[6]](#references)</sup>

```bash
ip xfrm state add src 10.99.99.1 dst 10.99.99.2 proto esp \
  spi 0x42434445 mode transport \
  aead 'rfc4106(gcm(aes))' \
  0x000102030405060708090a0b0c0d0e0f11223344 128 \
  encap espinudp 4500 4500 0.0.0.0
```

Gdy OVS usunie znacznik, ESP wybiera ścieżkę bez kopiowania i wykonuje operację `plaintext = ciphertext XOR keystream` na fragmencie opartym na pliku. Uwierzytelnianie jest sprawdzane **po** tej transformacji, więc nieprawidłowy ICV złożony z samych zer powoduje błąd pakietu `-EBADMSG` dopiero po zmianie bajtów pamięci podręcznej stron.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="converting-gcm-into-chosen-bytes"></span>Przekształcanie GCM w wybrane bajty

Dla bieżącego bajtu `C` i żądanego bajtu `P` pierwszy bajt strumienia kluczowego danych musi mieć wartość `C XOR P`. Przy ustalonym kluczu AES i soli przeskanuj 16-bitowy sufiks jawnego wektora IV i wstępnie oblicz po jednym sufiksie dla każdego możliwego pierwszego bajtu strumienia kluczowego:<sup>[[2]](#references)[[3]](#references)[[6]](#references)</sup>

```text
for n in 0..0xffff:
    iv = 0xcccccccc || 0x0000 || be16(n)
    k0 = AES_K(salt || iv || be32(2))[0]
    first_suffix_for[k0] ??= n
```

Publicznie dostępna implementacja ogranicza szyfrogram do 32 bajtów i przesuwa fragment pliku o jeden bajt dla każdego pakietu. Wybrany pierwszy bajt nadpisuje pierwszy bajt uboczny z poprzedniego pakietu; `pread()` odświeża `C` przed każdym pakietem, pomija się identyczne bajty, a ostatni pakiet jest skracany, aby zapis nie wykraczał poza żądany zakres. W ten sposób tablica wyszukiwania z 256 wpisami zmienia prymityw w zapis wybranej zawartości do pamięci podręcznej stron z dokładnością do bajtu, z szybkością około jednego pakietu na każdy różniący się bajt.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="page-cache-write-to-root"></span>Zapis do pamięci podręcznej stron w celu uzyskania roota

Praktycznym celem jest istniejący plik wykonywalny z ustawionym bitem setuid i właścicielem root. PoC zastępuje pierwsze 160 bajtów kompletnym statycznym plikiem ELF zawierającym jeden segment `PT_LOAD` o stałym adresie, z uprawnieniami odczytu i wykonywania, bez `PT_INTERP`, oraz kod wywołujący `setuid(0)` przed `execve("/bin/sh", ...)`. Pozwala to uniknąć założeń dotyczących punktu wejścia oryginalnego pliku binarnego, układu PIE, programu ładującego dynamicznie lub relokacji.<sup>[[2]](#references)[[3]](#references)</sup>

Modyfikacja jest widoczna we wszystkich przestrzeniach nazw użytkowników, ponieważ pamięć podręczna stron nie jest od nich zależna. Zmieniona folio nie jest oznaczana jako brudna, więc nie zostaje zapisana z powrotem; uruchom cel, gdy pozostaje w pamięci, a następnie usuń tymczasowe uszkodzenie za pomocą `posix_fadvise(..., POSIX_FADV_DONTNEED)`, aby kolejne odczyty wczytały oryginalną zawartość z dysku.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exposure-checks-and-mitigation"></span>Sprawdzanie narażenia i środki zaradcze

Najpierw sprawdź rzeczywiste jądro dostawcy. Istotne warunki narażenia to nieuprzywilejowane przestrzenie nazw użytkowników, dostępność lub załadowanie OVS oraz dostępna implementacja ESP.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
unshare -Urn true 2>/dev/null && echo 'user+net namespaces available'
sysctl user.max_user_namespaces kernel.unprivileged_userns_clone \
  kernel.apparmor_restrict_unprivileged_userns 2>/dev/null
lsmod | grep openvswitch
modprobe -n -v openvswitch esp4 esp6 2>/dev/null
modinfo esp4 esp6 2>/dev/null | grep -E '^(name|alias):'
```

Zaktualizuj jądro do wersji zawierającej pełny zestaw poprawek; końcowa naprawa obejmuje ścieżkę recyrkulacji i zapobiega modyfikowaniu współdzielonego stanu `skb_shinfo()`, a także eliminuje powiązane usuwanie znaczników w `skb_zerocopy()`.<sup>[[1]](#references)[[2]](#references)</sup>

Jeśli OVS nie jest używany, zablokuj zarówno ładowanie przez alias, jak i po nazwie, za pomocą reguły `install` modprobe, zamiast polegać wyłącznie na `blacklist`. Jeśli host nie obsługuje zakończeń IPsec, a ESP jest modułem, ta sama metoda może usunąć odbiornik odszyfrowujący.<sup>[[2]](#references)</sup>

```conf
# /etc/modprobe.d/disable-unused-network-surfaces.conf
install openvswitch /bin/false
install esp4 /bin/false
install esp6 /bin/false
```

Te reguły nie pomogą, jeśli moduł jest już załadowany albo funkcja jest wbudowana w jądro. Wyłączenie nieuprzywilejowanych przestrzeni nazw użytkowników usuwa również źródło możliwości tworzenia przestrzeni nazw, ale może zakłócić działanie przeglądarek, Flatpak, Podmana i innych obciążeń korzystających z piaskownic lub kontenerów.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="review-lessons"></span>Wnioski z przeglądu

Podczas audytu sieci z transmisją bez kopiowania nie ograniczaj wyszukiwania do funkcji pomocniczych kopiujących lub przenoszących fragmenty. Zidentyfikuj również funkcje obsługi błędów lub zakończenia, które zerują grupowane flagi, a następnie sprawdź, czy każdy wywołujący przestrzega udokumentowanej umowy dotyczącej czasu życia skb. Bit własności strony zgrupowany z bitami cyklu życia transmisji bez kopiowania jest istotny z punktu widzenia bezpieczeństwa, nawet jeśli kod czyszczący nigdy bezpośrednio nie uzyskuje dostępu do fragmentu.<sup>[[1]](#references)[[2]](#references)</sup>

Solidna poprawka musi obejmować wszystkie ścieżki, na których skb może przetrwać — w tym kontynuację akcji i recyrkulację — oraz uwzględniać klony współdzielące `skb_shinfo()`. Po stronie odbiorcy błąd uwierzytelniania nie cofa zapisów tekstu jawnego wykonanych wcześniej przez transformację AEAD działającą w miejscu, dlatego kontrole obcego magazynu muszą być przeprowadzone przed rozpoczęciem odszyfrowywania.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Seria poprawek Doyensec dla netdev: net: nie usuwaj znaczników fragmentów zerocopy z przekazywanego skb](https://lore.kernel.org/netdev/4B5CCA6E-2C49-4F86-8C4E-E1BE15C16C0A@doyensec.com/T/#t)
- [2] [Doyensec: usuwanie znaczników przekazywanego skb w Open vSwitch umożliwia deterministyczne LPE pamięci podręcznej stron ESP](https://blog.doyensec.com/2026/09/17/ovs.html)
- [3] [Proof of concept Doyensec `ovs-pagecache-write`](https://github.com/doyensec/ovs-pagecache-write)
- [4] [Poprawka Linuksa dla pierwotnej ścieżki scalania Fragnesia (`f84eca581739`)](https://github.com/torvalds/linux/commit/f84eca5817390257cef78013d0112481c503b4a3)
- [5] [Kontrola współdzielonych fragmentów po stronie odbiorcy ESP w Linuksie (`f4c50a4034e6`)](https://github.com/torvalds/linux/commit/f4c50a4034e6)
- [6] [RFC 4106: Zastosowanie trybu Galois/Counter (GCM) w IPsec ESP](https://datatracker.ietf.org/doc/html/rfc4106)
- [7] [Dokumentacja ścieżki danych jądra Open vSwitch](https://docs.openvswitch.org/en/latest/topics/datapath/)

{{#include ../../../banners/hacktricks-training.md}}
