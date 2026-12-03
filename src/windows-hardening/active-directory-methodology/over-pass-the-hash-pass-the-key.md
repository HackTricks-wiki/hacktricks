# <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>O Pass the Hash/Pass the Key

{{#include ../../banners/hacktricks-training.md}}


## Overpass the Hash/Pass the Key (PTK)

Atak **Overpass the Hash/Pass the Key (PTK)** jest przeznaczony dla środowisk, w których tradycyjny protokół NTLM jest ograniczony, a uwierzytelnianie Kerberos ma pierwszeństwo. Atak ten wykorzystuje skrót NTLM lub klucze AES użytkownika do uzyskania biletów Kerberos, umożliwiając nieautoryzowany dostęp do zasobów w sieci.

Mówiąc ściśle:

- **Over-Pass-the-Hash** zwykle oznacza przekształcenie **skrótu NT** w bilet TGT Kerberos przy użyciu klucza Kerberos **RC4-HMAC** .
- **Pass-the-Key** to bardziej ogólna wersja, w której masz już klucz Kerberos, taki jak **AES128/AES256** , i bezpośrednio za jego pomocą żądasz biletu TGT.

Ta różnica ma znaczenie w zabezpieczonych środowiskach: jeśli **RC4 jest wyłączony** lub KDC nie zakłada już jego użycia, **sam skrót NT nie wystarczy** i potrzebny jest **klucz AES** (lub hasło w postaci jawnej, aby go uzyskać).

Aby przeprowadzić ten atak, należy najpierw zdobyć skrót NTLM lub hasło do konta wybranego użytkownika. Po uzyskaniu tych informacji można zdobyć bilet przyznający bilety (TGT) dla tego konta, co pozwala atakującemu uzyskać dostęp do usług lub maszyn, do których użytkownik ma uprawnienia.

Proces można rozpocząć za pomocą następujących poleceń:<sup>[[1]](#references)</sup>

```bash
python getTGT.py -dc-ip 10.10.10.10 jurassic.park/velociraptor -hashes :2a3de7fe356ee524cc9f3d579f2e0aa7
export KRB5CCNAME=/root/impacket-examples/velociraptor.ccache
python psexec.py jurassic.park/velociraptor@labwws02.jurassic.park -k -no-pass
```

W przypadku scenariuszy wymagających AES256 można użyć opcji `-aesKey [AES key]`:<sup>[[1]](#references)</sup>

```bash
python getTGT.py -dc-ip 10.10.10.10 jurassic.park/velociraptor -aesKey <AES256_HEX>
export KRB5CCNAME=velociraptor.ccache
python wmiexec.py -k -no-pass jurassic.park/velociraptor@labwws02.jurassic.park
```

`getTGT.py` obsługuje również żądanie **biletu usługi bezpośrednio za pośrednictwem AS-REQ** z użyciem `-service <SPN>`, co może być przydatne, gdy potrzebujesz biletu dla konkretnego SPN bez dodatkowego żądania TGS-REQ:

```bash
python getTGT.py -dc-ip 10.10.10.10 -aesKey <AES256_HEX> -service cifs/labwws02.jurassic.park jurassic.park/velociraptor
```

Ponadto uzyskany bilet można wykorzystać z różnymi narzędziami, takimi jak `smbexec.py` lub `wmiexec.py`, rozszerzając zakres ataku.

Problemy takie jak _PyAsn1Error_ lub _KDC nie może odnaleźć nazwy_ zazwyczaj można rozwiązać, aktualizując bibliotekę Impacket lub używając nazwy hosta zamiast adresu IP, aby zapewnić zgodność z KDC Kerberos.

Alternatywna sekwencja poleceń z użyciem Rubeus.exe pokazuje inny aspekt tej techniki:<sup>[[1]](#references)</sup>

```bash
.\Rubeus.exe asktgt /domain:jurassic.park /user:velociraptor /rc4:2a3de7fe356ee524cc9f3d579f2e0aa7 /ptt
.\PsExec.exe -accepteula \\labwws02.jurassic.park cmd
```

Ta metoda odzwierciedla podejście **Pass the Key** , koncentrując się na przejęciu biletu i bezpośrednim wykorzystaniu go do uwierzytelniania. W praktyce:

- `Rubeus asktgt` samodzielnie wysyła **surowe żądanie AS-REQ/odpowiedź AS-REP protokołu Kerberos** i **nie** wymaga uprawnień administratora, chyba że chcesz wskazać inną sesję logowania za pomocą `/luid` lub utworzyć osobną przy użyciu `/createnetonly`.<sup>[[2]](#references)</sup>
- `mimikatz sekurlsa::pth` wprowadza dane uwierzytelniające do sesji logowania, a zatem **ingeruje w LSASS**, co zwykle wymaga lokalnych uprawnień administratora lub `SYSTEM` i jest bardziej widoczne dla systemów EDR.

Przykłady użycia Mimikatz:

```bash
sekurlsa::pth /user:velociraptor /domain:jurassic.park /ntlm:2a3de7fe356ee524cc9f3d579f2e0aa7 /run:cmd.exe
sekurlsa::pth /user:velociraptor /domain:jurassic.park /aes256:<AES256_HEX> /run:cmd.exe
```

Aby zachować bezpieczeństwo operacyjne i użyć AES256, można zastosować następujące polecenie:

```bash
.\Rubeus.exe asktgt /user:<USERNAME> /domain:<DOMAIN> /aes256:HASH /nowrap /opsec
```

Opcja `/opsec` ma znaczenie, ponieważ ruch generowany przez Rubeus nieznacznie różni się od natywnego ruchu Kerberos systemu Windows. Warto też zauważyć, że opcja `/opsec` jest przeznaczona dla ruchu **AES256** ; użycie jej z RC4 zwykle wymaga `/force`, co niweczy większość jej zalet, ponieważ **RC4 w nowoczesnych domenach sam w sobie jest wyraźnym sygnałem**.

## <span class="translation-source-anchor" id="detection-notes"></span>Uwagi dotyczące wykrywania

Każde żądanie TGT generuje na kontrolerze domeny zdarzenie **`4768`** . W obecnych wersjach systemu Windows to zdarzenie zawiera więcej przydatnych pól, niż wspominają starsze poradniki:

- Pole `TicketEncryptionType` wskazuje typ szyfrowania użyty dla wystawionego biletu TGT. Typowe wartości to `0x17` dla **RC4-HMAC**, `0x11` dla **AES128** i `0x12` dla **AES256**.<sup>[[3]](#references)</sup>
- Zaktualizowane zdarzenia ujawniają również `SessionKeyEncryptionType`, `PreAuthEncryptionType` oraz typy szyfrowania reklamowane przez klienta, co pomaga odróżnić **rzeczywistą zależność od RC4** od mylących domyślnych ustawień starszego typu.
- Wartość `0x17` w nowoczesnym środowisku to dobra wskazówka, że konto, host lub ścieżka awaryjna KDC nadal dopuszcza RC4, a tym samym sprzyja technice Over-Pass-the-Hash opartej na skrócie NT.

Firma Microsoft stopniowo ogranicza domyślne użycie RC4 od czasu aktualizacji wzmacniających Kerberos z listopada 2022 r., a aktualne opublikowane zalecenia mówią, by **do końca drugiego kwartału 2026 r. usunąć RC4 z domyślnie zakładanego typu szyfrowania dla kontrolerów domeny AD**. Z perspektywy ofensywnej oznacza to, że **Pass-the-Key z AES** staje się coraz bardziej niezawodną metodą, podczas gdy klasyczne **OpTH oparte wyłącznie na skrócie NT** będzie coraz częściej zawodzić w środowiskach o zaostrzonych zabezpieczeniach.<sup>[[3]](#references)</sup>

Więcej informacji na temat typów szyfrowania Kerberos i powiązanego działania biletów można znaleźć tutaj:

{{#ref}}
kerberos-authentication.md
{{#endref}}

## <span class="translation-source-anchor" id="stealthier-version"></span>Wersja trudniejsza do wykrycia

> [!WARNING]
> Każda sesja logowania może mieć tylko jeden aktywny TGT naraz, więc zachowaj ostrożność.

1. Utwórz nową sesję logowania za pomocą **`make_token`** w Cobalt Strike.
2. Następnie użyj Rubeusa, aby wygenerować TGT dla nowej sesji logowania bez wpływu na istniejącą.

Podobną izolację można uzyskać bezpośrednio w Rubeusie, korzystając z tymczasowej sesji **typu logowania 9** :

```bash
.\Rubeus.exe asktgt /user:<USERNAME> /domain:<DOMAIN> /aes256:<AES256_HEX> /createnetonly:C:\Windows\System32\cmd.exe /show /ptt
```

Pozwala to uniknąć nadpisania TGT bieżącej sesji i jest zazwyczaj bezpieczniejsze niż zaimportowanie biletu do istniejącej sesji logowania.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Tarlogic - Kerberos (II): Jak zaatakować Kerberos?](https://www.tarlogic.com/blog/how-to-attack-kerberos/)
- [2] [GhostPack - Rubeus (repozytorium GitHub)](https://github.com/GhostPack/Rubeus)
- [3] [Microsoft Learn - Wykrywanie i eliminowanie użycia RC4 w Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

{{#include ../../banners/hacktricks-training.md}}

