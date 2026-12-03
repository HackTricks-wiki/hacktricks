# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Ochrona poświadczeń systemu Windows

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Protokół [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), wprowadzony wraz z systemem Windows XP, służy do uwierzytelniania za pośrednictwem protokołu HTTP i jest **domyślnie włączony w systemach Windows XP–Windows 8.0 oraz Windows Server 2003–Windows Server 2012**. To ustawienie domyślne powoduje **przechowywanie haseł w postaci zwykłego tekstu w LSASS** (usłudze podsystemu lokalnego zabezpieczeń). Atakujący może użyć programu Mimikatz, aby **wyodrębnić te poświadczenia** , wykonując polecenie:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Aby **włączyć lub wyłączyć tę funkcję**, klucze rejestru _**UseLogonCredential**_ i _**Negotiate**_ w lokalizacji _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ muszą mieć wartość „1”. Jeśli tych kluczy **brakuje lub mają wartość „0”**, WDigest jest **wyłączony**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>Ochrona LSA (procesy chronione PP i PPL)

**Proces chroniony (PP)** i **lekki proces chroniony (PPL)** to **zabezpieczenia na poziomie jądra systemu Windows** , które mają zapobiegać nieautoryzowanemu dostępowi do poufnych procesów, takich jak **LSASS**. Model **PP** , wprowadzony w systemie **Windows Vista**, powstał pierwotnie na potrzeby egzekwowania zasad **DRM** i pozwalał chronić wyłącznie pliki binarne podpisane **specjalnym certyfikatem multimedialnym** . Dostęp do procesu oznaczonego jako **PP** mogą uzyskać wyłącznie inne procesy, które również są **procesami PP** i mają **równy lub wyższy poziom ochrony**; nawet wtedy jest to możliwe **jedynie z ograniczonymi prawami dostępu** , chyba że wyraźnie zezwolono na szerszy dostęp.

**PPL**, wprowadzony w systemie **Windows 8.1**, to bardziej elastyczna odmiana PP. Umożliwia **szersze zastosowania** (np. w przypadku LSASS i usługi Defender), wprowadzając **„poziomy ochrony”** oparte na polu **EKU (Enhanced Key Usage) podpisu cyfrowego** . Poziom ochrony jest przechowywany w polu `EPROCESS.Protection`, które jest strukturą `PS_PROTECTION` zawierającą:
- **Typ** (`Protected` lub `ProtectedLight`)
- **Podpisujący** (np. `WinTcb`, `Lsa`, `Antimalware` itp.)

Struktura ta jest zapisana w jednym bajcie i określa, **kto może uzyskać dostęp do kogo**:
- **Procesy o wyższej wartości poziomu podpisującego mogą uzyskiwać dostęp do tych o niższej wartości**
- **Procesy PPL nie mogą uzyskiwać dostępu do procesów PP**
- **Procesy niechronione nie mogą uzyskiwać dostępu do żadnych procesów PPL ani PP**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Co należy wiedzieć z perspektywy ofensywnej

- Gdy **LSASS działa jako proces PPL**, próby otwarcia go za pomocą `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` ze zwykłego kontekstu administratora **kończą się niepowodzeniem z błędem `0x5 (Access Denied)`**, nawet jeśli włączono `SeDebugPrivilege`.
- Możesz **sprawdzić poziom ochrony LSASS** za pomocą narzędzi takich jak Process Hacker lub programowo, odczytując wartość `EPROCESS.Protection`.
- LSASS ma zazwyczaj poziom `PsProtectedSignerLsa-Light` (`0x41`), do którego dostęp mają **wyłącznie procesy podpisane sygnatariuszem wyższego poziomu**, takim jak `WinTcb` (`0x61` lub `0x62`).
- PPL to **ograniczenie obowiązujące wyłącznie w przestrzeni użytkownika**; **kod działający na poziomie jądra może je całkowicie obejść**.
- PPL dla LSASS **nie zapobiega zrzucaniu poświadczeń, jeśli możesz wykonać kod powłoki w jądrze** lub **wykorzystać proces o wysokich uprawnieniach z odpowiednim dostępem**.
- **Ustawienie lub usunięcie PPL** wymaga ponownego uruchomienia albo zmiany **ustawień Secure Boot/UEFI**, które mogą utrwalić ustawienie PPL nawet po cofnięciu zmian w rejestrze.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Utworzenie procesu PPL podczas uruchamiania (udokumentowane API)

System Windows udostępnia udokumentowany sposób żądania poziomu Protected Process Light dla procesu potomnego podczas jego tworzenia, za pomocą rozszerzonej listy atrybutów uruchamiania. Nie omija to wymagań dotyczących podpisu — obraz docelowy musi być podpisany dla żądanej klasy sygnatariusza.

Podstawowy przebieg w C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Uwagi i ograniczenia:
- Użyj `STARTUPINFOEX` z funkcjami `InitializeProcThreadAttributeList` i `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, a następnie przekaż `EXTENDED_STARTUPINFO_PRESENT` do `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Ochronę `DWORD` można ustawić na stałe, takie jak `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` lub `PROTECTION_LEVEL_LSA_LIGHT`.
- Proces potomny zostanie uruchomiony jako PPL tylko wtedy, gdy jego obraz jest podpisany dla tej klasy sygnatariusza; w przeciwnym razie tworzenie procesu kończy się niepowodzeniem, zazwyczaj z błędem `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- To nie jest obejście zabezpieczeń — to obsługiwane API przeznaczone dla odpowiednio podpisanych obrazów. Przydaje się do wzmacniania zabezpieczeń narzędzi lub weryfikowania konfiguracji chronionych przez PPL.

Przykładowe użycie wiersza poleceń z minimalnym programem ładującym:<sup>[[1]](#references)</sup>
- Sygnatariusz antimalware: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- Sygnatariusz LSA-light: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Opcje obejścia zabezpieczeń PPL:**

Jeśli chcesz zrzucić LSASS mimo PPL, masz 3 główne możliwości:
1. **Użyj podpisanego sterownika jądra (np. Mimikatz + mimidrv.sys)** , aby **usunąć flagę ochrony LSASS**:

![Wynik działania sterownika Mimikatz mimidrv, pokazujący interakcję z ochroną poświadczeń](../../images/mimidrv.png)

2. **Użyj własnego podatnego sterownika (BYOVD)** , aby uruchomić własny kod jądra i wyłączyć ochronę. Narzędzia takie jak **PPLKiller**, **gdrv-loader** czy **kdmapper** umożliwiają takie działanie.
3. **Przejmij istniejący uchwyt do LSASS** z innego procesu, który ma go otwarty (np. procesu antywirusowego), a następnie **zduplikuj go** w swoim procesie. Na tej technice opiera się metoda `pypykatz live lsa --method handledup`.
4. **Wykorzystaj proces o wysokich uprawnieniach** , który pozwoli załadować dowolny kod do swojej przestrzeni adresowej lub do innego procesu o wysokich uprawnieniach, skutecznie omijając ograniczenia PPL. Przykład znajdziesz w [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) lub [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Sprawdź bieżący stan ochrony LSA (PPL/PP) dla LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Podczas uruchamiania **`mimikatz privilege::debug sekurlsa::logonpasswords`** prawdopodobnie pojawi się błąd o kodzie `0x00000005` spowodowany tą ochroną.

- Więcej informacji na temat tego sprawdzenia: [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard**, funkcja dostępna wyłącznie w **systemie Windows 10 (edycje Enterprise i Education)**, zwiększa bezpieczeństwo poświadczeń komputera za pomocą **trybu wirtualnego bezpiecznego (VSM)** i **zabezpieczeń opartych na wirtualizacji (VBS)**. Wykorzystuje rozszerzenia wirtualizacji procesora, aby odizolować kluczowe procesy w chronionej przestrzeni pamięci, poza zasięgiem głównego systemu operacyjnego. Ta izolacja uniemożliwia dostęp do pamięci VSM nawet jądru systemu, skutecznie chroniąc poświadczenia przed atakami takimi jak **pass-the-hash**. **Lokalny urząd zabezpieczeń (LSA)** działa w tym bezpiecznym środowisku jako element zaufany, natomiast proces **LSASS** w głównym systemie operacyjnym pełni jedynie funkcję pośrednika komunikującego się z LSA w VSM.

Domyślnie funkcja **Credential Guard** jest nieaktywna i wymaga ręcznego włączenia w organizacji. Ma ona kluczowe znaczenie dla poprawy zabezpieczeń przed narzędziami takimi jak **Mimikatz**, które mają ograniczone możliwości wyodrębniania poświadczeń. Luki w zabezpieczeniach nadal można jednak wykorzystać, dodając niestandardowe **dostawcy obsługi zabezpieczeń (SSP)** , aby przechwytywać poświadczenia w postaci zwykłego tekstu podczas prób logowania.

Aby sprawdzić, czy funkcja **Credential Guard** jest włączona, można skontrolować klucz rejestru _**LsaCfgFlags**_ w _**HKLM\System\CurrentControlSet\Control\LSA**_ . Wartość „**1**” oznacza włączenie z **blokadą UEFI**, „**2**” — bez blokady, a „**0**” oznacza, że funkcja nie jest włączona. To sprawdzenie rejestru jest dobrym wskaźnikiem, ale nie stanowi jedynego kroku wymaganego do włączenia funkcji Credential Guard. Szczegółowe wskazówki oraz skrypt programu PowerShell do włączenia tej funkcji są dostępne w Internecie.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Aby uzyskać wyczerpujące informacje i instrukcje dotyczące włączania funkcji **Credential Guard** w systemie Windows 10 oraz jej automatycznego włączania w zgodnych systemach **Windows 11 Enterprise i Education (wersja 22H2)**, odwiedź [dokumentację firmy Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Więcej informacji na temat implementowania niestandardowych dostawców SSP w celu przechwytywania poświadczeń zawiera [ten przewodnik](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>Tryb RDP RestrictedAdmin

W **systemach Windows 8.1 i Windows Server 2012 R2** wprowadzono kilka nowych funkcji zabezpieczeń, w tym _**tryb Restricted Admin dla protokołu RDP**_. Ten tryb zaprojektowano w celu zwiększenia bezpieczeństwa przez ograniczenie ryzyka związanego z atakami typu [**pass the hash**](https://blog.ahasayen.com/pass-the-hash/).

Tradycyjnie podczas łączenia się ze zdalnym komputerem za pośrednictwem protokołu RDP poświadczenia są przechowywane na komputerze docelowym. Stanowi to poważne zagrożenie dla bezpieczeństwa, zwłaszcza w przypadku kont o podwyższonych uprawnieniach. Wprowadzenie _**trybu Restricted Admin**_ znacznie ogranicza to ryzyko.

Po nawiązaniu połączenia RDP za pomocą polecenia **mstsc.exe /RestrictedAdmin** uwierzytelnianie na komputerze zdalnym odbywa się bez przechowywania na nim poświadczeń. Takie podejście gwarantuje, że w przypadku infekcji złośliwym oprogramowaniem lub uzyskania przez złośliwego użytkownika dostępu do serwera zdalnego dane uwierzytelniające nie zostaną przejęte, ponieważ nie są przechowywane na serwerze.

Warto pamiętać, że w **trybie ograniczonego administratora** próby uzyskania dostępu do zasobów sieciowych z sesji RDP nie będą używać Twoich osobistych danych uwierzytelniających; zamiast nich używana jest **tożsamość komputera** .

Ta funkcja stanowi istotny krok naprzód w zabezpieczaniu połączeń pulpitu zdalnego i ochronie poufnych informacji przed ujawnieniem w przypadku naruszenia bezpieczeństwa.

![Diagram pamięci RAM systemu Windows w kontekście wyodrębniania danych uwierzytelniających](../../images/RAM.png)

Więcej szczegółowych informacji można znaleźć w [tym źródle](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Poświadczenia buforowane

System Windows zabezpiecza **dane uwierzytelniające domeny** za pośrednictwem **lokalnego urzędu zabezpieczeń (LSA)**, obsługując procesy logowania przy użyciu protokołów bezpieczeństwa, takich jak **Kerberos** i **NTLM**. Jedną z kluczowych funkcji systemu Windows jest możliwość buforowania **ostatnich dziesięciu logowań do domeny** , dzięki czemu użytkownicy mogą nadal uzyskiwać dostęp do swoich komputerów, nawet gdy **kontroler domeny jest niedostępny** — to duże udogodnienie dla użytkowników laptopów, którzy często przebywają poza siecią swojej firmy.

Liczbę buforowanych logowań można zmienić za pomocą określonego **klucza rejestru lub zasad grupy**. Aby wyświetlić lub zmienić to ustawienie, używa się następującego polecenia:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

Dostęp do tych buforowanych danych uwierzytelniających jest ściśle kontrolowany — tylko konto **SYSTEM** ma niezbędne uprawnienia, aby je wyświetlić. Administratorzy, którzy potrzebują dostępu do tych informacji, muszą to zrobić z uprawnieniami użytkownika SYSTEM. Dane uwierzytelniające są przechowywane w lokalizacji: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

Narzędzie **Mimikatz** może służyć do wyodrębniania tych buforowanych danych uwierzytelniających za pomocą polecenia `lsadump::cache`.

Więcej informacji zawiera oryginalne [źródło](http://juggernaut.wikidot.com/cached-credentials).<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Użytkownicy chronieni

Członkostwo w **grupie Użytkownicy chronieni** zapewnia kilka ulepszeń w zakresie bezpieczeństwa, gwarantując użytkownikom wyższy poziom ochrony przed kradzieżą i niewłaściwym wykorzystaniem danych uwierzytelniających:

- **Delegowanie danych uwierzytelniających (CredSSP)**: Nawet jeśli w ustawieniach zasad grupy włączono opcję **Zezwalaj na delegowanie domyślnych danych uwierzytelniających** , dane uwierzytelniające użytkowników chronionych w postaci zwykłego tekstu nie będą buforowane.
- **Windows Digest**: Począwszy od systemów **Windows 8.1 i Windows Server 2012 R2**, system nie będzie buforować danych uwierzytelniających użytkowników chronionych w postaci zwykłego tekstu, niezależnie od stanu funkcji Windows Digest.
- **NTLM**: System nie będzie buforować danych uwierzytelniających użytkowników chronionych w postaci zwykłego tekstu ani jednokierunkowych funkcji NT (NTOWF).
- **Kerberos**: W przypadku użytkowników chronionych uwierzytelnianie Kerberos nie będzie generować kluczy **DES** ani **RC4** i nie będzie buforować danych uwierzytelniających w postaci zwykłego tekstu ani kluczy długoterminowych po początkowym uzyskaniu biletu przyznającego bilety (TGT).
- **Logowanie w trybie offline**: Podczas logowania ani odblokowywania kont użytkowników chronionych nie będzie tworzony buforowany weryfikator, co oznacza, że logowanie w trybie offline nie jest obsługiwane w przypadku tych kont.

Te zabezpieczenia są aktywowane, gdy użytkownik należący do **grupy Użytkownicy chronieni** zaloguje się na urządzeniu. Dzięki temu wdrażane są kluczowe środki bezpieczeństwa, które chronią przed różnymi metodami przejęcia danych uwierzytelniających.

Więcej szczegółowych informacji można znaleźć w oficjalnej [dokumentacji](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group).<sup>[[10]](#references)</sup>

**Tabela z** [**dokumentacji**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003 — wersja RTM | Windows Server 2003 SP1 lub nowszy | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Operatorzy kont       | Operatorzy kont        | Operatorzy kont                                                             | Operatorzy kont            |
| Administrator           | Administrator            | Administrator                                                                 | Administrator                |
| Administratorzy          | Administratorzy           | Administratorzy                                                                | Administratorzy               |
| Operatorzy kopii zapasowych        | Operatorzy kopii zapasowych         | Operatorzy kopii zapasowych                                                              | Operatorzy kopii zapasowych             |
| Wydawcy certyfikatów         |                          |                                                                               |                              |
| Administratorzy domeny           | Administratorzy domeny            | Administratorzy domeny                                                                 | Administratorzy domeny                |
| Kontrolery domeny      | Kontrolery domeny       | Kontrolery domeny                                                            | Kontrolery domeny           |
| Administratorzy przedsiębiorstwa       | Administratorzy przedsiębiorstwa        | Administratorzy przedsiębiorstwa                                                             | Administratorzy przedsiębiorstwa            |
|                         |                          |                                                                               | Administratorzy kluczy przedsiębiorstwa        |
|                         |                          |                                                                               | Administratorzy kluczy                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Operatorzy drukowania         | Operatorzy drukowania          | Operatorzy drukowania                                                               | Operatorzy drukowania              |
|                         |                          | Kontrolery domeny tylko do odczytu                                                  | Kontrolery domeny tylko do odczytu |
| Replikator              | Replikator               | Replikator                                                                    | Replikator                   |
| Administratorzy schematu           | Administratorzy schematu            | Administratorzy schematu                                                                 | Administratorzy schematu                |
| Operatorzy serwerów        | Operatorzy serwerów         | Operatorzy serwerów                                                              | Operatorzy serwerów             |

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [CreateProcessAsPPL – minimalny program uruchamiający proces PPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Struktura STARTUPINFOEX (interfejs API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (interfejs API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (interfejs API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – kontekst i działanie od wewnątrz](https://itm4n.github.io/lsass-runasppl/)
- [6] [Tryb ograniczonego administratora dla RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Buforowane poświadczenia – wiki Juggernaut AppSec](http://juggernaut.wikidot.com/cached-credentials)
- [8] [Uwierzytelnianie WDigest (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Zarządzanie funkcją Credential Guard usługi Windows Defender (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Grupa zabezpieczeń Użytkownicy chronieni (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Dodatek C: Chronione konta i grupy w usłudze Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
