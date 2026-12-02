# <span class="translation-source-anchor" id="shadow-credentials"></span>Ukryte poświadczenia

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Wprowadzenie <a href="#3f17" id="3f17"></a>

**Sprawdź oryginalny wpis, aby poznać [wszystkie informacje o tej technice](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

Podsumowując, kontrola nad atrybutem **`msDS-KeyCredentialLink`** użytkownika lub komputera może pozwolić atakującemu dodać poświadczenie klucza, uwierzytelnić się jako dany obiekt za pomocą PKINIT, a następnie — jeśli KDC i konto obsługują wymagane przepływy — użyć otrzymanego biletu z `S4U2Self`/user-to-user, aby odzyskać skrót NT obiektu.<sup>[[1]](#references)</sup>

W artykule opisano metodę konfiguracji **poświadczeń uwierzytelniania za pomocą klucza publicznego i prywatnego**, aby uzyskać unikatowy **bilet usługi** zawierający skrót NTLM celu. Proces ten obejmuje zaszyfrowane NTLM_SUPPLEMENTAL_CREDENTIAL w certyfikacie atrybutów uprawnień (PAC), które można odszyfrować.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Wymagania

Aby zastosować tę technikę, muszą być spełnione określone warunki:<sup>[[1]](#references)</sup>

- Wymagany jest co najmniej jeden kontroler domeny Windows Server 2016.
- Na kontrolerze domeny musi być zainstalowany certyfikat cyfrowy do uwierzytelniania serwera.
- Schemat katalogu musi zawierać `msDS-KeyCredentialLink`; praktyczne wymagania platformy opisane w badaniu obejmują kontroler domeny Windows Server 2016 lub nowszy oraz certyfikat obsługujący PKINIT na KDC. Sprawdź schemat domeny i konfigurację kontrolerów domeny, zamiast zakładać, że o możliwości wykorzystania podatności decyduje wyłącznie etykieta poziomu funkcjonalności domeny.
- Wymagane jest konto z delegowanymi uprawnieniami do modyfikowania atrybutu msDS-KeyCredentialLink obiektu docelowego.

## <span class="translation-source-anchor" id="abuse"></span>Nadużycie

Nadużycie Key Trust w przypadku obiektów komputerów obejmuje działania wykraczające poza uzyskanie biletu TGT (Ticket Granting Ticket) i skrótu NTLM. Dostępne opcje obejmują:<sup>[[1]](#references)</sup>

1. Utworzenie **biletu silver na RC4**, aby działać jako uprzywilejowani użytkownicy na docelowym hoście.
2. Użycie TGT z **S4U2Self** w celu podszywania się pod **uprzywilejowanych użytkowników**, co wymaga zmodyfikowania biletu usługi w celu dodania klasy usługi do nazwy usługi.

Istotną zaletą nadużycia Key Trust jest to, że ogranicza się ono do klucza prywatnego wygenerowanego przez atakującego, dzięki czemu nie trzeba delegować uprawnień do potencjalnie podatnych kont ani tworzyć konta komputera, którego usunięcie mogłoby być trudne.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Narzędzia

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker używa DSInternals do manipulowania `msDS-KeyCredentialLink` z poziomu C#. Whisker i jego odpowiednik w Pythonie, **pyWhisker**, obsługują dodawanie, wyświetlanie, usuwanie i czyszczenie poświadczeń klucza.<sup>[[2]](#references)[[4]](#references)</sup>

Funkcje **Whisker** obejmują:

- **Add**: Generuje parę kluczy i dodaje poświadczenie klucza.
- **List**: Wyświetla wszystkie wpisy poświadczeń klucza.
- **Remove**: Usuwa określone poświadczenie klucza.
- **Clear**: Usuwa wszystkie poświadczenia klucza, co może zakłócić prawidłowe korzystanie z WHfB.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker przenosi ten przepływ pracy na **systemy uniksopodobne** z wykorzystaniem Impacket i PyDSInternals, obejmując operacje list/add/remove oraz importu/eksportu JSON.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray wylicza obiekty domeny, wobec których operator ma uprawnienia takie jak `GenericWrite`/`GenericAll`, próbuje masowo dodawać poświadczenia klucza i oferuje tryby czyszczenia/rekurencyjny. Szerokie masowe dodawanie jest destrukcyjne i rzuca się w oczy; używaj jawnie określonych celów i zachowuj każdy dodany DeviceID, aby móc go precyzyjnie usunąć.<sup>[[3]](#references)</sup>

ADWS może przenosić zapis poświadczeń klucza, gdy bezpośredni ruch LDAP jest filtrowany. Zobacz [procedurę SOAPy ADWS](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Shadow Credentials: nadużywanie mapowania kont na podstawie zaufania do klucza w celu przejęcia konta](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker — narzędzie do przejmowania kont AD przez manipulowanie msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray — narzędzie do masowego dodawania Shadow Credentials w domenie](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker — wersja narzędzia Shadow Credentials napisana w Pythonie](https://github.com/ShutdownRepo/pywhisker)
- [5] [Wiki SOAPy – posteksploatacja](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
