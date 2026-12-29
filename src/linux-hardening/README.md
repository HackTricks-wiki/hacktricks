# <span class="translation-source-anchor" id="linux-hardening"></span>Zabezpieczanie systemu Linux

{{#include ../banners/hacktricks-training.md}}

Skorzystaj z tej sekcji, aby zbadać hosty z systemem Linux, poznać granice uprawnień i przejrzeć mechanizmy ograniczające dostęp lokalny. Zacznij od [podstaw systemu Linux](linux-basics/README.md) i [listy kontrolnej eskalacji uprawnień](main-system-information/linux-privilege-escalation-checklist.md), aby przeprowadzić ogólną ocenę, a następnie przejdź do odpowiedniego tematu poniżej.

- [Podstawy systemu Linux](linux-basics/README.md): metodyka eskalacji uprawnień, przydatne polecenia, zmienne środowiskowe i sposoby omijania ograniczeń.
- [Główne informacje o systemie](main-system-information/README.md): jądro, moduły, sudo, działanie systemu plików, więzienia i lista kontrolna eskalacji uprawnień.
- [Informacje o użytkownikach](user-information/README.md): tożsamości w systemie Linux, grupy, przekazywanie agenta SSH i integracja z usługą Active Directory.
- [Interesujące pliki i uprawnienia](interesting-files-permissions/README.md): ścieżki z prawem zapisu, capabilities, działanie SUID, NFS, rozwijanie symboli wieloznacznych i SELinux.
- [Informacje o sieci](network-information/README.md): usługi lokalne, gniazda i przykłady wykorzystania luk związanych z siecią.
- [Informacje o oprogramowaniu](software-information/README.md): moduły uwierzytelniania i powierzchnie ataku specyficzne dla aplikacji.
- [Procesy, crontab, systemd i D-Bus](processes-crontab-systemd-dbus/README.md): zaplanowane wykonywanie zadań i komunikacja międzyprocesowa.
- [Kontenery i przestrzenie nazw](containers-namespaces/README.md): środowiska uruchomieniowe, granice izolacji i wzmacnianie zabezpieczeń kontenerów.
- [Nadużywanie plików sterujących polityką AppArmor](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): sprawdź, czy uprzywilejowany program pomocniczy może zapisywać do pliku sterującego AppArmor otwartego przez użytkownika lokalnego.
- [Działania po uzyskaniu dostępu](post-exploitation/README.md): wyszukiwanie danych uwierzytelniających, utrzymywanie dostępu i dalsze techniki na poziomie hosta.

W przypadku podatnych jąder otwarcie pliku sterującego polityką w securityfs AppArmor przez nieuprzywilejowanego użytkownika może się powieść, mimo że bezpośredni zapis jest zabroniony. Jeśli uprzywilejowany program pomocniczy dziedziczy ten plik jako standardowe wyjście, jego zapis może zmienić załadowaną politykę; jest to odrębna lokalna ścieżka ataku, inna niż samo znalezienie słabego profilu kontenera. Przed testowaniem sprawdź poprawki dostawcy dotyczące jądra i programu pomocniczego.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Reagowanie na incydenty

Aby przeprowadzić pozyskiwanie danych z działającego hosta, zebrać dowody z systemu plików i analizować ślady wywołań systemowych, skorzystaj z [informatyki śledczej w systemie Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). Sekcja [telemetria eBPF i wykrywanie rootkitów](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) omawia programy i mapy BPF. Informacje o syslog, dziennikach, auditd, historii poleceń i historii zdarzeń USB znajdziesz w [analizie dzienników systemu Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Ostrzeżenie techniczne Qualys dotyczące CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Baza wiedzy Ubuntu o podatności CrackArmor](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
