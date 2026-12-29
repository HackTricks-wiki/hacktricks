# <span class="translation-source-anchor" id="linux-hardening"></span>Ojačavanje Linuxa

{{#include ../banners/hacktricks-training.md}}

Koristite ovaj odeljak da istražite Linux hostove, razumete granice privilegija i pregledate kontrole koje ograničavaju lokalni pristup. Počnite od [osnova Linuxa](linux-basics/README.md) i [kontrolne liste za eskalaciju privilegija](main-system-information/linux-privilege-escalation-checklist.md) za opštu procenu, a zatim pređite na relevantnu temu u nastavku.

- [Osnove Linuxa](linux-basics/README.md): metodologija eskalacije privilegija, korisne komande, promenljive okruženja i zaobilaženje ograničenja.
- [Glavne informacije o sistemu](main-system-information/README.md): kernel, moduli, sudo, ponašanje sistema datoteka, zatvorena okruženja i kontrolna lista za eskalaciju.
- [Informacije o korisnicima](user-information/README.md): Linux identiteti, grupe, prosleđivanje SSH agenta i integracija sa Active Directory-jem.
- [Zanimljive datoteke i dozvole](interesting-files-permissions/README.md): putanje sa dozvolom za upis, mogućnosti, SUID ponašanje, NFS, proširivanje džokera i SELinux.
- [Informacije o mreži](network-information/README.md): lokalni servisi, soketi i primeri eksploatacije povezani s mrežom.
- [Informacije o softveru](software-information/README.md): moduli za autentifikaciju i površine za napad specifične za aplikacije.
- [Procesi, crontab, systemd i D-Bus](processes-crontab-systemd-dbus/README.md): zakazano izvršavanje i međuprocesna komunikacija.
- [Kontejneri i imenski prostori](containers-namespaces/README.md): izvršna okruženja, granice izolacije i ojačavanje kontejnera.
- [Zloupotreba datoteke za kontrolu AppArmor pravila](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): proverite da li privilegovani pomoćni program može da upisuje u AppArmor kontrolnu datoteku koju je otvorio lokalni korisnik.
- [Aktivnosti nakon eksploatacije](post-exploitation/README.md): pronalaženje akreditiva, održavanje pristupa i naknadne tehnike na nivou hosta.

Na pogođenim kernelima, otvaranje AppArmor securityfs datoteke za kontrolu pravila kao neprivilegovani korisnik može uspeti iako je direktan upis odbijen. Ako privilegovani pomoćni program nasledi tu datoteku kao standardni izlaz, njegov upis može da izmeni učitano pravilo; ovo je zaseban lokalni put za napad, različit od pukog pronalaženja slabo zaštićenog profila kontejnera. Pre testiranja proverite ispravke za kernel i pomoćni program koje je obezbedio dobavljač.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Odgovor na incidente

Za prikupljanje podataka sa aktivnog hosta, dokaze iz sistema datoteka i trijažu syscall tragova koristite [Linux forenziku](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). Odeljak o [eBPF telemetriji i potrazi za rootkitovima](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) obrađuje BPF programe i mape. Za syslog, dnevnike, auditd, istoriju komandi i istoriju USB događaja koristite [analizu Linux dnevnika](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Tehničko saopštenje kompanije Qualys o CrackArmor-u](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Baza znanja o ranjivosti CrackArmor u Ubuntu-u](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
