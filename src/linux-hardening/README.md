# <span class="translation-source-anchor" id="linux-hardening"></span>Linux-verharding

{{#include ../banners/hacktricks-training.md}}

Gebruik hierdie afdeling om Linux-gashere te ondersoek, voorreggrense te verstaan en die kontroles te hersien wat plaaslike toegang beperk. Begin met die [Linux-basiese beginsels](linux-basics/README.md) en die [kontrolelys vir voorregverhoging](main-system-information/linux-privilege-escalation-checklist.md) vir ’n algemene beoordeling, en volg dan die toepaslike onderwerp hieronder.

- [Linux-basiese beginsels](linux-basics/README.md): metodologie vir voorregverhoging, nuttige opdragte, omgewingsveranderlikes en maniere om beperkings te omseil.
- [Belangrike stelselinligting](main-system-information/README.md): kern, modules, sudo, lêerstelselgedrag, tronke en die kontrolelys vir voorregverhoging.
- [Gebruikersinligting](user-information/README.md): Linux-identiteite, groepe, SSH-agentaanstuur en Active Directory-integrasie.
- [Interessante lêers en toestemmings](interesting-files-permissions/README.md): skryfbare paaie, vermoëns, SUID-gedrag, NFS, jokertekenuitbreiding en SELinux.
- [Netwerkinligting](network-information/README.md): plaaslike dienste, sokkette en voorbeelde van netwerkverwante uitbuiting.
- [Sagteware-inligting](software-information/README.md): verifikasiemodules en toepassingspesifieke aanvaloppervlakke.
- [Prosesse, crontab, systemd en D-Bus](processes-crontab-systemd-dbus/README.md): geskeduleerde uitvoering en interproseskommunikasie.
- [Houers en naamruimtes](containers-namespaces/README.md): looptydomgewings, isolasiegrense en houerverharding.
- [Misbruik van AppArmor-beleidbeheerlêers](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): beoordeel of ’n bevoorregte hulpprogram na ’n AppArmor-beheerleêr kan skryf wat deur ’n plaaslike gebruiker oopgemaak is.
- [Ná uitbuiting](post-exploitation/README.md): opsporing van geloofsbriewe, volharding en opvolgtegnieke op gasheervlak.

Op geaffekteerde kerne kan ’n onbevoorregte gebruiker ’n AppArmor securityfs-beleidbeheerlêer oopmaak, selfs al word ’n direkte skryfpoging geweier. As ’n bevoorregte hulpprogram daardie lêer as stdout erf, kan die skryfhandeling die gelaaide beleid verander; dit is ’n afsonderlike plaaslike aanvalspad en nie bloot ’n geval waar ’n swak houerprofiel gevind word nie. Gaan die regstellings vir die verskaffer se kern en hulpprogram na voordat jy dit toets.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Insidentreaksie

Vir verkryging op ’n aktiewe gasheer, lêerstelselbewyse en triage van stelseloproepnasporings, gebruik [Linux-forensika](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). Die afdeling oor [eBPF-telemetrie en opsporing van rootkits](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) dek BPF-programme en -kaarte. Vir syslog, joernale, auditd, opdraggeskiedenisse en USB-gebeurtenisgeskiedenis, gebruik [Linux-logontleding](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Qualys se tegniese CrackArmor-advies](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Ubuntu se kennisbasis oor die CrackArmor-kwesbaarheid](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
