# <span class="translation-source-anchor" id="linux-hardening"></span>Посилення захисту Linux

{{#include ../banners/hacktricks-training.md}}

Використовуйте цей розділ, щоб досліджувати хости Linux, розуміти межі привілеїв і перевіряти засоби контролю, що обмежують локальний доступ. Для загальної оцінки почніть з [основ Linux](linux-basics/README.md) і [контрольного списку підвищення привілеїв](main-system-information/linux-privilege-escalation-checklist.md), а потім перейдіть до відповідної теми нижче.

- [Основи Linux](linux-basics/README.md): методологія підвищення привілеїв, корисні команди, змінні середовища та способи обходу обмежень.
- [Основна інформація про систему](main-system-information/README.md): ядро, модулі, sudo, поведінка файлової системи, ізольовані середовища та контрольний список підвищення привілеїв.
- [Інформація про користувачів](user-information/README.md): ідентифікатори Linux, групи, пересилання агента SSH та інтеграція з Active Directory.
- [Цікаві файли та дозволи](interesting-files-permissions/README.md): доступні для запису шляхи, можливості, поведінка SUID, NFS, розгортання шаблонів і SELinux.
- [Інформація про мережу](network-information/README.md): локальні служби, сокети та приклади експлуатації мережевих вразливостей.
- [Інформація про програмне забезпечення](software-information/README.md): модулі автентифікації та специфічні для застосунків поверхні атаки.
- [Процеси, crontab, systemd і D-Bus](processes-crontab-systemd-dbus/README.md): заплановане виконання та міжпроцесна взаємодія.
- [Контейнери та простори імен](containers-namespaces/README.md): середовища виконання, межі ізоляції та посилення захисту контейнерів.
- [Зловживання файлами керування політиками AppArmor](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): перевірте, чи може привілейований допоміжний процес записувати у файл керування AppArmor, відкритий локальним користувачем.
- [Післяексплуатаційні дії](post-exploitation/README.md): пошук облікових даних, закріплення в системі та подальші методи на рівні хоста.

У вразливих ядрах відкриття непривілейованим користувачем файла керування політиками AppArmor у securityfs може бути успішним, хоча прямий запис заборонено. Якщо привілейований допоміжний процес успадковує цей файл як stdout, його запис може змінити завантажену політику; це окремий локальний шлях атаки, не пов’язаний із простим виявленням слабкого профілю контейнера. Перш ніж тестувати це, перевірте наявність виправлень для ядра від постачальника та допоміжного процесу.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Реагування на інциденти

Для збирання даних із працюючого хоста, дослідження доказів у файловій системі та аналізу трас системних викликів скористайтеся розділом [Криміналістичний аналіз Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). У його розділі [Телеметрія eBPF і пошук руткітів](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) розглянуто програми й карти BPF. Для syslog, журналів, auditd, історії команд і журналу подій USB скористайтеся розділом [Аналіз журналів Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Технічне повідомлення Qualys про CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [База знань Ubuntu про вразливість CrackArmor](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
