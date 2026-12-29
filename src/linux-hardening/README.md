# <span class="translation-source-anchor" id="linux-hardening"></span>Fortalecimiento de Linux

{{#include ../banners/hacktricks-training.md}}

Usa esta sección para investigar hosts Linux, comprender los límites de privilegios y revisar los controles que restringen el acceso local. Empieza con los [fundamentos de Linux](linux-basics/README.md) y la [lista de verificación de escalada de privilegios](main-system-information/linux-privilege-escalation-checklist.md) para una evaluación general; luego, consulta el tema pertinente a continuación.

- [Fundamentos de Linux](linux-basics/README.md): metodología de escalada de privilegios, comandos útiles, variables de entorno y formas de eludir restricciones.
- [Información principal del sistema](main-system-information/README.md): kernel, módulos, sudo, comportamiento del sistema de archivos, jaulas y la lista de verificación de escalada.
- [Información de usuarios](user-information/README.md): identidades de Linux, grupos, reenvío del agente SSH e integración con Active Directory.
- [Archivos interesantes y permisos](interesting-files-permissions/README.md): rutas con permisos de escritura, capacidades, comportamiento de SUID, NFS, expansión de comodines y SELinux.
- [Información de red](network-information/README.md): servicios locales, sockets y ejemplos de explotación relacionados con la red.
- [Información del software](software-information/README.md): módulos de autenticación y superficies de ataque específicas de las aplicaciones.
- [Procesos, crontab, systemd y D-Bus](processes-crontab-systemd-dbus/README.md): ejecución programada y comunicación entre procesos.
- [Contenedores y espacios de nombres](containers-namespaces/README.md): entornos de ejecución, límites de aislamiento y fortalecimiento de contenedores.
- [Abuso de archivos de control de políticas de AppArmor](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): evalúa si un asistente con privilegios puede escribir en un archivo de control de AppArmor que haya abierto un usuario local.
- [Pos-explotación](post-exploitation/README.md): búsqueda de credenciales, persistencia y técnicas posteriores a nivel del host.

En kernels afectados, un usuario sin privilegios puede abrir un archivo de control de políticas de securityfs de AppArmor, aunque se deniegue la escritura directa. Si un asistente con privilegios hereda ese archivo como stdout, su escritura puede modificar la política cargada; esta es una vía de ataque local distinta de limitarse a encontrar un perfil de contenedor débil. Comprueba las correcciones del kernel del proveedor y del asistente antes de probarlo.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Respuesta ante incidentes

Para la adquisición de datos de hosts activos, las pruebas del sistema de archivos y el análisis inicial de trazas de llamadas al sistema, consulta [Informática forense en Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). Su sección sobre [telemetría de eBPF y búsqueda de rootkits](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) abarca programas y mapas BPF. Para syslog, diarios, auditd, historiales de comandos y el historial de eventos USB, consulta [Análisis de registros de Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Asesoría técnica de Qualys sobre CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Base de conocimientos sobre la vulnerabilidad CrackArmor de Ubuntu](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
