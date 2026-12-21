# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Abuso del controlador de refrigeración supervisora

{{#include ../banners/hacktricks-training.md}}

Para conocer los requisitos previos de seguridad de procesos de OT antes de una evaluación activa, consulta [Evaluación de OT/ICS y seguridad](README.md#assessment-priorities).

Un gestor del sistema de refrigeración coordina los controladores de los compresores y de las vitrinas, pero no las enfría directamente. Por tanto, el acceso a su interfaz de gestión puede dar control sobre muchos dispositivos subordinados mediante la distribución normal de configuraciones. Esto es distinto de cambiar un termostato o controlar directamente un compresor.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Inicio de sesión con código de mantenimiento derivado de la fecha

En los administradores de sistemas Danfoss afectados, un inicio de sesión XML alternativo acepta un código derivado de la fecha del controlador en lugar de la contraseña de una cuenta.<sup>[[1]](#references)[[2]](#references)</sup> En el SM800 y el SC255, Synacktiv rastreó los atributos `eds_only` y `quantum_only` a través de `xml_load_file` y `check_authorize` hasta `check_code_of_day`. Su aviso también muestra que `read_date_time` en `xml.cgi` revela la fecha del controlador sin autenticación.<sup>[[1]](#references)</sup> Claroty encontró una ruta `getauth` correspondiente en el AK-SM 800A, pero ocultó sus atributos de activación; no debe suponerse que los nombres de atributos de los modelos anteriores funcionen en esa plataforma.<sup>[[2]](#references)</sup>

Synacktiv documenta la consulta de fecha sin autenticación de la siguiente manera:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

El código no tiene ningún secreto específico del dispositivo: recuperar el algoritmo del [firmware](../hardware-physical-access/firmware-analysis/) puede generar una credencial válida para la fecha en dispositivos con la misma implementación afectada implementación.<sup>[[1]](#references)[[2]](#references)</sup> Confirma primero el modelo y el firmware. Una respuesta con la fecha, por sí sola, no demuestra que el inicio de sesión alternativo esté disponible ni que se haya obtenido una sesión.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Configuración masiva y uso indebido de los calentadores de desescarche

Tras obtener acceso administrativo, identifique los controladores de vitrinas asignados al gestor del sistema y determine si su función de distribución de configuración puede actualizarlos en conjunto. Un cambio del punto de consigna de una vitrina normalmente solo la calienta hasta alcanzar la temperatura ambiente. Para calentarla por encima de la temperatura ambiente, el control pertinente es el calentador eléctrico de desescarche del evaporador del controlador de la vitrina: el desescarche detiene la refrigeración y activa ese calentador hasta que un sensor o un temporizador finaliza el ciclo. En su lugar, se puede mantener activo el calentador cambiando el método de desescarche, la programación, la temperatura de finalización y el límite de tiempo. El administrador puede distribuir esos cambios entre numerosos equipos y suprimir las alarmas asociadas, convirtiendo un único compromiso de supervisión en un cambio de proceso en toda la tienda.<sup>[[3]](#references)</sup>

Esto representa un peligro para el proceso físico, no una prueba de concepto segura en un sistema en funcionamiento. Cuando existen, los limitadores térmicos pueden restringir el funcionamiento del calentador, pero el servicio continuo aún puede sobrecalentar una conexión eléctrica débil preexistente. Valida la configuración y el impacto únicamente en un laboratorio autorizado o de acuerdo con el plan de seguridad de procesos del operador.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Synacktiv: elusión de autenticación en los administradores de sistemas Danfoss SM800 y SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Congela el controlador, descongela la comida](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - No hace falta ser un Estado nación para calentar un refrigerador](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
