# <span class="translation-source-anchor" id="shadow-credentials"></span>Credenciales sombra

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Introducción <a href="#3f17" id="3f17"></a>

**Consulta la publicación original para conocer [toda la información sobre esta técnica](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

En resumen, controlar el **`msDS-KeyCredentialLink`** de un usuario o equipo puede permitir que un atacante añada una credencial de clave, se autentique como ese objeto con PKINIT y, cuando el KDC y la cuenta admiten los flujos necesarios, use el ticket resultante con `S4U2Self`/de usuario a usuario para recuperar el hash NT del objeto.<sup>[[1]](#references)</sup>

En la publicación se describe un método para configurar **credenciales de autenticación con claves pública y privada** y obtener un **Ticket de servicio** único que incluye el hash NTLM del objetivo. Este proceso implica el NTLM_SUPPLEMENTAL_CREDENTIAL cifrado dentro del Certificado de Atributos de Privilegio (PAC), que se puede descifrar.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Requisitos

Para aplicar esta técnica, deben cumplirse ciertas condiciones:<sup>[[1]](#references)</sup>

- Se necesita al menos un controlador de dominio de Windows Server 2016.
- El controlador de dominio debe tener instalado un certificado digital de autenticación de servidor.
- El esquema del directorio debe incluir `msDS-KeyCredentialLink`; los requisitos prácticos de plataforma que describe la investigación son un DC con Windows Server 2016 o posterior y un certificado compatible con PKINIT en el KDC. Comprueba la combinación de esquemas y DC del dominio en lugar de asumir que solo la etiqueta del nivel funcional del dominio determina si se puede explotar.
- Se requiere una cuenta con derechos delegados para modificar el atributo msDS-KeyCredentialLink del objeto objetivo.

## <span class="translation-source-anchor" id="abuse"></span>Abuso

El abuso de Key Trust en objetos de equipo abarca más pasos que obtener un Ticket de concesión de tickets (TGT) y el hash NTLM. Entre las opciones se incluyen:<sup>[[1]](#references)</sup>

1. Crear un **ticket plateado RC4** para actuar como usuarios privilegiados en el host previsto.
2. Usar el TGT con **S4U2Self** para suplantar a **usuarios privilegiados**, lo que requiere modificar el Ticket de servicio para añadir una clase de servicio al nombre del servicio.

Una ventaja significativa del abuso de Key Trust es que se limita a la clave privada generada por el atacante, evita delegar a cuentas potencialmente vulnerables y no requiere crear una cuenta de equipo, que podría ser difícil de eliminar.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Herramientas

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker usa DSInternals para manipular `msDS-KeyCredentialLink` desde C#. Whisker y su equivalente en Python, **pyWhisker**, permiten añadir, listar, eliminar y borrar credenciales de clave.<sup>[[2]](#references)[[4]](#references)</sup>

Las funciones de **Whisker** incluyen:

- **Añadir**: Genera un par de claves y añade una credencial de clave.
- **Listar**: Muestra todas las entradas de credenciales de clave.
- **Eliminar**: Borra una credencial de clave especificada.
- **Borrar**: Elimina todas las credenciales de clave, lo que podría interrumpir el uso legítimo de WHfB.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker lleva el flujo de trabajo a **sistemas tipo UNIX** con Impacket y PyDSInternals, e incluye operaciones para listar, agregar y quitar, así como para importar y exportar archivos JSON.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray enumera objetos del dominio sobre los que el operador tiene permisos como `GenericWrite`/`GenericAll`, intenta añadir credenciales de clave de forma generalizada e incluye modos de limpieza/recursivos. La difusión generalizada es disruptiva y llamativa; usa objetivos explícitos y conserva cada DeviceID añadido para poder eliminarlo con precisión.<sup>[[3]](#references)</sup>

ADWS puede transportar la escritura de credenciales de clave cuando se filtra LDAP directo. Consulta el [flujo de trabajo SOAPy ADWS](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Credenciales Shadow: abuso de la asignación de cuentas mediante confianza en claves para tomar el control de cuentas](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker: herramienta para tomar el control de cuentas de AD manipulando msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray: herramienta para distribuir credenciales Shadow por un dominio](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker: versión en Python de la herramienta Shadow Credentials](https://github.com/ShutdownRepo/pywhisker)
- [5] [Wiki de SOAPy – Explotación posterior](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
