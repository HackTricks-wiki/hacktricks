# <span class="translation-source-anchor" id="open-vswitch-forwarded-skb-marker-stripping-to-esp-page-cache-writes"></span>Eliminación del marcador forwarded-skb de Open vSwitch en escrituras de la caché de páginas de ESP

{{#include ../../../banners/hacktricks-training.md}}

Un patrón útil para explotar el kernel de Linux consiste en **blanquear los metadatos de propiedad de un skb sin eliminar sus fragmentos ajenos** y luego enrutar ese skb a un consumidor que escribe directamente. En el caso de Open vSwitch (OVS), un fallo de la llamada a espacio de usuario elimina `SKBFL_SHARED_FRAG` de un skb `MSG_ZEROCOPY` que sigue activo; posteriormente, ESP descifra directamente sobre el folio de la caché de páginas de un archivo de solo lectura. Esto permite una escritura determinista en la caché de páginas local y se ha registrado con los identificadores CVE-2026-90049, CVE-2026-89487 y CVE-2026-80977.<sup>[[1]](#references)[[2]](#references)</sup>

Se trata de un problema de la clase Copy Fail/Dirty Frag, no de una corrupción clásica de memoria: no se necesita ninguna condición de carrera ni revelar direcciones, basta con que el archivo sea legible, y los bytes modificados quedan en la caché de páginas, no en el disco.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="security-invariant-foreign-fragments-must-remain-marked"></span>Invariante de seguridad: los fragmentos ajenos deben seguir marcados

`SKBFL_SHARED_FRAG` indica a los consumidores que escriben directamente que un fragmento de un skb podría apuntar a un almacenamiento que no poseen de forma exclusiva. La ruta rápida de ESP en `esp_input()` solo puede descifrar directamente un skb no lineal y no clonado cuando `skb_has_shared_frag()` es falso; de lo contrario, `skb_cow_data()` crea primero almacenamiento privado. Esta comprobación del lado del consumidor se añadió después de Dirty Frag.<sup>[[5]](#references)</sup>

Por tanto, el invariante tiene dos partes independientes:<sup>[[2]](#references)[[4]](#references)[[5]](#references)</sup>

1. Los procesos que escriben directamente deben comprobar `SKBFL_SHARED_FRAG` y copiar los datos compartidos antes de modificarlos.
2. Toda ruta de clonación, combinación, transferencia o reenvío debe conservar el marcador mientras la página ajena siga adjunta.

Fragnesia infringió la segunda regla al mover los descriptores de fragmentos en `skb_try_coalesce()`. La ruta de OVS es sutilmente distinta: no transfiere el fragmento en absoluto; elimina el marcador **directamente en el skb original y luego sigue reenviándolo**.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="unprivileged-ovs-reachability"></span>Accesibilidad de OVS sin privilegios

El plano de datos del kernel de OVS se controla mediante familias genéricas de netlink, como `ovs_datapath`, `ovs_vport`, `ovs_flow` y `ovs_packet`. Sus operaciones que modifican el estado usan `GENL_UNS_ADMIN_PERM`, que tiene en cuenta los espacios de nombres, por lo que un proceso ejecutado con `unshare -Urn` obtiene el `CAP_NET_ADMIN` necesario para crear un plano de datos, conectar un veth e instalar acciones de flujo dentro de su propio espacio de nombres de red. Al resolver la familia OVS también se puede cargar automáticamente `openvswitch.ko`; este vector de ataque no requiere `CAP_SYS_MODULE` en el host, ni `ovs-vsctl` ni `ovs-vswitchd`.<sup>[[2]](#references)[[7]](#references)</sup>

La distinción importante es entre dos tipos de llamadas a espacio de usuario:<sup>[[2]](#references)[[7]](#references)</sup>

- Un **fallo de flujo** envía el paquete a `ovs-vswitchd`; si falla la llamada a espacio de usuario, normalmente se descarta el paquete.
- Una acción explícita `OVS_ACTION_ATTR_USERSPACE` envía una copia prestada a un ID de puerto seleccionado y, después, ejecuta las acciones posteriores sobre el skb original.

Por tanto, un atacante puede instalar un flujo con esta estructura:<sup>[[1]](#references)[[2]](#references)</sup>

```text
in_port(1),ipv4 -> USERSPACE(pid=<unbound-portid>), OUTPUT(0)
```

Ningún receptor está asociado al ID de puerto seleccionado, por lo que la acción de espacio de usuario falla de forma predecible, mientras que la acción `OUTPUT` que viene después mantiene vivo el paquete original.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause-skb_tx_error-on-a-packet-that-survives"></span>Causa raíz: `skb_tx_error()` sobre un paquete que sobrevive

La ruta de error vulnerable de la llamada a espacio de usuario de OVS invoca `skb_tx_error(skb)`. Ese ayudante se diseñó para un envío fallido tras el cual se libera el skb; completa el seguimiento de zerocopy mediante `skb_zcopy_clear()`, cuya máscara de flags también eliminaba históricamente `SKBFL_SHARED_FRAG`. OVS ignoró el error de la acción de espacio de usuario y continuó con su lista de acciones, incumpliendo el contrato de ciclo de vida del ayudante.<sup>[[1]](#references)[[2]](#references)</sup>

La transición de estado explotable es:<sup>[[2]](#references)</sup>

```text
before failed upcall: flags=0xb, nr_frags=1, page-cache folio attached
skb_tx_error():       zerocopy flags, including SHARED_FRAG, are cleared
after failed upcall:  flags=0x0, nr_frags=1, same folio still attached
OUTPUT:               unmarked skb continues to local ESP input
```

Esto solo funciona cuando `skb_zcopy()` encuentra estado zerocopy. Un fragmento que solo tenga `SKBFL_SHARED_FRAG` no basta; `MSG_ZEROCOPY` resulta útil porque crea `SKBFL_ZEROCOPY_ENABLE | SKBFL_SHARED_FRAG` y también establece `SKBFL_DONT_ORPHAN`. Esto último hace que `skb_orphan_frags()` omita la sustitución de las páginas ajenas durante la copia de OVS al espacio de usuario.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="building-the-write-primitive"></span>Construcción de la primitiva de escritura

El desencadenante de extremo a extremo consta de los siguientes componentes.<sup>[[2]](#references)[[3]](#references)</sup>

1. Entrar en espacios de nombres privados de usuario y de red con `unshare -Urn`.
2. Asignar un archivo de destino legible con `PROT_READ | MAP_SHARED`.
3. Usar un espacio de nombres de red independiente para el emisor y un par veth; el bucle local copiaría las páginas prestadas y destruiría la primitiva.
4. Crear un datapath de OVS y el flujo fallido `USERSPACE` seguido de `OUTPUT`.
5. Instalar un estado XFRM ESP en modo transporte sobre UDP con `rfc4106(gcm(aes))` y el puerto UDP 4500.
6. Enviar un datagrama `MSG_ZEROCOPY` con un iovec estructurado como `[ESP header | mapped file bytes | invalid ICV]`.

El estado XFRM usa 20 bytes de material de clave AES-128-GCM: 16 bytes de clave AES seguidos de la sal RFC 4106 de cuatro bytes. Para un IV explícito de ocho bytes elegido, la confidencialidad de la carga útil empieza con el bloque contador `salt || IV || be32(2)`; el valor de contador 1 enmascara el resultado de autenticación en su lugar.<sup>[[2]](#references)[[6]](#references)</sup>

```bash
ip xfrm state add src 10.99.99.1 dst 10.99.99.2 proto esp \
  spi 0x42434445 mode transport \
  aead 'rfc4106(gcm(aes))' \
  0x000102030405060708090a0b0c0d0e0f11223344 128 \
  encap espinudp 4500 4500 0.0.0.0
```

Una vez que OVS elimina el marcador, ESP sigue la ruta sin copia y ejecuta `plaintext = ciphertext XOR keystream` sobre el fragmento respaldado por el archivo. La autenticación se comprueba **después** de esta transformación, por lo que un ICV no válido compuesto íntegramente por ceros hace que el paquete falle con `-EBADMSG` solo después de que los bytes de la caché de páginas ya hayan cambiado.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="converting-gcm-into-chosen-bytes"></span>Conversión de GCM en bytes elegidos

Para el byte actual `C` y el byte deseado `P`, el primer byte del flujo de claves de la carga útil debe ser `C XOR P`. Con la clave AES y la sal fijas, se recorre un sufijo de 16 bits del IV explícito y se precalcula un sufijo para cada posible primer byte del flujo de claves:<sup>[[2]](#references)[[3]](#references)[[6]](#references)</sup>

```text
for n in 0..0xffff:
    iv = 0xcccccccc || 0x0000 || be16(n)
    k0 = AES_K(salt || iv || be32(2))[0]
    first_suffix_for[k0] ??= n
```

La implementación pública limita el texto cifrado a 32 bytes y avanza un byte el fragmento del archivo por cada paquete. El primer byte elegido sobrescribe el primer byte colateral del paquete anterior; `pread()` actualiza `C` antes de cada paquete, se omiten los bytes iguales y se acorta el último paquete para que las escrituras no sobrepasen el intervalo solicitado. Así, una tabla de búsqueda de 256 entradas convierte la primitiva en una escritura en la caché de páginas de contenido elegido con granularidad de byte, a razón de aproximadamente un paquete por cada byte distinto.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="page-cache-write-to-root"></span>Escritura en la caché de páginas para obtener root

Un objetivo práctico es un ejecutable setuid-root existente. La PoC reemplaza los primeros 160 bytes por un ELF estático completo que contiene un único `PT_LOAD` de lectura y ejecución en una dirección fija, no contiene `PT_INTERP` y tiene código que llama a `setuid(0)` antes de `execve("/bin/sh", ...)`. Esto evita hacer suposiciones sobre el punto de entrada del binario original, la disposición PIE, el cargador dinámico o las reubicaciones.<sup>[[2]](#references)[[3]](#references)</sup>

La modificación es visible en todos los espacios de nombres de usuario porque la caché de páginas no está aislada por espacios de nombres. El folio alterado no se marca como sucio, por lo que no se vuelve a escribir; ejecuta el objetivo mientras siga residente, y luego descarta la corrupción temporal con `posix_fadvise(..., POSIX_FADV_DONTNEED)` para que las lecturas posteriores vuelvan a cargar el contenido original del disco.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exposure-checks-and-mitigation"></span>Comprobaciones de exposición y mitigación

Comprueba primero el kernel real del proveedor. Las condiciones relevantes de exposición son los espacios de nombres de usuario sin privilegios, la disponibilidad o presencia de OVS y la disponibilidad de una implementación de ESP.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
unshare -Urn true 2>/dev/null && echo 'user+net namespaces available'
sysctl user.max_user_namespaces kernel.unprivileged_userns_clone \
  kernel.apparmor_restrict_unprivileged_userns 2>/dev/null
lsmod | grep openvswitch
modprobe -n -v openvswitch esp4 esp6 2>/dev/null
modinfo esp4 esp6 2>/dev/null | grep -E '^(name|alias):'
```

Actualiza a un kernel que incluya la serie completa de correcciones; la reparación final cubre la ruta de recirculación y evita modificar el estado compartido de `skb_shinfo()`, además de corregir un problema relacionado de eliminación de marcadores en `skb_zerocopy()`.<sup>[[1]](#references)[[2]](#references)</sup>

Si no se usa OVS, impide tanto la carga mediante alias como la carga por nombre con una regla `install` de modprobe, en lugar de depender únicamente de `blacklist`. Si el host no termina IPsec y ESP es modular, el mismo control puede eliminar el destino de descifrado.<sup>[[2]](#references)</sup>

```conf
# /etc/modprobe.d/disable-unused-network-surfaces.conf
install openvswitch /bin/false
install esp4 /bin/false
install esp6 /bin/false
```

Estas reglas no sirven si un módulo ya está cargado o si la función está integrada en el kernel. Deshabilitar los espacios de nombres de usuario sin privilegios también elimina la fuente de capacidades de espacio de nombres, pero puede perjudicar los navegadores, Flatpak, Podman y otras cargas de trabajo de aislamiento y contenedores.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="review-lessons"></span>Lecciones de la revisión

Al auditar redes de copia cero, no limites la búsqueda a los auxiliares que copian o mueven fragmentos. Identifica también los auxiliares de error o finalización que borran indicadores agrupados y, después, verifica que todos los llamadores respeten el contrato documentado sobre el ciclo de vida de skb. Un bit de propiedad de página agrupado con bits del ciclo de vida de zerocopy es sensible desde el punto de vista de la seguridad, incluso cuando el código que lo borra nunca accede directamente a un fragmento.<sup>[[1]](#references)[[2]](#references)</sup>

Una corrección sólida debe cubrir todas las rutas por las que puede sobrevivir el skb, incluida la continuación de acciones y la recirculación, y debe tener en cuenta que los clones comparten `skb_shinfo()`. En el lado del consumidor, un fallo de autenticación no revierte las escrituras de texto sin formato que ya haya realizado una transformación AEAD in situ, por lo que las comprobaciones de almacenamiento externo deben hacerse antes de iniciar el descifrado.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Serie de correcciones de Doyensec para netdev: net: no elimines los marcadores de fragmentos zerocopy de un skb reenviado](https://lore.kernel.org/netdev/4B5CCA6E-2C49-4F86-8C4E-E1BE15C16C0A@doyensec.com/T/#t)
- [2] [Doyensec: la eliminación de marcadores de skb reenviado en Open vSwitch permite una escalada local de privilegios (LPE) determinista mediante la caché de páginas de ESP](https://blog.doyensec.com/2026/09/17/ovs.html)
- [3] [Prueba de concepto `ovs-pagecache-write` de Doyensec](https://github.com/doyensec/ovs-pagecache-write)
- [4] [Corrección de Linux para la ruta de coalescencia original de Fragnesia (`f84eca581739`)](https://github.com/torvalds/linux/commit/f84eca5817390257cef78013d0112481c503b4a3)
- [5] [Comprobación de fragmentos compartidos del consumidor ESP de Linux (`f4c50a4034e6`)](https://github.com/torvalds/linux/commit/f4c50a4034e6)
- [6] [RFC 4106: Uso del modo Galois/Counter (GCM) en ESP de IPsec](https://datatracker.ietf.org/doc/html/rfc4106)
- [7] [Documentación de la ruta de datos del kernel de Open vSwitch](https://docs.openvswitch.org/en/latest/topics/datapath/)

{{#include ../../../banners/hacktricks-training.md}}
