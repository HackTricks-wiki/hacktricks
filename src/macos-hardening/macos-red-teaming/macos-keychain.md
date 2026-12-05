# <span class="translation-source-anchor" id="macos-keychain"></span>Llavero de macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Llavero principal

- El **llavero del usuario** (`~/Library/Keychains/login.keychain-db`), que se usa para almacenar **credenciales específicas del usuario** , como contraseñas de aplicaciones, contraseñas de Internet, certificados generados por el usuario, contraseñas de red y claves públicas/privadas generadas por el usuario.
- El **llavero del sistema** (`/Library/Keychains/System.keychain`), que almacena **credenciales de todo el sistema** , como contraseñas de Wi‑Fi, certificados raíz del sistema, claves privadas del sistema y contraseñas de aplicaciones del sistema.<sup>[[1]](#references)</sup>
  - Es posible encontrar otros componentes, como certificados, en `/System/Library/Keychains/*`
- El **llavero de protección de datos** por usuario aparece como **Elementos locales** o **iCloud** en Acceso a Llaveros. Es independiente de `login.keychain-db` e incluye elementos solo locales y sincronizables; `security` es principalmente una herramienta para llaveros basados en archivos, así que un resultado breve de `dump-keychain` no descarta que haya credenciales aquí.<sup>[[5]](#references)</sup>
- En **iOS** solo hay un **llavero** , ubicado en `/private/var/Keychains/`. Esta carpeta también contiene bases de datos para `TrustStore`, autoridades de certificación (`caissuercache`) y entradas OSCP (`ocspache`).
  - Las aplicaciones solo tendrán acceso a su área privada del llavero, según su identificador de aplicación.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Acceso a contraseñas del llavero

Un llavero basado en **archivos** que se haya copiado no está en texto sin formato. El descifrado sin conexión de sus elementos protegidos requiere la contraseña del llavero o material de clave equivalente; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) está diseñado para este formato.<sup>[[1]](#references)</sup> Esto es distinto de una lectura en vivo en una sesión de usuario desbloqueada, donde los controles de acceso a los elementos pueden permitir la lectura o mostrar una solicitud sin volver a pedir la contraseña de inicio de sesión. El llavero de protección de datos tiene un modelo distinto de protección y de grupos de acceso.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Protecciones de las entradas del llavero

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ACL de los llaveros basados en archivos

Las reglas de ACL de `SecAccess` y de listas de particiones que se describen a continuación corresponden a los llaveros **basados en archivos** . Los elementos del llavero de protección de datos utilizan grupos de acceso de firma de código y condiciones opcionales de `SecAccessControl`; no deduzcas su accesibilidad a partir de un volcado de ACL de un llavero basado en archivos.<sup>[[5]](#references)</sup>

Cada entrada de un llavero basado en archivos se rige por **listas de control de acceso (ACL)** , que determinan quién puede realizar distintas acciones sobre la entrada del llavero, entre ellas:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: permite al titular obtener el secreto en texto sin formato.
- **`kSecACLAuthorizationExportWrapped`**: permite al titular obtener el secreto en texto sin formato, cifrado con otra contraseña proporcionada.
- **`kSecACLAuthorizationAny`**: permite al titular realizar cualquier acción.

Las ACL también incluyen una **lista de aplicaciones de confianza** que pueden realizar estas acciones sin mostrar una solicitud. Esta lista puede ser:<sup>[[1]](#references)</sup>

- **N`il`** (no se requiere autorización, **todo el mundo es de confianza**)
- Una lista **vacía** (no hay **nadie de confianza** )
- **Lista** de **aplicaciones** específicas.

Además, la entrada podría contener la clave **`kSecACLAuthorizationPartitionID`,** que se utiliza para identificar el **teamid, apple** y el **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Si se especifica el **teamid** , la aplicación debe tener el **mismo teamid** para **acceder al valor** de la entrada **sin** que aparezca una **solicitud**.
- Si se especifica **apple** , la aplicación debe estar **firmada** por **Apple**.
- Si se indica el **cdhash** , la **aplicación** debe tener el **cdhash** específico.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Crear una entrada de llavero basada en archivos

Cuando se crea una **nueva** **entrada** mediante **`Keychain Access.app`**, se aplican las siguientes reglas:<sup>[[1]](#references)</sup>

- Todas las aplicaciones pueden cifrar.
- **Ninguna aplicación** puede exportar ni descifrar (sin solicitarlo al usuario).
- Todas las aplicaciones pueden ver la comprobación de integridad.
- Ninguna aplicación puede cambiar las ACL.
- El **partitionID** se establece en **`apple`**.

Cuando una **aplicación crea una entrada en el llavero**, las reglas son ligeramente distintas:<sup>[[1]](#references)</sup>

- Todas las aplicaciones pueden cifrar.
- Solo la **aplicación que la crea** (o cualquier otra aplicación añadida explícitamente) puede exportar o descifrar (sin solicitarlo al usuario).
- Todas las aplicaciones pueden ver la comprobación de integridad.
- Ninguna aplicación puede cambiar las ACL.
- El **partitionID** se establece en **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Acceso al llavero

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S` establece la lista de particiones del elemento, mientras que `-k` proporciona la contraseña actual del llavero necesaria para realizar ese cambio; la opción que acepta la contraseña está obsoleta.<sup>[[4]](#references)</sup> Que la actualización se complete correctamente no demuestra que una lectura posterior no genere una solicitud: un prototipo deshabilitado observado seguía mostrando una solicitud de confirmación al consultar el elemento mediante `Security.framework`. Un ID de partición coincidente es solo una parte de las comprobaciones de ACL y de aplicaciones de confianza descritas anteriormente, así que verifica la ruta de lectura real.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> La **enumeración y extracción de secretos del llavero** que **no genera una solicitud** puede realizarse con la herramienta [**LockSmith**](https://github.com/its-a-feature/LockSmith)
>
> Otros puntos de conexión de la API se encuentran en el código fuente de [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Enumera y obtén **información** sobre cada entrada del llavero mediante el **Security Framework** , o también puedes consultar la herramienta de línea de comandos de código abierto de Apple [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Algunos ejemplos de API:<sup>[[1]](#references)</sup>

- La API **`SecItemCopyMatching`** proporciona información sobre cada entrada y hay algunos atributos que puedes establecer al usarla:
  - **`kSecReturnData`**: Si es verdadero, intentará descifrar los datos (establécelo en falso para evitar posibles ventanas emergentes).
  - **`kSecReturnRef`**: Obtiene una referencia a un objeto de clave, certificado o identidad; los elementos de contraseña no tienen esta representación de objeto. Usa `kSecReturnPersistentRef` para identificar una contraseña en una consulta posterior y específica.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: Obtiene metadatos sobre las entradas.
  - **`kSecMatchLimit`**: Cuántos resultados devolver.
  - **`kSecClass`**: Tipo de entrada del llavero.

Obtén las **ACL** de cada entrada:<sup>[[1]](#references)</sup>

- Con la API **`SecAccessCopyACLList`** puedes obtener la **ACL del elemento del llavero**. Devuelve una lista de ACL (como `kSecACLAuthorizationExportClear` y las otras mencionadas anteriormente), donde cada entrada tiene:<sup>[[1]](#references)[[2]](#references)</sup>
  - Descripción
  - **Lista de aplicaciones de confianza**. Puede ser:
    - Una aplicación: /Applications/Slack.app
    - Un binario: /usr/libexec/airportd
    - Un grupo: group://AirPort

Exporta los datos:<sup>[[1]](#references)</sup>

- La API **`SecKeychainItemCopyContent`** obtiene el texto sin cifrar.
- La API **`SecItemExport`** exporta las claves y los certificados, pero puede que tengas que establecer contraseñas para exportar el contenido cifrado.

Y estos son los **requisitos** para poder **exportar un secreto sin mostrar un aviso**:<sup>[[1]](#references)</sup>

- Si hay **1 o más aplicaciones de confianza** en la lista:
  - Se necesitan las **autorizaciones** adecuadas (**`Nil`**, o formar **parte** de la lista de aplicaciones permitidas en la autorización para acceder a la información secreta).
  - La firma del código debe coincidir con **PartitionID**
  - La firma del código debe coincidir con la de una **aplicación de confianza** (o ser miembro del KeychainAccessGroup adecuado).
- Si **todas las aplicaciones son de confianza**:
  - Se necesitan las **autorizaciones** adecuadas
  - La firma del código debe coincidir con **PartitionID**
    - Si no hay **PartitionID**, no hace falta

> [!CAUTION]
> Por lo tanto, si hay **1 aplicación en la lista**, debes **inyectar código en esa aplicación**.
>
> Si se indica **apple** en **partitionID**, podrías acceder mediante **`osascript`** , de modo que cualquier elemento que confíe en todas las aplicaciones con apple en partitionID. Para esto también se podría usar **`Python`** .

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Dos atributos adicionales

- **Invisible**: Es una marca booleana para **ocultar** la entrada en la aplicación **UI** Keychain<sup>[[1]](#references)</sup>
- **General**: Sirve para almacenar **metadatos** (por lo que NO ESTÁN CIFRADOS)<sup>[[1]](#references)</sup>
  - Microsoft almacenaba en texto sin formato todos los tokens de actualización para acceder a puntos de conexión sensibles.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Llavero de protección de datos: enumerar y, luego, consultar un elemento

Ejecuta `SecItemCopyMatching` desde una **aplicación firmada en el contexto de inicio de sesión del usuario de destino** con `kSecUseDataProtectionKeychain: true`; no des por sentado que `security dump-keychain` ni una consulta SecItem predeterminada hayan buscado en este almacén. El proceso que realiza la llamada solo ve los grupos de acceso para los que está autorizado.<sup>[[5]](#references)</sup>

Si el código de prueba se ejecuta dentro de otro proceso, su acceso al llavero de protección de datos se rige por los derechos de la aplicación anfitriona. Inspecciona los derechos firmados reales con `codesign -d --entitlements - /path/to/Target.app` y consulta [los derechos de firma de código de macOS](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) para comprobaciones relacionadas.<sup>[[7]](#references)</sup>

Primero solicita **solo los atributos** de una clase de elemento. `kSecAttrSynchronizableAny` incluye tanto las coincidencias locales como las sincronizables con iCloud; si se omite, se excluyen los elementos sincronizables.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` evita que aparezca la interfaz de autenticación durante una enumeración amplia, a costa de omitir las coincidencias protegidas.<sup>[[9]](#references)</sup> Si hace falta, repite la operación con `kSecClassInternetPassword`.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

Para leer un secreto de forma autorizada, crea una consulta **nueva** y específica para el elemento seleccionado (por ejemplo, clase, servicio y cuenta), establece `kSecReturnData: true` y `kSecMatchLimit: kSecMatchLimitOne`, y cuenta con que se requiera autenticación específica del elemento o se produzca un error. **No** combines `kSecReturnData` con `kSecMatchLimitAll` para elementos de contraseña.<sup>[[10]](#references)</sup> El resultado `errSecItemNotFound` también puede deberse a un almacén incorrecto, un filtro de sincronización o la falta de un derecho para el grupo de acceso, y no a que no exista la credencial.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [#OBTS v5.0: «Lock Picking the macOS Keychain» — Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Desarrollador de Apple — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist: una nueva versión del ladrón de información MacSync para macOS apunta a los entusiastas de las criptomonedas y a los desarrolladores](https://securelist.com/macsync-new-version/121383/)
- [4] [Espejo de la página del manual de security(1) de Apple](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Sobre las API y las implementaciones del llavero en Mac](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Foros para desarrolladores de Apple — SecItem: conceptos fundamentales](https://developer.apple.com/forums/thread/724023)
- [7] [Foros para desarrolladores de Apple — SecItem: errores frecuentes y prácticas recomendadas](https://developer.apple.com/forums/thread/724013)
- [8] [Desarrollador de Apple — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Cómo acceder a los elementos del llavero con Face ID o Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Desarrollador de Apple — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
