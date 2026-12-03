# <span class="translation-source-anchor" id="shell-startup-aliases-and-history"></span>Inicio de shell, alias e historial

{{#include ../../banners/hacktricks-training.md}}

Un comando de shell puede comportarse de manera diferente al ejecutable con el mismo nombre si un alias, una función, un archivo de inicio o una variable de entorno cambia la forma en que se ejecuta. Comprueba estos elementos antes de confiar en el resultado de un comando o de suponer que un script usa el mismo PATH que una sesión interactiva.

## <span class="translation-source-anchor" id="inspect-the-current-shell"></span>Inspeccionar el shell actual

```bash
printf '%s\n' "$SHELL" "$PATH"
type -a ls sudo curl 2>/dev/null
alias
command -V python3
history | tail -50
```

`type` y `command -V` revelan si un nombre se resuelve como alias, función, comando integrado o archivo. `command -v` y `which` quizá no ofrezcan la misma información sobre alias y funciones. El historial del shell puede revelar comandos o credenciales, pero puede estar incompleto, desactivado o permanecer en memoria hasta que termina la sesión.

Un archivo `.bashrc` modificado puede definir un alias de `sudo` que imita una solicitud de contraseña, registra la respuesta y se la pasa al comando real. Esto puede ocultar la interceptación de credenciales sin modificar el ejecutable `sudo` ni `PATH`.<sup>[[5]](#references)</sup> El shell debe leer el archivo de inicio modificado y expandir el alias.<sup>[[7]](#references)</sup> De forma predeterminada, Bash no interactivo no expande alias a menos que esté habilitada la opción `expand_aliases`.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="review-startup-and-history-files"></span>Revisar los archivos de inicio y del historial

```bash
ls -la ~/.bashrc ~/.bash_profile ~/.profile ~/.zshrc ~/.zprofile ~/.bash_history ~/.zsh_history 2>/dev/null
ls -ld /etc/profile /etc/profile.d /etc/bash.bashrc 2>/dev/null
printenv HISTFILE HISTSIZE HISTCONTROL BASH_ENV ENV 2>/dev/null
```

Un archivo de inicio en el que el usuario pueda escribir puede ejecutar comandos cuando se inicie un shell en el futuro. Un archivo de inicio de todo el sistema o el archivo de inicio de un usuario con privilegios es más delicado si una cuenta con menos privilegios puede modificarlo. Bash no interactivo también puede leer el archivo indicado por `BASH_ENV`; la página sobre [variables de entorno](linux-environment-variables.md#bash_env--env) explica este comportamiento y otros mecanismos de enganche del intérprete. Verifica qué archivos lee el shell real en sesiones de inicio de sesión, interactivas y no interactivas antes de afirmar que existe una vía de persistencia.

Inspecciona también los archivos cargados desde un archivo de inicio global. Por ejemplo, un literal `source /opt/app/venv/bin/activate` en `/etc/bash.bashrc` ejecuta el archivo de activación como código de shell cuando el shell lee ese archivo de inicio. Revisa el archivo de activación, los permisos del enlace simbólico y de los directorios superiores, y las ACL; un usuario con menos privilegios solo puede afectar a un shell privilegiado si ese shell o una tarea privilegiada lo carga posteriormente. Si el acceso de escritura depende de `sudoedit`, verifica primero la regla exacta de sudoers y el paquete sudo instalado, con los parches del proveedor; una cadena de versión del proyecto original por sí sola no demuestra la [exposición a la inyección de argumentos de sudoedit](../main-system-information/linux-privilege-escalation-checklist.md#sudo-and-suid-commands).

Revisa el historial, los archivos ocultos y las copias de seguridad en busca de secretos, como se describe en [usuarios y sesiones](../user-information/user-and-session-triage.md). Si un script privilegiado resuelve comandos por nombre, combina esta revisión con las [recomendaciones para secuestrar PATH](linux-environment-variables.md#path).

## <span class="translation-source-anchor" id="zsh-startup-redirection-and-compiled-files"></span>Redirección del inicio de zsh y archivos compilados

Con la configuración predeterminada de `RCS`, zsh lee `$ZDOTDIR/.zshenv` antes de las invocaciones normales, incluidas `zsh -c` y las de scripts; si `ZDOTDIR` no está definida, usa `$HOME`. Cuando un ejecutor de comandos acepta un mapa de entorno, comprueba si reenvía cualquiera de estas variables a un proceso zsh privilegiado. Un archivo `.zshenv` en el que se pueda escribir puede entonces ejecutarse **antes** del cuerpo del comando que el ejecutor verifica o incluye en su lista de permitidos. Esto requiere que el proceso privilegiado herede el directorio redirigido; `zsh -f` omite los archivos de inicio del usuario, pero no el `zshenv` global (a menudo `/etc/zshenv`, aunque las rutas varían según la distribución). La [página sobre la inyección en zsh de macOS](../../macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-bash-applications-injection.md#zsh-zdotdir) incluye un ejemplo mínimo con `ZDOTDIR`.<sup>[[1]](#references)[[2]](#references)</sup>

Un archivo `.zshenv.zwc` o `.zshrc.zwc` válido y más reciente se ejecuta en lugar del archivo de inicio de texto sin formato correspondiente. Si puedes escribir en el directorio de inicio, compilar un archivo modificado y luego restaurarlo a un texto sin formato aparentemente inofensivo puede dejar código ejecutable en la copia compilada. Esto es oscuridad, no cifrado. La prueba desechable de abajo muestra por qué no basta con inspeccionar solo el archivo de texto; no toca un directorio personal real.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

```bash
lab=$(mktemp -d)
printf '%s\n' 'print -r -- compiled > "$ZDOTDIR/result"' > "$lab/.zshenv"
zsh -f -c 'zcompile -R "$1"' _ "$lab/.zshenv"
printf '%s\n' 'print -r -- plaintext > "$ZDOTDIR/result"' > "$lab/.zshenv"
touch -d '2 minutes ago' "$lab/.zshenv"  # ensure the .zwc is newer
ZDOTDIR="$lab" zsh -c :
cat "$lab/result"  # compiled
zsh -f -c 'zcompile -t "$1"' _ "$lab/.zshenv.zwc"
```

Para un objetivo real, determina su `ZDOTDIR`/`HOME` efectivo, inspecciona tanto el texto como los archivos `.zwc` y comprueba las marcas de tiempo, la propiedad y los directorios superiores con permisos de escritura. Un archivo `.zwc` debe coincidir con el archivo de origen y ser más reciente para tener prioridad.<sup>[[1]](#references)[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Archivos de inicio y cierre de Zsh](https://zsh.sourceforge.io/Doc/Release/Files.html)
- [2] [Aviso sobre la inyección en el entorno de inicio del shell](https://github.com/openclaw/openclaw/security/advisories/GHSA-xgf2-vxv2-rrmg)
- [3] [Comandos integrados del shell Zsh: zcompile](https://zsh.sourceforge.io/Doc/Release/Shell-Builtin-Commands.html)
- [4] [El .zshrc.zwc que olvidaste comprobar](https://dfir.ch/posts/compiled_zsh/)
- [5] [Campaña de espionaje impulsada por IA apunta a la infraestructura Linux gubernamental](https://unit42.paloaltonetworks.com/ai-campaign-targets-linux-infrastructure/)
- [6] [Manual de Bash: alias](https://www.gnu.org/software/bash/manual/html_node/Aliases.html)
- [7] [Manual de Bash: archivos de inicio de Bash](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files)
{{#include ../../banners/hacktricks-training.md}}
