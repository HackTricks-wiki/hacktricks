# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Lista de verificação de escalação de privilégios no Linux

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Lista de verificação — escalação de privilégios no Linux



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Melhor ferramenta para procurar vetores de escalada local de privilégios no Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Informações do sistema](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Obtenha informações do **sistema operacional**
- [ ] Verifique o [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path); há alguma **pasta com permissão de escrita**?
- [ ] Verifique as [**variáveis de ambiente**](../linux-basics/linux-privilege-escalation/index.html#env-info); há algum dado confidencial?
- [ ] Procure [**exploits de kernel**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **usando scripts** (DirtyCow?)
- [ ] Antes de executar um PoC de kernel, verifique os **pré-requisitos reais**, não apenas `uname -r`: arquitetura, opções/módulos `CONFIG_*` necessários, criação de namespaces e mitigações ativas. Por exemplo, teste a disponibilidade de namespaces de usuário/rede com `unshare -Urn true`; exploits modernos de netfilter podem exigir `CONFIG_USER_NS`, namespaces de usuário sem privilégios e `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Verifique** se a [**versão do sudo** está vulnerável](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Assinatura do Dmesg** não pôde ser verificada](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Revise [**as configurações incorretas de módulos do kernel e carregamento de módulos**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations): `insmod`, `modinfo`, `lsmod`, `dmesg`, imposição de assinatura e `modules_disabled`.
- [ ] Verifique [**os caminhos de abuso de kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) caso o caminho do auxiliar possa ser modificado ou acionado.
- [ ] Verifique [**caminhos graváveis em /lib/modules**](kernel-modules-and-modprobe.md#writable-libmodules-review), incluindo arquivos `.ko*` e metadados `modules.*` com permissão de escrita.
- [ ] Mais enumeração do sistema ([data, estatísticas do sistema, informações da CPU, impressoras](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Enumere mais mecanismos de defesa](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Unidades](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Liste as unidades montadas**
- [ ] **Há alguma unidade não montada?**
- [ ] **Há credenciais no fstab?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Software instalado**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Verifique se há**[ **software útil**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **instalado**
- [ ] **Verifique se há** [**software vulnerável**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **instalado**
- [ ] No Debian/Ubuntu, verifique se a **verificação de interpretadores do needrestart** está instalada/ativada: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Versões vulneráveis ultrapassavam a fronteira de privilégios reutilizando `PYTHONPATH`/`RUBYLIB` controlados pelo invasor, competindo em uma condição de corrida em `/proc/<pid>/exe` ou examinando caminhos Perl controlados pelo invasor quando o APT ou o `unattended-upgrades` invocava o needrestart como root.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Processos](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Há algum **software desconhecido em execução**?
- [ ] Há algum software em execução com **mais privilégios do que deveria**?
- [ ] Pesquise **exploits para processos em execução** (especialmente para a versão em execução).
- [ ] Você consegue **modificar o binário** de algum processo em execução?
- [ ] **Monitore os processos** e verifique se algum processo interessante está sendo executado com frequência.
- [ ] Você consegue **ler** alguma **memória de processo** interessante (onde senhas poderiam estar armazenadas)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Tarefas agendadas/Cron?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] O [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)está sendo modificado por algum cron e você consegue **escrever** nele?
- [ ] Há algum [**curinga** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)em uma tarefa cron?
- [ ] Algum [**script modificável** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink)está sendo **executado** ou está dentro de uma **pasta modificável**?
- [ ] Você detectou algum **script** que poderia estar ou está sendo [**executado** com muita **frequência**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs)? (a cada 1, 2 ou 5 minutos)

### <span class="translation-source-anchor" id="services"></span>[Serviços](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Há algum arquivo **.service gravável** ?
- [ ] Há algum **binário gravável** executado por um **serviço**?
- [ ] Há algum **auxiliar, arquivo de configuração ou arquivo de ambiente gravável referenciado por uma unidade root** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Inspecione a unidade mesclada com `systemctl cat <unit>` e revise o [abuso de arquivos de serviço/socket](../interesting-files-permissions/write-to-root.md).
- [ ] Um fluxo de trabalho privilegiado sob demanda executa um auxiliar em um diretório gravável com menos privilégios? Verifique o auxiliar e seu diretório pai em busca de [execução como root de caminhos modificáveis pelo usuário](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries); auxiliares de curta duração podem aparecer somente enquanto o fluxo de trabalho estiver em execução.
- [ ] Há alguma **pasta gravável no PATH do systemd**?
- [ ] Há algum **arquivo drop-in de unidade do systemd gravável** em `/etc/systemd/system/<unit>.d/*.conf` que possa substituir `ExecStart`/`User`?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Temporizadores](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Algum **temporizador gravável**?

### [Sockets](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Algum arquivo **.socket gravável** ?
- [ ] Você consegue **se comunicar com algum socket**?
- [ ] **Sockets HTTP** com informações interessantes?
- [ ] Você consegue acessar uma [**API de runtime de contêiner ou agente de nó**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md), como `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` ou um endpoint do kubelet? Teste a API HTTP/gRPC bruta, mesmo quando a CLI usual dela não estiver disponível.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Você consegue **se comunicar com algum D-Bus**?

### <span class="translation-source-anchor" id="network"></span>[Rede](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Faça um inventário da rede para saber onde você está
- [ ] **Portas abertas às quais você não conseguia acessar** antes de obter um shell dentro da máquina?
- [ ] Você consegue **capturar o tráfego** usando `tcpdump`?

### <span class="translation-source-anchor" id="users"></span>[Usuários](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] **Enumeração** genérica de usuários/grupos
- [ ] Você tem um **UID muito alto**? A **máquina** é **vulnerável**?
- [ ] Você consegue [**escalar privilégios graças a um grupo**](../user-information/interesting-groups-linux-pe/index.html) ao qual pertence?
- [ ] Dados da **área de transferência** ?
- [ ] Política de senhas?
- [ ] Tente **usar** cada **senha conhecida** que você descobriu anteriormente para fazer login **com cada** **usuário** possível. Tente também fazer login sem uma senha.

### <span class="translation-source-anchor" id="writable-path"></span>[PATH gravável](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Se você tiver **permissão de gravação em alguma pasta do PATH** , talvez consiga escalar privilégios

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[Comandos SUDO e SUID](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Consegue executar **qualquer comando com sudo**? Pode usá-lo para LER, ESCREVER ou EXECUTAR qualquer coisa como root? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Se `sudo -l` permitir `sudoedit`, verifique a **injeção de argumentos do sudoedit** (CVE-2023-22809) por meio de `SUDO_EDITOR`/`VISUAL`/`EDITOR` para editar arquivos arbitrários em versões vulneráveis (`sudo -V` < 1.9.12p2). Exemplo: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Existe algum **binário SUID explorável**? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Os comandos [**sudo** são **limitados** pelo **caminho**? É possível **contornar** as restrições](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] [**Binário Sudo/SUID sem caminho especificado**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**Binário SUID com caminho especificado**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Contornar
- [ ] [**Vulnerabilidade de LD_PRELOAD**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Ausência de biblioteca .so no binário SUID**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) em uma pasta com permissão de escrita?
- [ ] [**RPATH/RUNPATH do SUID ou caminho de biblioteca com permissão de escrita**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] [**Há tokens SUDO disponíveis**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)? [**É possível criar um token SUDO**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] É possível [**ler ou modificar arquivos sudoers**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)?
- [ ] É possível [**modificar /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)?
- [ ] Comando [**DOAS do OpenBSD**](../linux-basics/linux-privilege-escalation/index.html#doas)

### <span class="translation-source-anchor" id="capabilities"></span>[Recursos](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Algum binário tem algum **recurso inesperado**?

### [ACLs](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Algum arquivo tem alguma **ACL inesperada**?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Sessões de shell abertas](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **tela**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**Gerador de números pseudoaleatórios previsível do OpenSSL - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Valores de configuração interessantes do SSH**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Arquivos interessantes](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Arquivos de perfil** - Ler dados confidenciais? Gravar para escalar privilégios?
- [ ] **Arquivos passwd/shadow** - Ler dados confidenciais? Gravar para escalar privilégios?
- [ ] **Verifique pastas geralmente interessantes** em busca de dados confidenciais
- [ ] **Arquivos em locais incomuns ou de sua propriedade,** aos quais você pode ter acesso ou nos quais pode alterar arquivos executáveis
- [ ] **Modificados** nos últimos minutos
- [ ] **Arquivos de banco de dados SQLite**
- [ ] **Arquivos ocultos**
- [ ] **Scripts/binários no PATH**
- [ ] **Arquivos da web** (senhas?)
- [ ] **Backups**?
- [ ] **Arquivos conhecidos que contêm senhas**: use **Linpeas** e **LaZagne**
- [ ] **Busca genérica**

### <span class="translation-source-anchor" id="writable-files"></span>[**Arquivos graváveis**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Modificar uma biblioteca Python** para executar comandos arbitrários?
- [ ] Você pode **modificar arquivos de log**? Exploit **Logtotten**
- [ ] Você pode **modificar /etc/sysconfig/network-scripts/**? Exploit para CentOS/Red Hat
- [ ] Você pode [**gravar em arquivos ini, int.d, systemd ou rc.d**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Outros truques**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Você pode [**explorar o NFS para elevar privilégios**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)?
- [ ] Você precisa [**escapar de um shell restrito**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)?



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Aviso do Sudo: edição arbitrária de arquivos com sudoedit](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Documentação do Oracle Linux: configuração de drop-ins do systemd](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: requisitos de exploração e pesquisa do CVE-2024-1086](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Comunicado de segurança da Qualys: escalações de privilégios locais no needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
