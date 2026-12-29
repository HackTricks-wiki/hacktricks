# <span class="translation-source-anchor" id="linux-hardening"></span>Fortalecimento do Linux

{{#include ../banners/hacktricks-training.md}}

Use esta seção para investigar hosts Linux, entender os limites de privilégio e revisar os controles que restringem o acesso local. Comece pelo [básico do Linux](linux-basics/README.md) e pela [lista de verificação de escalonamento de privilégios](main-system-information/linux-privilege-escalation-checklist.md) para uma avaliação geral e, em seguida, consulte o tópico relevante abaixo.

- [Básico do Linux](linux-basics/README.md): metodologia de escalonamento de privilégios, comandos úteis, variáveis de ambiente e formas de contornar restrições.
- [Principais informações do sistema](main-system-information/README.md): kernel, módulos, sudo, comportamento do sistema de arquivos, jails e a lista de verificação de escalonamento.
- [Informações de usuários](user-information/README.md): identidades Linux, grupos, encaminhamento do agente SSH e integração com o Active Directory.
- [Arquivos e permissões interessantes](interesting-files-permissions/README.md): caminhos graváveis, recursos, comportamento de SUID, NFS, expansão de curingas e SELinux.
- [Informações de rede](network-information/README.md): serviços locais, sockets e exemplos de exploração relacionados à rede.
- [Informações sobre software](software-information/README.md): módulos de autenticação e superfícies de ataque específicas de aplicativos.
- [Processos, crontab, systemd e D-Bus](processes-crontab-systemd-dbus/README.md): execução agendada e comunicação entre processos.
- [Contêineres e namespaces](containers-namespaces/README.md): ambientes de execução, limites de isolamento e fortalecimento de contêineres.
- [Abuso de arquivos de controle de políticas do AppArmor](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): avalie se um auxiliar privilegiado pode gravar em um arquivo de controle do AppArmor aberto por um usuário local.
- [Pós-exploração](post-exploitation/README.md): descoberta de credenciais, persistência e técnicas de acompanhamento no nível do host.

Em kernels afetados, a abertura de um arquivo de controle de políticas do securityfs do AppArmor por um usuário sem privilégios pode ser bem-sucedida, embora uma gravação direta seja negada. Se um auxiliar privilegiado herdar esse arquivo como stdout, a gravação poderá alterar a política carregada; esse é um caminho de ataque local distinto de simplesmente encontrar um perfil de contêiner fraco. Verifique as correções do kernel do fornecedor e do auxiliar antes de testá-lo.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Resposta a incidentes

Para aquisição em hosts ativos, evidências do sistema de arquivos e triagem de rastreamentos de chamadas de sistema, use [Forense em Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). A seção [telemetria eBPF e busca por rootkits](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) aborda programas e mapas BPF. Para syslog, diários, auditd, históricos de comandos e histórico de eventos USB, use [análise de logs do Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Consultoria técnica da Qualys sobre o CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Base de conhecimento sobre a vulnerabilidade CrackArmor do Ubuntu](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
