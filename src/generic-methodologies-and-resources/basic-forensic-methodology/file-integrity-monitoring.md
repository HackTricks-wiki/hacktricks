# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Monitoramento da integridade de arquivos

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Linha de base

Uma linha de base consiste em registrar um instantâneo de determinadas partes de um sistema para **compará-lo com um estado futuro e destacar alterações**.

Por exemplo, você pode calcular e armazenar o hash de cada arquivo do sistema de arquivos para descobrir quais arquivos foram modificados.\
Isso também pode ser feito com as contas de usuário criadas, os processos em execução, os serviços em execução e qualquer outra coisa que não deva mudar muito, ou nem mudar.

Uma **linha de base útil** geralmente armazena mais do que apenas um resumo: também vale a pena rastrear permissões, proprietário, grupo, carimbos de data e hora, inode, destino do link simbólico, ACLs e atributos estendidos selecionados.<sup>[[4]](#references)</sup> Do ponto de vista da busca por invasores, isso ajuda a detectar **adulterações apenas de permissões**, **substituições atômicas de arquivos** e **persistência por meio de arquivos de serviço/unidade modificados** , mesmo quando o hash do conteúdo não é a primeira coisa a mudar.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Monitoramento da integridade de arquivos

O monitoramento da integridade de arquivos (FIM) é uma técnica de segurança essencial que protege ambientes de TI e dados rastreando alterações nos arquivos. Geralmente combina:<sup>[[1]](#references)[[3]](#references)</sup>

1. **Comparação com a linha de base:** Armazene metadados e somas de verificação criptográficas (prefira `SHA-256` ou superior) para comparações futuras.
2. **Notificações em tempo real:** Inscreva-se nos eventos de arquivo nativos do sistema operacional para saber **qual arquivo mudou, quando e, idealmente, qual processo/usuário o acessou**.
3. **Nova verificação periódica:** Recupere a confiança após reinicializações, eventos perdidos, interrupções do agente ou atividades antiforenses deliberadas.

Na busca por ameaças, o FIM costuma ser mais útil quando se concentra em **caminhos de alto valor** , como:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- Unidades `systemd`, locais do cron, arquivos SSH, módulos PAM, raízes da web
- Locais de persistência do Windows, binários de serviço, arquivos de tarefas agendadas, pastas de inicialização
- Camadas graváveis de contêineres e segredos/configurações montados por bind

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Back-ends em tempo real e pontos cegos

### Linux

O back-end de coleta é importante:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: simples e comum, mas os limites de monitoramento podem ser atingidos e alguns casos extremos passam despercebidos.
- **`auditd` / estrutura de auditoria**: melhor quando você precisa saber **quem alterou o arquivo** (UID de login, ID do processo e nome do processo).
- **`eBPF` / `kprobes`**: opções mais recentes usadas por pilhas modernas de FIM para enriquecer eventos e reduzir alguns dos problemas operacionais de implantações simples de `inotify`.

Algumas armadilhas práticas:<sup>[[1]](#references)[[5]](#references)</sup>

- Se um programa **substituir** um arquivo com `write temp -> rename`, monitorar o próprio arquivo pode deixar de ser útil. **Monitore o diretório pai**, não apenas o arquivo.
- Coletores baseados em `inotify` podem falhar ou ter desempenho degradado em **árvores de diretórios enormes**, **atividades com hard links** ou após a **exclusão de um arquivo monitorado**.
- Conjuntos de monitoramento recursivo muito grandes podem falhar silenciosamente se `fs.inotify.max_user_watches`, `max_user_instances` ou `max_queued_events` estiverem definidos com valores muito baixos.
- No monitoramento baseado em `inotify`, os sistemas de arquivos de rede são um ponto cego, pois as alterações remotas não são relatadas.

Exemplo de configuração inicial + verificação com AIDE:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Exemplo de configuração de FIM do `osquery` voltada para caminhos de persistência de invasores:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

Se você precisa de **atribuição de processo** , e não apenas de alterações no nível do caminho, prefira telemetria baseada em auditoria, como `osquery` `process_file_events` ou o modo `whodata` do Wazuh.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: a telemetria de chamadas de sistema não é FIM

No Linux moderno, monitorar `openat(2)`, `write(2)` ou outros pontos de entrada de chamadas de sistema **não equivale a monitorar a operação resultante no sistema de arquivos**. A prova de conceito **Curing** de 2025 enfileirou solicitações de arquivo e de rede por meio de `io_uring`; assim, produtos ou políticas associados apenas às entradas de chamadas de sistema correspondentes por operação perderam a telemetria do processo. Nos mesmos testes, um componente de FIM com escopo definido por caminho ainda detectou modificações em arquivos, mostrando que se trata de um **ponto cego na localização do gancho**, não de um desvio de permissões nem de uma forma de derrotar todos os mecanismos de FIM.<sup>[[10]](#references)</sup>

Ao validar um sensor, modifique o mesmo arquivo de teste por vários caminhos: `write` normal, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, substituição atômica e `io_uring`. Verifique não apenas se a alteração no hash final é detectada, mas também se o evento preserva o processo responsável, o contêiner/cgroup, o caminho visível no namespace, o inode e o par de renomeação. A ausência de um evento em tempo real, seguida de uma divergência na verificação periódica, deve ser tratada como **perda de telemetria**, não como uma alteração rotineira sem explicação.<sup>[[10]](#references)[[11]](#references)</sup>

Para monitoramento baseado em eBPF, prefira pontos comuns de aplicação no kernel em vez de uma lista de sondas nos pontos de entrada das chamadas de sistema. Por exemplo, a política de acesso a arquivos do Tetragon usa `security_file_permission` para abranger E/S comum, `sendfile`, `copy_file_range`, AIO e `io_uring`; ela também cobre mapeamentos de memória com `security_mmap_file` e alterações de tamanho com `security_path_truncate`. Isso também ilustra por que um único gancho raramente oferece cobertura completa.<sup>[[11]](#references)</sup>

### Windows

No Windows, o FIM é mais eficaz quando você combina **diários de alterações** com **telemetria de processos e arquivos de alto sinal**:<sup>[[6]](#references)[[7]](#references)</sup>

- O **Diário USN do NTFS** fornece um registro persistente das alterações de arquivos por volume.
- O **Evento 11 do Sysmon** é útil para detectar criação e substituição de arquivos.
- O **Evento 2 do Sysmon** ajuda a detectar **manipulação de carimbos de data e hora**.
- O **Evento 15 do Sysmon** é útil para detectar **fluxos de dados alternativos nomeados (ADS)** , como `Zone.Identifier` ou fluxos de conteúdo malicioso ocultos.

Exemplos rápidos de triagem do USN:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

Para ideias mais detalhadas de técnicas antiforenses relacionadas à **manipulação de carimbos de data e hora**, ao **abuso de ADS** e à **adulteração do USN**, consulte [Técnicas antiforenses](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Contêineres

O FIM de contêineres frequentemente não detecta o caminho real de gravação. Com o Docker `overlay2`, o sistema de arquivos do contêiner combina camadas de imagem somente leitura `lowerdir` com uma **camada superior** gravável (`upperdir`/`diff`), e as gravações em arquivos da imagem são copiadas para essa camada superior.<sup>[[8]](#references)</sup> Portanto:

- Monitorar apenas os caminhos **de dentro** de um contêiner de curta duração pode não detectar alterações após a recriação do contêiner.
- Monitorar o **caminho no host** que dá suporte à camada gravável ou ao volume relevante montado por vínculo costuma ser mais útil.
- O FIM nas camadas da imagem é diferente do FIM no sistema de arquivos do contêiner em execução.

Para comparações de instantâneos durante uma investigação, consulte [Análise de modificações em contêineres e imagens do Docker](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Observações de caça orientada a atacantes

- Acompanhe as **definições de serviços** e os **agendadores de tarefas** com tanto cuidado quanto os binários. Os atacantes geralmente obtêm persistência modificando um arquivo de unidade, uma entrada do cron ou um XML de tarefa, em vez de corrigirem `/bin/sshd`.
- Um hash de conteúdo, por si só, não é suficiente. Muitos comprometimentos aparecem primeiro como **alterações no proprietário/modo/xattr/ACL**.
- Se você suspeitar de uma intrusão sofisticada, faça as duas coisas: use o **FIM em tempo real** para detectar atividades recentes e faça uma **comparação com uma linha de base offline** usando mídia confiável.
- Se o invasor tiver acesso root ou execução no kernel, considere o agente FIM e seu banco de dados não confiáveis. Sempre que possível, armazene os logs e as linhas de base remotamente ou em mídia somente leitura.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Ferramentas

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh Monitoramento da integridade de arquivos / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Módulo de integridade de arquivos do Elastic Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Monitoramento da integridade de arquivos com osquery](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Rastreando o Linux: um caso de uso de monitoramento da integridade de arquivos (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Monitoramento da integridade de arquivos do Wazuh (Syscheck e modo whodata)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [Manual do AIDE, versão 0.16.2](https://aide.github.io/doc/)
- [5] [Página de manual do Linux inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [Driver de armazenamento OverlayFS](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Configurações avançadas do FIM do Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [Rootkit io_uring contorna ferramentas de segurança do Linux (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Acesso a arquivos: cobrindo caminhos síncronos, assíncronos, mapeados e de truncamento (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
