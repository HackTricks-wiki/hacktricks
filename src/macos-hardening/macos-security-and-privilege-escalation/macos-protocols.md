# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Serviços e protocolos de rede do macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Serviços de acesso remoto

Estes são serviços comuns de acesso remoto a sistemas macOS.<sup>[[11]](#references)</sup>\
Você pode ativar/desativar esses serviços em `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, conhecido como “Partilha de ecrã” (tcp:5900)
- **SSH**, chamado “Início de sessão remoto” (tcp:22)
- **Apple Remote Desktop** (ARD), ou “Gestão remota” (tcp:3283, tcp:5900)
- **AppleEvent**, conhecido como “Evento Apple remoto” (tcp:3031)

Verifique se algum está ativado executando:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Enumerar localmente a configuração de partilha

Quando já tiver execução de código local num Mac, **verifique o estado configurado**, não apenas os sockets em escuta. `systemsetup` e `launchctl` geralmente indicam se o serviço está ativado administrativamente, enquanto `kickstart` e `system_profiler` ajudam a confirmar a configuração efetiva de ARD/Partilha:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Testes de intrusão no ARD

O Apple Remote Desktop (ARD) é uma versão aprimorada do [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing), adaptada ao macOS e com funcionalidades adicionais. Uma vulnerabilidade notável no ARD está no método de autenticação da palavra-passe do ecrã de controlo, que utiliza apenas os primeiros 8 caracteres da palavra-passe, o que a torna suscetível a [ataques de força bruta](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) com ferramentas como Hydra ou [GoRedShell](https://github.com/ahhh/GoRedShell/), uma vez que não há limites de tentativas predefinidos.<sup>[[2]](#references)</sup>

É possível identificar instâncias vulneráveis usando o script `vnc-info` do **nmap**. Os serviços que suportam `VNC Authentication (2)` são especialmente suscetíveis a ataques de força bruta devido ao truncamento da palavra-passe para 8 caracteres.

Para ativar o ARD para várias tarefas administrativas, como escalada de privilégios, acesso à interface gráfica ou monitorização de utilizadores, use o seguinte comando:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

O ARD oferece níveis de controlo versáteis, incluindo observação, controlo partilhado e controlo total, com sessões que persistem mesmo após a alteração das palavras-passe dos utilizadores. Permite enviar comandos Unix diretamente, executando-os como root para utilizadores administrativos. O agendamento de tarefas e a pesquisa Spotlight remota são funcionalidades notáveis, que permitem pesquisas remotas e de baixo impacto por ficheiros sensíveis em várias máquinas.

Do ponto de vista do operador, o **Monterey 12.1+ alterou os fluxos de trabalho para ativar o acesso remoto** em frotas geridas. Se já controla o MDM da vítima, o comando `EnableRemoteDesktop` da Apple costuma ser a forma mais simples de ativar a funcionalidade de ambiente de trabalho remoto em sistemas mais recentes. Se já tiver uma presença no anfitrião, `kickstart` continua a ser útil para inspecionar ou reconfigurar os privilégios do ARD pela linha de comandos.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Abuso de cópia de ficheiros pré-autenticação na Partilha de ecrã da Apple (RFB 003.889 / tipo de segurança 36)

Pesquisas recentes sobre `screensharingd` mostraram que a Partilha de ecrã da Apple nem sempre usa apenas a autenticação VNC clássica: versões mais recentes usam **RFB `003.889`** e anunciam o **tipo de segurança `36`**, em que a autenticação é feita primeiro pelo **SRP** e o **ChaCha20-Poly1305** só é instalado após a conclusão bem-sucedida de `ccsrp_server_verify_session`. O relatório público informa que o bug foi corrigido no **macOS Tahoe 26.6** (**27 de julho de 2026**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Um padrão útil para lembrar é o **desvio do analisador de status obsoleto**: após uma leitura bem-sucedida do tamanho de 4 bytes, todos os caminhos de erro/tamanho excessivo devem retornar um erro novo. Nas versões afetadas, um tamanho de quadro SRP em big-endian **`>= 32768`** faz com que o caminho de rejeição reutilize o sucesso anterior de `NetBufferRead` (`0`), então o chamador define a sessão como autenticada mesmo que nenhuma prova de senha tenha sido executada e nenhuma criptografia de transporte tenha sido instalada. Como os bytes não lidos permanecem no buffer de soquete compartilhado, um invasor pode **encadear dados SRP malformados e mensagens RFB pós-autenticação no mesmo fluxo TCP** e fazer com que sejam analisados como **tráfego autenticado em texto claro**.<sup>[[8]](#references)</sup>

Após o desvio, a mensagem proprietária da Apple de **cópia de arquivos** **`0x22`** torna-se uma **primitiva de leitura/gravação de arquivos como root** , porque `screensharingd` é executado como root:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: leitura arbitrária de arquivos
- `kind=2` / `StartFileReceive`: gravação arbitrária de arquivos
- Valores distintos de `sid` permitem encadear várias transações em uma única conexão
- Em `kind=101` (`NewItem`), defina o byte `14` / `arg[0]` como `0x01` para um arquivo regular, o deslocamento de payload `+42` como um tamanho de arquivo big-endian **não zero** e o deslocamento de payload `+0x5a` como o modo Unix desejado (`0600` se o alvo for um crontab)

Entre os caminhos graváveis interessantes para ações posteriores à gravação estão **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** e **`/var/root/.ssh/authorized_keys`**. **O SIP não impede o desvio de autenticação nem a leitura de arquivos como root**, mas bloqueia alguns destinos de gravação, como **`/var/at`**, então a execução baseada em cron só funciona com o SIP desativado. Em hosts com o SIP ativado por padrão, pense em termos de **"gravação de arquivos como root em arquivos privilegiados consumidos automaticamente"** , em vez de execução imediata de código.<sup>[[8]](#references)</sup>

Outro problema do SRP apontado pela mesma pesquisa: os servidores devem validar **`A mod N != 0`** (conforme a RFC 5054), não apenas `A > 0`. Aceitar **`A = N`** pode forçar o segredo compartilhado a zero e comprometer a verificação da senha.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Ideias de detecção**

- Sessões do tipo de segurança `36` em que o primeiro tamanho de quadro SRP é **`>= 32768`**
- Sessões que começam a processar tráfego de cópia de arquivos em texto claro **`0x22`** antes de qualquer prova SRP bem-sucedida/instalação de cifra
- Várias tentativas repetidas e de curta duração contra **TCP/5900** , além de vários valores de `sid` de cópia de arquivos em um único fluxo
- Criação inesperada de **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, ou **`/var/root/.ssh/authorized_keys`** após exposição ao Compartilhamento de Tela

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Testes de invasão de Eventos Remotos da Apple (RAE / EPPC)

A Apple chama esse recurso de **Automação Remota de Aplicativos** nos Ajustes do Sistema atuais. Nos bastidores, ele expõe remotamente o **Gerenciador de Eventos Apple** por **EPPC** , na porta **TCP/3031** , por meio do serviço `com.apple.AEServer`. A Palo Alto Unit 42 voltou a destacá-lo como uma prática primitiva de **movimentação lateral no macOS** , pois credenciais válidas e um serviço RAE ativado permitem que um operador controle aplicativos programáveis em um Mac remoto.<sup>[[6]](#references)</sup>

Verificações úteis:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Se você já tiver acesso de administrador/root no alvo e quiser ativá-lo:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Teste básico de conectividade a partir de outro Mac:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

Na prática, o caso de abuso não se limita ao Finder. Qualquer **aplicativo programável** que aceite os eventos Apple necessários torna-se uma superfície de ataque remoto, o que torna o RAE especialmente interessante após o roubo de credenciais em redes internas do macOS.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Vulnerabilidades recentes do Compartilhamento de Tela / ARD (2023–2025)

| Ano | CVE | Componente | Impacto | Corrigido em |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Compartilhamento de Tela|A renderização incorreta da sessão poderia fazer com que a *tela* ou janela errada fosse transmitida, resultando no vazamento de informações confidenciais|macOS Sonoma 14.2.1 (dez. de 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Servidor do Compartilhamento de Tela|Devido a um problema de gerenciamento de estado, um usuário com acesso ao compartilhamento de tela poderia visualizar a **tela de outro usuário**|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (out.–dez. de 2024) <sup>[[7]](#references)</sup>|

**Dicas de proteção**

* Desative o *Compartilhamento de Tela*/*Gerenciamento Remoto* quando não for estritamente necessário.
* Mantenha o macOS totalmente atualizado (a Apple geralmente fornece correções de segurança para as três versões principais mais recentes).
* Use uma **senha forte** *e* mantenha a opção *“Os visualizadores VNC podem controlar a tela com uma senha”* **desativada** quando possível.
* Coloque o serviço atrás de uma VPN, em vez de expor as portas TCP 5900/3283 à Internet.
* Adicione uma regra ao Firewall de Aplicativos para limitar o `ARDAgent` à sub-rede local:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Protocolo Bonjour

Bonjour, uma tecnologia desenvolvida pela Apple, permite que **dispositivos na mesma rede detectem os serviços oferecidos uns pelos outros**. Também conhecido como Rendezvous, **Zero Configuration** ou Zeroconf, ele permite que um dispositivo entre em uma rede TCP/IP, **escolha automaticamente um endereço IP** e divulgue seus serviços para outros dispositivos da rede.

A rede de configuração zero, fornecida pelo Bonjour, garante que os dispositivos possam:

- **Obter automaticamente um endereço IP** , mesmo na ausência de um servidor DHCP.
- Fazer a **tradução de nomes em endereços** sem precisar de um servidor DNS.
- **Descobrir serviços** disponíveis na rede.

Os dispositivos que usam Bonjour atribuem a si mesmos um **endereço IP do intervalo 169.254/16** e verificam se ele é exclusivo na rede. Os Macs mantêm uma entrada na tabela de roteamento para essa sub-rede, que pode ser verificada com `netstat -rn | grep 169`.

Para o DNS, o Bonjour utiliza o **protocolo Multicast DNS (mDNS)**. O mDNS opera na **porta 5353/UDP**, usando **consultas DNS padrão** , mas direcionadas ao **endereço multicast 224.0.0.251**. Essa abordagem garante que todos os dispositivos que estejam escutando na rede possam receber e responder às consultas, facilitando a atualização de seus registros.

Ao entrar na rede, cada dispositivo escolhe um nome, geralmente terminado em **.local**, que pode ser derivado do nome do host ou gerado aleatoriamente.

A descoberta de serviços na rede é facilitada pelo **DNS Service Discovery (DNS-SD)**. Aproveitando o formato dos registros DNS SRV, o DNS-SD usa **registros DNS PTR** para permitir a listagem de vários serviços. Um cliente que procura um serviço específico solicita um registro PTR para `<Service>.<Domain>`, recebendo em resposta uma lista de registros PTR no formato `<Instance>.<Service>.<Domain>` caso o serviço esteja disponível em vários hosts.

O utilitário `dns-sd` pode ser usado para **descobrir e anunciar serviços de rede**. Veja alguns exemplos de uso:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Busca por serviços SSH

Para buscar serviços SSH na rede, use o seguinte comando:

```bash
dns-sd -B _ssh._tcp
```

Esse comando inicia a busca por serviços \_ssh.\_tcp e exibe detalhes como registro de data e hora, sinalizadores, interface, domínio, tipo de serviço e nome da instância.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Anúncio de um serviço HTTP

Para anunciar um serviço HTTP, você pode usar:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Esse comando registra um serviço HTTP chamado "Index" na porta 80, com o caminho `/index.html`.

Em seguida, para buscar serviços HTTP na rede:

```bash
dns-sd -B _http._tcp
```

Quando um serviço é iniciado, ele anuncia sua disponibilidade a todos os dispositivos da sub-rede, transmitindo sua presença por multicast. Os dispositivos interessados nesses serviços não precisam enviar solicitações: basta que escutem esses anúncios.

Para uma interface mais fácil de usar, o app **Discovery - DNS-SD Browser** , disponível na Apple App Store, pode mostrar os serviços oferecidos na sua rede local.

Como alternativa, é possível criar scripts personalizados para procurar e descobrir serviços usando a biblioteca `python-zeroconf`. O script [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) demonstra como criar um navegador de serviços para serviços `_http._tcp.local.`, exibindo os serviços adicionados ou removidos:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Busca específica do Bonjour no macOS

Em redes macOS, o Bonjour costuma ser a maneira mais fácil de encontrar **interfaces de administração remota** sem tocar diretamente no alvo. O próprio Apple Remote Desktop pode descobrir clientes por meio do Bonjour, portanto, os mesmos dados de descoberta são úteis para um invasor.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Para conhecer técnicas mais amplas de **spoofing de mDNS, falsificação de identidade e descoberta entre sub-redes** , consulte a página dedicada:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Enumeração do Bonjour pela rede

* **Nmap NSE** – descobre serviços anunciados por um único host:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  O script `dns-service-discovery` envia uma consulta `_services._dns-sd._udp.local` e, em seguida, enumera cada tipo de serviço anunciado. 

* **mdns_recon** – ferramenta Python que analisa intervalos inteiros em busca de respondedores mDNS *mal configurados* que respondem a consultas unicast (útil para encontrar dispositivos acessíveis entre sub-redes/ pela WAN):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Isso retornará os hosts que expõem SSH via Bonjour fora do enlace local. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Considerações de segurança e vulnerabilidades recentes (2024–2025)

| Ano | CVE | Gravidade | Problema | Corrigido em |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Média|Um erro lógico no *mDNSResponder* permitia que um pacote criado especialmente provocasse uma **negação de serviço**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (set. de 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Alta|Um problema de correção no *mDNSResponder* poderia ser explorado para **elevação local de privilégios**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (maio de 2025) <sup>[[5]](#references)</sup>|

**Orientações para mitigação**

1. Restrinja o UDP 5353 ao escopo *de link local* – bloqueie-o ou limite sua taxa em controladores sem fio, roteadores e firewalls baseados em host.
2. Desative completamente o Bonjour nos sistemas que não precisam da descoberta de serviços:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Em ambientes nos quais o Bonjour é necessário internamente, mas nunca deve ultrapassar os limites da rede, use restrições de perfil do *Receptor do AirPlay* (MDM) ou um proxy mDNS.
4. Ative a **Proteção da Integridade do Sistema (SIP)** e mantenha o macOS atualizado – as duas vulnerabilidades acima foram corrigidas rapidamente, mas dependiam da ativação do SIP para oferecer proteção completa.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Desativar o Bonjour

Se houver preocupações com segurança ou outros motivos para desativar o Bonjour, isso pode ser feito usando o seguinte comando:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [O manual do hacker de Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - Red Teaming no macOS 206: ARD (protocolo Apple Remote Desktop)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - Movimento lateral no macOS: técnicas exclusivas e populares e exemplos reais](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Suporte da Apple - Sobre o conteúdo de segurança do macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Execução remota de código pré-autenticação no Compartilhamento de Tela da Apple](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Suporte da Apple - Sobre o conteúdo de segurança do macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - Uso do protocolo Secure Remote Password (SRP) para autenticação TLS](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [A arte do malware para Mac, Volume I: Análise - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
