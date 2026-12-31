# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Triagem de rede local e sockets

{{#include ../../banners/hacktricks-training.md}}

Depois de obter um shell em um host Linux, os alvos de rede mais úteis muitas vezes não estão expostos externamente. Serviços disponíveis apenas pelo loopback, redes veth, sockets Unix, listeners temporários, capturas de pacotes e regras locais de firewall podem expor credenciais ou superfícies de ataque acessíveis somente localmente.

Esta página se concentra em técnicas práticas de pós-exploração local, não em testes gerais de intrusão em redes remotas. Consulte [Informações de rede](./) para ver os fluxos de trabalho relacionados.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Enumeração de serviços locais e pelo loopback

Comece identificando os serviços em escuta, seus endereços de vinculação e o processo proprietário, quando as permissões permitirem.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Padrões importantes:

- `127.0.0.1:<port>` ou `[::1]:<port>`: acessível apenas pelo host, por padrão.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: acessível em todas as interfaces IPv4, a menos que haja filtragem.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` ou `192.168.0.0/16` em `veth*`, `docker*`, `br-*` ou `cni*`: provavelmente redes de contêineres ou laboratórios locais.<sup>[[23]](#references)[[24]](#references)</sup>
- Sockets Unix em `/run`, `/var/run`, `/tmp` ou diretórios de aplicativos: superfícies locais de IPC.<sup>[[5]](#references)</sup>

Para o [problema histórico de análise do socket do snapd, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), inspecione o daemon em execução, seu socket da API local e a revisão do pacote ou snap instalado, comparando-a com a correção disponibilizada para essa distribuição. O bug estava na validação, pelo snapd, do endereço do socket de um peer, não no `snap-confine`; a presença de um arquivo `snap-confine` com set-user-ID ou apenas de uma cadeia de versão upstream não é suficiente para confirmar a exposição. O Ubuntu disponibilizou correções em versões de pacotes específicas para cada lançamento, e o snapd pode ter sido atualizado por meio de um snap, independentemente do pacote da distribuição. Confirme a compilação efetivamente em execução e a acessibilidade do socket local antes de avaliar os limites da API privilegiada. A enumeração passiva não deve enviar uma solicitação de socket elaborada nem instalar um snap.

Um listener de loopback iniciado por meio de [`socat` com `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) pode encaminhar a entrada de clientes locais para um programa separado. Correlacione o comando do listener, o caminho do executável, a identidade efetiva do processo filho, a acessibilidade local e a autenticação antes de considerar um serviço personalizado de propriedade do root como uma possível via de escalonamento de privilégios. Uma falha de segurança de memória ou um caminho inseguro da entrada ao comando exige evidências do binário e da compilação específicos; a porta, o processo `socat` ou o fato de o proprietário ser root, por si só, não comprovam isso. A enumeração passiva deve se limitar aos metadados de processos, sockets e arquivos, sem enviar dados ao serviço.

Um Salt master local pode escutar nas portas TCP 4505 e 4506, inclusive pelo loopback ou por uma porta do host publicada por um contêiner. As [notas de lançamento do Salt 3000.2](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) descrevem uma falha de acesso a métodos sem autenticação, CVE-2020-11651, corrigida nas versões upstream 2019.2.4 e 3000.2. Correlacione o listener com o processo `salt-master` efetivamente em execução, a interface acessível, o pacote instalado e as correções do fornecedor, além da identidade efetiva do contêiner ou host, antes de considerá-lo uma possível via de escalonamento; uma porta ou versão upstream, por si só, não é prova. Se um master for executado dentro de um contêiner, o impacto sobre o root do host é um limite separado: confirme se um socket utilizável da API do runtime do host está montado e acessível a partir desse contêiner. A enumeração passiva não deve consultar o servidor de solicitações do Salt nem criar um contêiner para determinar a exposição. Consulte a [documentação de portas do Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) e a [triagem da API de runtime](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Mapeie as portas locais com sondagens leves.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Use o `nmap` localmente quando disponível.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Serviços ativados por socket e acesso à rede herdado

Um listener gerenciado pelo systemd pode iniciar um serviço inativo na primeira conexão. Não descarte um endpoint só porque o daemon não aparece em `ps`.<sup>[[29]](#references)</sup>

Mapeie os endereços dos sockets para as unidades que eles ativam. `--all` inclui unidades de socket inativas; por isso, correlacione a listagem com `ActiveState` e os listeners ativos. O comando do gerenciador do usuário abrange o gerenciador do usuário atual, não os sockets de todos os usuários.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Substitua `app.socket` por uma unidade encontrada e siga o destino indicado por `ACTIVATES`/`Triggers`. Com `Accept=yes`, inspecione o modelo correspondente `app@.service` e qualquer instância ativa, em vez de presumir que seja `app.service`.<sup>[[29]](#references)</sup> Leia os dois arquivos de unidade e os arquivos de substituição com `cat`, depois compare as propriedades carregadas com `show`: arquivos editados sem recarregar o gerenciador podem diferir da configuração carregada.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Procure controles aplicados ao limite errado:

- **`PrivateNetwork=yes` no serviço:** os sockets de ativação normalmente têm origem no namespace de rede do host e continuam utilizáveis pelo serviço isolado. Teste a partir do namespace do socket, não do loopback privado do serviço; verifique se a própria unidade de socket seleciona outro namespace.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` no serviço:** isso não proíbe um socket TCP herdado. A restrição se aplica à criação de sockets, não ao uso de descritores de ativação de socket.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` apenas no serviço:** a lista de acesso IP não filtra descritores recebidos por meio da ativação de socket. Inspecione as listas próprias de permissão/negação da unidade de socket e seus slices pai antes de concluir que o endpoint está bloqueado. Esses filtros de IP não abrangem sockets Unix.<sup>[[32]](#references)</sup>

Depois de identificar um listener HTTP, teste se ele está acessível usando a conta de acesso inicial, sem alterar unidades nem regras de firewall. A solicitação pode ativar o serviço.<sup>[[29]](#references)</sup> Desative o uso de proxy para esse teste direto e limite sua duração.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Uma resposta confirma a acessibilidade, não a permissão para executar operações privilegiadas pela API. Continue com a [interação com sockets Unix](#unix-socket-interaction-and-command-injection) ou a [injeção de comandos por socket](socket-command-injection.md), conforme apropriado. As [unidades de serviço/socket com permissão de escrita](../interesting-files-permissions/write-to-root.md#service--socket-files) são um caminho de escalonamento separado.

O Ubuntu 24.04 LTS é um exemplo prático de configuração de listener gerada: seu gerador de socket SSH deriva as configurações de porta/endereço da configuração do daemon SSH. Inspecione os arquivos de substituição do socket e os listeners carregados, em vez de confiar apenas no arquivo de configuração do daemon.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Sub-redes de contêineres e veth ocultas

Ambientes de laboratório ou conteinerizados frequentemente expõem serviços somente em uma ponte ou sub-rede veth. Enumere as interfaces e rotas antes de presumir que um serviço está inacessível.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Encontre possíveis sub-redes locais.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Sonde cuidadosamente uma sub-rede encontrada.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

A técnica é útil quando um painel web, endpoint de depuração ou serviço auxiliar está oculto para varreduras externas, mas é acessível a partir do host comprometido ou da rede do contêiner.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Tokens de serviços de notebook entre limites de usuários

Um serviço de notebook em loopback pode se autenticar com um token de inicialização impresso na saída do processo. Se essa saída for redirecionada para um registro legível por outra conta local, o token poderá atravessar um limite de usuário e permitir a execução de código na conta do servidor de notebook. Correlacione o proprietário do processo que está escutando, o destino e as permissões do registro, a configuração atual do token e os controles de acesso do notebook antes de tratar um caminho de registro como uma pista para elevação de privilégios. Liste os metadados dos registros durante a enumeração passiva; não exiba tokens nem se conecte ao serviço apenas para classificar o host.

Um serviço Jupyter Lab também pode expor seu token em um `ExecStart` do systemd legível ou na linha de comando em execução (`ps auxww`), e não apenas nos registros de inicialização. No exemplo relatado, `User=analyst` e `--ServerApp.token` identificaram tanto a credencial quanto a conta por trás de um processo escutando em `127.0.0.1:8888`. Com acesso ao host, o token e `ssh -L 8888:127.0.0.1:8888 user@host` permitiram acessar o Terminal do Jupyter Lab como o usuário do serviço. Verifique em conjunto o usuário efetivo da unidade, os argumentos do processo, o processo que está escutando e a validade do token; vincular apenas ao loopback não constitui um limite de autorização.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Pivoteamento local com socat ou SSH

Se um serviço estiver vinculado ao loopback, exponha-o por um canal permitido, em vez de alterar o próprio serviço.

Encaminhe um serviço HTTP somente local com SSH.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Faça a ponte de uma porta local com `socat` quando já tiver acesso ao shell.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Encaminhe um socket Unix para TCP para testes locais.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Isso não explora nada por si só. Torna uma superfície somente local acessível pelas suas ferramentas, para que você possa interagir com ela como faria com um serviço comum.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Coleta de banners e protocolos simples

Nem todo serviço é HTTP. Muitos serviços locais revelam informações suficientes por meio de um banner ou de um protocolo de uma linha.

Sondagens básicas.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Verificação de HTTP sem navegador.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Para TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

O objetivo é identificar o protocolo, o esquema de autenticação, a versão e se o serviço confia em clientes locais.

Para um processo aiohttp que está escutando, analise a configuração das rotas estáticas, além da versão. A CVE-2024-23334 afeta versões do aiohttp anteriores à 3.9.2 quando uma rota estática habilita `follow_symlinks=True`: solicitações a essa rota podem ler arquivos fora da raiz estática. Se o serviço for executado como root, ele poderá expor arquivos legíveis pelo root, desde que a rota esteja acessível. Um banner de versão ou um bind em loopback, por si só, não comprovam a configuração vulnerável nem o acesso a arquivos.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Captura de tráfego em loopback

O tráfego local pode expor cabeçalhos, tokens bearer, credenciais de autenticação Basic ou segredos específicos da aplicação.<sup>[[17]](#references)[[25]](#references)</sup> Capture apenas em ambientes autorizados.

Capture tráfego HTTP em loopback.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Capture o tráfego de um serviço local específico.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Decodifique a autenticação Basic de um cabeçalho capturado ou registrado.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Strings úteis para procurar em capturas de texto:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Registro de chaves TLS

Se você puder controlar o ambiente do processo cliente em um laboratório, `SSLKEYLOGFILE` pode permitir a descriptografia de sessões TLS no Wireshark ou em ferramentas compatíveis.<sup>[[19]](#references)[[20]](#references)</sup> Isso é útil para entender o tráfego HTTPS local sem atacar o próprio TLS.

Execute um cliente com o registro de chaves ativado.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Capture o tráfego ao mesmo tempo.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Em seguida, carregue `/tmp/tls.pcap` e `/tmp/sslkeys.log` no Wireshark. Isso só funciona quando a biblioteca do cliente oferece suporte ao registro de chaves no estilo NSS e você pode definir o ambiente antes de estabelecer a conexão.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Interação com sockets Unix e injeção de comandos

Sockets Unix são endpoints locais de IPC.<sup>[[5]](#references)</sup> Eles podem expor APIs HTTP, protocolos personalizados ou manipuladores de comandos inseguros.<sup>[[12]](#references)[[14]](#references)</sup>

Um socket pertencente ao root com permissão de escrita para o grupo é um limite de autorização, não uma vulnerabilidade por si só. Compare o grupo e o modo de permissão com a conta atual, identifique o processo que está escutando e verifique o que ele aceita dos clientes antes de avaliar o risco. Em particular, um serviço privilegiado que executa PHP enviado por um cliente pode cruzar um segundo limite se também confiar em um caminho de `php.ini` escolhido pelo cliente ou permitir que o cliente altere `disable_functions` ou `open_basedir`; inspecione a configuração efetiva e o fluxo de validação do serviço. O [guia de configuração do PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) explica essas diretivas. Os metadados do socket, por si só, não comprovam a execução de código.

Localize sockets.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Interaja com HTTP por meio de um socket Unix.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Interaja com um socket bruto.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Se a entrada controlada pelo usuário em um socket for passada para um shell ou um utilitário auxiliar privilegiado, isso pode resultar em injeção de comandos.<sup>[[26]](#references)</sup> Para um exemplo específico, consulte [Injeção de comandos por socket](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Análise do nftables e alterações autorizadas nas regras

Regras locais de firewall podem explicar por que um serviço está visível localmente, mas bloqueado remotamente, ou por que uma porta alta parece inacessível por uma interface.<sup>[[22]](#references)</sup>

Revise as regras.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Procure regras que descartem tráfego destinado a uma porta específica.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

Em um laboratório autorizado, remova uma regra de bloqueio específica pelo identificador.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Prefira excluir o identificador exato em vez de limpar tabelas inteiras. A técnica consiste em identificar o filtro preciso que causa o comportamento e alterar somente essa regra.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Fluxo de trabalho rápido

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Dê prioridade a serviços acessíveis apenas localmente, executados com um usuário mais privilegiado, que exponham funções de administração/depuração ou confiem em clientes de loopback/rede de contêineres.



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [ss(8) — página de manual do Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — página de manual do Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — página de manual do Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: Arquitetura de endereçamento do IP versão 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — página de manual do Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Redirecionamentos (Manual de referência do Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [invocação do timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Técnicas de varredura de portas (Guia de referência do Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Descoberta de hosts (Guia de referência do Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Especificação de portas e ordem de varredura (Guia de referência do Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — página de manual do Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — página de manual do Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — página de manual do OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — documentação do OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — página de manual do Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: O esquema de autenticação HTTP 'Basic'](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [invocação do base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — Documentação do OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wiki do Wireshark](https://wiki.wireshark.org/tls)
- [21] [Guia do usuário do Wireshark](https://www.wireshark.org/docs/wsug_html/)
- [22] [Manual do nftables](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Alocação de endereços para redes privadas (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — página do manual do Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Estrutura de autorização OAuth 2.0: uso de token bearer (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: neutralização inadequada de elementos especiais usados em um comando do sistema operacional](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Aviso do mantenedor do aiohttp: travessia de rotas estáticas com follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — token do Jupyter exposto por meio do systemd e dos argumentos do processo](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — configuração da unidade de socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — inspecionar unidades, sockets e propriedades carregadas](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — namespaces de rede e restrições de família de endereços](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — listas de acesso IP para sockets e serviços](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: o SSHd agora usa ativação baseada em socket](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Auditoria do Linux: configuração RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
