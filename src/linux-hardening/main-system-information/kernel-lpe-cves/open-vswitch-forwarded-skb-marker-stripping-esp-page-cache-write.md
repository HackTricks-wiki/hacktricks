# <span class="translation-source-anchor" id="open-vswitch-forwarded-skb-marker-stripping-to-esp-page-cache-writes"></span>Remoção do marcador forwarded-skb do Open vSwitch em gravações de cache de páginas do ESP

{{#include ../../../banners/hacktricks-training.md}}

Um padrão útil de exploração do kernel do Linux é **remover os metadados de propriedade de um skb sem remover seus fragmentos externos** e, em seguida, encaminhar esse skb a um consumidor que grava no próprio local. No caso do Open vSwitch (OVS), uma chamada de retorno ao espaço do usuário que falha limpa `SKBFL_SHARED_FRAG` de um skb `MSG_ZEROCOPY` ainda ativo; em seguida, o ESP descriptografa diretamente sobre um folio do cache de páginas de um arquivo somente leitura. Isso proporciona uma gravação determinística local no cache de páginas e foi acompanhado por meio de CVE-2026-90049, CVE-2026-89487 e CVE-2026-80977.<sup>[[1]](#references)[[2]](#references)</sup>

Este é um problema da classe Copy Fail/Dirty Frag, e não uma corrupção clássica de memória: não é necessária nenhuma condição de corrida nem divulgação de endereço, basta que o arquivo possa ser lido, e os bytes alterados ficam no cache de páginas, não no disco.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="security-invariant-foreign-fragments-must-remain-marked"></span>Invariante de segurança: fragmentos externos devem continuar marcados

`SKBFL_SHARED_FRAG` informa aos consumidores que gravam no próprio local que um fragmento do skb pode se referir a um armazenamento que eles não possuem exclusivamente. O caminho rápido do ESP em `esp_input()` só pode descriptografar no próprio local um skb não linear e não clonado quando `skb_has_shared_frag()` for falso; caso contrário, `skb_cow_data()` primeiro cria um armazenamento privado. Essa verificação do lado do consumidor foi adicionada após o Dirty Frag.<sup>[[5]](#references)</sup>

Portanto, o invariante tem duas partes independentes:<sup>[[2]](#references)[[4]](#references)[[5]](#references)</sup>

1. Os processos que gravam no próprio local devem testar `SKBFL_SHARED_FRAG` e copiar os dados compartilhados antes de modificá-los.
2. Todo caminho de clonagem, coalescência, transferência ou encaminhamento deve preservar o marcador enquanto a página externa permanecer anexada.

Fragnesia violou a segunda regra ao mover descritores de fragmentos em `skb_try_coalesce()`. O caminho do OVS é sutilmente diferente: ele não transfere o fragmento; limpa o marcador **no próprio skb original e, em seguida, continua encaminhando-o**.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="unprivileged-ovs-reachability"></span>Acessibilidade do OVS sem privilégios

O plano de dados do kernel do OVS é controlado por famílias generic-netlink, como `ovs_datapath`, `ovs_vport`, `ovs_flow` e `ovs_packet`. Suas operações que alteram o estado usam `GENL_UNS_ADMIN_PERM`, que considera os namespaces; assim, um processo executado com `unshare -Urn` obtém o `CAP_NET_ADMIN` necessário para criar um plano de dados, conectar um veth e instalar ações de fluxo dentro do próprio namespace de rede. A resolução da família OVS também pode carregar automaticamente `openvswitch.ko`; `CAP_SYS_MODULE` no host, `ovs-vsctl` e `ovs-vswitchd` não são necessários para explorar essa superfície de ataque.<sup>[[2]](#references)[[7]](#references)</sup>

A distinção importante é entre dois tipos de chamada de retorno:<sup>[[2]](#references)[[7]](#references)</sup>

- Uma **falha de fluxo** envia o pacote para `ovs-vswitchd`; se a chamada de retorno falhar, normalmente o pacote é descartado.
- Uma ação explícita `OVS_ACTION_ATTR_USERSPACE` envia uma cópia emprestada a um ID de porta selecionado e, em seguida, executa as ações subsequentes no skb original.

Assim, um invasor pode instalar um fluxo com a seguinte estrutura:<sup>[[1]](#references)[[2]](#references)</sup>

```text
in_port(1),ipv4 -> USERSPACE(pid=<unbound-portid>), OUTPUT(0)
```

Nenhum processo está associado ao ID de porta selecionado, o que faz a ação de espaço do usuário falhar de forma previsível, enquanto a ação `OUTPUT` subsequente mantém o pacote original ativo.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause-skb_tx_error-on-a-packet-that-survives"></span>Causa raiz: `skb_tx_error()` em um pacote que continua ativo

O caminho vulnerável de erro da chamada de retorno do OVS invoca `skb_tx_error(skb)`. Esse auxiliar foi projetado para uma falha de transmissão em que o skb é liberado em seguida; ele conclui o controle de zerocopy por meio de `skb_zcopy_clear()`, cuja máscara de flags também removia historicamente `SKBFL_SHARED_FRAG`. O OVS ignorou o erro da ação de userspace e continuou sua lista de ações, violando o contrato de ciclo de vida do auxiliar.<sup>[[1]](#references)[[2]](#references)</sup>

A transição de estado explorável é:<sup>[[2]](#references)</sup>

```text
before failed upcall: flags=0xb, nr_frags=1, page-cache folio attached
skb_tx_error():       zerocopy flags, including SHARED_FRAG, are cleared
after failed upcall:  flags=0x0, nr_frags=1, same folio still attached
OUTPUT:               unmarked skb continues to local ESP input
```

Isso só funciona quando `skb_zcopy()` encontra estado de zerocopy. Um fragmento que carrega apenas `SKBFL_SHARED_FRAG` não é suficiente; `MSG_ZEROCOPY` é útil porque cria `SKBFL_ZEROCOPY_ENABLE | SKBFL_SHARED_FRAG` e também define `SKBFL_DONT_ORPHAN`. Este último faz com que `skb_orphan_frags()` ignore a substituição das páginas externas durante a cópia do OVS para userspace.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="building-the-write-primitive"></span>Construindo a primitiva de escrita

O acionamento de ponta a ponta tem os seguintes componentes.<sup>[[2]](#references)[[3]](#references)</sup>

1. Entrar em namespaces privados de usuário e de rede com `unshare -Urn`.
2. Mapear um arquivo-alvo legível com `PROT_READ | MAP_SHARED`.
3. Usar um namespace de rede separado para o emissor e um par veth; o loopback local copiaria as páginas emprestadas e destruiria a primitiva.
4. Criar um datapath OVS e o fluxo com falha `USERSPACE`-seguido-de-`OUTPUT`.
5. Instalar um estado XFRM ESP-in-UDP no modo de transporte usando `rfc4106(gcm(aes))` e a porta UDP 4500.
6. Enviar um datagrama `MSG_ZEROCOPY` com um iovec estruturado como `[ESP header | mapped file bytes | invalid ICV]`.

O estado XFRM usa 20 bytes de material de chave AES-128-GCM: 16 bytes de chave AES seguidos pelo salt de quatro bytes da RFC 4106. Para um IV explícito de oito bytes escolhido, a confidencialidade do payload começa com o bloco contador `salt || IV || be32(2)`; o valor de contador 1 mascara o resultado da autenticação.<sup>[[2]](#references)[[6]](#references)</sup>

```bash
ip xfrm state add src 10.99.99.1 dst 10.99.99.2 proto esp \
  spi 0x42434445 mode transport \
  aead 'rfc4106(gcm(aes))' \
  0x000102030405060708090a0b0c0d0e0f11223344 128 \
  encap espinudp 4500 4500 0.0.0.0
```

Depois que o OVS remove o marcador, o ESP segue o caminho sem cópia e executa `plaintext = ciphertext XOR keystream` sobre o fragmento respaldado pelo arquivo. A autenticação é verificada **após** essa transformação; portanto, um ICV inválido composto apenas por zeros faz o pacote falhar com `-EBADMSG` somente depois que os bytes do cache de páginas já foram alterados.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="converting-gcm-into-chosen-bytes"></span>Convertendo GCM em bytes escolhidos

Para o byte atual `C` e o byte desejado `P`, o primeiro byte do fluxo de chaves do payload deve ser `C XOR P`. Com a chave AES e o salt fixos, percorra um sufixo de 16 bits do IV explícito e pré-calcule um sufixo para cada possível primeiro byte do fluxo de chaves:<sup>[[2]](#references)[[3]](#references)[[6]](#references)</sup>

```text
for n in 0..0xffff:
    iv = 0xcccccccc || 0x0000 || be16(n)
    k0 = AES_K(salt || iv || be32(2))[0]
    first_suffix_for[k0] ??= n
```

A implementação pública limita o texto cifrado a 32 bytes e avança o fragmento do arquivo em um byte para cada pacote. O primeiro byte escolhido sobrescreve o primeiro byte colateral do pacote anterior; `pread()` atualiza `C` antes de cada pacote, bytes iguais são ignorados e o pacote final é encurtado para que as escritas não ultrapassem o intervalo solicitado. Assim, uma tabela de consulta com 256 entradas transforma a primitiva em uma escrita no cache de páginas de conteúdo escolhido, byte a byte, a aproximadamente um pacote por byte diferente.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="page-cache-write-to-root"></span>Escrita no cache de páginas como root

Um alvo prático é um executável existente com setuid-root. A PoC substitui os primeiros 160 bytes por um ELF estático completo que contém um `PT_LOAD` de leitura/execução em endereço fixo, nenhum `PT_INTERP` e código que chama `setuid(0)` antes de `execve("/bin/sh", ...)`. Isso evita pressupostos sobre o ponto de entrada do binário original, o layout PIE, o carregador dinâmico ou as relocações.<sup>[[2]](#references)[[3]](#references)</sup>

A modificação fica visível em todos os namespaces de usuário, pois o cache de páginas não é associado a namespaces. O folio alterado não é marcado como sujo e, portanto, não é gravado de volta; execute o alvo enquanto ele estiver residente, depois descarte a corrupção temporária com `posix_fadvise(..., POSIX_FADV_DONTNEED)` para que leituras posteriores recarreguem o conteúdo original do disco.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exposure-checks-and-mitigation"></span>Verificações de exposição e mitigação

Verifique primeiro o kernel efetivamente fornecido pelo fabricante. Os critérios relevantes de exposição são namespaces de usuário sem privilégios, disponibilidade ou carregamento do OVS e disponibilidade de uma implementação de ESP.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
unshare -Urn true 2>/dev/null && echo 'user+net namespaces available'
sysctl user.max_user_namespaces kernel.unprivileged_userns_clone \
  kernel.apparmor_restrict_unprivileged_userns 2>/dev/null
lsmod | grep openvswitch
modprobe -n -v openvswitch esp4 esp6 2>/dev/null
modinfo esp4 esp6 2>/dev/null | grep -E '^(name|alias):'
```

Atualize para um kernel que inclua a série completa de correções; o reparo final cobre o caminho de recirculação e evita modificar o estado compartilhado de `skb_shinfo()`, além de corrigir uma remoção relacionada em `skb_zerocopy()`.<sup>[[1]](#references)[[2]](#references)</sup>

Se o OVS não for usado, impeça o carregamento tanto por alias quanto por nome com uma regra `install` do modprobe, em vez de confiar apenas em `blacklist`. Se o host não encerrar conexões IPsec e o ESP for modular, o mesmo controle poderá remover o destino de descriptografia.<sup>[[2]](#references)</sup>

```conf
# /etc/modprobe.d/disable-unused-network-surfaces.conf
install openvswitch /bin/false
install esp4 /bin/false
install esp6 /bin/false
```

Essas regras não ajudam quando um módulo já está carregado ou o recurso está integrado ao kernel. Desativar namespaces de usuário sem privilégios também elimina a fonte de recursos de namespace, mas pode prejudicar navegadores, Flatpak, Podman e outras cargas de trabalho de sandbox/contêiner.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="review-lessons"></span>Lições da revisão

Ao auditar redes de cópia zero, não limite a busca a funções auxiliares que copiam ou movem fragmentos. Identifique também as funções auxiliares de erro/conclusão que limpam flags agrupadas e, em seguida, verifique se todos os chamadores respeitam o contrato documentado de duração do skb. Um bit de propriedade de página agrupado com bits do ciclo de vida de zerocopy é sensível à segurança, mesmo quando o código que o limpa nunca acessa diretamente um fragmento.<sup>[[1]](#references)[[2]](#references)</sup>

Uma correção robusta deve abranger todas as rotas pelas quais o skb pode persistir — incluindo a continuação da ação e a recirculação — e levar em conta clones que compartilham `skb_shinfo()`. No lado do consumidor, uma falha de autenticação não desfaz as gravações em texto simples já realizadas por uma transformação AEAD in-place; portanto, as verificações de armazenamento externo precisam ocorrer antes do início da descriptografia.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Série de correções da Doyensec para netdev: net: não remova marcadores de fragmentos zerocopy de um skb encaminhado](https://lore.kernel.org/netdev/4B5CCA6E-2C49-4F86-8C4E-E1BE15C16C0A@doyensec.com/T/#t)
- [2] [Doyensec: a remoção de marcadores de skb encaminhados no Open vSwitch permite LPE determinística de cache de páginas ESP](https://blog.doyensec.com/2026/09/17/ovs.html)
- [3] [Prova de conceito `ovs-pagecache-write` da Doyensec](https://github.com/doyensec/ovs-pagecache-write)
- [4] [Correção do Linux para o caminho original de coalescência do Fragnesia (`f84eca581739`)](https://github.com/torvalds/linux/commit/f84eca5817390257cef78013d0112481c503b4a3)
- [5] [Verificação de fragmentos compartilhados no lado do consumidor ESP do Linux (`f4c50a4034e6`)](https://github.com/torvalds/linux/commit/f4c50a4034e6)
- [6] [RFC 4106: Uso do modo Galois/Counter (GCM) no ESP do IPsec](https://datatracker.ietf.org/doc/html/rfc4106)
- [7] [Documentação do datapath do kernel do Open vSwitch](https://docs.openvswitch.org/en/latest/topics/datapath/)

{{#include ../../../banners/hacktricks-training.md}}
