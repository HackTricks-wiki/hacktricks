# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Reforço da segurança da inferência de LLM auto-hospedada

{{#include ../banners/hacktricks-training.md}}

Executar um servidor LLM local para dados confidenciais cria uma superfície de ataque diferente da de APIs hospedadas na nuvem: endpoints de inferência/depuração podem vazar prompts, a pilha de serviço geralmente expõe um proxy reverso e os nós de dispositivo da GPU dão acesso a grandes superfícies de `ioctl()`. Se você estiver avaliando ou implantando um serviço de inferência local, revise pelo menos os pontos a seguir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Vazamento de prompts por endpoints de depuração e monitoramento

Trate a API de inferência como um **serviço sensível com vários usuários**. Rotas de depuração ou monitoramento podem expor o conteúdo dos prompts, o estado dos slots, metadados do modelo ou informações internas da fila.<sup>[[1]](#references)</sup>

Na versão atual do `llama.cpp`, `GET /slots` é habilitado por padrão, mas normalmente retorna métricas de processamento e configurações de amostragem, não os prompts completos.<sup>[[2]](#references)[[5]](#references)</sup> Definir `LLAMA_SERVER_SLOTS_DEBUG` como um valor diferente de zero volta a expor o prompt e o texto gerado nas respostas dos slots.<sup>[[6]](#references)</sup> Mantenha essa variável sem definição ou com valor zero em implantações compartilhadas; uma resposta acessível de `/slots`, por si só, não comprova a divulgação de prompts.<sup>[[6]](#references)[[1]](#references)</sup>

Para a identificação por caixa-preta e os testes de executores de modelos expostos e serviços de IA relacionados, consulte [Serviços de IA auto-hospedados expostos](AI-Exposed-Self-Hosted-AI-Services.md).

- Coloque um proxy reverso na frente do servidor de inferência e **negue por padrão**.
- Inclua na lista de permissões somente as combinações exatas de método HTTP + caminho necessárias ao cliente/UI.
- Desative os endpoints de introspecção no próprio backend sempre que possível, por exemplo, com `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Vincule o proxy reverso a `127.0.0.1` e exponha-o por meio de um transporte autenticado, como o encaminhamento local de portas SSH, em vez de publicá-lo na LAN.

Exemplo de lista de permissões com nginx:

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Contêineres sem privilégios, sem rede e com sockets UNIX

Se o daemon de inferência oferecer suporte à escuta em um socket UNIX, prefira essa opção a TCP e execute o contêiner em um **namespace de rede isolado e sem conectividade de rede**.<sup>[[9]](#references)</sup>

O exemplo de CUDA requer uma especificação CDI da NVIDIA gerada e permissões de dispositivo no host para o usuário mapeado do contêiner. Selecione uma GPU explicitamente em vez de delegar todas as GPUs.<sup>[[7]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --device nvidia.com/gpu=0 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none` remove a exposição TCP/IP de entrada/saída e evita auxiliares em modo de usuário, que os contêineres sem privilégios precisariam usar.
- Um socket UNIX permite usar permissões/ACLs POSIX no caminho do socket como primeira camada de controle de acesso.
- `--userns=keep-id` e o Podman sem privilégios reduzem o impacto de uma fuga do contêiner, porque o root do contêiner não é o root do host.
- Montagens de modelos somente para leitura reduzem a possibilidade de adulteração do modelo a partir de dentro do contêiner.

Em implantações persistentes, as mesmas restrições podem ser expressas como unidades do Podman Quadlet. Se o acesso à GPU for delegado por meio da Container Device Interface, mantenha a especificação do dispositivo CDI o mais restrita possível, em vez de expor todos os nós aceleradores.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Minimização dos nós de dispositivo da GPU

Para inferência com GPU, os arquivos `/dev/nvidia*` são superfícies de ataque locais de alto valor, pois expõem grandes manipuladores `ioctl()` do driver e caminhos potencialmente compartilhados de gerenciamento de memória da GPU.<sup>[[1]](#references)</sup>

- Não deixe `/dev/nvidia*` com permissão de escrita para todos.
- Use `NVreg_DeviceFileUID/GID/Mode` e ACLs para usuários mapeados em `/dev/nvidia[0-9]*` e `/dev/nvidiactl`, mas aplique as permissões separadamente em `/dev/nvidia-uvm` e `/dev/nvidia-uvm-tools`, pois o processo de criação desses dispositivos por `nvidia-modprobe` não lê esses parâmetros do módulo.<sup>[[8]](#references)[[1]](#references)</sup>
- Coloque na lista de bloqueio módulos desnecessários, como `nvidia_drm`, `nvidia_modeset` e `nvidia_peermem`, em hosts de inferência sem interface gráfica.
- Pré-carregue apenas os módulos necessários durante a inicialização, em vez de permitir que o ambiente de execução os carregue oportunisticamente com `modprobe` durante a inicialização da inferência.

Exemplo de `/etc/modprobe.d/nvidia-devices.conf` para os principais nós de dispositivo NVIDIA:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Não presuma que as configurações do módulo acima protegeram os nós UVM. Aplique separadamente o modo e as ACLs para usuários mapeados por meio de uma regra ou serviço de criação de dispositivos e, em seguida, verifique as permissões efetivas após recarregar o driver e reiniciar o sistema.<sup>[[8]](#references)[[1]](#references)</sup>

Um ponto importante a revisar é **`/dev/nvidia-uvm`**. Mesmo que a carga de trabalho não use explicitamente `cudaMallocManaged()`, os runtimes CUDA recentes ainda podem exigir `nvidia-uvm`. Como esse dispositivo é compartilhado e gerencia a memória virtual da GPU, trate-o como uma superfície de exposição de dados entre locatários. Se o backend de inferência oferecer suporte, um backend Vulkan pode ser uma alternativa interessante, pois talvez evite totalmente expor `nvidia-uvm` ao contêiner.<sup>[[1]](#references)</sup>

Para saber mais sobre os limites subjacentes de namespaces e acesso a dispositivos, consulte [Segurança de contêineres](../linux-hardening/containers-namespaces/container-security/).

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Isolamento LSM para processos de inferência

AppArmor/SELinux/seccomp devem ser usados como defesa em profundidade em torno do processo de inferência:<sup>[[1]](#references)</sup>

- Permita apenas as bibliotecas compartilhadas, os caminhos dos modelos, o diretório de sockets e os nós de dispositivos GPU realmente necessários.
- Negue explicitamente recursos de alto risco, como `sys_admin`, `sys_module`, `sys_rawio` e `sys_ptrace`.
- Mantenha o diretório do modelo somente para leitura e limite os caminhos graváveis apenas aos diretórios de sockets/cache do ambiente de execução.
- Monitore os logs de negação, pois eles fornecem telemetria útil para detecção quando o servidor do modelo ou uma carga maliciosa pós-exploração tenta escapar do comportamento esperado.

Exemplo de regras do AppArmor para um processo de trabalho com GPU:

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Synacktiv - análise aprofundada da implantação de um servidor LLM local com privilégios reduzidos](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [README do servidor llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Quadlets do Podman: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [Especificação da Container Device Interface (CDI) da CNCF](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — ativar o monitoramento de slots por padrão com uma resposta somente de métricas](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — serialização de slots e controle de acesso ao modo de depuração](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — suporte a CDI](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — inicialização das permissões dos nós de dispositivo e criação de UVM](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman run — namespaces de rede e acesso a dispositivos](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
