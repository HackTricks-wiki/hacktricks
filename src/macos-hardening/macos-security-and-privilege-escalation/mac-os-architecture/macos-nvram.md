# <span class="translation-source-anchor" id="macos-nvram"></span>NVRAM do macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informações básicas

**NVRAM** (memória de acesso aleatório não volátil) armazena o firmware e o estado de inicialização antecipada fora do sistema de arquivos normal do macOS. Seu impacto na segurança depende tanto da variável quanto da arquitetura de inicialização:

| Variável | Finalidade / relevância para a segurança |
|---|---|
| `boot-args` | Argumentos fornecidos ao kernel. Argumentos de depuração ou que reduzem a segurança são filtrados, a menos que a política de inicialização os permita. |
| `csr-active-config` | Máscara de bits do SIP em Macs Intel. No Apple silicon, a política equivalente está contida no `LocalPolicy` por volume e não é confiada diretamente a partir desta variável. |
| `efi-boot-device` / `efi-boot-device-data` | Destino de inicialização EFI em Macs Intel. |
| `boot-volume` | Estado de seleção do volume de inicialização no Apple silicon. |
| `SystemAudioVolume`, `prev-lang:kbd` | Exemplos de configurações persistentes comuns. |

A distinção importante é entre **dados armazenados na NVRAM** e uma **política de segurança aceita pela cadeia de inicialização**. No Apple silicon, o Secure Enclave assina um `LocalPolicy` por grupo de volumes de inicialização; um nonce mantido no Secure Storage Component fornece proteção contra repetição. Consequentemente, alterar uma propriedade NVRAM de nome semelhante não reescreve, por si só, a política de inicialização aceita.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Acesso à NVRAM pelo espaço do usuário

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Leitura e coleta de referência

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

Não classifique toda chave desconhecida como maliciosa. Hardware, recoveryOS, atualizações, Buscar e falhas de inicialização geram variáveis que dependem do modelo e da versão. Compare uma captura com uma referência anterior do **mesmo Mac** e trate blobs binários inesperados, alterações na seleção de inicialização ou argumentos que reduzem a segurança como pistas, não como prova de comprometimento.

### <span class="translation-source-anchor" id="writing-nvram"></span>Gravação na NVRAM

O root pode criar ou alterar muitas variáveis comuns, mas as variáveis protegidas também dependem do espaço de nomes da variável, do SIP, das regras do kernel para cada variável e de direitos restritos da Apple. Portanto, o sucesso de `sudo` com uma chave personalizada inofensiva **não** prova que o processo pode modificar `boot-args`, o SIP ou variáveis da região do sistema.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Evite `nvram -c` durante os testes: ele solicita a exclusão de todas as variáveis que podem ser apagadas e pode alterar o comportamento de inicialização/recuperação. Algumas variáveis só podem ser modificadas pelo kernel, são protegidas por direitos, ficam ocultas na leitura ou só podem ser apagadas durante uma redefinição da NVRAM.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>Direitos da NVRAM e `CS_NVRAM_UNRESTRICTED`

No momento da execução, o XNU mapeia `com.apple.rootless.restricted-nvram-variables.heritable` para a flag de processo **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Isso não equivale à verificação comum do UID efetivo 0. Também há direitos privados mais específicos para determinadas variáveis ou operações.

Inspecione os direitos em vez de confiar na linha genérica de flags exibida por `codesign`:

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

Ao auditar um auxiliar privilegiado, rastreie a **identidade real do cliente e o caminho da solicitação**. Uma vulnerabilidade de deputy confuso em um serviço com direitos pode ser mais útil do que invocar `nvram` diretamente, mas a variável/operação acessível ainda pode ser restringida pelo XNU.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Estado do SIP no Intel versus `LocalPolicy` no Apple Silicon

### Intel: `csr-active-config`

No Intel, `csr-active-config` codifica as exceções `CSR_ALLOW_*`. As posições de bit mais relevantes são:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Leia a configuração efetiva com `csrutil status`; a saída bruta de `nvram` pode usar bytes little-endian codificados em percentual. Consulte [SIP do macOS](../macos-security-protections/macos-sip.md) para entender as implicações de proteção e contorno.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: inspecione a política de inicialização aceita

No Apple Silicon, `sip0` na `LocalPolicy` assinada pelo Secure Enclave contém os bits da política SIP antes armazenados na NVRAM. Os outros campos de política relevantes são `sip1` (permitir uma falha na verificação do hash raiz do SSV), `sip2` (não bloquear a memória do kernel com CTRR) e `sip3` (desativar a lista de permissões de `boot-args` do iBoot). Esses campos só podem ser alterados a partir do One True recoveryOS (1TR) emparelhado; ativar `sip3` também exige um downgrade para Segurança Permissiva.<sup>[[4]](#references)</sup>

Durante a enumeração, use apenas as operações de exibição:

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> Não use opções do `bputil` que alteram políticas durante uma auditoria. Um comprometimento comum do macOS não deveria conseguir ativar esses campos silenciosamente: o caminho de downgrade exige deliberadamente acesso físico ao 1TR emparelhado e autenticação do proprietário.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Implicações de segurança

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` como amplificador pós-comprometimento

Argumentos como opções de depuração do kernel, `kcsuffix=development` ou `amfi_get_out_of_my_way=1` podem enfraquecer etapas posteriores da inicialização, mas somente quando a plataforma os aceita. No Apple Silicon com Segurança Total ou Reduzida, o iBoot filtra argumentos que reduzem a segurança; argumentos irrestritos exigem o downgrade da política `sip3` descrito acima. No Intel, a restrição de NVRAM do SIP também impede tratar um shell root como controle automático de `boot-args`.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Consulte [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) e [depuração do kernel](macos-kernel-extensions.md), em vez de presumir que um argumento histórico se comporta da mesma forma em todas as versões do macOS.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Execução de `rc.trampoline` com suporte da NVRAM

Pesquisas recentes documentaram um consumidor concreto de dados da NVRAM: o binário da plataforma Apple `/System/Library/CoreServices/rc.trampoline`. Quando o launchd detecta o argumento de inicialização `rc.trampoline=1`, essa tarefa de inicialização lê a propriedade `apple-trusted-trampoline` de `IODeviceTree:/options`, grava-a em um executável temporário, inicia-o suspenso, verifica seu estado de assinatura de código, desvincula-o e então o retoma. A tarefa de inicialização bloqueia o launchd até que o processo filho seja encerrado.<sup>[[5]](#references)</sup>

Este é um **mecanismo de persistência pós-downgrade, não um contorno do SIP**. O caminho demonstrado exigia que o SIP estivesse desativado para que a tarefa de inicialização fosse executada e `boot-args` pudesse ser definido. A pesquisa também observou um limite aproximado de 390 KB para o tamanho do valor. Seu valor está no fato de que bytes executáveis podem residir fora do sistema de arquivos normal e ser materializados durante a inicialização, depois que um invasor já obteve a redução de segurança necessária.<sup>[[5]](#references)</sup>

Procure os dois artefatos necessários e o evento launchd:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Variáveis NVRAM personalizadas arbitrárias são apenas **armazenamento**: elas não executam nada, a menos que o firmware, um componente de inicialização da Apple ou um mecanismo de persistência separado as utilize. Essa distinção evita exagerar o significado de um marcador como `nvram attacker-config=...`, tratando-o como execução de código de firmware.

## <span class="translation-source-anchor" id="enumeration-script"></span>Script de enumeração

<details>
<summary>Auditoria da NVRAM e da política de inicialização do Apple silicon</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Guia de segurança da plataforma Apple — Processo de inicialização](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Atualizações de segurança da Apple — CVEs relacionados à NVRAM](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Segurança do Apple T2](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Segurança da plataforma Apple — Conteúdo de um arquivo LocalPolicy para um Mac com Apple silicon](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Além dos bons e velhos LaunchAgents — Persistência por meio da NVRAM com apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
