# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>Propagação do Registro de Acessibilidade da Área de Trabalho Segura (LPE) (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Visão geral

Esta página descreve o **comportamento antes da correção**: a MDSec informou que o RegPwn foi corrigido nas **atualizações da Patch Tuesday de março de 2026**.<sup>[[1]](#references)</sup>

Os recursos de acessibilidade do Windows armazenam a configuração do usuário em HKCU e a propagam para locais HKLM por sessão. Durante uma transição para a **Área de Trabalho Segura** (tela de bloqueio ou solicitação do UAC), componentes do **SYSTEM** copiam esses valores novamente. Se a **chave HKLM por sessão puder ser gravada pelo usuário**, ela se torna um ponto privilegiado de gravação que pode ser redirecionado com **links simbólicos do Registro**, permitindo uma **gravação arbitrária no Registro como SYSTEM**.<sup>[[1]](#references)</sup>

A técnica RegPwn explora essa cadeia de propagação com uma pequena janela de corrida, estabilizada por meio de um **bloqueio oportunista (oplock)** em um arquivo usado pelo `osk.exe`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Cadeia de Propagação do Registro (Acessibilidade -> Área de Trabalho Segura)

Exemplo de recurso: **Teclado Virtual** (`osk`). Os locais relevantes são:

- **Lista de recursos do sistema**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Configuração por usuário (gravável pelo usuário)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Configuração HKLM por sessão (criada por `winlogon.exe`, gravável pelo usuário)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Hive do perfil LocalSystem (contexto SYSTEM)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` é a **hive do perfil LocalSystem**, não o modelo de perfil padrão usado para criar novos perfis de usuário (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Propagação durante uma transição para a área de trabalho segura (simplificada):

1. **O usuário `atbroker.exe`** copia `HKCU\...\ATConfig\osk` para `HKLM\...\Session<session id>\ATConfig\osk`.
2. **SYSTEM `atbroker.exe`** copia `HKLM\...\Session<session id>\ATConfig\osk` para `HKU\.DEFAULT\...\ATConfig\osk`.
3. **SYSTEM `osk.exe`** copia `HKU\.DEFAULT\...\ATConfig\osk` de volta para `HKLM\...\Session<session id>\ATConfig\osk`.

Se a subárvore HKLM da sessão puder ser gravada pelo usuário, as etapas 2/3 permitem uma gravação como SYSTEM por meio de um local que o usuário pode substituir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Primitiva: gravação arbitrária no Registro como SYSTEM por meio de links do Registro

Substitua a chave por sessão gravável pelo usuário por um **link simbólico do Registro** que aponte para um destino escolhido pelo invasor. Quando a cópia do SYSTEM ocorrer, ela seguirá o link e gravará valores controlados pelo invasor na chave de destino arbitrária.

Ideia principal:

- Destino da gravação da vítima (gravável pelo usuário):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- O invasor substitui essa chave por um **link do Registro** para qualquer outra chave.
- O SYSTEM realiza a cópia e grava na chave escolhida pelo invasor com permissões de SYSTEM.

Isso resulta em uma primitiva de **gravação arbitrária no Registro como SYSTEM** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Vencendo a janela de corrida com oplocks

Há uma breve janela de tempo entre a inicialização de **`osk.exe` como SYSTEM** e a gravação da chave por sessão. Para tornar o processo confiável, o exploit configura um **oplock** em:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Quando o oplock é acionado, o invasor substitui a chave HKLM por sessão por um link do Registro, permite que a gravação do SYSTEM seja concluída e, em seguida, remove o link.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Fluxo de exploração de exemplo (visão geral)

1. Obtenha o **ID da sessão** atual do token de acesso.
2. Inicie uma instância oculta de `osk.exe` e aguarde brevemente (para garantir que o oplock seja acionado).
3. Grave valores controlados pelo invasor em:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Configure um **oplock** em `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Acione a **Área de Trabalho Segura** (`LockWorkstation()`), fazendo com que `atbroker.exe` / `osk.exe` sejam iniciados pelo SYSTEM.
6. Quando o oplock for acionado, substitua `HKLM\...\Session<session id>\ATConfig\osk` por um **link do Registro** para um destino arbitrário.
7. Aguarde brevemente até que a cópia do SYSTEM seja concluída e, em seguida, remova o link.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Convertendo a primitiva em execução como SYSTEM

Uma cadeia direta é substituir um valor de **configuração de serviço** (por exemplo, `ImagePath`) e, em seguida, iniciar o serviço. O PoC do RegPwn substitui o `ImagePath` de **`msiserver`** e o aciona instanciando o **objeto COM do MSI**, resultando na execução de código como **SYSTEM** .<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Relacionado

Para ver as políticas que controlam os avisos de elevação do UAC, consulte [UAC - Controle de Conta de Usuário](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Para outros comportamentos da Área de Trabalho Segura / UIAccess, consulte:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [PoC do RegPwn](https://github.com/mdsecactivebreach/RegPwn)
- [3] [O usuário .Default não é o usuário padrão - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Personalizar o perfil de usuário padrão usando CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
