# <span class="translation-source-anchor" id="hashes-macs--kdfs"></span>Hashes, MACs e KDFs

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="common-ctf-patterns"></span>Padrões comuns de CTF

- “Assinatura” que na verdade é `hash(secret || message)` → extensão de comprimento.
- Hashes de senha sem salt → quebra repetida mais rápida e ataques de consulta pré-computada.
- Confundir hash com MAC (hash != autenticação).

## <span class="translation-source-anchor" id="chosen-input-md5-hash-searches"></span>Busca por hashes MD5 com sufixo escolhido

Estes exemplos em Python procuram dois padrões de saída diferentes: um sufixo MD5 escolhido e um valor MD5 que começa com `0e` seguido apenas por dígitos. O segundo padrão é relevante quando um aplicativo compara strings numéricas sem rigor; consulte o comportamento específico do PHP e as ressalvas sobre versões em [Comparações não estritas no PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling).

### <span class="translation-source-anchor" id="md5-hash-suffix-brute-force"></span>Força bruta de sufixos de hash MD5

```python
import hashlib

target = '2f2e2e' #/..
candidate = 0
while True:
    plaintext = str(candidate)
    hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()
    if hash[-1*(len(target)):] == target: #End in target
        print('plaintext:"' + plaintext + '", md5:' + hash)
        break
    candidate = candidate + 1
```

### <span class="translation-source-anchor" id="md5-0e-hash-generation-for-loose-comparisons"></span>Geração de hashes MD5 0e para comparações não estritas

```python
#From isHaacK
import hashlib
from multiprocessing import Process, Queue, cpu_count


def loose_comparison(queue, num):
	target = '0e'
	plaintext = f"a_prefix{str(num)}a_suffix"
	hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()

	if hash[:len(target)] == target and not any(x in "abcdef" for x in hash[2:]):
		print('plaintext: ' + plaintext + ', md5: ' + hash)
		queue.put("done") # triggers program exit

def worker(queue, thread_i, threads):
	for num in range(thread_i, 100**50, threads):
		loose_comparison(queue, num)

def main():
	procs = []
	queue = Queue()
	threads = cpu_count() # 2

	for thread_i in range(threads):
		proc = Process(target=worker, args=(queue, thread_i, threads ))
		proc.daemon = True # kill all subprocess when main process exits.
		procs.append(proc)
		proc.start()

	while queue.empty(): # exits when a subprocess is done
		pass
	return 0

main()
```

## <span class="translation-source-anchor" id="hash-length-extension-attack"></span>Ataque de extensão de comprimento de hash

### <span class="translation-source-anchor" id="technique"></span>Técnica

Um ataque de extensão de comprimento pode ser possível quando um servidor calcula uma “assinatura” como:

`sig = HASH(secret || message)`

e usa um hash Merkle–Damgård, como MD5, SHA-1 ou SHA-256.

Se você souber:

- `message`
- `sig`
- a função de hash
- (ou conseguir descobrir por força bruta) `len(secret)`

Então, você pode calcular uma assinatura válida para:

`message || padding || appended_data`

sem conhecer o segredo.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="important-limitation-hmac-is-not-affected"></span>Limitação importante: HMAC não é afetado

Ataques de extensão de comprimento se aplicam a construções vulneráveis com prefixo, como `HASH(secret || message)`. Eles não comprometem a construção HMAC (por exemplo, HMAC-SHA256), que combina uma chave com aplicações separadas de hash interno e externo.<sup>[[1]](#references)[[2]](#references)</sup>

Para saber como encontrar e testar essas assinaturas em APIs web, consulte [Assinaturas de requisições e parâmetros](../../pentesting-web/web-api-pentesting.md#request-and-parameter-signatures).

### <span class="translation-source-anchor" id="tools"></span>Ferramentas

- [`hash_extender`](https://github.com/iagox86/hash_extender)<sup>[[3]](#references)</sup>
- [`hashpumpy`](https://pypi.org/project/hashpumpy/), vínculos Python para a ferramenta de extensão de comprimento HashPump<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="good-explanation"></span>Boa explicação

[Tudo o que você precisa saber sobre ataques de extensão de comprimento de hash](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ambiguous-tuple-hashing-and-macs"></span>Hashing ambíguo de tuplas e MACs

### <span class="translation-source-anchor" id="boundary-confusion-attack"></span>Ataque de confusão de limites

As APIs incrementais de hash não autenticam os limites entre chamadas. `update(A); update(B)` calcula o hash da mesma sequência de bytes que `update(A + B)`. Portanto, calcular o hash ou o MAC de uma concatenação bruta não autentica uma tupla. Se os campos adjacentes tiverem comprimentos variáveis, um atacante poderá reparticionar os bytes em uma tupla diferente sem encontrar uma colisão no hash subjacente:<sup>[[8]](#references)[[9]](#references)</sup>

```python
import hashlib

def raw_hash(parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()

assert raw_hash([b"alice", b"admin"]) == raw_hash([b"aliceadmin", b""])
```

Isso se torna explorável quando o verificador acredita que o digest vincula os significados dos campos, mas uma entrada controlada pelo atacante pode chegar a outro analisador ou etapa do protocolo que atribui limites diferentes. Compromissos podem admitir aberturas alternativas, e transcrições Fiat-Shamir podem ser interpretadas como afirmações diferentes. HMAC impede a [extensão de comprimento de hash](#hash-length-extension-attack), mas `HMAC(K, A || B)` ainda apresenta essa ambiguidade na codificação da tupla, pois ambas as tuplas produzem os mesmos bytes de mensagem.<sup>[[8]](#references)[[9]](#references)</sup>

Use este fluxo de trabalho de auditoria para testar se uma codificação ambígua de tupla atravessa uma fronteira de segurança.<sup>[[8]](#references)[[9]](#references)</sup>

1. Procure por `HASH(A || B)`, `HMAC(K, A || B)` e chamadas consecutivas a `update()`/`Write()` em dois ou mais campos.
2. Marque todos os campos controlados pelo atacante ou de comprimento variável. Tente deslocar bytes entre os limites, mantendo inalterada a concatenação completa. Inclua campos vazios.
3. Verifique se os esquemas de delimitadores permitem que as entradas contenham os bytes delimitadores, se há divergências no escaping e se os projetos codificam o comprimento de apenas alguns campos.
4. Rastreie como cada consumidor analisa os bytes autenticados. Uma partição alternativa só é relevante se alterar uma decisão de segurança, uma afirmação de prova, um registro, uma transação ou a abertura de um compromisso. Campos de largura fixa ou uma serialização canônica e injetiva impedem esse ataque específico.
5. Verifique se o mesmo digest codificado é aceito em outra versão do protocolo, tipo de mensagem, rodada ou aplicação. Vincule esses contextos explicitamente, em vez de confiar que os chamadores os mantenham separados.

### <span class="translation-source-anchor" id="sequencehash-and-sequencemac"></span>SequenceHash e SequenceMAC

SequenceHash é uma construção independente da função de hash para sequências de cadeias de bytes. Cada operação `add()` é atômica: acrescenta o valor e um sufixo de comprimento fixo de 16 bytes, em ordem little-endian, ao hash interno. Valores vazios continuam sendo objetos distintos. Um hash externo impede a exposição de um estado interno extensível por comprimento, enquanto uma cadeia de personalização opcional fornece separação de domínio. Não substitua `add()` pelas escritas comuns da API da função de hash subjacente.<sup>[[8]](#references)[[9]](#references)</sup>

```python
import sequencehash

h = sequencehash.SequenceHash.new("sha256")
h.add(b"alice")
h.add(b"admin")
digest = h.result_with_customizer(b"example:v1:user-record")
```

Escolha o personalizador como parte da definição do protocolo, incluindo informações suficientes para distinguir a aplicação, a versão do protocolo, o tipo de mensagem e a rodada. SequenceHash ainda exige que todas as partes concordem quanto à ordem dos campos, à codificação dos bytes e à serialização canônica, e não pode proteger um campo omitido. As implementações devem ser verificadas com os vetores de teste intermediários e finais do C2SP.<sup>[[8]](#references)[[11]](#references)</sup>

Para autenticação, o SequenceMAC oferece a mesma interface de codificação atômica e personalização. Ele exige uma chave de pelo menos 32 bytes. Ao contrário do pré-processamento de chaves do HMAC, seus cabeçalhos se comprometem com o comprimento exato da chave: uma chave bruta longa não equivale ao seu hash prévio, e acrescentar bytes zero altera a chave. Essa distinção é importante quando os componentes aceitam diferentes representações de chave ou metadados de comprimento.<sup>[[8]](#references)[[9]](#references)</sup>

```python
key = b"\x00" * 32
mac = sequencehash.SequenceMAC.new(key, digestmod="sha256")
mac.add(header_bytes)
mac.add(body_bytes)
tag = mac.result_with_customizer(b"example:v1:request-mac")
```

A API para Python e implementações equivalentes em Go e Rust estão disponíveis como referências, mas as implementações do protocolo devem seguir a especificação C2SP vigente, em vez de recriar a codificação com base neste resumo.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="password-hashing-and-cracking"></span>Hashing e quebra de senhas

### <span class="translation-source-anchor" id="first-questions4"></span>Perguntas iniciais<sup>[[4]](#references)</sup>

- Tem **salt**? (procure formatos `salt$hash`)
- É um **hash rápido** (MD5/SHA1/SHA256) ou uma **KDF lenta** (bcrypt/scrypt/argon2/PBKDF2)?
- Você tem uma **dica sobre o formato** (modo do hashcat / formato do John)?

### <span class="translation-source-anchor" id="practical-workflow56"></span>Fluxo de trabalho prático<sup>[[5]](#references)[[6]](#references)</sup>

1. Identifique o hash:
   - `hashid <hash>`
   - `hashcat --example-hashes | rg -n "<pattern>"`
2. Se não tiver salt e for comum: experimente bancos de dados online e ferramentas de identificação da seção sobre fluxo de trabalho de criptografia.
3. Caso contrário, tente quebrá-lo:
   - `hashcat -m <mode> -a 0 hashes.txt wordlist.txt`
   - `john --wordlist=wordlist.txt --format=<fmt> hashes.txt`

### <span class="translation-source-anchor" id="common-mistakes-you-can-exploit"></span>Erros comuns que você pode explorar

- A mesma senha é reutilizada entre usuários → quebre uma e use-a como ponto de partida.
- Hashes truncados / transformações personalizadas → normalize e tente de novo.
- Parâmetros fracos de KDF (por exemplo, poucas iterações de PBKDF2) → ainda é possível quebrá-la.

### <span class="translation-source-anchor" id="chosen-input-bcrypt-oracle-with-an-appended-secret"></span>Oráculo bcrypt com entrada escolhida e um segredo anexado

Um auxiliar invocável que retorna `bcrypt(user_input || secret)` pode revelar informações sobre um segredo anexado se a implementação do bcrypt truncar silenciosamente a entrada após 72 **bytes**. Um limite de contagem de caracteres aplicado antes da codificação UTF-8 não impõe esse limite em bytes: caracteres multibyte podem preencher a entrada do bcrypt, deixando espaço apenas para um pequeno prefixo do segredo. As entradas escolhidas e os hashes retornados podem então permitir verificações offline de bytes candidatos do sufixo. Isso exige controle da entrada do auxiliar, conhecimento da transformação e da codificação exatas e uma implementação que realmente trunque; um auxiliar invocável ou um hash bcrypt, por si só, não comprova essa cadeia. [pyca/bcrypt documenta](https://github.com/pyca/bcrypt#maximum-password-length) que o `hashpw` atual gera um erro para entradas com mais de 72 bytes, enquanto versões anteriores as truncavam silenciosamente. Outros wrappers podem calcular um hash prévio ou rejeitar entradas longas; portanto, verifique a implementação instalada, em vez de presumir que ocorre truncamento.

Usar um segredo recuperado contra uma conta diferente também exige evidências de que o hash exposto foi gerado com o **mesmo** segredo e a mesma transformação, além de uma credencial ou via de acesso separada. Um utilitário de hash executado como root só deve ser considerado um oráculo se o usuário com menos privilégios puder invocá-lo segundo a política efetiva; a enumeração passiva do host não precisa executá-lo nem enviar senhas escolhidas.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [SkullSecurity - Tudo o que você precisa saber sobre ataques de extensão de comprimento de hash](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)
- [2] [NIST FIPS 198-1 - Código de autenticação de mensagem com hash e chave](https://csrc.nist.gov/pubs/fips/198-1/final)
- [3] [hash_extender](https://github.com/iagox86/hash_extender)
- [4] [Folha de dicas da OWASP sobre armazenamento de senhas](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [5] [Hashes de exemplo do Hashcat](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [6] [Opções de linha de comando do John the Ripper](https://www.openwall.com/john/doc/OPTIONS.shtml)
- [7] [PyPI: `hashpumpy` vinculações Python para HashPump](https://pypi.org/project/hashpumpy/)
- [8] [C2SP - Especificação de SequenceHash e SequenceMAC](https://c2sp.org/sequencehash)
- [9] [Trail of Bits - SequenceHash: multihashing para todos nós](https://blog.trailofbits.com/2026/10/02/sequencehash-multihashing-for-the-rest-of-us/)
- [10] [Trail of Bits - Implementação do SequenceHash em Python](https://github.com/trailofbits/sequencehash-py)
- [11] [C2SP CCTV - Vetores de teste do SequenceHash](https://github.com/C2SP/CCTV/tree/main/sequencehash)
