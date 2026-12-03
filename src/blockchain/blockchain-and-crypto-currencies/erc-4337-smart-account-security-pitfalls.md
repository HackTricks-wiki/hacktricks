# <span class="translation-source-anchor" id="erc-4337-smart-account-security-pitfalls"></span>ERC-4337 智能账户安全陷阱

{{#include ../../banners/hacktricks-training.md}}

ERC-4337 账户抽象将钱包转变为可编程系统。核心流程是在整个批次中**先验证、后执行**：`EntryPoint` 会先验证每个 `UserOperation`，再执行其中任何一个。<sup>[[5]](#references)</sup>当验证规则过于宽松、具有状态性， 或与 bundler 的模拟规则不一致时，这种顺序会带来不易察觉的攻击面。

## <span class="translation-source-anchor" id="1-direct-call-bypass-of-privileged-functions"></span>1) 绕过特权函数的直接调用
任何可由外部调用、且未限制为仅允许 `EntryPoint`（或经过审查的执行器模块）调用的 `execute`（或资金转移）函数，都可能被直接调用以掏空账户。<sup>[[2]](#references)</sup>

```solidity
function execute(address target, uint256 value, bytes calldata data) external {
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

安全模式：将调用限制为仅允许 `EntryPoint`，并在管理/自我管理流程（安装模块、更换验证器、升级）中使用 `msg.sender == address(this)`。<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
address public immutable entryPoint;

function execute(address target, uint256 value, bytes calldata data) external {
    require(msg.sender == entryPoint, "not entryPoint");
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

## <span class="translation-source-anchor" id="2-unsigned-or-unchecked-gas-fields---fee-drain"></span>2) Gas 字段未签名或未校验 → 手续费被耗尽
如果签名验证只涵盖意图（`callData`），而未涵盖与 Gas 相关的字段，bundler 或抢先交易者就能抬高手续费并耗尽 ETH。签名载荷至少必须绑定以下内容：<sup>[[2]](#references)</sup>

- `preVerificationGas`
- `verificationGasLimit`
- `callGasLimit`
- `maxFeePerGas`
- `maxPriorityFeePerGas`

防御模式：使用 `EntryPoint` 提供的 `userOpHash`（其中包含 Gas 字段），和/或严格限制每个字段的取值。<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
function validateUserOp(UserOperation calldata op, bytes32 userOpHash, uint256)
    external
    returns (uint256)
{
    require(_isApprovedCall(userOpHash, op.signature), "bad sig");
    return 0;
}
```

## <span class="translation-source-anchor" id="3-stateful-validation-clobbering-bundle-semantics"></span>3) 有状态验证被覆盖（批次语义）
由于所有验证都在任何执行开始前运行，将验证结果存入合约状态并不安全。同一批次中的另一项操作可能覆盖这些结果，导致执行时使用受攻击者影响的状态。<sup>[[2]](#references)</sup>

避免在 `validateUserOp` 中写入存储。如无法避免，应使用 `userOpHash` 为临时数据建立索引，并在使用后确定性地删除（最好采用无状态验证）。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="4-erc-1271-replay-across-accountschains-missing-domain-separation"></span>4) ERC-1271 在账户/链之间重放（缺少域分隔）
`isValidSignature(bytes32 hash, bytes sig)` 必须将签名绑定到**此合约**和**此链**。对原始哈希进行恢复会导致签名在不同账户或链之间重放。<sup>[[1]](#references)[[4]](#references)</sup>

使用 EIP-712 类型化数据（域中包含 `verifyingContract` 和 `chainId`），并在成功时返回准确的 ERC-1271 魔术值 `0x1626ba7e`。<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="5-reverts-do-not-refund-after-validation"></span>5) 验证通过后，回滚不会退款
一旦 `validateUserOp` 成功，即使后续执行回滚，手续费也已被扣定。攻击者可以反复提交必然失败的操作，并仍从账户收取手续费。<sup>[[2]](#references)</sup>

对于 Paymaster，在 `validateUserOp` 中从共享资金池付款，再通过 `postOp` 向用户收费，这种做法很脆弱，因为 `postOp` 即使回滚也不会撤销付款。在验证期间锁定资金（按用户托管/存款），让 `postOp` 保持精简且不会回滚，并为最坏情况下的报销路径预留足够的 `paymasterPostOpGasLimit`。<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="6-counterfactual-deployment--factory-assumptions"></span>6) 反事实部署 / 工厂假设
第一笔 `UserOperation` 通常会携带 `initCode`，使账户在验证期间通过**工厂**部署。由于这条路径只会在首次使用时运行，因此很容易审计不足。<sup>[[5]](#references)</sup>

常见问题包括：<sup>[[5]](#references)</sup>

- 工厂/初始化程序信任 `msg.sender == entryPoint`，但 ERC-4337 部署路径**不会**从 `EntryPoint` 直接调用 `initCode`。
- 盐值、所有者、验证器或模块配置未完全绑定到签名意图，因此抢跑者可以抢先执行首次部署，并使用攻击者控制的设置占用反事实地址。
- 工厂合约不具备幂等性，因此重复执行首次使用流程会使钱包无法使用，而不是返回已创建的地址。

安全模式：根据已签名的部署参数重新计算预期发送方，使部署具有确定性（通常使用 `CREATE2`），并确保初始化仅执行一次。<sup>[[5]](#references)</sup>

```solidity
bytes32 salt = keccak256(abi.encode(owner, validator, saltNonce));
address predicted = Create2.computeAddress(salt, keccak256(initCode));
require(predicted == sender, "bad sender");
```

## <span class="translation-source-anchor" id="7-validation-logic-that-bundlers-reject"></span>7) 验证逻辑被捆绑器拒绝
验证代码在本地测试中可能完全正确，但在实际捆绑器中仍无法使用。捆绑器会多次运行验证，并应在提交前对完整交易包进行跟踪验证。<sup>[[6]](#references)</sup>

根据这些验证范围规则，以下模式存在风险：<sup>[[6]](#references)</sup>

- 依赖区块的操作码，例如 `TIMESTAMP`、`NUMBER` 或 `BLOCKHASH`
- 访问允许的账户/实体范围之外的存储，或对存储进行无界迭代
- 依赖允许的验证范围之外可变状态的外部调用或预言机读取

错误示例：

```solidity
function validateUserOp(UserOperation calldata op, bytes32 userOpHash, uint256)
    external
    returns (uint256)
{
    require(block.timestamp < expiry, "expired");
    seen[userOpHash] = true; // stateful validation can be clobbered by another op
    require(oracle.isAllowed(op.sender), "oracle changed");
    return 0;
}
```

将验证视为确定性、范围受限的预检函数。如果必须访问共享状态或进行外部查询，请遵循质押实体规则，并测试相同的捆绑器多轮模拟流程，而不只是运行单元测试。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="8-erc-7702-initialization-frontrun"></span>8) ERC-7702 初始化抢跑
ERC-7702 为 EOA 提供了对智能账户代码的持久委托；但该委托不会原子化地执行初始化。如果初始化可由外部调用，观察者就能抢先执行初始化并将自己设为所有者。<sup>[[7]](#references)</sup>

缓解措施：要求初始化调用数据获得 EOA 授权，并且只允许初始化一次。在 ERC-4337 EIP-7702 流程中，还要将调用方限制为 `EntryPoint.senderCreator()`。<sup>[[5]](#references)[[7]](#references)</sup>

```solidity
function initialize(address newOwner, bytes calldata initSig) external {
    require(owner == address(0), "already inited");
    // Verify the EOA's signature over the complete initialization calldata.
    require(_isAuthorizedByEOA(newOwner, initSig), "bad init auth");
    owner = newOwner;
}
```

## <span class="translation-source-anchor" id="quick-pre-merge-checks"></span>合并前快速检查
- 使用 `EntryPoint` 的 `userOpHash` 验证签名（该哈希绑定了 gas 字段）。
- 根据具体情况，将特权函数的调用方限制为 `EntryPoint` 和/或 `address(this)`。
- 确保 `validateUserOp` 无状态、具有确定性，并兼容捆绑器模拟规则。
- 为 ERC-1271 实施 EIP-712 域分隔，并在成功时返回 `0x1626ba7e`。
- 确保 `postOp` 保持精简、范围受限且不会回滚；在验证期间确保费用安全。
- 单独测试首次 `initCode` 路径：确定性部署、工厂行为幂等，以及初始化仅执行一次。
- 上线前运行捆绑器的多轮验证，并对完整交易包进行跟踪检查。
- 对于 ERC-7702，将初始化绑定到 EOA 授权，并且只允许执行一次；在 ERC-4337 流程中，将调用方限制为 `EntryPoint.senderCreator()`。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [ERC1271 重放攻击——影响 15 个以上团队（curiousapple）](https://paragraph.com/@curiousapple/fwlBuaAuGsWwLRPTLKxB)
- [2] [ERC-4337 智能账户中的六个常见错误（Trail of Bits）](https://blog.trailofbits.com/2026/03/11/six-mistakes-in-erc-4337-smart-accounts/)
- [3] [ERC-1271：合约标准签名验证方法](https://eips.ethereum.org/EIPS/eip-1271)
- [4] [EIP-712：类型化结构化数据的哈希与签名](https://eips.ethereum.org/EIPS/eip-712)
- [5] [ERC-4337：使用备用内存池的账户抽象](https://eips.ethereum.org/EIPS/eip-4337)
- [6] [ERC-7562：账户抽象验证范围规则](https://eips.ethereum.org/EIPS/eip-7562)
- [7] [EIP-7702：为 EOA 设置代码](https://eips.ethereum.org/EIPS/eip-7702)

{{#include ../../banners/hacktricks-training.md}}
