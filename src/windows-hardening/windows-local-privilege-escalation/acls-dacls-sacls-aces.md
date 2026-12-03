# <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL - DACL/SACL/ACE

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-control-list-acl"></span>**访问控制列表 (ACL)**

访问控制列表 (ACL) 由一组有序的访问控制项 (ACE) 组成，用于规定对对象及其属性的保护方式。简而言之，ACL 定义了哪些安全主体（用户或组）可以或不可以对给定对象执行哪些操作。

ACL 有两种类型：

- **自主访问控制列表 (DACL)：** 指定哪些用户和组可以或不可以访问对象。
- **系统访问控制列表 (SACL)：** 管理对对象的访问尝试审计。

访问文件时，系统会将对象的安全描述符与用户的访问令牌进行检查，根据 ACE 确定是否授予访问权限以及授予的访问范围。<sup>[[1]](#references)</sup>

如果父目录授予了完全控制权限，但子文件拒绝读取，请分别检查**子文件**的有效 DACL、所有者和继承设置。更改该文件的 DACL 需要对该文件具有 `WRITE_DAC` 权限或拥有适用的所有者权限；[Microsoft 对 `WRITE_DAC` 作出了定义](https://learn.microsoft.com/en-us/windows/win32/secauthz/standard-access-rights)，并[说明了所有者的隐式访问权限](https://learn.microsoft.com/en-us/windows/win32/secauthz/owner-of-a-new-object)。仅凭父目录权限，无法确定子文件是否可读，也无法确定其 DACL 是否可以更改。

### <span class="translation-source-anchor" id="key-components"></span>**关键组件**

- **DACL：** 包含用于向用户和组授予或拒绝对象访问权限的 ACE。它本质上是规定访问权限的主要 ACL。
- **SACL：** 用于审计对对象的访问，其中的 ACE 定义了要记录到安全事件日志中的访问类型。这对于检测未经授权的访问尝试或排查访问问题非常有用。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="system-interaction-with-acls"></span>**系统与 ACL 的交互**

每个用户会话都关联有一个访问令牌，其中包含与该会话相关的安全信息，包括用户、组标识和特权。此令牌还包含一个用于唯一标识会话的登录 SID。

本地安全机构 (LSASS) 会检查 DACL 中与尝试访问的安全主体匹配的 ACE，以处理对对象的访问请求。如果未找到相关 ACE，则立即授予访问权限。否则，LSASS 会将这些 ACE 与访问令牌中安全主体的 SID 进行比较，以确定其是否有资格访问。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="summarized-process"></span>**流程概要**

- **ACL：** 通过 DACL 定义访问权限，并通过 SACL 定义审计规则。
- **访问令牌：** 包含会话的用户、组和特权信息。
- **访问决策：** 通过将 DACL 中的 ACE 与访问令牌进行比较来作出；SACL 用于审计。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="aces"></span>ACE

主要有**三种访问控制项（ACE）**：<sup>[[1]](#references)</sup>

- **拒绝访问 ACE**：此 ACE 会在 DACL 中明确拒绝指定用户或组对对象的访问。
- **允许访问 ACE**：此 ACE 会在 DACL 中明确授予指定用户或组对对象的访问权限。
- **系统审核 ACE**：此 ACE 位于系统访问控制列表（SACL）中，负责在用户或组尝试访问对象时生成审核日志。它会记录访问是被允许还是被拒绝，以及访问的性质。

每个 ACE 都包含**四个关键组成部分**：<sup>[[1]](#references)</sup>

1. 用户或组的**安全标识符（SID）**（或图形表示中的主体名称）。
2. 用于标识 ACE 类型（拒绝访问、允许访问或系统审核）的**标志**。
3. 用于确定子对象是否可以从父对象继承 ACE 的**继承标志**。
4. [**访问掩码**](https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7a53f60e-e730-4dfe-bbe9-b21b62eb790b?redirectedfrom=MSDN)，一个指定对象所获权限的 32 位值。

访问权限的判定通过依次检查每个 ACE 进行，直到出现以下情况：<sup>[[1]](#references)</sup>

- **拒绝访问 ACE**明确拒绝向访问令牌中标识的受托者授予所请求的权限。
- **允许访问 ACE**明确向访问令牌中的受托者授予所有所请求的权限。
- 检查完所有 ACE 后，如果任何所请求的权限**都未被明确允许**，则会隐式**拒绝**访问。

### <span class="translation-source-anchor" id="order-of-aces"></span>ACE 的顺序

**ACE**（规定谁可以或不可以访问某项内容的规则）在名为 **DACL** 的列表中的排列方式非常重要。这是因为系统一旦根据这些规则授予或拒绝访问，就会停止检查其余规则。<sup>[[1]](#references)</sup>

组织这些 ACE 有一种最佳方式，称为 **“规范顺序”**。这种方法有助于确保一切顺利、公平地运行。对于 **Windows 2000** 和 **Windows Server 2003** 等系统，规则如下：

- 首先，将**专门针对此项目**制定的所有规则放在来自其他位置（例如父文件夹）的规则之前。
- 在这些专门制定的规则中，先放表示 **“不允许”（拒绝）** 的规则，再放表示 **“允许”** 的规则。
- 对于来自其他位置的规则，先放来自**最近来源**（例如父对象）的规则，然后依次向上排列。同样，**“拒绝”** 要放在 **“允许”** 之前。

这种设置有两大好处：

- 它可以确保具体的 **“拒绝”** 得到遵守，不受其他 **“允许”** 规则的影响。
- 它使项目所有者能够在父文件夹或更上层的规则生效之前，对谁可以访问拥有**最终决定权**。

采用这种方式，文件或文件夹的所有者就能精确控制谁可以访问，确保合适的人能够进入，而不合适的人无法进入。

![NTFS 访问控制项排序示意图](https://www.ntfs.com/images/screenshots/ACEs.gif)

因此，这种 **“规范顺序”** 旨在确保访问规则清晰有效：将特定规则排在前面，并以合理的方式组织所有规则。

### <span class="translation-source-anchor" id="gui-example"></span>图形用户界面示例

[**此处的示例**](https://secureidentity.se/acl-dacl-sacl-and-the-ace/)<sup>[[2]](#references)</sup>

这是文件夹的经典“安全”选项卡，其中显示了 ACL、DACL 和 ACE：

![http://secureidentity.se/wp-content/uploads/2014/04/classicsectab.jpg](../../images/classicsectab.jpg)

如果我们点击 **“高级”按钮**，就会看到更多选项，例如继承：

![http://secureidentity.se/wp-content/uploads/2014/04/aceinheritance.jpg](../../images/aceinheritance.jpg)

如果你添加或编辑安全主体：

![http://secureidentity.se/wp-content/uploads/2014/04/editseprincipalpointers1.jpg](../../images/editseprincipalpointers1.jpg)

最后，我们可以在“审核”选项卡中看到 SACL：

![http://secureidentity.se/wp-content/uploads/2014/04/audit-tab.jpg](../../images/audit-tab.jpg)

### <span class="translation-source-anchor" id="explaining-access-control-in-a-simplified-manner"></span>以简明方式讲解访问控制

管理对文件夹等资源的访问时，我们会使用称为访问控制列表（ACL）和访问控制项（ACE）的列表和规则。这些列表和规则规定了谁可以或不可以访问特定数据。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="denying-access-to-a-specific-group"></span>拒绝特定组的访问权限

假设你有一个名为 Cost 的文件夹，并且希望所有人都能访问它，唯独市场营销团队除外。通过正确设置规则，我们可以确保在允许其他所有人访问之前，明确拒绝市场营销团队的访问权限。具体做法是，将拒绝市场营销团队访问的规则放在允许所有人访问的规则之前。

#### <span class="translation-source-anchor" id="allowing-access-to-a-specific-member-of-a-denied-group"></span>允许被拒绝组中的特定成员访问

假设市场营销总监 Bob 需要访问 Cost 文件夹，尽管通常不应允许市场营销团队访问。我们可以为 Bob 添加一条授予其访问权限的特定规则（ACE），并将其放在拒绝市场营销团队访问的规则之前。这样一来，尽管其所属团队受到一般性限制，Bob 仍可访问。

#### <span class="translation-source-anchor" id="understanding-access-control-entries"></span>了解访问控制项

ACE 是 ACL 中的单条规则。它们用于标识用户或组、指定允许或拒绝哪些访问权限，以及确定这些规则如何应用于子项（继承）。ACE 主要分为两种类型：

- **通用 ACE**：适用范围广，可影响所有类型的对象，也可仅区分容器（如文件夹）和非容器（如文件）。例如，一条允许用户查看文件夹内容、但不允许访问其中文件的规则。
- **对象特定 ACE**：能够进行更精细的控制，可针对特定类型的对象，甚至对象内的单个属性设置规则。例如，在用户目录中，某条规则可能允许用户更新自己的电话号码，但不允许其更改登录时段。

每个 ACE 都包含重要信息，例如规则适用对象（使用安全标识符 SID 表示）、规则允许或拒绝的访问权限（使用访问掩码表示），以及规则如何继承到其他对象。

#### <span class="translation-source-anchor" id="key-differences-between-ace-types"></span>ACE 类型的主要区别

- **通用 ACE**适用于简单的访问控制场景，即同一条规则适用于对象的所有方面，或容器中的所有对象。
- **对象特定 ACE**用于更复杂的场景，尤其是在 Active Directory 等环境中，你可能需要对对象的特定属性实施不同的访问控制。

总之，ACL 和 ACE 有助于定义精确的访问控制，确保只有合适的个人或群组才能访问敏感信息或资源，并能够将访问权限细化到单个属性或对象类型。

### <span class="translation-source-anchor" id="access-control-entry-layout"></span>访问控制项布局

| ACE 字段   | 说明                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 类型        | 用于指示 ACE 类型的标志。Windows 2000 和 Windows Server 2003 支持六种 ACE 类型：三种通用 ACE 类型，适用于所有可保护对象；三种对象特定 ACE 类型，可用于 Active Directory 对象。                                                                                                                                                                                                                                                            |
| 标志       | 用于控制继承和审核的一组位标志。                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 大小        | 为 ACE 分配的内存字节数。                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| 访问掩码 | 一个 32 位值，其各位对应对象的访问权限。各位可以设置为开或关，但具体含义取决于 ACE 类型。例如，如果对应于读取权限的位已启用，且 ACE 类型为 Deny，则该 ACE 会拒绝读取对象权限的权利。如果同一位已启用，但 ACE 类型为 Allow，则该 ACE 会授予读取对象权限的权利。下一张表将详细介绍访问掩码。 |
| SID         | 标识其访问权限由此 ACE 控制或监视的用户或群组。                                                                                                                                                                                                                                                                                                                                                                                                                                 |

### <span class="translation-source-anchor" id="access-mask-layout"></span>访问掩码布局

| 位（范围） | 含义                            | Description/Example                       |
| ----------- | ---------------------------------- | ----------------------------------------- |
| 0 - 15      | 对象特定访问权限      | 读取数据、执行、追加数据           |
| 16 - 22     | 标准访问权限             | 删除、写入 ACL、写入所有者            |
| 23          | 可以访问安全 ACL            |                                           |
| 24 - 27     | 保留                           |                                           |
| 28          | 通用全部（读取、写入、执行） | 以下所有内容                          |
| 29          | 通用执行                    | 执行程序所需的一切权限 |
| 30          | 通用写入                      | 写入文件所需的一切权限   |
| 31          | 通用读取                       | 读取文件所需的一切权限       |

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [系统如何使用 ACL - NTFS.com](https://www.ntfs.com/ntfs-permissions-acl-use.htm)
- [2] [ACL、DACL、SACL 和 ACE - secureidentity.se](https://secureidentity.se/acl-dacl-sacl-and-the-ace/)

{{#include ../../banners/hacktricks-training.md}}
