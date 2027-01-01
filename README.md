# AMIBIOS8-NVMe 0.2.1alpha

给 **AMIBIOS8** 主板加入通用 NVMe（Legacy Option ROM）启动支持的一键脚本。

> **0.2.1alpha（2027-01-02 兼容性与提示更新）**：
> - 1B lookup 调用段不再固定为 `0x4000`，改为从原调用捕获 offset+segment；新增支持 ECS P35T-A 0901（lookup 段 `477F`）与 ASRock X58 Extreme P2.90（lookup 段 `4102`）等样本，并校验 lookup 目标位于已加载的 1B 段内。
> - 空间布局失败时输出可读提示：给出所需/可用/缺口字节和 Logo 模块大小；真实主区不足时建议删除或更换为更小的 Logo；存在大空洞但当前不支持自动搬移时明确提示不要为此删除 Logo。**不会自动删除或更换模块，也不改变布局策略。**
> - 随包 OpROM 与 `amitool.py` 未变；默认 OpROM SHA-256 仍为 `48DF5D0B…`。
> - 回归：原有 13 个官方输入的脚本结果保持 13/13（输出哈希不变）；统一原版库 32 项脚本回归为 29 通过、2 个预期布局失败（MSI 915P Neo2 Platinum、MSI P35 Neo-F）、1 个 Award 负向（ECS P965T-A）。详见 [VALIDATED.md](VALIDATED.md)。
> - 历史实机验证仍仅 P5Q3 与 P7H55-M LE（历史构建产物）；修改 BIOS 有风险，请自备编程器或恢复手段后再刷写。

## 一键使用

```bash
python add_nvme.py <原版BIOS.ROM> --out <输出.ROM>
```

例：

```bash
python add_nvme.py OriginalBIOS/P5Q31102.ROM --out P5Q3_NVMe.ROM
```

脚本默认直接使用随包的通用 OpROM `NvmeOpRom/NvmeOpRom_generic.bin`（PCIR ID `F00D:BEEF`，
已含按 Class 自动发现、读取 Identify Controller Model Number 和 `N` 前缀启动项命名；
SHA-256 `48DF5D0B2B456B67AE057DCE572459414D48924622739F7992F86B884DDF0092`；
可用 `--payload` 换成别的文件），然后：

1. 给 1B 模块打上按 Class 匹配的补丁（`NVME_CLS` 小段代码 + 5 处查询重定向），并在
   27 字节 DIM 前缀分发模式唯一命中且标签 ID 连续时应用“NVMe 跳过类型前缀”补丁；
   未命中则跳过这一步，不报错；
2. 插入 kind-20 的 `BEEFF00D` 通用 NVMe Option ROM（默认放在板载 `10EC:8168` NIC 之后，
   没有则放最后一个 kind-20 之后）；
3. 更新链指针、模块记录校验和及 AMIBIOSC 头校验字段，并自动处理 1B 变长后的空间；主区确实不足时输出可读错误和 Logo 大小提示（不自动删除/更换模块）；
4. 用 `amitool verify --baseline <输入>` 做最终校验。

成功时退出码 0，打印新文件 SHA-256 与校验结果；识别、空间或校验失败都会以非零退出码
直接报错，不写出半成品。

### 启动项显示名称

默认 OpROM 通过 `$PnP` product name 传入：

```text
N<bus>[<nsid>]:<Model Number>
```

- `N`：本包 OpROM 添加的 NVMe 标识；
- `bus`：PCI bus 低 4 位（单字符十六进制）；
- `nsid`：仅当 Identify Controller 的 `NN > 1` 时显示；
- `Model Number`：Identify Controller 的 40 字节型号字段，去首尾空格；空型号回退 `NVMe`。

例如单 namespace、bus 1 时名称前缀为 `N1:`。BIOS 菜单可能还会自行叠加类型前缀（如
AMI BIOS 的 `IDE:`），并按自己的字段长度截断 product name（P7H55-M LE 实测为 14 字符）。
对匹配到 DIM 前缀分发模式的 BIOS，本包会让 Class `01:08` 的 NVMe 项跳过该类型前缀；
未命中（如 P5GD1 旧式 512KB DIM，本身无此前缀调用）则保持原样。

### 常用参数

| 参数 | 含义 |
|---|---|
| `--out PATH` | 输出文件（默认 `<输入>_NVMe.ROM`） |
| `--after-main N` | 指定插在第几个 MAIN 模块之后（默认自动） |
| `--vendor XXXX` / `--device YYYY` | 占位 ID，默认 `F00D:BEEF` |
| `--payload PATH` | 使用现成 OpROM 文件（默认用随包带模型名和 `N` 前缀的 `NvmeOpRom/NvmeOpRom_generic.bin`） |
| `--no-loader-patch` | 只插 OpROM、不改 1B（也不做前缀跳过补丁，仅用于测试） |
| `--force` | 覆盖已存在的输出 |
| `--json` | 输出 JSON 摘要 |

## 原理

- **1B 按 Class 匹配**：AMIBIOS8 的 1B 启动模块在加载 Option ROM 时按设备的 VID/DID 查模块。
  本工具在 1B 里加入一小段代码：当被查询设备是 NVMe（PCI Class `01:08:02`）时，把查询 ID
  换成占位 ID `F00D:BEEF` 并记住该设备的 BDF；其他设备保持原来的查询。
- **1B lookup 段泛化（0.2.1alpha）**：lookup 例程所在的 far segment 不一定是 `0x4000`（例如 ECS P35T-A 为 `0x477F`、ASRock X58 Extreme 为 `0x4102`）；工具从原 `lcall` 捕获完整 far pointer，并在新增 stub / 替换调用中使用捕获段值；同时校验 lookup 目标位于已加载 1B 段内。原有 `0x4000` 镜像的输出不变。
- **NVMe 跳过类型前缀**：新版 AMIBIOS8 的 DIM 前缀分发块（27 字节，SCSI/RAID/IDE 标签 ID 连续）
  若在 1B 中精确且唯一命中，则改用 NVMe 分支跳过类型前缀，`Class=01:08` 不再显示 `IDE:`
  前缀（也不写冒号）；其他设备保持原标签。未命中/结构不同时跳过，不报错。
- **通用 NVMe Option ROM**：`NvmeOpRom/NvmeOpRom_generic.bin` 源自 Win-Raid Forum 帖子
  [[Experimental] NVMe Option ROM](https://winraid.level1techs.com/t/experimental-nvme-option-rom/32528)
  （作者 Ethaniel，2018-04-30，首楼附件 `NvmeOpRom.zip`；原版 `NvmeOpRom.bin` 7680 字节，
  SHA-256 `8B622A4C80B02AF9D89CD3D47AC2EDCC91280AEB2FFE9A963E477027AD692720`）；
  我们在其上加入了按 Class 自动发现的补丁（PCI BIOS B103 / `01:08:02`），PCIR ID 设为
  `F00D:BEEF`，不绑定具体 NVMe 型号；并加入 Identify Controller Model Number 读取与
  `N<bus>[<nsid>]:<model>` 的 `$PnP` 启动项命名补丁。
- **完整性**：修改过的模块重新计算记录校验和，链指针重新编码，AMIBIOSC 头校验字段按与原厂
  一致的规则重算；若 1B 记录变大，会重新摆放模块以腾出空间。

## 支持范围

- 仅 **AMIBIOS8**（存在 `AMIBIOSC0800` 头）。
- 1B 需属于已知的 DIM loader 代码家族：Slab 带 `DIM_CSEG` 等段名（较新格式），或老式
  无段名 Slab 中能按代码特征唯一定位（更老的 512KB 版）。无法识别时会直接报错退出。
- 实机验证：P5Q3（旧版发布产物）、P7H55-M LE（历史构建镜像，见 VALIDATED.md 说明）。
- 脚本回归（2027-01-02，0.2.1alpha）：原有 13 个官方输入仍 13/13 通过且输出哈希不变；统一原版库 32 项中 29 项通过构建/校验，2 项为空间布局限制（MSI 915P Neo2 Platinum、MSI P35 Neo-F），1 项为 Award（ECS P965T-A，当前不适用）；另包含 5 家国产小厂 G41 样本均脚本通过。详见 [VALIDATED.md](VALIDATED.md)；这是静态/校验验证，不替代实机刷写验证。
- 仅影响 Legacy/CSM 启动路径；UEFI 不适用。

## 目录

```
add_nvme.py            一键入口
nvme_loader_patch.py   1B 的 Class 匹配补丁
amitool.py             AMIBIOS8 模块读写/校验工具
NvmeOpRom/NvmeOpRom_generic.bin  预构建通用 NVMe OpROM（PCIR F00D:BEEF；含模型名/N 前缀命名）
amibios8-analyzer/     第三方：ami8.py、LH5 编解码（见下）
UniBIOS/               第三方：Slab 段表解析、微码处理
README.md / VALIDATED.md
```

## amitool.py 是什么

`amitool.py` 是一个通用的 **AMIBIOS8 镜像工具**（纯 Python 的 MMTool 替代），与本项目共用。
它解析 AMIBIOS8 的 EBB/MAIN 模块链，可以列出、提取、插入、替换、删除和校验模块（包括
kind-20 PCI Option ROM），处理 LH5 压缩，重算模块记录校验和、链指针及 AMIBIOSC 头校验字段；此外还有微码（`mc`）、DMI（`dmi`）、Logo（`logo`）、语言表（`lang`）等子命令。

`add_nvme.py` 的一键流程只调用其中 `replace --mmtool-resize`、`insert` 和 `verify` 三个
命令。平时使用不需要单独碰它；想手动检查镜像可以运行 `python amitool.py --help` 或
`python amitool.py list <ROM>`。

## 第三方代码

- [0xrevers3r/amibios8-analyzer](https://github.com/0xrevers3r/amibios8-analyzer)（MIT，`amibios8-analyzer/`）：
  `ami8.py`（LH5 解码）与 `tools/lh5_encode.py`（LH5 编码），`LICENSE` 随附。
- [RetroWave-Labs/UniBIOS](https://github.com/RetroWave-Labs/UniBIOS)（`UniBIOS/src/unibios/`）：
  使用了 `slab.py`、`model.py`（解析 1B 的 Slab 段表）和 `microcode.py`
  （供 `amitool.py` 的 `mc` 微码子命令使用）。

## 许可证

本项目的代码（`add_nvme.py`、`nvme_loader_patch.py`、`amitool.py`）以
**GPL-3.0-or-later** 发布，全文见根目录 [LICENSE](LICENSE)；版权与第三方归属声明见
[NOTICE](NOTICE)。

- `amibios8-analyzer/`：MIT，许可证保留在 `amibios8-analyzer/LICENSE`。
- `UniBIOS/`：上游为 GPL-2.0-or-later（许可证保留在 `UniBIOS/LICENSE`）；本项目按
  “or later” 条款选择 GPLv3 兼容分发。
- `NvmeOpRom/NvmeOpRom_generic.bin`：源自 Win-Raid Forum 帖子
  [[Experimental] NVMe Option ROM](https://winraid.level1techs.com/t/experimental-nvme-option-rom/32528)
  （Ethaniel，2018-04-30，首楼附件 `NvmeOpRom.zip`）；权利归原作者，仅作为研究/试用材料
  随包附带，**不在本项目 GPL 许可范围内**。

## 环境

- Python 3.10 及以上；不需要安装第三方包（随包 `UniBIOS` 的源码使用 Python 3.10+
  的联合类型注解，Python 3.9 会在导入时失败）。
- 仅用标准库 + 随包代码。

## 限制

- 实机验证仅覆盖 P5Q3 与 P7H55-M LE 两个历史构建镜像；其余镜像和本轮重生成的镜像只做了
  静态/校验验证。
- 启动项名称受 BIOS 自身显示限制（P7H55-M LE 实测 product name 仅显示 14 字符）。NVMe
  类型前缀跳过补丁只在精确匹配的 1B 上生效；未匹配的旧式 512KB 布局（如 P5GD1）跳过，
  该布局的 DIM 本身也没有此前缀调用；未知结构的 BIOS 可能仍显示 `IDE:` 等类型前缀。
- 1B 变长后若上方没有足够空间，会尝试 shift fallback 向下移动 1B 以下的整块 MAIN 记录（已支持带 EBB 的 P7H55 布局；要求下方有足够 FF 空间且 EBB 不在移动块内）。空间确实不足时不自动重整布局、不删除/更换任何模块，只输出错误建议：MSI 915P Neo2 Platinum、MSI P35 Neo-F 仍会在构建阶段失败（P35 主区有大空洞但当前不支持自动搬移，提示会明确不要为此删 Logo）。
- Award BIOS 不在当前 AMIBIOS8 工具范围；本版只处理 AMIBIOS8/Legacy。
- 0.2.1alpha 的接口、目录和输出格式可能调整。
- 实机前请确认可恢复（双 BIOS / 编程器 / 备份）。
- 未知的 1B 结构会在补丁阶段报错退出；特殊的 NVRAM/布局也可能被拒绝。

## 欢迎实测与反馈

欢迎在其它 AMIBIOS8 主板上实机测试，成功或失败都欢迎通过
[GitHub Issues](https://github.com/DotPixelNjkw/AMIBIOS8-NVMe/issues) 反馈。方便的请附上：

- 主板型号、BIOS 版本、原版 ROM 文件名或来源；
- 运行的命令和产物 SHA-256（脚本会打印）；
- 结果：BIOS 是否识别 NVMe、能否从它启动、原有启动是否受影响；
- 有报错就贴命令行输出文本（不要上传含个人数据的完整 NVRAM/BIOS 备份）。
