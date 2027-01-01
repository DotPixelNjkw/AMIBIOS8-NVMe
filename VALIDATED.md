# 已验证镜像（0.2.1alpha · 2027-01-02 更新）

## 验证方式

- 验证入口：发布包自带 `add_nvme.py`，使用随包默认 OpROM
  `NvmeOpRom/NvmeOpRom_generic.bin`（7680 字节，SHA-256
  `48DF5D0B2B456B67AE057DCE572459414D48924622739F7992F86B884DDF0092`）。
- 对工作区原有 13 个官方 AMIBIOS8 输入逐个执行一键注入流程；2027-01-02 的 0.2.1alpha 发布校验还覆盖统一原版库的 32 个输入（原有 13 + 下载 19；见开发工作区 `inputs/OriginalBIOS_Library/manifest.json`）。
- 通过项执行 `amitool verify --baseline <输入> --no-decode` 并通过，`bad_checksum=0`。
- 额外检查：产物中 `BEEFF00D` kind-20 模块的展开 payload 与随包默认 OpROM 逐字节一致；
  产物 SHA-256 与预期输出哈希/脚本打印一致。
- 预期失败项（`fail_layout` / `not_amibios8`）检查退出码非零并匹配对应错误标记。
- 前缀补丁检查：12 个命中 27 字节 DIM 分发块的产物中均出现预期的新块（且捕获的 SCSI
  字符串 ID 与原版匹配）；P5GD1 旧式 512KB 结构未命中，保持原样。
- Python 版本：最低 Python 3.10；同一回归在 Python 3.10.8 下运行也通过（13/13）。
  Python 3.9 会在导入随包 `UniBIOS` 时因 `X | None` 类型注解失败；未修改第三方源码。
- 以上是脚本/静态/校验验证，**不等于实机刷写与启动验证**。实机记录见下方历史验证一节。

## 2027-01-01 全量脚本回归（13/13 通过；前缀补丁 12 应用 / 1 跳过）

> 0.2.1alpha 发布前复核（2027-01-02）：本表 13 个输出的 SHA-256 全部保持不变（13/13），即 lookup 段泛化对原有板子无行为变化。

| 主板 / BIOS（官方输入） | 大小 | 记录数 | 前缀补丁 | h+14 前 → 后 | 校验区间和 | 输出 SHA-256 | 结果 |
|---|---:|---:|---|---:|---:|---|---|
| A7636IMS.190（MSI，8 MB） | 8 MB | 25 | 应用 | `CB3B0360 → CB3AFE1E` | `0x667FF65B` | `BD0C2400C4D12279975CB07F5A1A8F1E4EE2BB79DC9280916888969BE9AE99E6` | 通过 |
| A7636IMS.rom（MSI，8 MB） | 8 MB | 28 | 应用 | `CB39194E → CB391426` | `0x667FF65B` | `C52CA81B75AAE2358EEA6A7E7EB2354A0E939C0D36FEBA1A54B413785799F93D` | 通过 |
| 1CF849.rom（C.G41 TWIN V20_1004n） | 1 MB | 24 | 应用 | `FD2B3F1C → 17960E1D` | `0x0` | `088664BBF43FA0637A6A23F8932F4A6E4512F7A559EC9E7E676BAE9AE3C699A6` | 通过 |
| CP45TV1K.ROM | 1 MB | 22 | 应用 | `3E923F18 → 8CB60BD3` | `0x0` | `EEA77EF4BDA48E2A41D1EB57DB9C1DD1A5EF7C6D5CD379744D2B2670F42D694C` | 通过 |
| PA80303A.ROM（H55H-CM V1.0） | 1 MB | 26 | 应用 | `C34310DC → C3430BE6` | `0x0` | `A990339C5904698E9D4280C899EDC4E0B47E03C2CD93A3BD024DE2F602920CBE` | 通过 |
| M3A78-EMH-ASUS-HDMI-1302.ROM（AMD） | 1 MB | 28 | 应用 | `697310D2 → 3AE18FF8` | `0x0` | `CE049CCB46355267FCCB7CD4E186F9048BCA1823BD5B2CCCB2226EF596830278` | 通过 |
| DG41AR11.ROM（onda_g41a_bios101dol） | 1 MB | 22 | 应用 | `5AFF3F1A → 004B5268` | `0x0` | `E66EAB690DF01C2CEF161D47EA07639044830639472974628BEC78B178109FCC` | 通过 |
| P5G41C-M-LX-ASUS-0702.ROM | 1 MB | 23 | 应用 | `3F9FD6A5 → 0FC90C41` | `0x2A7F6654` | `2F6292F723EB5D233817615F65242B6DCC8E148A53EE94297D364A30DAB70D48` | 通过 |
| P5GD1-VM-ASUS-1015.003（512KB 旧式 1B） | 512 KB | 21 | 跳过（未命中） | `6F374027 → 3C4F48DB` | `0x0` | `FE3961E715E899EAFC997A1F12F6205178EBC0158432F47046D6E5B991AE6032` | 通过 |
| P5Q31102.ROM | 1 MB | 28 | 应用 | `A7EE91FE → E77F4E1F` | `0xA840775A` | `DC700CE77E26F44A42DE59784A7F224A7413E8D7F56F5C34C919767D6F42A486` | 通过 |
| P5W-DH-ASUS-Deluxe-3002.ROM | 1 MB | 30 | 应用 | `DF0A6EB9 → 6C3EE9AC` | `0x0` | `62F5459B9BE9561855ED01F6C98876B35E0C276EC91300650971A50D73714DF8` | 通过 |
| P6T-SE-ASUS-0908.ROM | 2 MB | 32 | 应用 | `CB3A5898 → CB3A53A0` | `0x07BF850E` | `8BC7875BC643A2AD301ACA2B7D13B87B933B2C67BB4CE8D9CA884ACB4E61AA8F` | 通过 |
| P7H55-M-LE-ASUS-0801.ROM（EBB 布局） | 8 MB | 32 | 应用 | `EADAFABC → EADB0A49` | `0x2685E065` | `06801196EC5375896630E1541D15406B114980A18D13673B9CDA8CD8FCA54BDA` | 通过 |

说明：

- 所有产物的记录校验和均为 0 个坏记录，`boot64k sum32=0`；校验区间和保持与各自原版目标一致。
- 前缀补丁使用 27 字节原地替换，仅在 DIM 分发块唯一命中且 SCSI/RAID/IDE 字符串 ID 连续时
  应用；不匹配的旧式结构不补，不因未命中而报错。
- 不同板子的 `h+14` 数值本来就不同，判断一致性看“校验区间和”是否保持原版目标。
- 产物不随包附带；可按输入文件 + 本表 SHA-256 用当前发布包重建核对。
- 回归脚本是开发工作区里的 `projects/NVMe-BIOS-Core/analysis/run_release_matrix.py`，
  不在发布包内；结果明细保存在开发工作区的 `output/release_matrix_summary.json`。

## 2027-01-02 · 0.2.1alpha 脚本验证（统一原版库 32 项）

- 统一原版库 32 项（原有 13 + 下载 19）用 0.2.1alpha 发布入口运行：**29 项通过，2 项预期 `fail_layout`，1 项预期 `not_amibios8`，全部符合预期**。
- 新增通过（相对 0.2alpha 的 loader 修复）：ECS P35T-A 0901（lookup 段 `477F`）与 ASRock X58 Extreme P2.90（lookup 段 `4102`）；两者均为 1 MB AMIBIOS8，输出为 23/22 条记录、0 坏校验、前缀补丁 applied。
- 预期失败：MSI 915P Neo2 Platinum 1.8（512 KB，主区空间不足）、MSI P35 Neo-F 1.A（1 MB，当前自动布局不支持搬移其大空洞）；ECS P965T-A V1.0B P65A830 为 Award（无 AMIBIOSC0800 头）。空间不足时工具只输出可读提示（含所需/可用/缺口字节与 Logo 模块大小），不会自动删除或更换模块；P35 的提示会明确不要为此删 Logo。
- 等价性验证：旧实现可识别的 25 个 AMIBIOS8 镜像 `detect_sites` 结果一致，1B 补丁逐字节一致；原有 13 个官方输入输出哈希 13/13 不变；此前已通过的 9 个候选产物哈希 9/9 不变。
- 国产小厂样本：铭瑄 MS-G41MDL G1.3L、七彩虹 C.G41 TWIN V21 1004N、梅捷 SY-I5G41-L V5.0 G1.3L、盈通 G41V3 V1.1 S02、致铭 ZM-ELG41F-LM ZMG41F03 均通过构建/校验。
- 用户可见变更：lookup 段泛化（新增支持上述两块板）和空间不足提示。随包 OpROM（`48DF5D0B…`）与 `amitool.py` 未变。
- 以上均为静态/脚本验证，**未新增实机刷写/启动验证**。结果明细保存在开发工作区 `projects/NVMe-BIOS-Core/output/bios_unified_regression_summary.json`（统一库与入口见 `inputs/OriginalBIOS_Library/`、`analysis/run_unified_bios_regression.py`，不随发布包附带）。

## 历史实机验证

> 以下均为历史记录；0.2.1alpha 未新增实机验证。

- **P5Q3（旧版发布产物）**：旧版 `add_nvme.py` 产物（SHA-256
  `176104DD8F196B82DB9C53FFC804E4C7C9F7FFE5FF4A53B8CB93813FB7BFBEBB`，旧 OpROM，
  无前缀补丁）已由用户实机刷写并启动，结果正常。本轮新产物为
  `DC700CE77E26F44A42DE59784A7F224A7413E8D7F56F5C34C919767D6F42A486`（上表，含新 OpROM
  和前缀跳过补丁），只做了脚本/校验验证，**未实机重测**。
- **P7H55-M LE（0801）**：实机验证使用的是历史开发镜像 `P7H55NV_class_ami.ROM`
  （SHA-256 `51B802D800910FB7222470977ED6AF0D9F5684097ADA95EBE016BD2ABB067B2B`；
  历史流程：class 版 1B 补丁 + 解锁超频菜单的 1 字节无关改动 + 旧版通用 OpROM +
  AMIBCP 3.47 另存规范化），不是当前发布包 `add_nvme.py` 的直接产物。
  当前发布包的 1B 补丁、前缀补丁和 OpROM 版本与历史镜像并不完全相同；上表
  `P7H55-M-LE` 产物仅做脚本/校验验证。
- 历史版本还做过 AMIBCP 3.47 另存交叉核对（记录校验区间和与占位模块/1B 补丁段保持一致）；
  本轮新产物未重新做 AMIBCP 交叉核对。
