# 已验证镜像（0.1alpha）

验证方式：

- `amitool verify --baseline <原版>`：记录校验和、boot64k sum32=0，AMIBIOSC 头校验区间和保持原版目标。
- AMIBCP 3.47 打开产物并另存：重新打包后校验区间和与占位模块/1B 补丁段仍保持一致。
- 实机刷写：P5Q3、P7H55-M LE 已由用户实机刷写并启动，结果正常（P7H55-M LE 用的是历史构建镜像，详见文末）。
- 产物不随包附带，可按下方 SHA-256 用脚本从原版重建核对。

## 发布包 `add_nvme.py` 产物

| 主板 / BIOS | 大小 | 输出名 | 记录数 | h+14 前 → 后 | 校验区间和 | 输出 SHA-256 | 实机 |
|---|---:|---|---:|---:|---:|---|---|
| P5Q31102 | 1 MB | `P5Q3NV_full.ROM` | 28 | `A7EE91FE → 47E1795A` | `0xA840775A` | `176104DD8F196B82DB9C53FFC804E4C7C9F7FFE5FF4A53B8CB93813FB7BFBEBB` | 通过 |
| P5W-DH ASUS Deluxe 3002 | 1 MB | `P5WDH_NVMe_full.ROM` | 30 | `DF0A6EB9 → D8E65E80` | `0x0` | `635E9024296DDDEDFACD6B6482AD35E2B0A089DA0D46F9F7F99B2C24277071C8` | — |
| P6T-SE 0908 | 2 MB | `P6TSE_NVMe_full.ROM` | 32 | `CB3A5898 → CB3A53C7` | `0x07BF850E` | `4A59B20A3D7B411E681477A5E7EF211F08E9B6EF0F0A90041EEB7668B272A9C5` | — |
| M3A78-EMH HDMI 1302（AMD） | 1 MB | `M3A78_NVMe_full.ROM` | 28 | `697310D2 → 61B9D80D` | `0x0` | `241EEFE4BD59D4540ED6A347A29F3634F6A3FA44F77C196CC7820F594B7EC807` | — |
| P5GD1-VM 1015.003（老格式 1B） | 512 KB | `P5GD1_NVMe_full.ROM` | 21 | `6F374027 → 4B95A9E5` | `0x0` | `BFB4820A6C80143AA2BB767FCFF34F595C61A13FF4417FC7065803D5EB9B85FC` | — |
| A7636IMS.190（MSI，8 MB） | 8 MB | `A7636IMS.190_NVMe.ROM` | 25 | `CB3B0360 → CB3AFE44` | `0x667FF65B` | `85F85B525EF69CE9CDCD938BF5ADC27E3AE2BECB4F947690EEC163688F9A9BFB` | — |
| P7H55-M LE 0801（EBB 布局，shift fallback） | 8 MB | `P7H55-M-LE_NVMe.ROM` | 32 | `EADAFABC → EADB09D7` | `0x2685E065` | `31E39F7FBCBBD954F045120AAB78C234F287AF0782A4156266BB2A94DA31D3E` | — |

说明：

- 上述产物都由本包 `add_nvme.py` 一键生成；输入为官方 AMIBIOS8 镜像（ASUS / MSI）。
- 不同板子上 `h+14` 数值不同是正常的（它按各板原始目标与内容重算）；判断是否一致看
  “校验区间和”是否等于原版目标。
- AMIBCP 另存时会重新整理模块布局，因此它另存后的 `h+14` 可能与本表不同，但校验区间和
  仍与表中目标一致。

## 实机验证补充

P7H55-M LE 的实机验证使用的不是上表产物，而是下面这个历史镜像：

| 主板 / BIOS | 大小 | 实测产物 | SHA-256 | 生成方式 |
|---|---:|---|---|---|
| ASUS P7H55-M LE（0801） | 8 MB | `P7H55NV_class_ami.ROM` | `51B802D800910FB7222470977ED6AF0D9F5684097ADA95EBE016BD2ABB067B2B` | 历史开发流程：class 版 1B 补丁（另含解锁超频菜单的 1 字节无关改动）+ 旧版通用 OpROM + AMIBCP 3.47 另存规范化；**不是**当前发布包 `add_nvme.py` 的直接产物 |

当前发布包 `add_nvme.py` 已支持该板的 EBB 布局：1B 变长后上方空间不足时使用 shift fallback，
将 1B 以下的整块 MAIN 记录下移，EBB 记录留在原位并修复相关链接。上表 `P7H55-M-LE_NVMe.ROM`
即由当前发布包生成，只做了静态校验；它与实测历史镜像在 1B 补丁和 OpROM 版本上并不完全相同。

其余 AMIBIOS8 样本（P5G41 等）在开发过程中以同一 1B 补丁逻辑验证过锚点识别，未列入上表。
