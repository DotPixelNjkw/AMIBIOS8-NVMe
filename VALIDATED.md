# 已验证镜像（0.1alpha）

验证方式（全部为静态校验，**未实机刷写**）：

- `amitool verify --baseline <原版>`：记录校验和、boot64k sum32=0，AMIBIOSC 头校验区间和保持原版目标。
- AMIBCP 3.47 打开产物并另存：重新打包后校验区间和与占位模块/1B 补丁段仍保持一致。
- 产物不随包附带，可按下方 SHA-256 用脚本从原版重建核对。

| 主板 / BIOS | 大小 | 输出名 | 记录数 | h+14 前 → 后 | 校验区间和 | 输出 SHA-256 |
|---|---:|---|---:|---:|---:|---|
| P5Q31102 | 1 MB | `P5Q3NV_full.ROM` | 28 | `A7EE91FE → 47E1795A` | `0xA840775A` | `176104DD8F196B82DB9C53FFC804E4C7C9F7FFE5FF4A53B8CB93813FB7BFBEBB` |
| P5W-DH ASUS Deluxe 3002 | 1 MB | `P5WDH_NVMe_full.ROM` | 30 | `DF0A6EB9 → D8E65E80` | `0x0` | `635E9024296DDDEDFACD6B6482AD35E2B0A089DA0D46F9F7F99B2C24277071C8` |
| P6T-SE 0908 | 2 MB | `P6TSE_NVMe_full.ROM` | 32 | `CB3A5898 → CB3A53C7` | `0x07BF850E` | `4A59B20A3D7B411E681477A5E7EF211F08E9B6EF0F0A90041EEB7668B272A9C5` |
| M3A78-EMH HDMI 1302（AMD） | 1 MB | `M3A78_NVMe_full.ROM` | 28 | `697310D2 → 61B9D80D` | `0x0` | `241EEFE4BD59D4540ED6A347A29F3634F6A3FA44F77C196CC7820F594B7EC807` |
| P5GD1-VM 1015.003（老格式 1B） | 512 KB | `P5GD1_NVMe_full.ROM` | 21 | `6F374027 → 4B95A9E5` | `0x0` | `BFB4820A6C80143AA2BB767FCFF34F595C61A13FF4417FC7065803D5EB9B85FC` |

说明：

- 上述产物都由本包 `tools/add_nvme.py` 一键生成；输入均为 ASUS 官方 AMIBIOS8 镜像。
- 不同板子上 `h+14` 数值不同是正常的（它按各板原始目标与内容重算）；判断是否一致看
  “校验区间和”是否等于原版目标。
- AMIBCP 另存时会重新整理模块布局，因此它另存后的 `h+14` 可能与本表不同，但校验区间和
  仍与表中目标一致。
- 其余 AMIBIOS8 样本（P5G41、P7H55 等）在开发过程中以同一 1B 补丁逻辑验证过锚点识别；
  本表列出的是完整跑过 `add_nvme.py` 一键流程的 5 块板。
