# 自研规则清单

`local.rules` 是本项目唯一参与指标统计的规则集（镜像自带的 ET/open 不加载，
否则误报口径会被第三方规则拖乱）。

## 编写要求

每条规则必须在这一页补齐三列，缺一列不算完成：

| sid | 检测什么 | 为什么这么写（依据） | 已知绕过 / 漏报 |
|---|---|---|---|
| — | — | — | — |

## 当前状态

M0 骨架阶段：`local.rules` 只有文件头注释，0 条规则。
Suricata 能正常启动（0 rules loaded 只告警不致命），只是不产生 alert。
M6 补齐 ≥ 5 条，覆盖：端口扫描 / 暴力破解 / Web 攻击 / DNS 异常 / C2 心跳。

## 校验方式

```bash
# 语法层：0 error 才算通过
docker compose exec suricata suricata -T -c /etc/suricata/suricata.yaml
```
