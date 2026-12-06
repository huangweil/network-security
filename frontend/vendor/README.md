# 第三方前端库（vendored）

## echarts.min.js

| 项 | 值 |
|---|---|
| 组件 | Apache ECharts |
| 版本 | 5.5.1 |
| 来源 | `npm pack echarts@5.5.1` 解包 `package/dist/echarts.min.js`（等价于 https://www.npmjs.com/package/echarts/v/5.5.1） |
| 许可证 | Apache-2.0，全文见 `LICENSE.echarts.txt` |
| 大小 | 1,030,855 字节 |
| sha256 | `e84270bd0cd5bdf60fefc26d00c2a391cb2e81f4d26a7a9ee16185a54773a3cf` |

重新下载后请核对上面的 sha256，不一致说明版本或文件被改动过。

```bash
# 复核命令（在仓库根目录执行）
node -e "const c=require('crypto'),f=require('fs');const b=f.readFileSync('frontend/vendor/echarts.min.js');console.log(c.createHash('sha256').update(b).digest('hex'))"
```

### 为什么 vendored 而不是 CDN / npm

1. **断网可用**：项目要求"干净环境一键启动"，CDN 在离线或内网环境会直接白屏；
2. **零构建**：本前端不使用构建工具（无 package.json、无 node_modules），
   依赖必须以现成文件形式随仓库提供；
3. **可审计**：版本与校验和固定在仓库里，不会出现"今天 5.5.1、明天 latest"的漂移。

### 为什么放在 `frontend/vendor/` 而不是 `frontend/src/`

验收要求 `grep -rn "v-html\|innerHTML" frontend/src` 为 0，这条约束针对**自研代码**。
ECharts 压缩包内部实现（tooltip、富文本等）本身会用到 `innerHTML`，属于第三方库行为，
把它隔离在 `src/` 之外、单独挂 `/vendor` 静态路径，约束才可解释：

- 自研代码：`frontend/src/**` —— 只用 `textContent` / `createTextNode`（见 `src/lib/dom.js`）；
- 第三方代码：`frontend/vendor/**` —— 不参与该 grep，且我们只使用其官方配置项，
  不写返回 HTML 字符串的 formatter，不把接口数据拼进它的 HTML 通道。
