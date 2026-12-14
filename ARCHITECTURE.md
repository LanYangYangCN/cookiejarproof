# 架构

## 一句话

一份录制进来，一个**逐步演化的 jar** 和一个**逐请求的判定表**出去；中间任何一步判不出来，结论就降级为弃权，而不是猜。

## 数据流

```
recording.json / .har
        │
        ▼
  input.mjs        normalizeRecording  ── 只做事实提取，不做判定
        │            每条形如 { index, method, host, path, secure,
        │                        site, siteSource, mode, setCookies,
        │                        hasResponse, timeMs, dateMs }
        ▼
  analyze.mjs      ── 主流程，一条一条走
        │
        ├──▶ jar.mjs      applySetCookie   接收 / 拒收 / 删除 / 原地替换
        │                 selectCookies    匹配 → 剔除 → 排序 → 发送判定
        │
        ├──▶ scope.mjs    shadowedBy       结构性判据：遮蔽（不依赖样本）
        │
        ├──▶ replay.mjs   replayRecording  **独立第二实现**（不 import 上面三个）
        │
        └──▶ crosscheck.mjs 逐请求比对两份结果 → 不一致即 CJ043
        │
        ▼
  verdict.mjs      三值结论 + 退出码（证据层优先于问题层）
        │
        ▼
  report.mjs       渲染（所有数字从结果算，无手写常量）
```

叶子模块（不 import 任何内部模块）：`text.mjs`、`parse.mjs`、`match.mjs`。

## 关键设计决定

### 1. 三值而不是二值

发送判定只有三个结果：`sent` / `blocked` / `unknown`。第三态不是"默认值"，而是一个必须被传递下去的状态：

| 判不出来的原因 | 码 | 后果 |
|---|---|---|
| 站点上下文不可证明 | CJ040 | 退出码 3 |
| 缺时间基准（`Max-Age` 是相对时间） | CJ041 | 退出码 3 |
| 响应缺失，jar 无法重建 | CJ042 | 退出码 3，且**向后传播**：此后每个请求都标 `unknown` |
| 两套实现结论不一致 | CJ043 | 退出码 3 |

`siteContext` 只采信能"证明"的来源：`sec-fetch-site` 直接采信；`Origin` / `Referer` 只能证明"同主机"或"确定不同站"，其余返回 `null`。故意**不**把"同站不同源"推断成 `same-site` —— 推断错会造出假的 `CJ032` 阻断告警，而漏判只会让工具少说一句话。

### 2. 身份是 `(name, domain, path)`，`hostOnly` 不参与

这一条是 `CJ034` 的全部内容。`sid` 先以 host-only 存在 `app.example.com`，再来一条 `sid=...; Domain=example.com`，身份相同 → 原地替换，但 `hostOnly` 从 `true` 变成 `false`，作用域从一台主机扩到整个域，**而 URL 一个字都没变**。

替换时保留原创建时间与序号（RFC 6265bis §5.7）。丢掉它会让排序键变，症状是"偶发取到旧值"。

### 3. 排序是两级键

路径长度降序 → 创建序号升序（RFC 6265 §5.4 第 2 步）。第一级决定谁更"具体"，第二级在路径相同时决定谁更"早"。

### 4. 遮蔽是结构性判据，不是抽样

`shadowedBy(a, b)` 的四个条件：同名、同路径、`scopeCovers(a, b)`、`alwaysBefore(a, b)`。

`scopeCovers` 只判**域**的匹配集包含关系，因为路径更长只会让匹配集更小 —— 长路径永远无法遮蔽短路径。所以遮蔽只可能来自域。结论由集合包含关系证明，与录制里出现过什么请求无关。

### 5. 拒收 vs 属性无效

`parseSetCookie` 的 `ok:false` 表示"整条丢弃"（没有 name=value 对、name 为空）。属性层面的问题（`Expires` 解析不出、`Path` 不以 `/` 开头）只记 `codes`，cookie 仍然入库。

`blocking` 的判据是**排除法**而不是白名单：除 `CJ009` / `CJ011` / `CJ041` 外任何码都导致拒收。这样新增一条 error 规则时不会因为忘了加进白名单而静默变成"只警告"。

### 6. `Max-Age` 优先于 `Expires`，且 `Max-Age<=0` 是绝对删除

`Max-Age<=0` 不需要时钟就能删。把两者顺序写反，"删除"会变成"延长到 2038"。`Expires` 用自己写的 §5.1.1 token 算法解析，**不用 `Date.parse`**：V8 把 `'0'` 解析成 2000-01-01，于是 `Expires=0` 从"属性无效"翻转成"2000 年过期"，结论方向整个反了。

## 双实现互证的边界

**互证覆盖：匹配（domain-match / path-match）、排序（两级键）、发送判定（过期 / Secure / SameSite）。**

两套实现的差异：

| | 主实现 `jar.mjs` | 第二实现 `replay.mjs` |
|---|---|---|
| 身份 | `JSON.stringify([name, domain, path])` | 字符串拼接键 |
| 域匹配 | `endsWith('.' + d)` 加标签边界 | 标签数组逐段比较 |
| 路径匹配 | 边界字符判断 | 补尾斜杠后前缀比较 |
| 排序 | 匹配后 `sort` 两级比较器 | 同一个 RFC 公式的比较器，但候选集是另一条过滤链 |
| SameSite | 分支式判定 | `SAME_SITE_OK` 查表 + 单独处理 Lax 例外 |

排序这一行是这套互证里**最弱的一环**，必须说清楚：两边写的是同一个公式 `(b.path.length - a.path.length) || (a.seq - b.seq)`，因为 RFC 6265 §5.4 就是这么规定的。所以如果公式本身理解错了，互证抓不到 —— 它只能抓到"两边行为不一致"。这一环靠的是 `test/send.test.mjs` 里的绝对值断言（`'theme=dark; sid=v2; sid=v1'`）和 `test/scope.test.mjs` 对遮蔽方向的双向断言，不是靠互证。

**`Set-Cookie` 的解析（`parse.mjs`）是两边共用的输入归一化，不在互证范围内。**

这一点必须明说：如果两边调用同一个解析函数，那么解析本身的错误永远不会被互证抓到 —— 两个实现会一起错，比对结果照样"一致"。所以接收侧的硬约束（name 是 token、value 不含 CTL 与分号、`name.length + value.length <= 4096`）在第二实现里**独立重写了一遍**，而不是 import。

同理，第二实现不使用 `scope.mjs`：遮蔽判定在两边各算一次。

## 五道门禁

| 命令 | 判什么 | 数量 |
|---|---|---|
| `npm test` | 单元 + 集成 | 90 个用例 / 7 个文件 |
| `npm run sync` | 规则表 ↔ 发射点 ↔ 见证 双向对账 | 14 项 |
| `npm run check:readme` | README 每条命令实跑，输出逐字节 | 9 条 |
| `npm run mutate` | 12 个变异，必须红在**预期那一行** | 12 个 |
| `npm run demo` | 8 个端到端场景，断言到绝对值 | 8 个 |

`sync` 里最容易被忽略的两项：**弃权码集合与 04x 分组必须是同一个集合**（`verdict.mjs` 手写一个 `Set`，规则表另写一段编号，漂移时屏幕上会出现"结论不完整"但退出码 1），以及**`src/` 里的每个 `export` 都要被 `index.mjs` 收录**（导出但没人用的函数看起来像能力，实际从没跑过）。

`mutate` 有三条硬约束：先断言基线全绿；变异锚点必须恰好出现一次；会改写源码，所以加互斥锁 + 启动快照 + 退出时逐字节比对（`finally` 不够，进程被 Ctrl-C 时源码会留在改坏的状态）。

## 规则分组

| 段 | 含义 | 条数 |
|---|---|---|
| CJ001–CJ011 | 接收侧（拒收 / 属性 / 前缀 / 公共后缀） | 11 |
| CJ020–CJ021 | 删除侧（空删 / 删一半） | 2 |
| CJ030–CJ034 | 发送侧（遮蔽 / 同名多值 / SameSite / Secure / 升级） | 5 |
| CJ040–CJ043 | 证据层（四种弃权） | 4 |

编号不回收：删掉一条规则时它的编号留空，新规则接在后面，这样历史报告里的编号不会指向另一条规则。`sync` 会断言每段从起始编号开始连续 —— 留空只能出现在段尾，出现在中间就说明有人手改了编号。
