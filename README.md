# cookiejarproof

从一份 HTTP 录制（HAR 或简化 JSON）反推 **cookie jar 的真实行为**：哪条 cookie 真的会被发出去、顺序是什么、哪条 `Set-Cookie` 被浏览器静默丢弃、哪次"删除"其实什么都没删掉。

零依赖，Node ≥ 20，离线可用，MIT。

## 它回答的问题

浏览器不会告诉你这些。服务端日志也不会 —— 它只看到 `Cookie: theme=dark; sid=v2; sid=v1`，然后取第一个，于是"用户明明重新登录了，拿到的还是旧身份"。

`cookiejarproof` 拿一份录制当输入，把 jar 的状态机一步步走一遍，输出**每个请求实际会带的 Cookie 头**，以及每一步的归因：

- 这条 `Set-Cookie` 为什么被整条丢弃（不是"属性无效"，是"整条不存在"）；
- 两个同名 cookie 谁排在前面，为什么（路径长度 → 创建序号，两级键）；
- 这条 cookie 是不是被完全遮蔽了 —— 任何请求都不会先取到它；
- 这次删除命中了哪一条、漏掉了哪几条（`Path` 写错一个字符就会全部落空）；
- host-only 的 cookie 有没有被 `Domain=` 悄悄升级成整个域可见。

## 为什么需要它

cookie 生态里全是**实现库**：`tough-cookie`、`node-cookiejar`、`axios-cookiejar-support`、各家 SDK 的 `cookie_jar`。它们让 cookie 能用起来，但没有一个回答"我手上这份录制，回放出来到底会发生什么"。

区别在于判据的形状：实现库输出一个 jar 对象，你只能读代码猜行为；这个工具输出**每个请求的 Cookie 头 + 每一步的归因**，并且当证据不足时明确弃权。

## 快速开始

```console
$ node bin/cookiejarproof.mjs --version
cookiejarproof 0.1.0
```

一份录制的输入可以就是几行 JSON：

```json
{
  "entries": [
    {
      "method": "POST",
      "url": "https://app.example.com/api/login",
      "startedAt": "2026-03-01T08:00:00Z",
      "headers": { "sec-fetch-site": "same-origin" },
      "response": { "status": 200, "headers": { "set-cookie": "sid=v1; Path=/api; HttpOnly" } }
    }
  ]
}
```

HAR 直接给 `--` 也一样收（`examples/har-sample.har` 是一份真的 HAR 片段）。

## 登录 → 登出：一次典型的"删了一半"

`examples/login-logout.json` 是 7 条请求的最小复现。注意第 4 条请求带了**两个** `sid`，第 6 条掉回了旧值：

```console
$ node bin/cookiejarproof.mjs analyze examples/login-logout.json
Cookie Jar 回放
  录制      examples/login-logout.json（simple 格式：7 个请求 / 6 条 Set-Cookie）
  最终 jar  2 条存活（host-only 2 / 域 0）
  双实现    7/7 个请求一致

请求
  #  方法  路径         发送的 Cookie               备注
  1  GET   /            —                           —
  2  POST  /api/login   sid=anon                    —
  3  GET   /api/me      sid=v1                      —
  4  GET   /api/me      theme=dark; sid=v2; sid=v1  同名 2
  5  POST  /api/logout  theme=dark; sid=v2; sid=v1  同名 2
  6  GET   /api/me      theme=dark; sid=v1          —
  7  POST  /logout      sid=v1                      —

问题（4 个）
  1. 警告  CJ031  单个请求携带多个同名 cookie
     第 4 条请求  https://app.example.com/api/me
     Cookie 头里 sid 出现 2 次：v2@app.example.com/api / v1@app.example.com/；服务端取第一个时永远是 v2
  2. 警告  CJ021  删除只命中一部分同名 cookie
     第 5 条响应  sid=; Max-Age=0; Path=/api
     只删掉 app.example.com/api，同名还有 1 条残留（app.example.com/）
  3. 警告  CJ031  单个请求携带多个同名 cookie
     第 5 条请求  https://app.example.com/api/logout
     Cookie 头里 sid 出现 2 次：v2@app.example.com/api / v1@app.example.com/；服务端取第一个时永远是 v2
  4. 错误  CJ020  删除指令没有命中任何 cookie
     第 7 条响应  sid=; Max-Age=0; Path=/api
     同名存在 1 条，但 domain/path 与这条删除不匹配（已存：app.example.com/）

结论：有错误（错误 1 / 警告 3 / 提示 0）
退出码 1
```

四件事一次说清：登录设置的 `/api` sid 没有出现在登录请求上（那时它还不存在）、`/api` 的 sid 排在 `/` 的 sid 前面（路径长的先）、登出只删掉 `/api` 那一条、再删一次什么都没删掉（`Path=/api` 对不上 `Path=/`）。

回放结束时 jar 里到底剩什么：

```console
$ node bin/cookiejarproof.mjs jar examples/login-logout.json
jar 状态（回放结束（7 条请求），共 2 条）

  #  名称   值    域 + 路径            属性                  SameSite   过期
  1  sid    v1    app.example.com/     host-only · HttpOnly  Lax        会话
  2  theme  dark  app.example.com/api  host-only             Lax(默认)  会话
退出码 0
```

## 遮蔽：只可能来自域，不可能来自更长的路径

直觉版本"路径更长就更具体，所以会盖住短的"是错的。路径更长只会让**匹配集更小**：请求 `/api/x` 时，`Path=/api/v1` 的 cookie 根本不发送，`Path=/api` 的那条一定是第一个。所以长路径永远无法遮蔽短路径。

真正的遮蔽只能来自域 —— 同名字、同路径，一条 host-only 或子域 cookie 被父域 cookie 压住：

```console
$ node bin/cookiejarproof.mjs analyze examples/shadowed.json
Cookie Jar 回放
  录制      examples/shadowed.json（simple 格式：5 个请求 / 4 条 Set-Cookie）
  最终 jar  3 条存活（host-only 1 / 域 2）
  双实现    5/5 个请求一致

请求
  #  方法  路径  发送的 Cookie          备注
  1  GET   /     —                      —
  2  GET   /     sid=parent             —
  3  GET   /app  sid=parent; sid=child  同名 2
  4  GET   /     sid=parent             —
  5  GET   /     sid=parent; pref=1     —

问题（3 个）
  1. 警告  CJ030  cookie 被完全遮蔽（永远不是第一个）
     第 2 条响应  sid=child; Path=/; Secure; SameSite=Lax
     sid（app.example.com/）被更早创建的 example.com/ 完全遮蔽：任何请求都不会先取到它
  2. 警告  CJ031  单个请求携带多个同名 cookie
     第 3 条请求  https://app.example.com/app
     Cookie 头里 sid 出现 2 次：parent@example.com/ / child@app.example.com/；服务端取第一个时永远是 parent
  3. 警告  CJ034  host-only cookie 被原地升级成域 cookie
     第 5 条响应  pref=2; Domain=example.com; Path=/; Secure
     同名同路径的 host-only cookie 被 Domain=example.com 原地升级，作用域扩到整个域

结论：有警告（错误 0 / 警告 3 / 提示 0）
退出码 1
```

这个结论是**结构性**的：它由匹配集的包含关系证明，不依赖任何请求样本。所以哪怕录制里一次都没触发过冲突，只要两条 cookie 在 jar 里同时存在，就能判定。

## 发送判定：一条 cookie 到底会不会被带上

```console
$ node bin/cookiejarproof.mjs send examples/shadowed.json --url https://app.example.com/app --site same-origin
发送判定 GET https://app.example.com/app（site=same-origin）
  Cookie  sid=parent; sid=child; pref=2

  1. 发送  sid             example.com/                  SameSite=Lax 且同站
  2. 发送  sid             app.example.com/              SameSite=Lax 且同站
  3. 发送  pref            example.com/                  SameSite=Lax 且同站

结论：3 条发送 / 0 条被拦 / 0 条未知
退出码 0
```

不给 `--site` 时它不会猜成"同站"，而是弃权 —— 并且**屏幕上说清是弃权**，不是"不发任何 cookie"：

```console
$ node bin/cookiejarproof.mjs send examples/shadowed.json --url https://app.example.com/app
发送判定 GET https://app.example.com/app（site=未知）
  Cookie  （无法判定：3 条未知）

  1. 未知  sid             example.com/                  缺少 sec-fetch-site 与可证明的 Origin/Referer，无法判定是否跨站
  2. 未知  sid             app.example.com/              缺少 sec-fetch-site 与可证明的 Origin/Referer，无法判定是否跨站
  3. 未知  pref            example.com/                  缺少 sec-fetch-site 与可证明的 Origin/Referer，无法判定是否跨站

结论：0 条发送 / 0 条被拦 / 3 条未知
退出码 3
```

## 证据不足就弃权（退出码 3）

这是整个工具最重要的一条设计：**"算不出来"不能折叠进"不成立"**。

站点上下文（同站 / 跨站）是判定 `SameSite` 的唯一依据。它只采信两种可证明的来源：`sec-fetch-site`（浏览器自己标的），或 `Origin`/`Referer` 能证明"同主机"或"确定不同站"。其余情况一律 `null`：

```console
$ node bin/cookiejarproof.mjs analyze examples/unknown-site.json
Cookie Jar 回放
  录制      examples/unknown-site.json（simple 格式：2 个请求 / 1 条 Set-Cookie）
  最终 jar  1 条存活（host-only 1 / 域 0）
  双实现    2/2 个请求一致

请求
  #  方法  路径  发送的 Cookie  备注
  1  GET   /     —              —
  2  GET   /me   —              未知 1

问题（1 个）
  1. 提示  CJ040  跨站上下文无法判定（弃权）
     第 2 条请求  https://app.example.com/me
     sid（app.example.com/）：缺少 sec-fetch-site 与可证明的 Origin/Referer，无法判定是否跨站

结论：结论不完整（错误 0 / 警告 0 / 提示 1）—— 屏幕上的问题仍然成立，但发送集合不完整
退出码 3
```

响应缺失时同理 —— jar 无法重建，后面每个请求的结论都不可信，但**已经确定的问题仍然照常列出**：

```console
$ node bin/cookiejarproof.mjs analyze examples/no-response.json
Cookie Jar 回放
  录制      examples/no-response.json（simple 格式：2 个请求 / 1 条 Set-Cookie）
  最终 jar  1 条存活（host-only 1 / 域 0）
  双实现    2/2 个请求一致

请求
  #  方法  路径  发送的 Cookie  备注
  1  GET   /     —              —
  2  GET   /me   （未知）       —

问题（1 个）
  1. 提示  CJ042  jar 无法重建（弃权）
     第 1 条
     这条录制没有响应，之后所有请求的 jar 状态都不可知

结论：结论不完整（错误 0 / 警告 0 / 提示 1）—— 屏幕上的问题仍然成立，但发送集合不完整
退出码 3
```

## 规则表（22 条）

```console
$ node bin/cookiejarproof.mjs rules
规则表（22 条）

CJ001  error   SameSite=None 缺少 Secure（浏览器整条拒收）
      触发：Set-Cookie 带 SameSite=None 但没有 Secure
      见证：examples/samesite-none.json
CJ002  error   __Host- 前缀违规
      触发：名字以 __Host- 开头，但缺 Secure / Path 不是 / / 带了 Domain
      见证：examples/host-prefix.json
CJ003  error   __Secure- 前缀违规
      触发：名字以 __Secure- 开头但没有 Secure
      见证：examples/host-prefix.json
CJ004  error   Domain 不覆盖当前主机（或被用在 IP 上）
      触发：Domain 为空、Domain 不是 host 的后缀、或 host 是 IP
      见证：examples/bad-domain.json
CJ005  error   Domain 是公共后缀
      触发：Domain 命中内嵌的公共后缀表（com / co.uk / github.io …）
      见证：examples/bad-domain.json
CJ006  error   cookie 超过 4096 字节
      触发：name 长度 + value 长度 > 4096
      见证：examples/oversize.json
CJ007  error   name 或 value 不合法
      触发：name 不是 token / name 为空 / value 含控制字符或分号
      见证：examples/invalid-name.json
CJ008  error   在不安全上下文设置 Secure
      触发：响应来自 http:// 且非 localhost，却写了 Secure
      见证：examples/secure-http.json
CJ009  warning 过期属性无法解析（退化成会话 cookie）
      触发：Expires 解析失败，或 Max-Age 不是整数
      见证：examples/expires-bad.json
CJ010  error   Partitioned 缺少 Secure
      触发：CHIPS 的 Partitioned 属性没有同时带 Secure
      见证：examples/partitioned.json
CJ011  info    Path 退化为默认值，作用域变窄
      触发：没写 Path（默认路径比 / 窄），或 Path 不以 / 开头
      见证：examples/default-path.json
CJ020  error   删除指令没有命中任何 cookie
      触发：Max-Age<=0 或已过期的 Set-Cookie，其 (name, domain, path) 在 jar 里找不到
      见证：examples/login-logout.json
CJ021  warning 删除只命中一部分同名 cookie
      触发：删除成功，但 jar 里还有同名不同 domain/path 的残留
      见证：examples/login-logout.json
CJ030  warning cookie 被完全遮蔽（永远不是第一个）
      触发：同名同路径、匹配集被另一条覆盖、且那条创建更早 —— 可判定，不靠抽样
      见证：examples/shadowed.json
CJ031  warning 单个请求携带多个同名 cookie
      触发：Cookie 头里同一个 name 出现两次以上
      见证：examples/shadowed.json
CJ032  warning SameSite 会拦掉这个请求
      触发：跨站请求 + SameSite=Lax/Strict，且有 sec-fetch-site 或 Origin 作为证据
      见证：examples/cross-site.json
CJ033  warning Secure cookie 不会被发到非安全上下文
      触发：https 下设置的 Secure cookie，出现在 http 请求上
      见证：examples/secure-http.json
CJ034  warning host-only cookie 被原地升级成域 cookie
      触发：同名同路径的 host-only cookie 被带 Domain 的 Set-Cookie 替换（作用域变大）
      见证：examples/shadowed.json
CJ040  info    跨站上下文无法判定（弃权）
      触发：缺少 sec-fetch-site / Origin，或跨站安全方法缺少 sec-fetch-mode
      见证：examples/unknown-site.json
CJ041  info    缺少时间基准（弃权）
      触发：Max-Age 是相对时间，但录制里既没有 startedDateTime 也没有 Date 响应头
      见证：examples/clock-missing.json
CJ042  info    jar 无法重建（弃权）
      触发：录制缺少响应（HAR 里 status=0 或没有 response），之后的 jar 状态不可知
      见证：examples/no-response.json
CJ043  info    两套实现结论不一致（弃权）
      触发：主实现与独立实现在某个请求的发送集合/顺序/判定上不同
      见证：变异 M12
```

## 依赖清单

无。只用 Node 标准库（`node:fs` / `node:path` / `node:url` / `node:assert` / `node:test`）。`package.json` 里没有 `dependencies`，也没有 `devDependencies`。

## 运行与部署

```bash
git clone https://github.com/LanYangYangCN/cookiejarproof.git
cd cookiejarproof
npm test          # 90 个用例
npm run sync      # 规则表 ↔ 发射点 ↔ 见证 双向对账
npm run check:readme
npm run mutate    # 12 个变异，必须红在预期那一行
npm run demo      # 8 个端到端场景
```

CI 里当门禁用，只看退出码：

```bash
node bin/cookiejarproof.mjs analyze recording.json --fail-on error || exit 1
```

`--fail-on` 只调节**问题层**的严格度（`warning` / `error` / `any` / `none`），不碰证据层：只要出现弃权码，退出码永远是 3，`--fail-on none` 也不会把它变成 0。

## 退出码

| 码 | 含义 | 什么时候 |
|---|---|---|
| 0 | 干净 / 只有提示 | 没有 error、没有 warning、没有弃权 |
| 1 | 有问题 | 至少一条 error 或 warning |
| 2 | 用法错误 | 参数不对、文件不存在、JSON 不合法 |
| 3 | 证据不足（弃权） | 站点上下文不可判定 / 缺时间基准 / 响应缺失 / 双实现分歧 |

`jar` 和 `rules` 是**描述型**命令：成功就退 0，不继承 `analyze` 的推断型结论。屏幕上打出一屏 jar 状态却退出 1、且没有任何一行解释为什么，是踩过的坑。

## 双实现互证

`src/jar.mjs` 和 `src/replay.mjs` 是两套**独立**实现：前者用"身份字符串 + 数组扫描"，后者用"补尾斜杠 + 标签数组"，两边不共享任何匹配、排序、发送判定代码。逐请求比对，不一致就报 `CJ043` 并弃权 —— 不挑一个"看起来对"的。

边界见 [ARCHITECTURE.md](ARCHITECTURE.md)：互证覆盖匹配 + 排序 + 发送判定；`Set-Cookie` 解析是两边共用的输入归一化，**不在互证范围内**（这一点必须明说，否则读者会以为解析也被交叉验证了）。

## 已知边界

- **公共后缀表是内嵌子集，不是完整 PSL**。命中才报，未命中一律不报 —— 宁可漏报。把公司内部域名误判成公共后缀，会让所有 cookie 被说成"浏览器会拒收"，工具当场失去可信度。
- **不判 `Partitioned` 的 partition key**，只判它必须带 `Secure`。
- **不模拟真实浏览器的时间流逝**：`Max-Age` 是相对时间，录制里没有时间基准时只能弃权（`CJ041`）。
- **不做安全审计**：它判的是"会发生什么"，不是"这算不算漏洞"。

## License

MIT
