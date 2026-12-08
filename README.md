# 古城信录

数字文旅项目的合作接口可能由不同机构维护。古城信录提供本地透明目录，让值守员核对一个合成服务的授权范围、证书指纹、目录采用进度与历史判断。每个合作单位独立签署变更，目录维护方按序追加，经两个独立见证台核对后方可供客户采用。

所有示例域名以 `.invalid` 结尾，通信观察为本地合成 JSON。项目处理给定的 SHA-256 指纹和用途证据，中国古城场景仅用于示范。

## 环境与入口

锁定 Node.js 22.23.4，使用内置加密和 SQLite，无第三方包。

```sh
npm test
npm run build
npm run acceptance
node cli.js --help
```

验收通过命令入口在临时目录创建四个独立身份，模拟依次激活、替换、撤回一条合作服务。核验台接受双见证快照，核查旧指纹失效、新指纹可用、撤回后拒绝、历史决定复查和三个职责的审计结果。

## 固定信任与授权

`keygen --path` 生成独立身份，私钥由对应持有者保管，公钥文档字段为 `key`。固定信任配置是 JSON 对象，有以下字段。

| 字段 | 意义 |
| --- | --- |
| catalog | 目录标识 |
| authority | 维护方的 Ed25519 公钥 |
| witnesses | 两个独立见证者，元素为 `{id,key}` |
| organizations | 合作单位数组，元素同上 |
| maxAge | 快照可用毫秒数，60 秒至 24 小时 |

身份及公钥不得复用。使用 `trust --config` 得到固定摘要，经独立可信渠道分发到三个职责。维护者用 `ledger-bind`、见证者分别用 `witness-bind`、客户端用 `client-bind` 绑定独立的 SQLite 文件。绑定时明确传入配置文件和摘要。时间均为 Unix 毫秒。

每条单位变更的正文包含 `catalog,organization,name,serial,previous,operation,at,details`。服务名为 `service.organization.invalid`，机构只能为自己名空间签署。版次从 1 开始，首条 `previous` 为 64 个零，随后引用该服务上一份签名信封摘要。

- `activate` 为初次激活或已撤回后重新激活。
- `replace` 替换一条活跃授权的指纹、用途与期限。
- `withdraw` 撤回活跃授权，原因 `retired`、`misconfigured` 或 `expired`。

激活、替换的 details 为 `{pin,use,until}`，用途为 research、exhibition 或 catalog。撤回的 details 为 `{reason}`。签发时刻不可倒序，截止时刻为排他上限。

`partner-sign` 生成 `{body,signature}`；维护端使用 `ledger-append` 或 `ledger-append-batch`。批次正文为 `{entries:[...签名信封...]}`，最多 64 份，在同一事务中办理。重复签名可幂等重投，冲突版次或错误签名拒绝。全目录最多 1024 个变更，已出具检查点之前的事件时刻不可再用于新变更。

Ed25519 用途域字符串为 `heritage-index/v1/` 加用途及换行和规范 JSON。规范 JSON 对键进行排序；摘要为 SHA-256。应用将签名信封的规范 JSON 摘要作为日志叶数据。Merkle 叶节点为 SHA-256(0x00 || 二进制摘要)，枝节点为 SHA-256(0x01 || 左根 || 右根)，空根为 SHA-256(空字节串)。非二次幂树按小于当前树大小的最大二次幂切分。包含证明有大小、位置、叶摘要及带方向的兄弟节点；一致性证明包含旧前缀和追加范围的对齐二次幂节点。

## 出具、见证和采用

`ledger-publish` 签署检查点，含目录标识、固定信任摘要、日志大小、树根、签发时刻。 `ledger-snapshot` 以检查点和对方已知大小生成材料 `{checkpoint,entries,proof}`，包含该检查点全部原始授权和从旧大小开始的一致性证明。见证台分别用 `witness-status` 查前沿，为它们各自的大小制作材料。 `witness-endorse` 验证目录签名、各单位授权、真实根、前缀及时间；同大小不同根或倒退检查点会保留认证分歧。没有相符增长证明时等待正确材料。

以客户端当前已采用大小制作快照，将独立两位见证者对同一检查点的签名组为 `{material,witnesses}` 传给 `client-adopt`。每位见证的签名绑定检查点摘要、见证身份及受信配置，传给不同接收端的前缀证明可以不同。采用操作验旧前缀及新状态，任一条件不满足时已采用状态保持原样。相同树根可在获得新的双签时间后重新建立有效期。

`ledger-status`、`ledger-history`、`ledger-proof` 和 `ledger-growth` 供维护人员查历史和生成证据。 `ledger-growth` 接收两个检查点摘要 `{previous,latest}`；返回两检查点和一致性证明。`verify-growth` 使用两个完整双见证目录包核对所提供的一致性证明。`witness-history`、`witness-record` 供见证人员查已签历史；`witness-disagreement` 可取出有据的分歧文书，第三方以固定信任配置和摘要运行 `verify-disagreement`。

## 核验服务和历史

`client-inspect` 接受 `{request,name,use,pin,observedAt}`，查询已经采用的目录。可能出现没有检查点、快照陈旧、未知服务、撤回、授权过期、用途不符、指纹不符或已匹配。请求号原样重试得到原决定；不得用它更换观察内容。

`client-readiness` 可按合作方、用途查看采用目录和时效，包含已撤回条目。 `client-views` 追溯采用进度，`client-history` 查观察记录，`client-explain` 输出历史观察及当时用的完整目录证据，`verify-decision` 使用独立可信配置重算这一结论。每份历史报告绑定它实际采用的旧快照，重新核验旧决定不会用新授权覆盖。原始观察和本地采用时刻来自操作者；报告核验确认其所载观察与签名授权的一致性，无法据此签证真实网络观测时刻。

`client-proof` 为已采用记录生成包含路径并指出它是否已被替代；`verify-entry` 验证维护方检查点上的原件及其位置，单独的包含证明只证明收录。审批或当前资格仍需依双见证及完整目录投影核对。三个职责各有 audit 命令，在本库重建检查点或授权投影，差异返回退出码 2。 `--help` 列出每个命令的输入字段。文件输入为严格 UTF-8 JSON；列表页游标由上页 next 给出。

## 实现职责

`partners` 负责身份归属、签署授权和版次投影。`ledger` 负责追加提交、认证树、检查点与原件证明。`witness` 独立锁定认可前沿及分歧文书。`clients` 保存采用状态、检查用途和指纹、复查观察前后的真实版本。`cli.js` 为各职责提供本地入口。
