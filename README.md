# 第三方测量扩展的安装身份和访问边界

研究组分别安装的测量扩展及权限来源的本地资料以 JSON 保存，全部身份、系统与输入均为合成。资料服务只回放各参与方提供的事实。

需要 Python 3.11 和 OpenSSL 3。运行 `python3 -m unittest discover -s tests -v` 核对项目资料和本地接入。运行 `python3 replay.py` 启动回放服务，默认监听 `127.0.0.1:8765`。访问 `/streams` 查看资料名称，`/streams/名称` 读取相应资料，`/timeline?through=60` 读取截至演练时刻 60 收到的事件。也可直接读取 `data/` 中的原始文件。

签名来源的核对使用 OpenSSL 3。

## 本地演练模型

`registry/` 把资料组织成一个默认拒绝的状态机，用来核对发布方声明、研究组安装
批准与运行访问之间的边界。它只读 `data/` 与 `proofs/`，不写回任何文件。

* `load_releases()` 核对每份 *.sig 与公开材料，并把声明与发布名录、版本清单
  交叉比对。签名成立只代表声明本身可信，不代表任何组已批准。
* `load_engine()` 重放 `data/timeline.json` 到当前时刻。安装身份属于研究组，
  批准挂在实例上；`u16` 在更换管理人后仍是 `I71` 的批准人，但不能代表 `G7`
  作出新批准。
* 每次 `check()`、`read()`、`submit()` 与 `use_credential()` 都按当前批准、
  信任和停用状态重新判断。已完成的读取留在 `engine.reads`，可继续核对；新的
  读取与提交若失去权限会被拒绝。
* 外部回执按关联实例与版本保存，用 `query_receipt(实例, 版本, external_id)`
  查证。未确认的本地提交用 `query_submission()` 只读查看，重试只会得到
  `duplicate_delivery`，不会重复交付。
* `assess_upgrade()` 比较旧批准范围与新版本声明，明确新版缺少哪些操作，并始终
  要求安装方重新批准；恢复已停用版本或借用他组批准都会失败。

命令行可交互核对：

```console
python3 -m registry.cli status I71
python3 -m registry.cli upgrade I81 2.0
python3 -m registry.cli check I71 sanitized.read
python3 -m registry.cli receipt I81 1.4 rece-8
```

## 资料约定

publishers 是插件发布名录，publisher 加 plugin 唯一标识发布系列。release_manifest 用业务操作名表述版本申请范围，sanitized.read 和 raw.read 是不同授权，summary.publish 是一项单独的写权限。research_groups 是研究组及运行标识资料，安装标识按组单独分配。timeline 列运行、数据入口、外部提交与档案受理的记录。
proofs 目录含各发布方签名的原始版本声明，可用各自的公开 Ed25519 验证材料核对。*.json 是签名覆盖的原始字节，*.sig 是二进制签名。作业标识在安装实例内解释，外部回执里的 external_id 是接收方的业务标识。
