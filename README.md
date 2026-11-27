# 第三方测量扩展的安装身份和访问边界

研究组分别安装的测量扩展及权限来源的本地资料以 JSON 保存，全部身份、系统与输入均为合成。资料服务只回放各参与方提供的事实。

需要 Python 3.11 和 OpenSSL 3。运行 `python3 -m unittest discover -s tests -v` 核对项目资料和本地接入。运行 `python3 replay.py` 启动回放服务，默认监听 `127.0.0.1:8765`。访问 `/streams` 查看资料名称，`/streams/名称` 读取相应资料，`/timeline?through=60` 读取截至演练时刻 60 收到的事件。也可直接读取 `data/` 中的原始文件。

签名来源的核对使用 OpenSSL 3。

## 资料约定

publishers 是插件发布名录，publisher 加 plugin 唯一标识发布系列。release_manifest 用业务操作名表述版本申请范围，sanitized.read 和 raw.read 是不同授权，summary.publish 是一项单独的写权限。research_groups 是研究组及运行标识资料，安装标识按组单独分配。timeline 列运行、数据入口、外部提交与档案受理的记录。
proofs 目录含各发布方签名的原始版本声明，可用各自的公开 Ed25519 验证材料核对。*.json 是签名覆盖的原始字节，*.sig 是二进制签名。作业标识在安装实例内解释，外部回执里的 external_id 是接收方的业务标识。
