# 方法试装评审记录 · 设计契约 1.0

review.schema.json 对应 JSON Schema Draft 2020-12。review.examples.json 包含 12 份合成记录和预期结果。没有真实游戏数据，也不构成写入许可。独立检查每个 cases[i].record，不要把整个示例集传给单条记录的 Schema。

## 判定顺序

1. 校验结构。缺字段、未知字段、无效摘要、必测集为空均给出 invalid_record，并停止处理。
2. 从只读证据重新计算 checks 中的每一项。每一个 false 产生一个同名阻塞原因。不得信任候选生成器填写的布尔值。缺少证据视为不通过。
3. passed_cases 必须等于 required_cases，否则给出 count_mismatch。逐个比对用例 ID，避免重复项抵消遗漏。
4. candidate 必须等于 tested_candidate，否则给出 stale_test。reviewed_candidate 与 reviewed_project 必须分别等于 candidate 和 project，否则给出 stale_review。
5. 从可信存储重新计算构建、方法、环境、用例、参照、候选、工程和回滚清单的摘要。校验审核凭据的真实性、权限和有效期。任一对象缺失、摘要不符或凭据无效都须阻止试装。
6. 无阻塞原因时，仅允许送入工程副本试装队列。试装后的 Unity 导入、组件值和行为回归是另一份验收记录。

Schema 只能约束结构。第 2、3、4、5 步中的跨字段比较及可信来源验证需由后续执行器完成。示例只演示已提供的状态、用例数量与摘要之间的判定关系。摘要均由合成标签计算，默认可信存储和凭据验证由测试替身代替。
