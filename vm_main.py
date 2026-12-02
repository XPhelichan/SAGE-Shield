"""
兼容入口 —— 保留 vm_main.py 这个名字，方便按原使用手册直接调用。

真正的实现已统一到 vm_main_remote.py：
  * 节点特征工程（9 维）+ 流量级特征（6 维）
  * GraphSAGE 编码器 + 边分类头，输出真实测试指标
  * 域自适应微调 + 对实时库的归纳式推理
  * --result-json 供 app.py 直接消费

用法与原脚本一致：
    python vm_main.py --nodes iot_graph_data/nodes.csv --edges iot_graph_data/edges.csv
"""

import sys

from vm_main_remote import main

if __name__ == "__main__":
    sys.exit(main())
