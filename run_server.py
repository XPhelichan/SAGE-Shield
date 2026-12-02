"""PyCharm 启动入口。

为什么需要这个文件
------------------
app.py 里没有 ``if __name__ == "__main__"`` 块，右键 Run 'app' 只会把模块
加载一遍然后退出，不会启动 HTTP 服务。所以用本文件作为运行目标：

    右键 run_server.py  →  Run 'run_server'

它做三件事
----------
1. 把工作目录切到本文件所在目录。
   database.py 用的是相对路径 ``sqlite:///./iot_security.db``，
   工作目录不对就会在别处新建一个空库，表现为「大屏全是 0，数据明明在」。

2. 用 uvicorn 加载 ``app:app``。

3. 监听 127.0.0.1:8001，与 README、前端、verify_system.py 保持一致。
"""

import os
import sys

# ── 1) 工作目录固定为本文件所在目录 ──────────────────────────────
_HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(_HERE)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

# ── 2) 依赖确认（缺包时给出明确提示，而不是抛一屏 traceback）──────
try:
    import uvicorn
except ImportError:
    sys.exit(
        "缺少 uvicorn。请在 PyCharm 里把解释器设为 C:\\Python314\\python.exe，\n"
        "或手动执行：python -m pip install fastapi uvicorn sqlalchemy aiofiles"
    )

if __name__ == "__main__":
    uvicorn.run(
        "app:app",
        host="127.0.0.1",
        port=8001,
        reload=False,   # 需要改代码自动重载时改成 True（会额外起一个 watcher 进程）
        log_level="info",
    )
