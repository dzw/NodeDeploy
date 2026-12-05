#!/bin/bash

cd "$(dirname "$0")"

if [ -n "$PYTHON_CMD" ]; then
    PYTHON_BIN="$PYTHON_CMD"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN=python3
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN=python
else
    echo "[错误] 未找到 Python 3，请先安装或设置 PYTHON_CMD。"
    exit 1
fi

mkdir -p .tmp

export MALLOC_ARENA_MAX=2
export PYTHONUNBUFFERED=1
export PYTHONDONTWRITEBYTECODE=1

MEM_BYTES=0
if [ -f "/sys/fs/cgroup/memory.max" ]; then
    MEM_BYTES=$(cat /sys/fs/cgroup/memory.max 2>/dev/null)
elif [ -f "/sys/fs/cgroup/memory/memory.limit_in_bytes" ]; then
    MEM_BYTES=$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null)
fi

if [ -z "$MEM_BYTES" ] || [ "$MEM_BYTES" = "max" ] || [ "$MEM_BYTES" -gt 9223372036854771712 ] 2>/dev/null; then
    TOTAL_RAM_MB=$(free -m 2>/dev/null | awk '/^Mem:/{print $2}')
else
    TOTAL_RAM_MB=$((MEM_BYTES / 1024 / 1024))
fi

if [ -z "$TOTAL_RAM_MB" ] || [ "$TOTAL_RAM_MB" -eq 0 ]; then
    TOTAL_RAM_MB=128
fi

echo "[INFO] 检测到系统/容器内存: ${TOTAL_RAM_MB}MB"
echo "[INFO] 启动 Argo + TUIC 主程序 (index.py)..."

while true; do
    "$PYTHON_BIN" index.py

    EXIT_CODE=$?

    if [ $EXIT_CODE -eq 0 ]; then
        echo "[INFO] 主程序已正常退出。"
        break
    fi

    if [ $EXIT_CODE -eq 130 ] || [ $EXIT_CODE -eq 143 ]; then
        echo "[INFO] 收到系统终止信号，停止保活。"
        break
    fi

    echo "[警告] index.py 意外异常退出 (错误码: $EXIT_CODE)，5 秒后尝试自动重启..."
    sleep 5
done
