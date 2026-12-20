"""写入 PG 前的字符清洗。

PostgreSQL 的 text/jsonb 都装不了 NUL 字节（`\\x00`）：
- jsonb 报 `unsupported Unicode escape sequence: \\u0000 cannot be converted to text`
- text  报 `invalid byte sequence for encoding "UTF8": 0x00`

SQLite 对此完全不校验，所以从抓取内容（工具输出、HTTP 响应体、模型生成的正文）
带进来的 NUL 一直存在，迁库后才会炸。这里在**写入边界**统一清掉，
而不是让它带着脏数据往下游跑。
"""
from __future__ import annotations

_NUL = "\x00"


def strip_nul(value):
    """递归去掉字符串里的 NUL 字节（含 dict 的 key）。"""
    if isinstance(value, str):
        return value.replace(_NUL, "") if _NUL in value else value
    if isinstance(value, dict):
        return {
            strip_nul(k): strip_nul(v) for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [strip_nul(v) for v in value]
    return value
