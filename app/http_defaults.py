BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
BROWSER_HEADERS = {"User-Agent": BROWSER_UA}
BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
BROWSER_HEADERS = {"User-Agent": BROWSER_UA}

import ssl


def lenient_ssl_context() -> ssl.SSLContext:
    """目标站点探测专用 TLS 上下文。

    教育网/老设备普遍还在用 1024-bit DH、SHA1 证书、TLS1.0。OpenSSL 3 默认安全级别
    会直接拒握手（DH_KEY_TOO_SMALL / unexpected eof），导致 prefilter 把活站判成死链。
    这里降到 SECLEVEL=0 并放开老协议，使行为与浏览器/宿主机 schannel 一致。
    verify 仍然关闭，只影响握手兼容性，不校验证书。
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    # 部分老设备（F5/老式 Java 容器）不认 TLS1.3 ClientHello，直接 EOF 断连；
    # 上限压到 1.2 对现代站点无影响（1.2 仍是主流），兼容面最大。
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    # 老设备依赖 RFC5746 之前的重协商，OpenSSL 3 默认禁用 → UNSAFE_LEGACY_RENEGOTIATION_DISABLED
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx
