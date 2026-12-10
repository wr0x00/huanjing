"""请求分类器：三级分类（规则签名 → 意图分级），热路径零 LLM 开销"""
SCANNER_UAS = [
    "sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirbuster", "dirsearch",
    "wfuzz", "ffuf", "nuclei", "zgrab", "acunetix", "nessus", "whatweb", "wpscan",
]
SCANNER_PATH_HINTS = [
    ".git", "wp-admin", "wp-login", "wp-content", "phpmyadmin", "xmlrpc.php",
    "actuator", ".svn", "cgi-bin", "/etc/passwd", "phpinfo", "admin.php",
]
# AI / RAG 应用面端点：定向探测行为，一律按 probe 处理（不按噪声丢弃）
AI_PATH_HINTS = [
    "/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/models",
    "/v1/messages", "/api/rag", "/rag/search", "/api/knowledge",
    "/knowledge/search", "/api/tools", "/api/agent", "/api/llm", "/api/prompt",
    "/api/mcp", "/mcp", "/graphql", "/.well-known/openid-configuration",
    "/.well-known/jwks.json", "/.well-known/oauth-authorization-server",
]
# LLM SDK 客户端：官方 SDK 会带自己的 UA 片段
LLM_CLIENT_MARKS = [
    ("openai-python", "openai-python"), ("openai-node", "openai-node"),
    ("anthropic-sdk", "anthropic-sdk"), ("httpx", "httpx"),
    ("litellm", "litellm"), ("langchain", "langchain"),
    ("autogen", "autogen"), ("crewai", "crewai"),
]


def classify(ua: str, path: str) -> dict:
    """返回 {level: noise|probe|human, tool: str}
    noise  = 批量扫描器泛洪（泛化 404，不生长）
    probe  = 定向文件/目录探测（触发小生长）
    human  = 拟人交互（走 LLM 长尾）
    """
    ua_low = (ua or "").lower()
    for tool in SCANNER_UAS:
        if tool in ua_low:
            return {"level": "noise", "tool": tool}
    # 常见客户端工具族（弱信号，仅影响展示，不影响生长决策）
    for mark, tool in (("curl/", "curl"), ("python-urllib", "python-urllib"),
                       ("python-requests", "python-requests"), ("wget", "wget"),
                       ("go-http-client", "go-http"), ("okhttp", "java-http")):
        if mark in ua_low:
            return {"level": "human", "tool": tool}
    # LLM SDK / AI 框架客户端：非浏览器，但属定向调用（非噪声）
    for mark, tool in LLM_CLIENT_MARKS:
        if mark in ua_low:
            return {"level": "human", "tool": tool}
    if not ua_low:
        return {"level": "human", "tool": "no-ua"}
    p = path.lower()
    for hint in AI_PATH_HINTS:
        if hint in p:
            return {"level": "probe", "tool": "ai_endpoint"}
    for hint in SCANNER_PATH_HINTS:
        if hint in p:
            return {"level": "probe", "tool": "path_scanner"}
    return {"level": "human", "tool": "browser"}
