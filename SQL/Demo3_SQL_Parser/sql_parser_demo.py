"""
极简 SQL Parser 教学程序

目标：理解 SQL 注入的本质 —— Parser 分不清什么是"SQL 代码"，什么是"用户输入"。

不连数据库，不查数据，只是把 SQL 拆成 Token，让你看到 Parser 的视角。
"""

import re


# ------------------------------------------------------------
# 1. Token 类型定义
# ------------------------------------------------------------
# SQL 中的每段文字，在 Parser 眼里就是一个 Token（词法单元）
# 关键字是一种 Token，字符串是一种 Token，数字也是一种 Token

KEYWORDS = {
    "SELECT", "FROM", "WHERE", "AND", "OR", "NOT",
    "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE",
    "CREATE", "TABLE", "DROP", "ALTER",
    "JOIN", "LEFT", "RIGHT", "INNER", "OUTER", "ON",
    "ORDER", "BY", "GROUP", "HAVING", "LIMIT",
    "UNION", "AS", "IN", "LIKE", "BETWEEN", "IS", "NULL",
}


# ------------------------------------------------------------
# 2. Token 规则（按优先级排列）
# ------------------------------------------------------------
# 每个规则是 (正则, 类型名, 处理函数)
# Parser 按顺序尝试匹配，匹配到就切掉这段，继续往后

TOKEN_RULES = [
    # 注释：-- 开头到行尾，直接忽略
    (r"--[^\n]*",               "COMMENT",   lambda m: None),

    # 字符串：单引号括起来的内容 ← 这就是 SQL 注入的入口！
    (r"'[^']*'",                "STRING",    lambda m: f"STRING({m.group(0)[1:-1]})"),

    # 数字
    (r"\d+\.\d+",               "FLOAT",     lambda m: m.group(0)),
    (r"\d+",                    "INTEGER",   lambda m: m.group(0)),

    # 标识符或关键字（字母/下划线开头）
    (r"[a-zA-Z_][a-zA-Z0-9_]*", "IDENT",     lambda m: m.group(0).upper() if m.group(0).upper() in KEYWORDS else m.group(0)),

    # 星号
    (r"\*",                     "STAR",      lambda m: "*"),

    # 等号
    (r"=",                      "EQUALS",    lambda m: "="),

    # 其他运算符 / 标点
    (r"<>|!=",                  "NOT_EQUALS",lambda m: m.group(0)),
    (r"<=",                     "LTE",       lambda m: "<="),
    (r">=",                     "GTE",       lambda m: ">="),
    (r"<",                      "LT",        lambda m: "<"),
    (r">",                      "GT",        lambda m: ">"),
    (r"\(",                     "LPAREN",    lambda m: "("),
    (r"\)",                     "RPAREN",    lambda m: ")"),
    (r",",                      "COMMA",     lambda m: ","),
    (r";",                      "SEMICOLON", lambda m: ";"),
]


# ------------------------------------------------------------
# 3. 词法分析器（Lexer / Tokenizer）
# ------------------------------------------------------------
def tokenize(sql: str) -> list[str]:
    """
    把 SQL 字符串切成 Token 列表。

    这是 Parser 的第一步：词法分析。
    SQL 注入之所以能成功，就是因为在这一步，
    Parser 无法区分「程序员写的代码」和「用户输入的内容」——
    它们混在一起，长得一模一样。
    """
    tokens = []
    pos = 0
    sql_len = len(sql)

    while pos < sql_len:
        # 跳过空白
        if sql[pos].isspace():
            pos += 1
            continue

        # 按规则顺序尝试匹配
        matched = False
        for pattern, token_type, handler in TOKEN_RULES:
            m = re.match(pattern, sql[pos:])
            if m:
                result = handler(m)
                if result is not None:  # COMMENT 返回 None，跳过
                    tokens.append(result)
                pos += len(m.group(0))
                matched = True
                break

        if not matched:
            # 遇到不认识的东西，原样输出并跳过
            tokens.append(f"???({sql[pos]})")
            pos += 1

    return tokens


# ------------------------------------------------------------
# 4. 格式化输出
# ------------------------------------------------------------
def pretty_print(sql: str, tokens: list[str]):
    """把 Token 一行一个打印出来，方便观察 Parser 的视角。"""
    print(f"输入 SQL:\n  {sql}\n")
    print("Token 列表（Parser 视角）:")
    print("-" * 40)
    for i, token in enumerate(tokens):
        print(f"  [{i:2d}]  {token}")
    print("-" * 40)
    print(f"共 {len(tokens)} 个 Token\n")


# ------------------------------------------------------------
# 5. 核心讲解：为什么这就导致了 SQL 注入？
# ------------------------------------------------------------
def explain_injection(original_sql: str, injected_sql: str):
    """对比展示：Parser 看到的 SQL 代码 vs 用户输入 —— 完全一样！"""
    print("=" * 60)
    print("  SQL 注入本质讲解")
    print("=" * 60)
    print()
    print("Parser 的工作流程：")
    print("  1. 词法分析 → 把字符串切成 Token")
    print("  2. 语法分析 → 根据 Token 结构理解语义")
    print()
    print("问题出在第 1 步：")
    print("  Parser 拿到的是一个「扁平的字符串」，")
    print("  它完全无法区分哪些是程序员写的 SQL 代码，")
    print("  哪些是用户输入的查询条件。")
    print()
    print("正常情况：")
    print(f"  程序员写的 SQL 模板:  SELECT * FROM users WHERE username='___'")
    print(f"  用户输入的内容:      admin")
    print(f"  拼在一起:            SELECT * FROM users WHERE username='admin'")
    print()
    print("注入情况（用户输入了特殊字符）：")
    print(f"  程序员写的 SQL 模板:  SELECT * FROM users WHERE username='___'")
    print(f"  用户输入的内容:      admin' OR 1=1 --")
    print(f"  拼在一起:            SELECT * FROM users WHERE username='admin' OR 1=1 --'")
    print()
    print("  !! Parser 看到 'admin' 后面的单引号时，以为字符串结束了！")
    print("  ** 于是 OR 1=1 变成了 SQL 代码（而不是用户输入）！")
    print("  ** -- 后面的内容变成了注释，被忽略！")
    print()
    print("这不是数据库的 bug，而是 Parser 的设计特点：")
    print("  字符串拼接 = 代码+数据 混在一起 → Parser 分不清")
    print()
    print("防御方式：参数化查询（Prepared Statement）")
    print("  SELECT * FROM users WHERE username=?   -- 占位符")
    print("  参数: 'admin' OR 1=1 --'               -- 整个作为字符串值")
    print("  这样 Parser 在词法分析之前就知道：? 的位置是数据，不是代码。")
    print()


# ------------------------------------------------------------
# 6. 测试
# ------------------------------------------------------------
if __name__ == "__main__":
    print("=" * 60)
    print("  极简 SQL Parser 教学演示")
    print("  目的：理解 Parser 的视角，从而理解 SQL 注入的本质")
    print("=" * 60)
    print()

    # --- 测试 1: 正常查询 ---
    sql1 = "SELECT * FROM users WHERE username='admin'"
    tokens1 = tokenize(sql1)
    pretty_print(sql1, tokens1)

    # --- 测试 2: SQL 注入 ---
    sql2 = "SELECT * FROM users WHERE username='admin' OR 1=1--"
    tokens2 = tokenize(sql2)
    pretty_print(sql2, tokens2)

    # --- 展示对比 ---
    explain_injection(sql1, sql2)

    # --- 测试 3: 更多注入例子 ---
    print("=" * 60)
    print("更多 SQL 注入示例")
    print("=" * 60)
    print()

    examples = [
        # 注释绕过
        "SELECT * FROM users WHERE username='admin'--' AND password='secret'",
        # UNION 注入
        "SELECT * FROM users WHERE id='1' UNION SELECT * FROM passwords--",
        # 永真条件
        "SELECT * FROM users WHERE username='' OR '1'='1'",
        # 堆叠查询
        "SELECT * FROM users WHERE id='1'; DROP TABLE users; --",
    ]

    for sql in examples:
        tokens = tokenize(sql)
        pretty_print(sql, tokens)
