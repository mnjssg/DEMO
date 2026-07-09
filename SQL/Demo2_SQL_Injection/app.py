"""
SQL 注入教学 Demo2 —— 观察 SQL 注入是如何产生的
==================================================
教学目标：
  每次用户输入用户名后，页面会显示：
    ① 用户输入的内容
    ② 拼接后的完整 SQL 语句
    ③ SQLite 是否执行成功（成功 / 失败）
    ④ 如果失败，显示具体报错信息

  你可以尝试输入：
    admin          → 正常登录
    admin'         → 语法错误（引号未闭合）
    admin'--       → 注释掉后面的条件，绕过密码
    admin' OR 1=1--→ 永真条件，绕过所有验证

重点：
  - 使用 Flask + SQLite
  - 使用字符串拼接（f-string），故意制造 SQL 注入漏洞
  - 不修复漏洞，不使用 Prepared Statement
  - 所有注释使用中文
"""
import sqlite3
import os
from flask import Flask, request, render_template_string

app = Flask(__name__)

# ============================================================
# 数据库初始化
# ============================================================
DB_PATH = os.path.join(os.path.dirname(__file__), "demo2.db")


def init_db():
    """初始化数据库：创建 users 表并插入测试用户"""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # 创建用户表（如果不存在）
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT    NOT NULL UNIQUE,
            password TEXT    NOT NULL
        )
    """)

    # 插入测试用户（如果不存在）
    # 使用 INSERT OR IGNORE 避免重复插入
    cur.execute(
        "INSERT OR IGNORE INTO users (username, password) VALUES (?, ?)",
        ("admin", "admin123")
    )
    cur.execute(
        "INSERT OR IGNORE INTO users (username, password) VALUES (?, ?)",
        ("guest", "guest456")
    )

    conn.commit()
    conn.close()


# 应用启动时自动初始化数据库
init_db()

# ============================================================
# HTML 模板 —— 展示 SQL 注入的完整过程
# ============================================================
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>SQL 注入教学 Demo2 —— 观察 SQL 是如何被篡改的</title>
    <style>
        body { font-family: "Microsoft YaHei", sans-serif; margin: 40px; }
        .box { border: 1px solid #ccc; padding: 12px; margin: 10px 0; background: #f9f9f9; }
        .ok  { color: green; font-weight: bold; }
        .fail { color: red; font-weight: bold; }
        pre  { background: #1e1e1e; color: #d4d4d4; padding: 14px; white-space: pre-wrap; word-break: break-all; font-size: 15px; }
        .error-box { background: #fff0f0; border: 1px solid #e00; padding: 12px; }
    </style>
</head>
<body>

    <h1>💉 SQL 注入教学 Demo2</h1>
    <p>教学目标：观察 <strong>用户输入</strong> 是如何 <strong>篡改 SQL 语句结构</strong> 的。</p>
    <p>
        💡 <strong>建议测试输入：</strong><br>
        <code>admin</code> —— 正常登录，看正常的 SQL 长什么样<br>
        <code>admin'</code> —— 多了一个单引号，SQL 语法错误<br>
        <code>admin'--</code> —— 用注释符 <code>--</code> 把密码检查"吃掉"<br>
        <code>admin' OR 1=1--</code> —— 注入一个永远为真的条件
    </p>

    <hr>

    <!-- 登录表单 -->
    <form method="POST">
        <label>用户名：</label>
        <input type="text" name="username" placeholder="试试输入 admin'" value="{{ username }}" style="width:300px; font-size:16px;">
        <br><br>
        <label>密　码：</label>
        <input type="password" name="password" placeholder="任意密码" style="width:300px; font-size:16px;">
        <br><br>
        <button type="submit" style="font-size:16px; padding:6px 24px;">登 录</button>
    </form>

    <hr>

    <!-- 如果已经提交过表单，展示分析结果 -->
    {% if submitted %}

        <!-- ① 用户输入 -->
        <h2>① 用户输入</h2>
        <div class="box">
            <strong>用户名：</strong><code>{{ username }}</code><br>
            <strong>密　码：</strong><code>{{ password }}</code>
        </div>

        <!-- ② 拼接后的 SQL -->
        <h2>② 拼接后的完整 SQL 语句</h2>
        <pre>{{ sql }}</pre>

        <!-- ③ 执行结果 -->
        <h2>③ SQLite 执行结果</h2>
        {% if success %}
            <p class="ok">✅ SQL 执行成功</p>
            {% if login_ok %}
                <p class="ok">✅ 登录成功！查询到了匹配的用户记录。</p>
                <div class="box">
                    <strong>查询到的用户信息：</strong>
                    <ul>
                    {% for row in rows %}
                        <li>id={{ row[0] }}, username={{ row[1] }}, password={{ row[2] }}</li>
                    {% endfor %}
                    </ul>
                </div>
            {% else %}
                <p>⚠️ SQL 执行成功，但没有匹配到任何用户（用户名或密码错误）。</p>
            {% endif %}
        {% else %}
            <p class="fail">❌ SQL 执行失败</p>
        {% endif %}

        <!-- ④ 错误信息（如果失败） -->
        {% if not success %}
            <h2>④ 报错信息</h2>
            <div class="error-box">
                <strong class="fail">SQLite 错误：</strong>
                <pre style="background:#fff0f0; color:#c00;">{{ error }}</pre>
            </div>

            <h3>🔍 为什么会报错？</h3>
            <p>
                因为你输入的 <code>'</code>（单引号）<strong>提前闭合了 SQL 中的字符串</strong>，<br>
                导致 SQL 语法结构被破坏。这就是 <strong>SQL 注入的起点</strong>。
            </p>
            <p>
                正常 SQL 中，<code>username='admin'</code> 的引号是成对出现的。<br>
                你输入 <code>admin'</code> 后，变成了 <code>username='admin''</code> —— 多了一个引号，<br>
                SQLite 解析器无法理解这条语句了。
            </p>
        {% endif %}

        <!-- 如果成功但登录了（不管是不是正确的密码），给出注入分析 -->
        {% if success and login_ok %}
            <h3>🔍 SQL 注入分析</h3>
            <p>
                如果你输入的是 <code>admin' OR 1=1--</code> 之类的注入语句，<br>
                那么即使你不知道密码，也能成功登录。<br>
                因为注入的 <code>OR 1=1</code> 让 WHERE 条件<strong>永远为真</strong>，<br>
                而 <code>--</code> 把后面的密码检查注释掉了。
            </p>
            <p>
                👉 <strong>这就是 SQL 注入的危害：攻击者可以绕过身份验证。</strong>
            </p>
        {% endif %}

    {% endif %}

</body>
</html>
"""


# ============================================================
# 路由：GET 显示表单 | POST 拼接 SQL、执行、展示结果
# ============================================================
@app.route("/", methods=["GET", "POST"])
def login():
    # 默认值
    username = ""
    password = ""
    sql = ""
    submitted = False
    success = False
    login_ok = False
    error = ""
    rows = []

    if request.method == "POST":
        submitted = True

        # ---- 第 1 步：获取用户输入 ----
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # ---- 第 2 步：用字符串拼接生成 SQL（危险！仅教学用）----
        # 这就是 SQL 注入的根源：用户输入直接嵌入 SQL 字符串
        sql = (
            "SELECT * FROM users\n"
            f"WHERE username='{username}'\n"
            f"AND password='{password}'"
        )

        # ---- 第 3 步：尝试执行拼接好的 SQL ----
        try:
            conn = sqlite3.connect(DB_PATH)
            cur = conn.cursor()
            cur.execute(sql)          # ← 直接执行用户拼接的 SQL，极其危险！
            rows = cur.fetchall()     # 获取所有匹配的行
            conn.close()
            success = True            # 执行成功
            login_ok = len(rows) > 0  # 是否查到用户
        except sqlite3.Error as e:
            # ---- 第 4 步：捕获 SQL 执行失败的报错 ----
            success = False
            error = str(e)            # 保存错误信息，展示给用户看

        # ---- 第 5 步：打印到终端便于调试 ----
        print("\n" + "=" * 60)
        print("[*] 用户输入:")
        print(f"    用户名: {username}")
        print(f"    密码:   {password}")
        print("[*] 拼接后的 SQL:")
        print(sql)
        if success:
            print(f"[*] 执行结果: 成功, 查到 {len(rows)} 条记录")
        else:
            print(f"[*] 执行结果: 失败")
            print(f"[*] 错误信息: {error}")
        print("=" * 60 + "\n")

    # 渲染页面
    return render_template_string(
        HTML_TEMPLATE,
        username=username,
        password=password,
        sql=sql,
        submitted=submitted,
        success=success,
        login_ok=login_ok,
        error=error,
        rows=rows
    )


# ============================================================
# 启动应用
# ============================================================
if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  SQL Injection Demo2 Started")
    print("  Open: http://127.0.0.1:5001")
    print("=" * 60)
    print("  Test Cases:")
    print("     admin           -> Normal login")
    print("     admin'          -> SQL syntax error")
    print("     admin'--        -> Comment out password check")
    print("     admin' OR 1=1-- -> Always-true condition bypass")
    print("=" * 60 + "\n")
    app.run(debug=True, host="127.0.0.1", port=5001)
