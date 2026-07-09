"""
SQL 注入教学 Demo —— 理解 Web 应用如何根据用户输入拼接 SQL
==============================================================
教学目标：观察用户输入是如何被拼接成完整 SQL 语句的。
注意：不连数据库、不执行 SQL，只展示拼接结果，纯教学用途。
"""
from flask import Flask, request, render_template_string

app = Flask(__name__)

# ============================================================
# HTML 模板 —— 极简，没有任何 CSS 美化
# ============================================================
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>SQL 注入教学 Demo</title>
</head>
<body>

    <h1>🔍 SQL 注入教学 Demo</h1>
    <p>教学目标：观察 <strong>用户输入</strong> 是如何被拼接成 <strong>SQL 语句</strong> 的。</p>
    <p><em>提示：试试在用户名输入框输入 <code>' OR '1'='1</code></em></p>

    <hr>

    <!-- 登录表单：只有用户名、密码两个输入框 + 一个登录按钮 -->
    <form method="POST">
        <label>用户名：</label>
        <input type="text"   name="username" placeholder="例如：admin" value="{{ username }}">
        <br><br>
        <label>密　码：</label>
        <input type="password" name="password" placeholder="例如：admin123">
        <br><br>
        <button type="submit">登 录</button>
    </form>

    <hr>

    <!-- 如果已经提交过，就展示拼接出的 SQL -->
    {% if sql_shown %}
        <h2>📋 最终拼接出的 SQL 语句：</h2>
        <pre>{{ sql_shown }}</pre>

        <h3>💡 解析：</h3>
        <p>上面这条 SQL 就是把你在输入框里填的内容，
        直接拼到字符串里生成的。<br>
        你可以看到，如果输入的不是普通文本而是 SQL 片段（比如单引号），
        它就会<strong>改变 SQL 语句的结构</strong>——这就是 <strong>SQL 注入</strong> 的原理。</p>
    {% endif %}

</body>
</html>
"""

# ============================================================
# 路由：GET 显示表单 | POST 拼接 SQL 并展示
# ============================================================
@app.route("/", methods=["GET", "POST"])
def login():
    # 默认不显示 SQL
    sql_shown = ""
    username = ""

    if request.method == "POST":
        # ---- 第 1 步：从表单获取用户输入 ----
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # ---- 第 2 步：故意用字符串拼接生成 SQL（危险！仅教学用）----
        # 这就是 SQL 注入的根源：直接把用户输入嵌入 SQL 字符串
        sql = (
            "SELECT * FROM users\n"
            f"WHERE username='{username}'\n"
            f"AND password='{password}'"
        )
        # 注：f-string 拼接 = 用户输入原封不动地塞进 SQL 语句
        # 如果用户输入：' OR '1'='1
        # 则 SQL 变成：
        #   SELECT * FROM users
        #   WHERE username='' OR '1'='1'
        #   AND password=''
        # 这样 WHERE 条件永远为真，绕过登录验证

        # ---- 第 3 步：把拼接好的 SQL 打印到终端 ----
        print("\n" + "=" * 50)
        print("[*] 用户提交了登录表单")
        print(f"[*] 用户名: {username}")
        print(f"[*] 密码:   {password}")
        print(f"[*] 拼接出的 SQL:\n{sql}")
        print("=" * 50 + "\n")

        # ---- 第 4 步：把 SQL 传回页面展示（不执行！）----
        # 重点：这里只展示 SQL，不真正执行它
        # 目的就是让学生看清楚 SQL 是怎么被"拼"出来的
        sql_shown = sql

    # 渲染页面，把拼接好的 SQL 展示出来
    return render_template_string(
        HTML_TEMPLATE,
        sql_shown=sql_shown,
        username=username
    )

# ============================================================
# 启动应用
# ============================================================
if __name__ == "__main__":
    print("\n" + "=" * 50)
    print("  SQL 注入教学 Demo 已启动")
    print("  打开浏览器访问: http://127.0.0.1:5000")
    print("=" * 50 + "\n")
    app.run(debug=True, host="127.0.0.1", port=5000)
