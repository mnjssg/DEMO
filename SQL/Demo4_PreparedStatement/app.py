"""
SQL 注入教学 Demo —— Flask + SQLite

教学目标：亲眼看到「字符串拼接」和「参数绑定」的区别。
"""

import sqlite3
import os
from flask import Flask, request, render_template

app = Flask(__name__)

# 数据库文件路径
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo.db")


# ------------------------------------------------------------
# 初始化数据库：建表 + 插入测试数据
# ------------------------------------------------------------
def init_db():
    """每次启动重新建库，保证干净环境"""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # 建表
    cur.execute("""
        CREATE TABLE users (
            id    INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT    NOT NULL,
            password TEXT    NOT NULL,
            role    TEXT    NOT NULL
        )
    """)

    # 插入测试数据
    cur.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                ("admin",  "admin123",  "管理员"))
    cur.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                ("alice",  "alice456",  "普通用户"))
    cur.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                ("bob",    "bob789",    "普通用户"))
    cur.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                ("guest",  "guest000",  "访客"))

    conn.commit()
    conn.close()


# ------------------------------------------------------------
# 路由
# ------------------------------------------------------------
@app.route("/", methods=["GET", "POST"])
def index():
    # 默认输入
    user_input = "admin"

    # 左边结果
    left_result = {"sql": "", "rows": [], "error": ""}
    # 右边结果
    right_result = {"sql": "", "params": "", "rows": [], "error": ""}

    if request.method == "POST":
        user_input = request.form.get("username", "")

        # ---- 左边：字符串拼接 ----
        left_result = query_by_concat(user_input)

        # ---- 右边：参数绑定 ----
        right_result = query_by_prepared(user_input)

    return render_template(
        "index.html",
        user_input=user_input,
        left=left_result,
        right=right_result,
    )


# ------------------------------------------------------------
# 左边：字符串拼接（不安全）
# ------------------------------------------------------------
def query_by_concat(user_input: str) -> dict:
    """
    把用户输入直接拼进 SQL 字符串。
    Parser 分不清哪段是 SQL 代码、哪段是用户数据。
    """
    # ★ 这就是漏洞根源：直接拼字符串
    sql = f"SELECT id, username, password, role FROM users WHERE username = '{user_input}'"

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute(sql)
        rows = cur.fetchall()
        return {"sql": sql, "rows": rows, "error": ""}
    except Exception as e:
        return {"sql": sql, "rows": [], "error": str(e)}
    finally:
        conn.close()


# ------------------------------------------------------------
# 右边：参数化查询（安全）
# ------------------------------------------------------------
def query_by_prepared(user_input: str) -> dict:
    """
    用 ? 占位符 + 参数绑定。
    数据库在执行 SQL 之前就已经知道：
    —— ? 这个位置的值是「数据」，不是「代码」。
    """
    # ★ SQL 模板和参数是分开的
    sql_template = "SELECT id, username, password, role FROM users WHERE username = ?"
    params = (user_input,)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute(sql_template, params)
        rows = cur.fetchall()
        return {
            "sql": sql_template,
            "params": repr(params),  # 显示参数元组
            "rows": rows,
            "error": "",
        }
    except Exception as e:
        return {
            "sql": sql_template,
            "params": repr(params),
            "rows": [],
            "error": str(e),
        }
    finally:
        conn.close()


# ------------------------------------------------------------
# 启动
# ------------------------------------------------------------
if __name__ == "__main__":
    init_db()
    print("数据库初始化完成")
    print("测试账号: admin / alice / bob / guest")
    print("访问 http://127.0.0.1:5000")
    app.run(debug=True)
