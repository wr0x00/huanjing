"""测试全局前置：必须在任何 honeypot 模块导入前设定数据库隔离目录。

config.py 在导入时读取 HP_DB_PATH 并据此派生分库目录；若某个测试模块先于
test_mvp.py 被导入（例如 test_counterkill.py 按字母序在前），config 就会锁定到
真实 data 目录，导致其他用例的隔离失效。加一层 conftest 让导入顺序不再影响结果。
"""
import os
import tempfile

os.environ.setdefault("HP_DB_PATH", os.path.join(tempfile.mkdtemp(), "hp_test.db"))
