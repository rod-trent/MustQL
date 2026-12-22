import html
import os
import sqlite3

from flask import request


def search():
    q = request.args.get("q")
    return eval(q)


def safe_search():
    q = request.args.get("q")
    cleaned = html.escape(q)
    return cleaned


def run_cmd():
    cmd = request.form.get("cmd")
    os.system(cmd)


def lookup(conn: sqlite3.Connection):
    name = request.args.get("name")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
