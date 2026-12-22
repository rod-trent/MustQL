import html
import os
import sqlite3
import yaml

from builtins import eval as run_code
from flask import request
from helpers import sink_eval


def search():
    q = request.args.get("q")
    return eval(q)


def run_eval(code):
    return eval(code)


def search_via_helper():
    q = request.args.get("q")
    return run_eval(q)


def hop2(code):
    return eval(code)


def hop1(code):
    return hop2(code)


def search_deep():
    q = request.args.get("q")
    return hop1(q)


def read_q():
    return request.args.get("q")


def search_return():
    q = read_q()
    return eval(q)


def search_alias():
    q = request.args.get("q")
    return run_code(q)


def search_cross_file():
    q = request.args.get("q")
    return sink_eval(q)


def run_eval_pair(code, note):
    print(note)
    return eval(code)


def search_wrong_arg():
    q = request.args.get("q")
    return run_eval_pair("1+1", q)


def search_right_arg():
    q = request.args.get("q")
    return run_eval_pair(q, "ok")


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


def load_config(raw):
    return yaml.load(raw)


API_KEY = "AKIAIOSFODNN7EXAMPLE"
