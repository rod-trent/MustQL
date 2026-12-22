import hashlib
import html
import os
import sqlite3
import xml.etree.ElementTree as etree

import requests
import yaml
from flask import redirect, render_template_string, request

from builtins import eval as run_code
from helpers import sink_eval


@app.route("/search")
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


class Payload:
    pass


def search_field():
    payload = Payload()
    payload.cmd = request.args.get("q")
    return eval(payload.cmd)


def search_slot():
    slots = [""]
    slots[0] = request.args.get("q")
    return eval(slots[0])


def is_authenticated():
    return False


def guarded_eval():
    q = request.args.get("q")
    if not is_authenticated():
        return None
    return eval(q)


def read_user_file():
    name = request.args.get("file")
    return open(name).read()


def fetch_url():
    url = request.args.get("url")
    return requests.get(url)


def render_page():
    tmpl = request.args.get("tmpl")
    return render_template_string(tmpl)


def parse_xml():
    raw = request.data
    return etree.parse(raw)


def go_next():
    return redirect(request.args.get("next"))


def weak_hash(value):
    return hashlib.md5(value.encode()).hexdigest()


def insecure_fetch():
    return requests.get("https://example.invalid", verify=False)


API_KEY = "AKIAIOSFODNN7EXAMPLE"
