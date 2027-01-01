"""UNSAFE examples for testing the rules. Do not run or copy this code.
"ruleid" names the rule that must report the next line."""
import os
import pickle
import subprocess
import sqlite3

import jinja2
import yaml
from flask import Flask, render_template_string, request, send_file

app = Flask(__name__)


@app.route("/command")
def command():
    host = request.args.get("host")
    # ruleid: python-command-injection
    os.system("ping " + host)
    # ruleid: python-command-injection
    subprocess.run(f"ping {host}", shell=True)
    # ruleid: python-command-injection
    return os.popen("ping %s" % host).read()


@app.route("/code")
def code():
    text = request.form["text"]
    # ruleid: python-code-injection
    exec(text)
    # ruleid: python-code-injection
    return str(eval(text))


@app.route("/template")
def template():
    name = request.args["name"]
    # ruleid: python-template-injection
    jinja2.Template("Hello " + name).render()
    page = "Hello " + name
    # ruleid: python-template-injection
    return render_template_string(page)


@app.route("/file/<name>")
def file(name):
    # ruleid: python-path-traversal
    with open("files/" + name) as f:
        f.read()
    # ruleid: python-path-traversal
    return send_file(os.path.join("files", request.args["name"]))


@app.route("/user/<name>")
def user(name):
    db = sqlite3.connect("x.db")
    # ruleid: python-sql-injection
    db.execute("SELECT * FROM users WHERE name = '" + name + "'")
    # ruleid: python-flask-xss
    return "<h1>" + name + "</h1>"


def load(data, stream):
    # ruleid: python-unsafe-loading
    pickle.loads(data)
    # ruleid: python-unsafe-loading
    yaml.load(stream)
    # ruleid: python-unsafe-loading
    return yaml.load(stream, Loader=yaml.Loader)


# ruleid: python-command-injection
os.system("ping " + input("Host: "))
