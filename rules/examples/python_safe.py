"""SAFE examples for testing the rules. No rule may report this file."""
import ast
import json
import os
import shlex
import sqlite3
import subprocess
import sys

import yaml
from flask import Flask, render_template_string, request, send_from_directory
from markupsafe import escape
from werkzeug.utils import secure_filename

app = Flask(__name__)


@app.route("/command")
def command():
    host = request.args.get("host")
    os.system("cls")
    subprocess.run("dir", shell=True)
    os.system("ping " + shlex.quote(host))
    return subprocess.run(["ping", host], capture_output=True, text=True).stdout


@app.route("/code")
def code():
    return str(ast.literal_eval(request.form["text"]))


@app.route("/template")
def template():
    return render_template_string("Hello {{ name }}", name=request.args["name"])


@app.route("/file/<name>")
def file(name):
    with open("files/" + secure_filename(name)) as f:
        f.read()
    return send_from_directory("files", name)


@app.route("/user/<int:number>")
def user(number):
    db = sqlite3.connect("x.db")
    db.execute(f"SELECT * FROM users LIMIT {number}")
    db.execute("SELECT * FROM users WHERE name = ?", (request.args["name"],))
    return f"<h1>{number} {escape(request.args['name'])}</h1>"


def load(data, stream):
    with open(sys.argv[1]) as f:
        json.load(f)
    yaml.safe_load(stream)
    yaml.load(stream, Loader=yaml.SafeLoader)
    yaml.load(stream, yaml.CSafeLoader)
    return json.loads(data)
