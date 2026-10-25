# Semgrep rule tests for rules/server.yml (Python). "ruleid: X" = next line must be flagged; "ok: X" = must not be.
import os
import pickle
import subprocess

import requests
import yaml


def tasks(cur, user, task_id):
    # ruleid: py-sql-injection
    cur.execute(f"SELECT * FROM tasks WHERE owner = '{user}'")
    # ruleid: py-sql-injection
    cur.execute("DELETE FROM tasks WHERE id = %s" % task_id)
    # ok: py-sql-injection
    cur.execute("SELECT * FROM tasks WHERE owner = %s", (user,))


def convert(name):
    # ruleid: py-command-injection
    subprocess.run(f"convert {name} out.png", shell=True)
    # ruleid: py-command-injection
    os.system("rm " + name)
    # ok: py-command-injection
    subprocess.run(["convert", name, "out.png"])
    # ok: py-command-injection
    os.system("ls")


def load(data, text):
    # ruleid: py-unsafe-deserialization
    obj = pickle.loads(data)
    # ruleid: py-unsafe-deserialization
    cfg = yaml.load(text)
    # ok: py-unsafe-deserialization
    safe = yaml.load(text, Loader=yaml.SafeLoader)
    # ok: py-unsafe-deserialization
    also_safe = yaml.safe_load(text)


def call(url):
    # ruleid: py-tls-verify-disabled
    requests.get(url, verify=False)
    # ok: py-tls-verify-disabled
    requests.get(url)


if __name__ == "__main__":
    # ruleid: py-debug-mode
    app.run(host="0.0.0.0", debug=True)
