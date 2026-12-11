"""A small web application that reads a YAML configuration."""
import yaml
from flask import Flask

app = Flask(__name__)


def load_config(path):
    with open(path) as handle:
        return yaml.full_load(handle.read())


@app.route("/")
def index():
    return "ok"
