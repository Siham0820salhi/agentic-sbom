"""A data pipeline that renders templates and fetches remote files."""
import requests
from jinja2 import Template


def render(name, **values):
    return Template(name).render(**values)


def fetch(url):
    return requests.get(url, timeout=10).content
