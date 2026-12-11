"""A project whose single dependency is up to date and used."""
import requests


def ping(url):
    return requests.get(url, timeout=5).status_code
