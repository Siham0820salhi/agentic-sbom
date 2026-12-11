"""Background tasks."""
from celery import Celery

app = Celery("bigapp")


@app.task
def refresh():
    return True
