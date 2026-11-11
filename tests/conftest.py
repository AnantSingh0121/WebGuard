"""Shared pytest fixtures. All targets are local loopback processes."""
from __future__ import annotations

import pytest

from webguard_engine.web import create_app
from tests.helpers import running_lab


@pytest.fixture(scope="session")
def mixed_lab():
    with running_lab("mixed") as origin:
        yield origin


@pytest.fixture(scope="session")
def secure_lab():
    with running_lab("secure") as origin:
        yield origin


@pytest.fixture
def app():
    application = create_app(allowed_hosts=("127.0.0.1",), max_workers=2)
    application.config.update(TESTING=True)
    yield application
    application.extensions["scan_store"].shutdown(wait=True)


@pytest.fixture
def client(app):
    return app.test_client()
