import os

import pytest

from uao.distributed.harness import LocalCluster, fresh_database

PG = os.environ.get("UAO_TEST_PG_DSN")
BACKENDS = ["sqlite"] + (["postgresql"] if PG else [])


@pytest.fixture(params=BACKENDS)
def dsn(request, tmp_path):
    return fresh_database(PG if request.param == "postgresql" else None, str(tmp_path))


@pytest.fixture
def pg_dsn(tmp_path):
    if not PG:
        pytest.skip("UAO_TEST_PG_DSN not set (PostgreSQL gate untested in this run)")
    return fresh_database(PG, str(tmp_path))


@pytest.fixture
def cluster(dsn, tmp_path):
    c = LocalCluster(dsn, str(tmp_path))
    yield c
    c.close()
