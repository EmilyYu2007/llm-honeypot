"""pytest 共享 fixtures。"""
import os
import sys
import tempfile
import pytest

# 确保 import app 时能找到项目根目录
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import persistence


@pytest.fixture(scope="function")
def temp_db():
    """每个测试使用独立临时数据库，避免污染真实数据。"""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    persistence.init_db(path)
    original = persistence.DEFAULT_DB_PATH
    persistence.DEFAULT_DB_PATH = path
    yield path
    persistence.DEFAULT_DB_PATH = original
    try:
        os.remove(path)
    except OSError:
        pass


@pytest.fixture(scope="function")
def client(temp_db):
    """Flask test client，使用临时数据库。"""
    from app import app
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c
