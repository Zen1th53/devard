from contextlib import nullcontext

import pytest

from infra.ops.restore_quarantine import quarantine


class Connection:
    def __init__(self, database):
        self.database = database
        self.statements = []
        self.rowcount = 0

    def transaction(self):
        return nullcontext()

    def execute(self, statement):
        self.statements.append(statement)
        return self

    def fetchone(self):
        return (self.database,)


@pytest.mark.parametrize("name", ["appsec", "postgres", "test_appsec", "appsec_restore_../appsec"])
def test_quarantine_rejects_live_or_unbounded_names_before_any_sql(name):
    connection = Connection(name)
    with pytest.raises(ValueError, match="isolated"):
        quarantine(connection, name)
    assert not connection.statements


def test_quarantine_rechecks_actual_connected_database_before_any_mutation():
    connection = Connection("appsec")
    with pytest.raises(ValueError, match="Connected database"):
        quarantine(connection, "appsec_restore_drill")
    assert connection.statements == ["SELECT current_database()"]


def test_quarantine_also_rejects_source_even_if_source_has_restore_prefix(monkeypatch):
    monkeypatch.setenv("POSTGRES_DB", "appsec_restore_source")
    connection = Connection("appsec_restore_source")
    with pytest.raises(ValueError, match="isolated"):
        quarantine(connection, "appsec_restore_source")
    assert not connection.statements
