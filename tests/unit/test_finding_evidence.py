from core.finding_evidence import codeflows, npm_chain


def test_npm_chain_follows_installed_transitive_path():
    doc = {
        "name": "app",
        "packages": {
            "": {"dependencies": {"wrapper": "1.0.0"}},
            "node_modules/wrapper": {"version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
            "node_modules/lodash": {"version": "4.17.15"},
        },
    }
    assert npm_chain(doc, "lodash", "4.17.15") == {
        "kind": "transitive",
        "chain": ["app", "wrapper@1.0.0", "lodash@4.17.15"],
        "dev_dependency": False,
    }
    assert npm_chain(doc, "lodash", "4.17.21") is None
    doc["packages"][""]["dependencies"]["lodash"] = "4.17.15"
    assert npm_chain(doc, "lodash", "4.17.15")["kind"] == "direct"


def test_codeflow_drops_external_and_untracked_locations():
    def step(uri, line):
        return {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        }

    report = {
        "runs": [
            {
                "results": [
                    {
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            step("/tmp/source/demo.py", 1),
                                            step("https://external/file.py", 2),
                                            step("/tmp/source/../outside.py", 3),
                                            step("/tmp/source/demo.py", 4),
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }
        ]
    }
    flows = codeflows(report, 0, [{"path": "demo.py", "bytes": 100}])
    assert flows[0]["steps"] == [
        {"path": "demo.py", "line": 1, "role": "source"},
        {"path": "demo.py", "line": 4, "role": "sink"},
    ]
