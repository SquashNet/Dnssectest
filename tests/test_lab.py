"""Resolver configs and the port rule (no Docker needed)."""
import pytest

from dnssectest import lab
from dnssectest.lab import DockerError, docker, resolver_configs, root_anchors


def test_both_root_keys_everywhere():
    anchors = root_anchors()
    tags = {a.split()[0] for a in anchors}
    assert {"20326", "38696"} <= tags
    for name, c in resolver_configs().items():
        text = "".join(c.render(anchors, "/hints").values()) + " ".join(c.command())
        assert all(a.split()[3] in text for a in anchors), name


def test_no_leftovers_of_v1():
    for c in (*resolver_configs().values(), lab.FORWARDEE):
        text = "".join(c.render(root_anchors(), "/hints").values())
        assert "dont_query" not in text and "lab." not in text
    assert "validator" not in "".join(lab.FORWARDEE.render(root_anchors(), "/h").values())


@pytest.mark.parametrize("args", [("run", "-p", "53:53", "x"), ("run", "-P", "x"), ("run", "--publish=53", "x")])
def test_ports_are_never_published(args):
    with pytest.raises(DockerError):
        docker(*args)
